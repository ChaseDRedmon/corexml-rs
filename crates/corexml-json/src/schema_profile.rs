//! Schema-guided XML↔JSON transcoding enforcing scalar types, field order, and array cardinality.

use std::collections::HashMap;

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlWriter, XmlEvent, is_xml_whitespace,
    parse_xsd_bool,
};

use crate::error::{XmlJsonError, XmlJsonErrorKind};
use crate::json_codec::{
    JsonValue, is_valid_json_number, parse_json, validate_xml10_text, write_json,
};
use crate::options::XmlJsonTranscodeOptions;

/// Typed JSON scalar emitted/validated under [`XmlJsonSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonScalarKind {
    /// JSON string.
    String,
    /// JSON boolean (`true` / `false`).
    Boolean,
    /// JSON integer without fractional or exponent part.
    Integer,
    /// Precision-preserving RFC 8259 decimal number.
    Decimal,
}

/// Rule describing one attribute or child element inside an [`XmlJsonElementRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlJsonFieldRule {
    /// XML local name / JSON property name.
    pub name: String,
    /// Scalar type when leaf-valued.
    pub kind: JsonScalarKind,
    /// Whether this child always maps to a JSON array (even with 1 element).
    pub repeats: bool,
    /// Whether this field is an XML attribute.
    pub is_attribute: bool,
}

/// Rule describing an element type in [`XmlJsonSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlJsonElementRule {
    /// Element local name.
    pub name: String,
    /// Optional scalar kind for leaf text-only elements.
    pub scalar: Option<JsonScalarKind>,
    /// Declared attributes.
    pub attributes: Vec<XmlJsonFieldRule>,
    /// Declared child elements in canonical XML order.
    pub children: Vec<XmlJsonFieldRule>,
}

/// Reusable schema mapping governing typed XML↔JSON transcoding.
#[derive(Debug, Clone, Default)]
pub struct XmlJsonSchema {
    elements: HashMap<String, XmlJsonElementRule>,
}

impl XmlJsonSchema {
    /// Creates an empty [`XmlJsonSchema`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an element rule keyed by `rule.name`.
    pub fn add_element(&mut self, rule: XmlJsonElementRule) -> &mut Self {
        self.elements.insert(rule.name.clone(), rule);
        self
    }

    /// Looks up a registered element rule by local name.
    #[must_use]
    pub fn element(&self, name: &str) -> Option<&XmlJsonElementRule> {
        self.elements.get(name)
    }
}

fn parse_typed_scalar(raw: &str, kind: JsonScalarKind) -> Result<JsonValue, XmlJsonError> {
    validate_xml10_text(raw)?;
    match kind {
        JsonScalarKind::String => Ok(JsonValue::string(raw)),
        JsonScalarKind::Boolean => {
            let b = parse_xsd_bool(raw).map_err(|_| {
                XmlJsonError::new(
                    XmlJsonErrorKind::SchemaViolation,
                    "Invalid boolean value for schema-guided XML/JSON field.",
                )
            })?;
            Ok(JsonValue::Bool(b))
        }
        JsonScalarKind::Integer => {
            if raw.is_empty() || raw.parse::<i128>().is_err() || !is_valid_json_number(raw) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::SchemaViolation,
                    "Invalid integer value for schema-guided XML/JSON field.",
                ));
            }
            Ok(JsonValue::Number(raw.to_owned()))
        }
        JsonScalarKind::Decimal => {
            if !is_valid_json_number(raw) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::NonFiniteNumber,
                    "Invalid or non-finite decimal value for schema-guided XML/JSON field.",
                ));
            }
            Ok(JsonValue::Number(raw.to_owned()))
        }
    }
}

fn validate_json_scalar(val: &JsonValue, kind: JsonScalarKind) -> Result<String, XmlJsonError> {
    match (kind, val) {
        (JsonScalarKind::String, JsonValue::String(s)) => {
            validate_xml10_text(s.as_str())?;
            Ok(s.as_str().to_owned())
        }
        (JsonScalarKind::Boolean, JsonValue::Bool(b)) => {
            Ok(if *b { "true" } else { "false" }.to_owned())
        }
        (JsonScalarKind::Integer, JsonValue::Number(n)) => {
            if !is_valid_json_number(n) || n.contains('.') || n.contains('e') || n.contains('E') {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::SchemaViolation,
                    "Expected integer JSON number for schema field.",
                ));
            }
            Ok(n.clone())
        }
        (JsonScalarKind::Decimal, JsonValue::Number(n)) => {
            if !is_valid_json_number(n) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::NonFiniteNumber,
                    "Expected finite decimal JSON number for schema field.",
                ));
            }
            Ok(n.clone())
        }
        _ => Err(XmlJsonError::new(
            XmlJsonErrorKind::SchemaViolation,
            "JSON value type does not match declared schema field type.",
        )),
    }
}

#[derive(Debug)]
struct SchemaXmlNode {
    name: String,
    attrs: Vec<(String, ScrubbedString)>,
    text: ScrubbedString,
    children: Vec<SchemaXmlNode>,
}

/// Converts bounded UTF-8 XML to typed RFC 8259 JSON governed by [`XmlJsonSchema`].
pub fn xml_to_json_with_schema(
    utf8_xml: &[u8],
    schema: &XmlJsonSchema,
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    options.validate()?;
    if utf8_xml.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "XML input exceeds max_document_bytes.",
        ));
    }
    let mut reader = Utf8XmlReader::new(utf8_xml, options.reader_options())?;
    let mut stack: Vec<SchemaXmlNode> = Vec::new();
    let mut root: Option<SchemaXmlNode> = None;
    let mut elements_seen = 0usize;

    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
            XmlEvent::ProcessingInstruction { .. } => {
                if options.reject_processing_instructions {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::ProcessingInstructionProhibited,
                        "XML processing instructions are prohibited.",
                    ));
                }
            }
            XmlEvent::StartElement {
                local_name,
                attributes,
                ..
            } => {
                elements_seen = elements_seen.saturating_add(1);
                if elements_seen > options.max_elements {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::LimitExceeded,
                        "XML element count exceeds max_elements.",
                    ));
                }
                let attrs = attributes
                    .into_iter()
                    .map(|a| (a.local_name, a.value))
                    .collect();
                stack.push(SchemaXmlNode {
                    name: local_name,
                    attrs,
                    text: ScrubbedString::new(),
                    children: Vec::new(),
                });
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                validate_xml10_text(t.as_str())?;
                if let Some(cur) = stack.last_mut() {
                    if cur.text.len().saturating_add(t.len()) > options.max_token_bytes {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::LimitExceeded,
                            "Element text exceeds max_token_bytes.",
                        ));
                    }
                    cur.text.push_str(t.as_str());
                }
            }
            XmlEvent::EndElement { .. } => {
                let Some(node) = stack.pop() else {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::XmlProcessing,
                        "Unbalanced XML end tag.",
                    ));
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            }
        }
    }

    let root_node = root.ok_or_else(|| {
        XmlJsonError::new(
            XmlJsonErrorKind::XmlProcessing,
            "XML document has no root element.",
        )
    })?;
    let root_name = root_node.name.clone();
    let val = schema_node_to_json(root_node, schema.element(&root_name), schema, options)?;
    write_json(&JsonValue::Object(vec![(root_name, val)]), options)
}

fn schema_node_to_json(
    node: SchemaXmlNode,
    rule: Option<&XmlJsonElementRule>,
    schema: &XmlJsonSchema,
    options: &XmlJsonTranscodeOptions,
) -> Result<JsonValue, XmlJsonError> {
    let field_rule = |name: &str, attr: bool| -> Option<&XmlJsonFieldRule> {
        let r = rule?;
        let slice = if attr { &r.attributes } else { &r.children };
        slice.iter().find(|f| f.name == name)
    };

    if node.attrs.is_empty() && node.children.is_empty() {
        let kind = rule
            .and_then(|r| r.scalar)
            .unwrap_or(JsonScalarKind::String);
        if node.text.is_empty() && rule.is_none() {
            return Ok(JsonValue::Object(Vec::new()));
        }
        return parse_typed_scalar(node.text.as_str(), kind);
    }

    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for (k, v) in node.attrs {
        let kind = field_rule(&k, true).map_or(JsonScalarKind::String, |f| f.kind);
        let parsed = parse_typed_scalar(v.as_str(), kind)?;
        entries.push((format!("{}{k}", options.attribute_prefix), parsed));
    }

    let mut grouped: Vec<(String, Vec<JsonValue>, bool)> = Vec::new();
    let mut idx_map: HashMap<String, usize> = HashMap::new();
    for child in node.children {
        let cname = child.name.clone();
        let frule = field_rule(&cname, false);
        let repeats = frule.is_some_and(|f| f.repeats);
        let child_val = if let Some(elem_rule) = schema.element(&cname) {
            schema_node_to_json(child, Some(elem_rule), schema, options)?
        } else if child.attrs.is_empty() && child.children.is_empty() {
            let kind = frule.map_or(JsonScalarKind::String, |f| f.kind);
            parse_typed_scalar(child.text.as_str(), kind)?
        } else {
            schema_node_to_json(child, None, schema, options)?
        };
        if let Some(&pos) = idx_map.get(&cname) {
            if let Some((_, list, _)) = grouped.get_mut(pos) {
                list.push(child_val);
            }
        } else {
            let pos = grouped.len();
            idx_map.insert(cname.clone(), pos);
            grouped.push((cname, vec![child_val], repeats));
        }
    }

    for (ck, mut list, repeats) in grouped {
        if repeats || list.len() > 1 {
            entries.push((ck, JsonValue::Array(list)));
        } else if let Some(one) = list.pop() {
            entries.push((ck, one));
        }
    }
    if !node.text.is_empty() && !node.text.bytes().all(is_xml_whitespace) {
        let kind = rule
            .and_then(|r| r.scalar)
            .unwrap_or(JsonScalarKind::String);
        let val = parse_typed_scalar(node.text.as_str(), kind)?;
        entries.push((options.text_key.clone(), val));
    }
    Ok(JsonValue::Object(entries))
}

/// Converts typed RFC 8259 JSON back to UTF-8 XML in canonical [`XmlJsonSchema`] field order.
pub fn json_to_xml_with_schema(
    utf8_json: &[u8],
    schema: &XmlJsonSchema,
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    let root = parse_json(utf8_json, options)?;
    let JsonValue::Object(entries) = root else {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::SchemaViolation,
            "Schema-guided JSON root must be a single-property object.",
        ));
    };
    if entries.len() != 1 {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::SchemaViolation,
            "Schema-guided JSON root must contain exactly one root element property.",
        ));
    }
    let Some((root_name, root_val)) = entries.into_iter().next() else {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::SchemaViolation,
            "Missing root JSON property.",
        ));
    };
    let mut writer = Utf8XmlWriter::new(options.writer_options());
    write_schema_element(
        &mut writer,
        &root_name,
        &root_val,
        schema.element(&root_name),
        None,
        schema,
        options,
        0,
    )?;
    let out = writer.finish()?;
    if out.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "XML output exceeds max_document_bytes.",
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_schema_element(
    writer: &mut Utf8XmlWriter,
    name: &str,
    val: &JsonValue,
    rule: Option<&XmlJsonElementRule>,
    scalar_hint: Option<JsonScalarKind>,
    schema: &XmlJsonSchema,
    options: &XmlJsonTranscodeOptions,
    depth: usize,
) -> Result<(), XmlJsonError> {
    let next_depth = depth.saturating_add(1);
    if next_depth > options.max_depth {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "XML nesting depth exceeds max_depth.",
        ));
    }
    match val {
        JsonValue::Array(items) => {
            for item in items {
                write_schema_element(
                    writer,
                    name,
                    item,
                    rule,
                    scalar_hint,
                    schema,
                    options,
                    depth,
                )?;
            }
            Ok(())
        }
        JsonValue::Object(entries) => {
            writer.write_start_element(name)?;
            // Emit attributes in declared schema order first, then any extras.
            if let Some(r) = rule {
                for arule in &r.attributes {
                    let key = format!("{}{}", options.attribute_prefix, arule.name);
                    if let Some((_, av)) = entries.iter().find(|(k, _)| *k == key) {
                        let s = validate_json_scalar(av, arule.kind)?;
                        writer.write_attribute(&arule.name, &s)?;
                    }
                }
            }
            for (k, v) in entries {
                if let Some(aname) = k.strip_prefix(options.attribute_prefix.as_str()) {
                    let already =
                        rule.is_some_and(|r| r.attributes.iter().any(|a| a.name == aname));
                    if !already {
                        let s = validate_json_scalar(v, JsonScalarKind::String)?;
                        writer.write_attribute(aname, &s)?;
                    }
                }
            }
            // Emit children in declared schema order first.
            if let Some(r) = rule {
                for crule in &r.children {
                    if let Some((_, cv)) = entries.iter().find(|(k, _)| *k == crule.name) {
                        write_schema_element(
                            writer,
                            &crule.name,
                            cv,
                            schema.element(&crule.name),
                            Some(crule.kind),
                            schema,
                            options,
                            next_depth,
                        )?;
                    }
                }
            }
            for (k, v) in entries {
                if k.starts_with(options.attribute_prefix.as_str()) {
                    continue;
                }
                if k == &options.text_key {
                    let kind = scalar_hint
                        .or_else(|| rule.and_then(|r| r.scalar))
                        .unwrap_or(JsonScalarKind::String);
                    let s = validate_json_scalar(v, kind)?;
                    writer.write_text(&s)?;
                    continue;
                }
                let already = rule.is_some_and(|r| r.children.iter().any(|c| &c.name == k));
                if !already {
                    write_schema_element(
                        writer,
                        k,
                        v,
                        schema.element(k),
                        None,
                        schema,
                        options,
                        next_depth,
                    )?;
                }
            }
            writer.write_end_element()?;
            Ok(())
        }
        scalar => {
            let kind = scalar_hint
                .or_else(|| rule.and_then(|r| r.scalar))
                .unwrap_or(JsonScalarKind::String);
            let s = validate_json_scalar(scalar, kind)?;
            writer.write_start_element(name)?;
            writer.write_text(&s)?;
            writer.write_end_element()?;
            Ok(())
        }
    }
}
