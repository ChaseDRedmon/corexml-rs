//! Convention-mode XML↔JSON transcoding (`@attr`, `#text`, repeated-element arrays).

use std::collections::HashMap;

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlWriter, XmlEvent, is_xml_whitespace,
};

use crate::error::{XmlJsonError, XmlJsonErrorKind};
use crate::json_codec::{JsonValue, parse_json, validate_xml10_text, write_json};
use crate::options::XmlJsonTranscodeOptions;

#[derive(Debug)]
struct ConvNode {
    name: String,
    attrs: Vec<(String, ScrubbedString)>,
    text: ScrubbedString,
    children: Vec<ConvNode>,
}

/// Converts bounded UTF-8 XML into convention-mode RFC 8259 JSON bytes.
pub fn xml_to_json(
    utf8_xml: &[u8],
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
    let mut stack: Vec<ConvNode> = Vec::new();
    let mut root: Option<ConvNode> = None;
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
                prefix,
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
                let qname = match prefix {
                    Some(p) => format!("{p}:{local_name}"),
                    None => local_name,
                };
                let mut attrs = Vec::with_capacity(attributes.len());
                let mut attr_bytes = 0usize;
                for a in attributes {
                    validate_xml10_text(a.value.as_str())?;
                    attr_bytes = attr_bytes.saturating_add(a.value.len());
                    if attr_bytes > options.max_buffered_bytes {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::LimitExceeded,
                            "Buffered attribute bytes exceed max_buffered_bytes.",
                        ));
                    }
                    let aname = match a.prefix {
                        Some(p) => format!("{p}:{}", a.local_name),
                        None => a.local_name,
                    };
                    attrs.push((aname, a.value));
                }
                stack.push(ConvNode {
                    name: qname,
                    attrs,
                    text: ScrubbedString::new(),
                    children: Vec::new(),
                });
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                validate_xml10_text(t.as_str())?;
                if let Some(cur) = stack.last_mut() {
                    let next_len = cur.text.len().saturating_add(t.len());
                    if next_len > options.max_token_bytes {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::LimitExceeded,
                            "Element text exceeds max_token_bytes.",
                        ));
                    }
                    cur.text.push_str(t.as_str());
                } else if !t.bytes().all(is_xml_whitespace) {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::XmlProcessing,
                        "Unexpected non-whitespace text outside root element.",
                    ));
                }
            }
            XmlEvent::EndElement { .. } => {
                let Some(finished) = stack.pop() else {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::XmlProcessing,
                        "Unbalanced XML end tag.",
                    ));
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(finished);
                } else {
                    root = Some(finished);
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
    let val = conv_node_to_json(root_node, options);
    let obj = JsonValue::Object(vec![(val.0, val.1)]);
    write_json(&obj, options)
}

fn conv_node_to_json(node: ConvNode, options: &XmlJsonTranscodeOptions) -> (String, JsonValue) {
    let has_text = !node.text.is_empty() && !node.text.bytes().all(is_xml_whitespace);
    if node.attrs.is_empty() && node.children.is_empty() {
        return if has_text {
            (node.name, JsonValue::String(node.text))
        } else {
            (node.name, JsonValue::Object(Vec::new()))
        };
    }
    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for (k, v) in node.attrs {
        entries.push((
            format!("{}{k}", options.attribute_prefix),
            JsonValue::String(v),
        ));
    }
    let mut child_idx: HashMap<String, usize> = HashMap::new();
    let mut grouped: Vec<(String, Vec<JsonValue>)> = Vec::new();
    for child in node.children {
        let (ck, cv) = conv_node_to_json(child, options);
        if let Some(&pos) = child_idx.get(&ck) {
            if let Some((_, list)) = grouped.get_mut(pos) {
                list.push(cv);
            }
        } else {
            let pos = grouped.len();
            child_idx.insert(ck.clone(), pos);
            grouped.push((ck, vec![cv]));
        }
    }
    for (ck, mut list) in grouped {
        if list.len() == 1 {
            if let Some(one) = list.pop() {
                entries.push((ck, one));
            }
        } else {
            entries.push((ck, JsonValue::Array(list)));
        }
    }
    if has_text {
        entries.push((options.text_key.clone(), JsonValue::String(node.text)));
    }
    (node.name, JsonValue::Object(entries))
}

/// Converts convention-mode RFC 8259 JSON bytes into bounded UTF-8 XML bytes.
pub fn json_to_xml(
    utf8_json: &[u8],
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    let root = parse_json(utf8_json, options)?;
    let JsonValue::Object(entries) = root else {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Convention JSON root must be a single-property object.",
        ));
    };
    if entries.len() != 1 {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Convention JSON root object must contain exactly one root element property.",
        ));
    }
    let Some((root_name, root_val)) = entries.into_iter().next() else {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Missing root JSON property.",
        ));
    };
    let mut writer = Utf8XmlWriter::new(options.writer_options());
    write_conv_element(&mut writer, &root_name, &root_val, options, 0)?;
    let out = writer.finish()?;
    if out.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "XML output exceeds max_document_bytes.",
        ));
    }
    Ok(out)
}

fn write_conv_element(
    writer: &mut Utf8XmlWriter,
    name: &str,
    value: &JsonValue,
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
    match value {
        JsonValue::Array(items) => {
            for item in items {
                write_conv_element(writer, name, item, options, depth)?;
            }
            Ok(())
        }
        JsonValue::Object(entries) => {
            writer.write_start_element(name)?;
            // Emit attributes first regardless of JSON property order.
            for (k, v) in entries {
                if let Some(attr_name) = k.strip_prefix(options.attribute_prefix.as_str()) {
                    let s = json_scalar_to_string(v)?;
                    validate_xml10_text(&s)?;
                    writer.write_attribute(attr_name, &s)?;
                }
            }
            for (k, v) in entries {
                if k.starts_with(options.attribute_prefix.as_str()) {
                    continue;
                }
                if k == &options.text_key {
                    let s = json_scalar_to_string(v)?;
                    validate_xml10_text(&s)?;
                    writer.write_text(&s)?;
                    continue;
                }
                write_conv_element(writer, k.as_str(), v, options, next_depth)?;
            }
            writer.write_end_element()?;
            Ok(())
        }
        JsonValue::Null => {
            writer.write_start_element(name)?;
            writer.write_end_element()?;
            Ok(())
        }
        scalar => {
            let s = json_scalar_to_string(scalar)?;
            validate_xml10_text(&s)?;
            writer.write_start_element(name)?;
            writer.write_text(&s)?;
            writer.write_end_element()?;
            Ok(())
        }
    }
}

pub(crate) fn json_scalar_to_string(v: &JsonValue) -> Result<String, XmlJsonError> {
    match v {
        JsonValue::String(s) => Ok(s.as_str().to_owned()),
        JsonValue::Bool(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
        JsonValue::Number(n) => Ok(n.clone()),
        JsonValue::Null => Ok(String::new()),
        JsonValue::Array(_) | JsonValue::Object(_) => Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Expected scalar JSON value for XML attribute or text.",
        )),
    }
}
