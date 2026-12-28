//! Materializing DTD-free UTF-8 rewriter and `XmlDocument` infoset builder.

use std::collections::HashSet;

use corexml_core::{
    Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, decode_xml_bytes, is_name_char_5e,
    is_name_start_char_5e, is_valid_xml_10_char, is_xml_whitespace,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

use crate::dtd_parser::{GeneralEntityDecl, ParsedDtd, parse_doctype};
use crate::entities::resolve_predefined_xml_entity;
use crate::error::{DtdInfosetError, DtdInfosetFailureKind};
use crate::model::{DtdAttDefault, DtdDefaultedAttribute, DtdInfosetDocument};
use crate::options::DtdInfosetOptions;

/// Entry point for the opt-in, catalog-jailed DTD Infoset adapter.
///
/// The core `corexml-core::Utf8XmlReader` keeps `allow_dtd = false` by default.
#[derive(Debug, Clone, Copy)]
pub struct DtdInfosetReader;

impl DtdInfosetReader {
    /// Parses XML bytes with optional internal/catalog-jailed external DTD processing and
    /// materializes a clean, DTD-free UTF-8 buffer plus [`XmlDocument`].
    pub fn parse_bytes(
        xml_bytes: &[u8],
        options: &DtdInfosetOptions,
    ) -> Result<DtdInfosetDocument, DtdInfosetError> {
        if xml_bytes.len() > options.max_characters_in_document {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::OutputLimitExceeded,
                "CXML_DTD_LIMIT_INPUT",
                "Input XML document exceeds max_characters_in_document.",
            ));
        }
        let decoded =
            decode_xml_bytes(xml_bytes, options.max_characters_in_document).map_err(|e| {
                DtdInfosetError::new(
                    DtdInfosetFailureKind::MalformedXml,
                    "CXML_DTD_ENCODING",
                    e.message,
                )
            })?;
        let text = decoded.as_str();
        let mut rewriter = Rewriter::new(text, options);
        rewriter.run()?;
        let utf8_buf = rewriter.writer.finish().map_err(|e| {
            DtdInfosetError::new(
                DtdInfosetFailureKind::MalformedXml,
                "CXML_DTD_WRITE",
                e.message,
            )
        })?;
        if utf8_buf.len() > options.max_output_bytes {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::OutputLimitExceeded,
                "CXML_DTD_LIMIT_OUTPUT",
                "Materialized DTD-free output exceeded max_output_bytes.",
            ));
        }

        let dom_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: options.max_depth,
                max_document_bytes: options.max_output_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: options.max_output_bytes,
            max_rows: 1_048_576,
            ..XmlDocumentOptions::default()
        };
        let document = XmlDocument::parse(utf8_buf.as_slice(), dom_opts).map_err(|e| {
            DtdInfosetError::new(
                DtdInfosetFailureKind::MalformedXml,
                "CXML_DTD_DOM",
                e.message,
            )
        })?;

        let (dtd_meta, unparsed_entities, notations) = match rewriter.dtd {
            Some(d) => (Some(d.metadata), d.unparsed_entities, d.notations),
            None => (None, Default::default(), Default::default()),
        };

        Ok(DtdInfosetDocument::new(
            document,
            utf8_buf,
            dtd_meta,
            rewriter.defaulted_attributes,
            unparsed_entities,
            notations,
        ))
    }

    /// Convenience helper parsing a UTF-8 XML string slice.
    pub fn parse_str(
        xml: &str,
        options: &DtdInfosetOptions,
    ) -> Result<DtdInfosetDocument, DtdInfosetError> {
        Self::parse_bytes(xml.as_bytes(), options)
    }
}

struct OpenFrame {
    raw_name: String,
    local_name: String,
    ns_bindings: Vec<(String, String)>,
}

struct Rewriter<'a> {
    src: &'a str,
    pos: usize,
    options: &'a DtdInfosetOptions,
    writer: Utf8XmlWriter,
    dtd: Option<ParsedDtd>,
    standalone_yes: bool,
    expanded_chars: usize,
    active_entities: HashSet<String>,
    stack: Vec<OpenFrame>,
    defaulted_attributes: Vec<DtdDefaultedAttribute>,
    saw_root: bool,
    output_est_bytes: usize,
}

impl<'a> Rewriter<'a> {
    fn new(src: &'a str, options: &'a DtdInfosetOptions) -> Self {
        Self {
            src,
            pos: 0,
            options,
            writer: Utf8XmlWriter::new(Utf8XmlWriterOptions {
                max_depth: options.max_depth,
                ..Utf8XmlWriterOptions::default()
            }),
            dtd: None,
            standalone_yes: false,
            expanded_chars: 0,
            active_entities: HashSet::new(),
            stack: Vec::new(),
            defaulted_attributes: Vec::new(),
            saw_root: false,
            output_est_bytes: 0,
        }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn charge_output(&mut self, bytes: usize) -> Result<(), DtdInfosetError> {
        self.output_est_bytes = self.output_est_bytes.saturating_add(bytes);
        if self.output_est_bytes > self.options.max_output_bytes {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::OutputLimitExceeded,
                "CXML_DTD_LIMIT_OUTPUT",
                "Materialized DTD-free output exceeded max_output_bytes.",
            ));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.rest().as_bytes().first() {
            if is_xml_whitespace(b) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn run(&mut self) -> Result<(), DtdInfosetError> {
        self.parse_prolog()?;
        self.parse_element_tree()?;
        self.parse_epilog()?;
        if !self.saw_root {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::MalformedXml,
                "CXML_DTD_NO_ROOT",
                "Document contains no root element.",
            ));
        }
        Ok(())
    }

    fn parse_prolog(&mut self) -> Result<(), DtdInfosetError> {
        if self.rest().starts_with("<?xml")
            && self
                .rest()
                .chars()
                .nth(5)
                .is_some_and(|c| c.is_ascii() && is_xml_whitespace(c as u8))
        {
            let Some(end) = self.rest().find("?>") else {
                return Err(bad_xml("Unterminated XML declaration."));
            };
            let decl_body = self.rest().get(5..end).unwrap_or("");
            if decl_body.contains("standalone=\"yes\"") || decl_body.contains("standalone='yes'") {
                self.standalone_yes = true;
            }
            self.pos = self.pos.saturating_add(end.saturating_add(2));
        }

        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                self.copy_comment()?;
            } else if self.rest().starts_with("<?") {
                self.copy_pi()?;
            } else if self.rest().starts_with("<!DOCTYPE") {
                if self.dtd.is_some() {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::MalformedDtd,
                        "CXML_DTD_DUP_DOCTYPE",
                        "Multiple <!DOCTYPE> declarations are prohibited.",
                    ));
                }
                let after = self.rest().get(9..).unwrap_or("");
                let (parsed, consumed) = parse_doctype(after, self.options)?;
                self.dtd = Some(parsed);
                self.pos = self.pos.saturating_add(9usize.saturating_add(consumed));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_epilog(&mut self) -> Result<(), DtdInfosetError> {
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() {
                break;
            }
            if self.rest().starts_with("<!--") {
                self.copy_comment()?;
            } else if self.rest().starts_with("<?") {
                self.copy_pi()?;
            } else {
                return Err(bad_xml("Unexpected trailing content after root element."));
            }
        }
        Ok(())
    }

    fn copy_comment(&mut self) -> Result<(), DtdInfosetError> {
        let Some(end) = self.rest().get(4..).and_then(|s| s.find("-->")) else {
            return Err(bad_xml("Unterminated XML comment."));
        };
        let body = self.rest().get(4..4usize.saturating_add(end)).unwrap_or("");
        self.charge_output(body.len().saturating_add(7))?;
        self.writer
            .write_comment(body)
            .map_err(|e| bad_xml_owned(e.message))?;
        self.pos = self.pos.saturating_add(end.saturating_add(7));
        Ok(())
    }

    fn copy_pi(&mut self) -> Result<(), DtdInfosetError> {
        let Some(end) = self.rest().get(2..).and_then(|s| s.find("?>")) else {
            return Err(bad_xml("Unterminated processing instruction."));
        };
        let body = self.rest().get(2..2usize.saturating_add(end)).unwrap_or("");
        let (target, data) = match body.find(|c: char| c.is_ascii() && is_xml_whitespace(c as u8)) {
            Some(i) => (
                body.get(..i).unwrap_or(""),
                body.get(i..).unwrap_or("").trim_start(),
            ),
            None => (body, ""),
        };
        self.charge_output(body.len().saturating_add(4))?;
        self.writer
            .write_processing_instruction(target, data)
            .map_err(|e| bad_xml_owned(e.message))?;
        self.pos = self.pos.saturating_add(end.saturating_add(4));
        Ok(())
    }

    fn parse_element_tree(&mut self) -> Result<(), DtdInfosetError> {
        while self.pos < self.src.len() {
            if self.rest().starts_with("<!--") {
                self.copy_comment()?;
            } else if self.rest().starts_with("<?") {
                self.copy_pi()?;
            } else if self.rest().starts_with("<![CDATA[") {
                let Some(end) = self.rest().get(9..).and_then(|s| s.find("]]>")) else {
                    return Err(bad_xml("Unterminated CDATA section."));
                };
                let body = self.rest().get(9..9usize.saturating_add(end)).unwrap_or("");
                self.charge_output(body.len().saturating_add(12))?;
                self.writer
                    .write_cdata(body)
                    .map_err(|e| bad_xml_owned(e.message))?;
                self.pos = self.pos.saturating_add(end.saturating_add(12));
            } else if self.rest().starts_with("</") {
                self.pos = self.pos.saturating_add(2);
                let name = self.read_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(bad_xml("Expected '>' closing end tag."));
                }
                self.pos = self.pos.saturating_add(1);
                let Some(open) = self.stack.pop() else {
                    return Err(bad_xml("Unmatched closing tag."));
                };
                if open.raw_name != name {
                    return Err(bad_xml("Mismatched closing tag name."));
                }
                self.writer
                    .write_end_element()
                    .map_err(|e| bad_xml_owned(e.message))?;
                if self.stack.is_empty() {
                    break;
                }
            } else if self.rest().starts_with('<') {
                self.parse_start_tag()?;
                if self.stack.is_empty() {
                    break;
                }
            } else {
                let end = self.rest().find('<').unwrap_or(self.rest().len());
                let raw_text = self.rest().get(..end).unwrap_or("");
                self.pos = self.pos.saturating_add(end);
                if raw_text.contains("]]>") {
                    return Err(bad_xml("Illegal ']]>' sequence in character data."));
                }
                let expanded = self.expand_text(raw_text, 0)?;
                self.charge_output(expanded.len())?;
                self.writer
                    .write_text(&expanded)
                    .map_err(|e| bad_xml_owned(e.message))?;
            }
        }
        if !self.stack.is_empty() {
            return Err(bad_xml("Unexpected EOF with unclosed elements."));
        }
        Ok(())
    }

    fn parse_start_tag(&mut self) -> Result<(), DtdInfosetError> {
        if self.stack.len() >= self.options.max_depth {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::OutputLimitExceeded,
                "CXML_DTD_LIMIT_DEPTH",
                "Element nesting exceeded max_depth.",
            ));
        }
        self.pos = self.pos.saturating_add(1); // `<`
        let raw_name = self.read_name()?;
        let mut raw_attrs: Vec<(String, String)> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();

        let is_empty = loop {
            let had_ws = {
                let before = self.pos;
                self.skip_ws();
                self.pos > before
            };
            if self.rest().starts_with("/>") {
                self.pos = self.pos.saturating_add(2);
                break true;
            }
            if self.rest().starts_with('>') {
                self.pos = self.pos.saturating_add(1);
                break false;
            }
            if !had_ws {
                return Err(bad_xml(
                    "Expected whitespace before attribute in start tag.",
                ));
            }
            let att_name = self.read_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(bad_xml("Expected '=' after attribute name."));
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_ws();
            let raw_val = self.read_quoted_attr()?;
            let val = self.expand_text(&raw_val, 0)?;
            if !seen_names.insert(att_name.clone()) {
                return Err(bad_xml("Duplicate attribute on element."));
            }
            raw_attrs.push((att_name, val));
        };

        // Check #FIXED overrides and collect defaulted attributes from <!ATTLIST>.
        let att_defs = self
            .dtd
            .as_ref()
            .and_then(|d| d.attlists.get(&raw_name))
            .cloned()
            .unwrap_or_default();

        let mut defaulted_to_record: Vec<(String, String)> = Vec::new();
        if self.options.include_default_attributes {
            for def in &att_defs {
                match &def.default {
                    DtdAttDefault::Fixed(fixed_val) => {
                        if let Some((_, present_val)) =
                            raw_attrs.iter().find(|(n, _)| n == &def.name)
                        {
                            if present_val != fixed_val {
                                return Err(DtdInfosetError::new(
                                    DtdInfosetFailureKind::MalformedDtd,
                                    "CXML_DTD_FIXED_MISMATCH",
                                    format!("Attribute '{}' violates #FIXED value.", def.name),
                                ));
                            }
                        } else {
                            if self.standalone_yes && def.from_external {
                                return Err(DtdInfosetError::new(
                                    DtdInfosetFailureKind::StandaloneViolation,
                                    "CXML_DTD_STANDALONE_ATTR",
                                    format!(
                                        "standalone=\"yes\" prohibits external #FIXED default for '{}'.",
                                        def.name
                                    ),
                                ));
                            }
                            raw_attrs.push((def.name.clone(), fixed_val.clone()));
                            defaulted_to_record.push((def.name.clone(), fixed_val.clone()));
                        }
                    }
                    DtdAttDefault::Default(def_val) => {
                        if !seen_names.contains(&def.name) {
                            if self.standalone_yes && def.from_external {
                                return Err(DtdInfosetError::new(
                                    DtdInfosetFailureKind::StandaloneViolation,
                                    "CXML_DTD_STANDALONE_ATTR",
                                    format!(
                                        "standalone=\"yes\" prohibits external default attribute '{}'.",
                                        def.name
                                    ),
                                ));
                            }
                            raw_attrs.push((def.name.clone(), def_val.clone()));
                            defaulted_to_record.push((def.name.clone(), def_val.clone()));
                        }
                    }
                    DtdAttDefault::Required | DtdAttDefault::Implied => {}
                }
            }
        }

        // Collect namespace declarations on this element.
        let mut ns_bindings = Vec::new();
        for (n, v) in &raw_attrs {
            if n == "xmlns" {
                ns_bindings.push((String::new(), v.clone()));
            } else if let Some(prefix) = n.strip_prefix("xmlns:") {
                ns_bindings.push((prefix.to_owned(), v.clone()));
            }
        }

        let local_name = raw_name
            .split_once(':')
            .map_or_else(|| raw_name.clone(), |(_, l)| l.to_owned());
        self.stack.push(OpenFrame {
            raw_name: raw_name.clone(),
            local_name: local_name.clone(),
            ns_bindings,
        });
        let elem_path = self.current_path();
        let elem_ns = self.resolve_elem_ns(&raw_name);

        for (att_name, att_val) in defaulted_to_record {
            if att_name == "xmlns" || att_name.starts_with("xmlns:") {
                continue;
            }
            if self.defaulted_attributes.len() < self.options.max_recorded_default_attributes {
                let (att_ns, att_local) = match att_name.split_once(':') {
                    Some((p, l)) => (self.lookup_ns(p).unwrap_or("").to_owned(), l.to_owned()),
                    None => (String::new(), att_name),
                };
                self.defaulted_attributes.push(DtdDefaultedAttribute {
                    element_path: elem_path.clone(),
                    element_local_name: local_name.clone(),
                    element_namespace_uri: elem_ns.clone(),
                    attribute_local_name: att_local,
                    attribute_namespace_uri: att_ns,
                    value: att_val,
                });
            }
        }

        self.saw_root = true;
        self.charge_output(raw_name.len().saturating_add(2))?;
        self.writer
            .write_start_element(&raw_name)
            .map_err(|e| bad_xml_owned(e.message))?;

        // Emit xmlns declarations first, then regular attributes.
        for (n, v) in &raw_attrs {
            if n == "xmlns" {
                self.charge_output(v.len().saturating_add(9))?;
                self.writer
                    .write_namespace_decl(None, v)
                    .map_err(|e| bad_xml_owned(e.message))?;
            } else if let Some(prefix) = n.strip_prefix("xmlns:") {
                self.charge_output(n.len().saturating_add(v.len()).saturating_add(4))?;
                self.writer
                    .write_namespace_decl(Some(prefix), v)
                    .map_err(|e| bad_xml_owned(e.message))?;
            }
        }
        for (n, v) in &raw_attrs {
            if n != "xmlns" && !n.starts_with("xmlns:") {
                self.charge_output(n.len().saturating_add(v.len()).saturating_add(4))?;
                self.writer
                    .write_attribute(n, v)
                    .map_err(|e| bad_xml_owned(e.message))?;
            }
        }

        if is_empty {
            let _ = self.stack.pop();
            self.writer
                .write_end_element()
                .map_err(|e| bad_xml_owned(e.message))?;
        }
        Ok(())
    }

    fn expand_text(&mut self, input: &str, depth: usize) -> Result<String, DtdInfosetError> {
        if depth > self.options.max_entity_expansion_depth {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_DEPTH",
                "General entity expansion exceeded max_entity_expansion_depth.",
            ));
        }
        if !input.contains('&') {
            return Ok(input.to_owned());
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(amp) = rest.find('&') {
            out.push_str(rest.get(..amp).unwrap_or(""));
            rest = rest.get(amp.saturating_add(1)..).unwrap_or("");
            let Some(semi) = rest.find(';') else {
                return Err(bad_xml("Unterminated entity or character reference."));
            };
            let ref_body = rest.get(..semi).unwrap_or("");
            rest = rest.get(semi.saturating_add(1)..).unwrap_or("");
            if let Some(num) = ref_body.strip_prefix('#') {
                let code = if let Some(hex) = num.strip_prefix('x') {
                    u32::from_str_radix(hex, 16)
                } else {
                    num.parse::<u32>()
                }
                .map_err(|_| bad_xml("Invalid numeric character reference."))?;
                let ch = char::from_u32(code)
                    .filter(|&c| is_valid_xml_10_char(c))
                    .ok_or_else(|| bad_xml("Illegal Unicode character reference."))?;
                out.push(ch);
            } else if let Some(pre) = resolve_predefined_xml_entity(ref_body) {
                out.push_str(pre);
            } else {
                self.expand_named_entity(ref_body, depth, &mut out)?;
            }
        }
        out.push_str(rest);
        Ok(out)
    }

    fn expand_named_entity(
        &mut self,
        name: &str,
        depth: usize,
        out: &mut String,
    ) -> Result<(), DtdInfosetError> {
        if !self.active_entities.insert(name.to_owned()) {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::CyclicEntityReference,
                "CXML_DTD_CYCLIC_ENTITY",
                format!("Cyclic entity reference '&{name};'."),
            ));
        }
        let dtd_entry = self
            .dtd
            .as_ref()
            .and_then(|d| d.general_entities.get(name))
            .cloned();

        let res = match dtd_entry {
            Some(GeneralEntityDecl::Internal {
                value,
                from_external,
            }) => {
                if self.standalone_yes && from_external {
                    Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::StandaloneViolation,
                        "CXML_DTD_STANDALONE_ENTITY",
                        format!("standalone=\"yes\" prohibits external entity '&{name};'."),
                    ))
                } else {
                    let expanded = self.expand_text(&value, depth.saturating_add(1))?;
                    self.charge_expanded(expanded.len())?;
                    out.push_str(&expanded);
                    Ok(())
                }
            }
            Some(GeneralEntityDecl::ExternalUnparsed { notation_name, .. }) => {
                Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::UnknownEntityReference,
                    "CXML_DTD_UNPARSED_REF",
                    format!(
                        "Unparsed NDATA entity '&{name};' (notation '{notation_name}') cannot be referenced in content."
                    ),
                ))
            }
            Some(GeneralEntityDecl::ExternalParsed) => Err(DtdInfosetError::new(
                DtdInfosetFailureKind::ExternalResourceRejected,
                "CXML_DTD_EXT_GE_REF",
                format!("External parsed general entity '&{name};' is not supported inline."),
            )),
            None => {
                if let Some(val) = self
                    .options
                    .named_entity_table
                    .as_ref()
                    .and_then(|t| t.get(name))
                {
                    if self.standalone_yes {
                        Err(DtdInfosetError::new(
                            DtdInfosetFailureKind::StandaloneViolation,
                            "CXML_DTD_STANDALONE_ENTITY",
                            format!(
                                "standalone=\"yes\" prohibits external named entity '&{name};'."
                            ),
                        ))
                    } else {
                        self.charge_expanded(val.len())?;
                        out.push_str(val);
                        Ok(())
                    }
                } else {
                    Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::UnknownEntityReference,
                        "CXML_DTD_UNKNOWN_ENTITY",
                        format!("Reference to undeclared entity '&{name};'."),
                    ))
                }
            }
        };
        self.active_entities.remove(name);
        res
    }

    fn charge_expanded(&mut self, len: usize) -> Result<(), DtdInfosetError> {
        self.expanded_chars = self.expanded_chars.saturating_add(len);
        if self.expanded_chars > self.options.max_characters_from_entities {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_ENTITY_CHARS",
                "Entity expansion exceeded max_characters_from_entities (Billion Laughs guard).",
            ));
        }
        Ok(())
    }

    fn read_name(&mut self) -> Result<String, DtdInfosetError> {
        let mut chars = self.rest().chars();
        let Some(first) = chars.next() else {
            return Err(bad_xml("Expected XML Name."));
        };
        if !is_name_start_char_5e(first) {
            return Err(bad_xml("Invalid XML NameStartChar."));
        }
        let mut len = first.len_utf8();
        for ch in chars {
            if is_name_char_5e(ch) {
                len = len.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        let name = self.rest().get(..len).unwrap_or("").to_owned();
        self.pos = self.pos.saturating_add(len);
        Ok(name)
    }

    fn read_quoted_attr(&mut self) -> Result<String, DtdInfosetError> {
        let quote = match self.rest().chars().next() {
            Some('"') => '"',
            Some('\'') => '\'',
            _ => return Err(bad_xml("Expected quoted attribute value.")),
        };
        self.pos = self.pos.saturating_add(1);
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch == quote {
                let s = self.src.get(start..self.pos).unwrap_or("").to_owned();
                self.pos = self.pos.saturating_add(1);
                return Ok(s);
            }
            if ch == '<' {
                return Err(bad_xml("Unescaped '<' inside attribute value."));
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err(bad_xml("Unterminated attribute value."))
    }

    fn lookup_ns(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(corexml_dom::XML_NS_URI);
        }
        for frame in self.stack.iter().rev() {
            for (p, uri) in frame.ns_bindings.iter().rev() {
                if p == prefix {
                    return (!uri.is_empty()).then_some(uri.as_str());
                }
            }
        }
        None
    }

    fn resolve_elem_ns(&self, raw_name: &str) -> String {
        match raw_name.split_once(':') {
            Some((p, _)) => self.lookup_ns(p).unwrap_or("").to_owned(),
            None => self.lookup_ns("").unwrap_or("").to_owned(),
        }
    }

    fn current_path(&self) -> String {
        let mut out = String::new();
        for f in &self.stack {
            out.push('/');
            out.push_str(&f.local_name);
        }
        out
    }
}

fn bad_xml(msg: &'static str) -> DtdInfosetError {
    DtdInfosetError::new(
        DtdInfosetFailureKind::MalformedXml,
        "CXML_DTD_XML_SYNTAX",
        msg,
    )
}

fn bad_xml_owned(msg: &str) -> DtdInfosetError {
    DtdInfosetError::new(
        DtdInfosetFailureKind::MalformedXml,
        "CXML_DTD_XML_SYNTAX",
        msg.to_owned(),
    )
}
