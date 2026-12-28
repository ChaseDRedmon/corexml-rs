//! Materializing DTD-free UTF-8 rewriter and `XmlDocument` infoset builder.

use std::collections::HashSet;

use corexml_core::{
    Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, Xml10Edition, XmlVersion,
    decode_xml_bytes, is_name_char, is_name_start_char, is_ncname, is_valid_xml_enc_name,
    is_xml_whitespace, split_qname,
};
use corexml_dom::{XML_NS_URI, XMLNS_NS_URI, XmlDocument, XmlDocumentOptions};

use crate::dtd_parser::{
    GeneralEntityDecl, ParsedDtd, is_valid_raw_char, normalize_and_validate_chars,
    parse_char_ref_body, parse_doctype,
};
use crate::entities::resolve_predefined_xml_entity;
use crate::error::{DtdInfosetError, DtdInfosetFailureKind};
use crate::model::{DtdAttDefault, DtdDefaultedAttribute, DtdInfosetDocument, is_non_cdata_type};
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
        if options.edition == Xml10Edition::Fourth && options.version == XmlVersion::Xml11 {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::InvalidOptions,
                "CXML_DTD_INVALID_OPTS",
                "Xml10Edition::Fourth cannot be combined with XmlVersion::Xml11.",
            ));
        }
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
        let (decl_end, standalone_yes) = parse_xml_decl(text, options)?;
        let body_raw = text.get(decl_end..).unwrap_or("");
        let normalized_body = normalize_and_validate_chars(body_raw, options.version)?;

        let mut rewriter = Rewriter::new(normalized_body.as_str(), options, standalone_yes);
        if options.version == XmlVersion::Xml11 {
            rewriter
                .writer
                .write_xml_declaration(None, None)
                .map_err(|e| bad_xml_owned(e.message))?;
        }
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
                edition: options.edition,
                version: options.version,
                max_depth: options.max_depth,
                max_document_bytes: options.max_output_bytes,
                max_attributes_per_element: options.max_attributes_per_element,
                max_namespace_declarations: options.max_namespace_declarations,
                max_name_length: options.max_name_length,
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

        let (dtd_meta, unparsed_entities, notations, internal_subset_pis) = match rewriter.dtd {
            Some(d) => (
                Some(d.metadata),
                d.unparsed_entities,
                d.notations,
                d.internal_subset_pis,
            ),
            None => (None, Default::default(), Default::default(), Vec::new()),
        };

        Ok(DtdInfosetDocument::new(
            document,
            utf8_buf,
            dtd_meta,
            rewriter.defaulted_attributes,
            unparsed_entities,
            notations,
            internal_subset_pis,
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

fn parse_xml_decl(
    text: &str,
    options: &DtdInfosetOptions,
) -> Result<(usize, bool), DtdInfosetError> {
    let has_decl = text.starts_with("<?xml")
        && text
            .as_bytes()
            .get(5)
            .is_some_and(|&b| is_xml_whitespace(b));
    if !has_decl {
        if options.version == XmlVersion::Xml11 {
            return Err(bad_xml(
                "XML 1.1 documents must begin with an XML 1.1 declaration.",
            ));
        }
        return Ok((0, false));
    }

    let mut pos = 5usize;
    if !skip_decl_ws(text, &mut pos) {
        return Err(bad_xml("Expected whitespace after <?xml."));
    }
    let (name, version) = parse_pseudo_attr(text, &mut pos, options.version)?;
    if name != "version" {
        return Err(bad_xml("XML declaration must begin with version."));
    }
    let valid_version = match options.version {
        XmlVersion::Xml10 => match options.edition {
            Xml10Edition::Fourth => version == "1.0",
            Xml10Edition::Fifth => {
                version
                    .strip_prefix("1.")
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                    && version != "1.1"
            }
        },
        XmlVersion::Xml11 => version == "1.1",
    };
    if !valid_version {
        return Err(bad_xml("Unsupported or invalid XML declaration version."));
    }

    let mut saw_encoding = false;
    let mut standalone_yes = false;
    let mut saw_standalone = false;

    let saw_ws = skip_decl_ws(text, &mut pos);
    if text.get(pos..).is_some_and(|s| s.starts_with("?>")) {
        return Ok((pos.saturating_add(2), false));
    }
    if !saw_ws {
        return Err(bad_xml(
            "Expected whitespace between XML declaration attributes.",
        ));
    }

    let (next_name, next_val) = parse_pseudo_attr(text, &mut pos, options.version)?;
    match next_name.as_str() {
        "encoding" => {
            if !is_valid_xml_enc_name(&next_val) {
                return Err(bad_xml("Invalid encoding name in XML declaration."));
            }
            saw_encoding = true;
        }
        "standalone" => {
            standalone_yes = parse_standalone(&next_val)?;
            saw_standalone = true;
        }
        _ => return Err(bad_xml("Unexpected pseudo-attribute in XML declaration.")),
    }

    let saw_ws = skip_decl_ws(text, &mut pos);
    if text.get(pos..).is_some_and(|s| s.starts_with("?>")) {
        return Ok((pos.saturating_add(2), standalone_yes));
    }
    if !saw_encoding || saw_standalone || !saw_ws {
        return Err(bad_xml("Malformed XML declaration."));
    }

    let (last_name, last_val) = parse_pseudo_attr(text, &mut pos, options.version)?;
    if last_name != "standalone" {
        return Err(bad_xml("Expected standalone attribute in XML declaration."));
    }
    standalone_yes = parse_standalone(&last_val)?;

    let _ = skip_decl_ws(text, &mut pos);
    if !text.get(pos..).is_some_and(|s| s.starts_with("?>")) {
        return Err(bad_xml("Unterminated XML declaration."));
    }
    Ok((pos.saturating_add(2), standalone_yes))
}

fn skip_decl_ws(text: &str, pos: &mut usize) -> bool {
    let start = *pos;
    while let Some(&b) = text.as_bytes().get(*pos) {
        if is_xml_whitespace(b) {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    *pos > start
}

fn parse_pseudo_attr(
    text: &str,
    pos: &mut usize,
    version: XmlVersion,
) -> Result<(String, String), DtdInfosetError> {
    let start = *pos;
    while let Some(&b) = text.as_bytes().get(*pos) {
        if b.is_ascii_lowercase() {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    let name = text.get(start..*pos).unwrap_or("");
    if name.is_empty() {
        return Err(bad_xml(
            "Expected pseudo-attribute name in XML declaration.",
        ));
    }
    let _ = skip_decl_ws(text, pos);
    if text.as_bytes().get(*pos) != Some(&b'=') {
        return Err(bad_xml("Expected '=' in XML declaration."));
    }
    *pos = pos.saturating_add(1);
    let _ = skip_decl_ws(text, pos);
    let quote = match text.as_bytes().get(*pos) {
        Some(&q @ (b'"' | b'\'')) => q as char,
        _ => return Err(bad_xml("Expected quote in XML declaration.")),
    };
    *pos = pos.saturating_add(1);
    let val_start = *pos;
    while let Some(ch) = text.get(*pos..).and_then(|s| s.chars().next()) {
        if ch == quote {
            let val = text.get(val_start..*pos).unwrap_or("").to_owned();
            *pos = pos.saturating_add(1);
            return Ok((name.to_owned(), val));
        }
        if !is_valid_raw_char(ch, version) || matches!(ch, '\r' | '\n' | '\u{0085}' | '\u{2028}') {
            return Err(bad_xml("Illegal character in XML declaration value."));
        }
        *pos = pos.saturating_add(ch.len_utf8());
    }
    Err(bad_xml("Unterminated XML declaration attribute."))
}

fn parse_standalone(val: &str) -> Result<bool, DtdInfosetError> {
    match val {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(bad_xml("standalone must be 'yes' or 'no'.")),
    }
}

struct OpenFrame {
    prefix: Option<String>,
    local_name: String,
    depth: usize,
}

struct NsBinding {
    prefix: Option<String>,
    uri: String,
    depth: usize,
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
    ns_bindings: Vec<NsBinding>,
    defaulted_attributes: Vec<DtdDefaultedAttribute>,
    saw_root: bool,
    output_est_bytes: usize,
}

impl<'a> Rewriter<'a> {
    fn new(src: &'a str, options: &'a DtdInfosetOptions, standalone_yes: bool) -> Self {
        Self {
            src,
            pos: 0,
            options,
            writer: Utf8XmlWriter::new(Utf8XmlWriterOptions {
                edition: options.edition,
                version: options.version,
                max_depth: options.max_depth,
                max_attributes_per_element: options.max_attributes_per_element,
                max_namespace_declarations: options.max_namespace_declarations,
                max_name_length: options.max_name_length,
                ..Utf8XmlWriterOptions::default()
            }),
            dtd: None,
            standalone_yes,
            expanded_chars: 0,
            active_entities: HashSet::new(),
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            defaulted_attributes: Vec::new(),
            saw_root: false,
            output_est_bytes: 0,
        }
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

    fn run(&mut self) -> Result<(), DtdInfosetError> {
        self.parse_prolog()?;
        let rest = self.src.get(self.pos..).unwrap_or("");
        let consumed = self.parse_content_slice(rest, 0, false, 0, true)?;
        self.pos = self.pos.saturating_add(consumed);
        if !self.saw_root {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::MalformedXml,
                "CXML_DTD_NO_ROOT",
                "Document contains no root element.",
            ));
        }
        self.parse_epilog()?;
        Ok(())
    }

    fn parse_prolog(&mut self) -> Result<(), DtdInfosetError> {
        loop {
            skip_ws_slice(self.src, &mut self.pos);
            let rest = self.src.get(self.pos..).unwrap_or("");
            if rest.starts_with("<!--") {
                let consumed = self.copy_comment(rest)?;
                self.pos = self.pos.saturating_add(consumed);
            } else if rest.starts_with("<?") {
                let consumed = self.copy_pi(rest)?;
                self.pos = self.pos.saturating_add(consumed);
            } else if rest.starts_with("<!DOCTYPE") {
                if self.dtd.is_some() {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::MalformedDtd,
                        "CXML_DTD_DUP_DOCTYPE",
                        "Multiple <!DOCTYPE> declarations are prohibited.",
                    ));
                }
                let after = rest.get(9..).unwrap_or("");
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
            skip_ws_slice(self.src, &mut self.pos);
            if self.pos >= self.src.len() {
                break;
            }
            let rest = self.src.get(self.pos..).unwrap_or("");
            if rest.starts_with("<!--") {
                let consumed = self.copy_comment(rest)?;
                self.pos = self.pos.saturating_add(consumed);
            } else if rest.starts_with("<?") {
                let consumed = self.copy_pi(rest)?;
                self.pos = self.pos.saturating_add(consumed);
            } else {
                return Err(bad_xml("Unexpected trailing content after root element."));
            }
        }
        Ok(())
    }

    fn copy_comment(&mut self, slice: &str) -> Result<usize, DtdInfosetError> {
        let mut idx = 4usize;
        while idx < slice.len() {
            let tail = slice.get(idx..).unwrap_or("");
            if tail.starts_with("-->") {
                let body = slice.get(4..idx).unwrap_or("");
                self.charge_output(body.len().saturating_add(7))?;
                self.writer
                    .write_comment(body)
                    .map_err(|e| bad_xml_owned(e.message))?;
                return Ok(idx.saturating_add(3));
            }
            if tail.starts_with("--") {
                return Err(bad_xml("Illegal '--' inside XML comment."));
            }
            let Some(ch) = tail.chars().next() else {
                break;
            };
            idx = idx.saturating_add(ch.len_utf8());
        }
        Err(bad_xml("Unterminated XML comment."))
    }

    fn copy_pi(&mut self, slice: &str) -> Result<usize, DtdInfosetError> {
        let mut idx = 2usize;
        let target = read_xml_name_slice(slice, &mut idx, self.options)?;
        if !is_ncname(&target, self.options.edition) || target.eq_ignore_ascii_case("xml") {
            return Err(bad_xml("Invalid processing instruction target."));
        }
        let tail = slice.get(idx..).unwrap_or("");
        if tail.starts_with("?>") {
            self.charge_output(target.len().saturating_add(4))?;
            self.writer
                .write_processing_instruction(&target, "")
                .map_err(|e| bad_xml_owned(e.message))?;
            return Ok(idx.saturating_add(2));
        }
        if !skip_ws_slice(slice, &mut idx) {
            return Err(bad_xml("Expected whitespace after PI target."));
        }
        let data_start = idx;
        let Some(end_rel) = slice.get(data_start..).and_then(|s| s.find("?>")) else {
            return Err(bad_xml("Unterminated processing instruction."));
        };
        let data = slice
            .get(data_start..data_start.saturating_add(end_rel))
            .unwrap_or("");
        self.charge_output(target.len().saturating_add(data.len()).saturating_add(5))?;
        self.writer
            .write_processing_instruction(&target, data)
            .map_err(|e| bad_xml_owned(e.message))?;
        Ok(data_start.saturating_add(end_rel).saturating_add(2))
    }

    fn parse_content_slice(
        &mut self,
        slice: &str,
        entity_depth: usize,
        in_entity: bool,
        base_stack_len: usize,
        stop_on_root_close: bool,
    ) -> Result<usize, DtdInfosetError> {
        let mut pos = 0usize;
        while pos < slice.len() {
            let rest = slice.get(pos..).unwrap_or("");
            if rest.starts_with("<!--") {
                let consumed = self.copy_comment(rest)?;
                pos = pos.saturating_add(consumed);
            } else if rest.starts_with("<?") {
                let consumed = self.copy_pi(rest)?;
                pos = pos.saturating_add(consumed);
            } else if rest.starts_with("<![CDATA[") {
                if !self.saw_root {
                    return Err(bad_xml(
                        "CDATA section is not permitted outside root element.",
                    ));
                }
                let Some(end) = rest.get(9..).and_then(|s| s.find("]]>")) else {
                    return Err(bad_xml("Unterminated CDATA section."));
                };
                let body = rest.get(9..9usize.saturating_add(end)).unwrap_or("");
                self.charge_output(body.len().saturating_add(12))?;
                self.writer
                    .write_cdata(body)
                    .map_err(|e| bad_xml_owned(e.message))?;
                pos = pos.saturating_add(end.saturating_add(12));
            } else if rest.starts_with("</") {
                if in_entity && self.stack.len() <= base_stack_len {
                    return Err(bad_xml(
                        "Entity replacement text closes an element started outside the entity.",
                    ));
                }
                let mut local_pos = 2usize;
                let name = read_xml_name_slice(rest, &mut local_pos, self.options)?;
                let (prefix, local_name) = split_qname(&name, self.options.edition)
                    .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
                    .ok_or_else(|| bad_xml("Invalid closing tag QName."))?;
                skip_ws_slice(rest, &mut local_pos);
                if !rest.get(local_pos..).is_some_and(|s| s.starts_with('>')) {
                    return Err(bad_xml("Expected '>' closing end tag."));
                }
                local_pos = local_pos.saturating_add(1);
                let Some(open) = self.stack.pop() else {
                    return Err(bad_xml("Unmatched closing tag."));
                };
                if open.prefix != prefix || open.local_name != local_name {
                    return Err(bad_xml("Mismatched closing tag name."));
                }
                while let Some(last) = self.ns_bindings.last() {
                    if last.depth == open.depth {
                        let _ = self.ns_bindings.pop();
                    } else {
                        break;
                    }
                }
                self.writer
                    .write_end_element()
                    .map_err(|e| bad_xml_owned(e.message))?;
                pos = pos.saturating_add(local_pos);
                if stop_on_root_close && self.stack.is_empty() {
                    break;
                }
            } else if rest.starts_with("<!") {
                return Err(bad_xml("Unexpected declaration inside element content."));
            } else if rest.starts_with('<') {
                let consumed = self.parse_start_tag(rest)?;
                pos = pos.saturating_add(consumed);
                if stop_on_root_close && self.stack.is_empty() {
                    break;
                }
            } else if rest.starts_with('&') {
                if !self.saw_root {
                    return Err(bad_xml(
                        "Entity or character reference outside root element.",
                    ));
                }
                let consumed = self.expand_content_ref(rest, entity_depth)?;
                pos = pos.saturating_add(consumed);
            } else {
                if !self.saw_root {
                    return Err(bad_xml("Character data outside root element."));
                }
                let end = rest.find(['<', '&']).unwrap_or(rest.len());
                let chunk = rest.get(..end).unwrap_or("");
                if chunk.contains("]]>") {
                    return Err(bad_xml("Illegal ']]>' sequence in character data."));
                }
                self.charge_output(chunk.len())?;
                self.writer
                    .write_text(chunk)
                    .map_err(|e| bad_xml_owned(e.message))?;
                pos = pos.saturating_add(end);
            }
        }
        if in_entity && self.stack.len() != base_stack_len {
            return Err(bad_xml(
                "Entity replacement text leaves an unclosed element.",
            ));
        }
        if !in_entity && stop_on_root_close && !self.stack.is_empty() {
            return Err(bad_xml("Unexpected EOF with unclosed elements."));
        }
        Ok(pos)
    }

    fn expand_content_ref(
        &mut self,
        slice: &str,
        entity_depth: usize,
    ) -> Result<usize, DtdInfosetError> {
        let after = slice.get(1..).unwrap_or("");
        let Some(semi) = after.find(';') else {
            return Err(bad_xml("Unterminated entity or character reference."));
        };
        let ref_body = after.get(..semi).unwrap_or("");
        let consumed = semi.saturating_add(2);
        if let Some(num) = ref_body.strip_prefix('#') {
            let ch = parse_char_ref_body(num, self.options.version)?;
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            self.charge_output(s.len())?;
            self.writer
                .write_text(s)
                .map_err(|e| bad_xml_owned(e.message))?;
            return Ok(consumed);
        }
        if let Some(pre) = resolve_predefined_xml_entity(ref_body) {
            self.charge_output(pre.len())?;
            self.writer
                .write_text(pre)
                .map_err(|e| bad_xml_owned(e.message))?;
            return Ok(consumed);
        }
        if !is_ncname(ref_body, self.options.edition) {
            return Err(bad_xml("Invalid general entity reference name."));
        }
        if entity_depth >= self.options.max_entity_expansion_depth {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_DEPTH",
                "General entity expansion exceeded max_entity_expansion_depth.",
            ));
        }
        if !self.active_entities.insert(ref_body.to_owned()) {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::CyclicEntityReference,
                "CXML_DTD_CYCLIC_ENTITY",
                format!("Cyclic entity reference '&{ref_body};'."),
            ));
        }
        let dtd_entry = self
            .dtd
            .as_ref()
            .and_then(|d| d.general_entities.get(ref_body))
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
                        format!("standalone=\"yes\" prohibits external entity '&{ref_body};'."),
                    ))
                } else {
                    self.charge_expanded(value.len())?;
                    let base_stack_len = self.stack.len();
                    let _ = self.parse_content_slice(
                        &value,
                        entity_depth.saturating_add(1),
                        true,
                        base_stack_len,
                        false,
                    )?;
                    Ok(())
                }
            }
            Some(GeneralEntityDecl::ExternalUnparsed { notation_name, .. }) => {
                Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::UnknownEntityReference,
                    "CXML_DTD_UNPARSED_REF",
                    format!(
                        "Unparsed NDATA entity '&{ref_body};' (notation '{notation_name}') cannot be referenced in content."
                    ),
                ))
            }
            Some(GeneralEntityDecl::ExternalParsed) => Err(DtdInfosetError::new(
                DtdInfosetFailureKind::ExternalResourceRejected,
                "CXML_DTD_EXT_GE_REF",
                format!("External parsed general entity '&{ref_body};' is not supported inline."),
            )),
            None => {
                if let Some(val) = self
                    .options
                    .named_entity_table
                    .as_ref()
                    .and_then(|t| t.get(ref_body))
                {
                    if self.standalone_yes {
                        Err(DtdInfosetError::new(
                            DtdInfosetFailureKind::StandaloneViolation,
                            "CXML_DTD_STANDALONE_ENTITY",
                            format!(
                                "standalone=\"yes\" prohibits external named entity '&{ref_body};'."
                            ),
                        ))
                    } else {
                        self.charge_expanded(val.len())?;
                        self.charge_output(val.len())?;
                        self.writer
                            .write_text(val)
                            .map_err(|e| bad_xml_owned(e.message))?;
                        Ok(())
                    }
                } else {
                    Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::UnknownEntityReference,
                        "CXML_DTD_UNKNOWN_ENTITY",
                        format!("Reference to undeclared entity '&{ref_body};'."),
                    ))
                }
            }
        };
        self.active_entities.remove(ref_body);
        res.map(|()| consumed)
    }

    fn parse_start_tag(&mut self, slice: &str) -> Result<usize, DtdInfosetError> {
        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::OutputLimitExceeded,
                "CXML_DTD_LIMIT_DEPTH",
                "Element nesting exceeded max_depth.",
            ));
        }
        let mut pos = 1usize; // `<`
        let raw_name = read_xml_name_slice(slice, &mut pos, self.options)?;
        let (elem_prefix, elem_local) = split_qname(&raw_name, self.options.edition)
            .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
            .ok_or_else(|| bad_xml("Invalid start element QName."))?;
        if elem_prefix.as_deref() == Some("xmlns") {
            return Err(bad_xml("Element prefix 'xmlns' is prohibited."));
        }

        let mut raw_explicit: Vec<(String, String)> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();

        let is_empty = loop {
            let had_ws = skip_ws_slice(slice, &mut pos);
            let tail = slice.get(pos..).unwrap_or("");
            if tail.starts_with("/>") {
                pos = pos.saturating_add(2);
                break true;
            }
            if tail.starts_with('>') {
                pos = pos.saturating_add(1);
                break false;
            }
            if !had_ws {
                return Err(bad_xml(
                    "Expected whitespace before attribute in start tag.",
                ));
            }
            let att_name = read_xml_name_slice(slice, &mut pos, self.options)?;
            if split_qname(&att_name, self.options.edition).is_none() {
                return Err(bad_xml("Invalid attribute QName."));
            }
            skip_ws_slice(slice, &mut pos);
            if slice.as_bytes().get(pos) != Some(&b'=') {
                return Err(bad_xml("Expected '=' after attribute name."));
            }
            pos = pos.saturating_add(1);
            skip_ws_slice(slice, &mut pos);
            let raw_val = read_quoted_attr_slice(slice, &mut pos)?;
            if !seen_names.insert(att_name.clone()) {
                return Err(bad_xml("Duplicate attribute on element."));
            }
            raw_explicit.push((att_name, raw_val));
        };

        let att_defs = self
            .dtd
            .as_ref()
            .and_then(|d| d.attlists.get(&raw_name))
            .cloned()
            .unwrap_or_default();

        let mut resolved_attrs: Vec<(String, String, bool)> = Vec::new();
        for (att_name, raw_val) in raw_explicit {
            let def_opt = att_defs.iter().find(|d| d.name == att_name);
            let non_cdata = def_opt.is_some_and(|d| is_non_cdata_type(&d.att_type));
            let val = self.expand_and_normalize_attr(&raw_val, non_cdata, false, 0)?;
            if self.standalone_yes && def_opt.is_some_and(|d| d.from_external) && non_cdata && {
                let cdata_val = self.expand_and_normalize_attr(&raw_val, false, false, 0)?;
                cdata_val != val
            } {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::StandaloneViolation,
                    "CXML_DTD_STANDALONE_NORM",
                    format!(
                        "standalone=\"yes\" prohibits external attribute normalization for '{att_name}'."
                    ),
                ));
            }
            if let Some(def) = def_opt
                && let DtdAttDefault::Fixed(ref raw_fixed) = def.default
            {
                // Validate the #FIXED literal syntax/entity references even when overridden;
                // per XML 1.0 §3.3.2, matching the fixed value is a Validity Constraint (VC),
                // so a non-validating reader accepts the instance value.
                let _ = self.expand_and_normalize_attr(raw_fixed, non_cdata, false, 0)?;
            }
            resolved_attrs.push((att_name, val, false));
        }

        if self.options.include_default_attributes {
            for def in &att_defs {
                if seen_names.contains(&def.name) {
                    continue;
                }
                let raw_def = match &def.default {
                    DtdAttDefault::Fixed(v) | DtdAttDefault::Default(v) => v,
                    DtdAttDefault::Required | DtdAttDefault::Implied => continue,
                };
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
                let non_cdata = is_non_cdata_type(&def.att_type);
                let val = self.expand_and_normalize_attr(raw_def, non_cdata, false, 0)?;
                resolved_attrs.push((def.name.clone(), val, true));
            }
        }

        // Apply namespace declarations first and validate bindings.
        let mut regular_attrs: Vec<(Option<String>, String, String, String, bool)> = Vec::new();
        let mut ns_decls: Vec<(Option<String>, String)> = Vec::new();
        for (att_name, val, is_defaulted) in resolved_attrs {
            let (prefix, local) = split_qname(&att_name, self.options.edition)
                .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
                .ok_or_else(|| bad_xml("Invalid attribute QName."))?;
            if prefix.is_none() && local == "xmlns" {
                self.validate_ns_binding(None, &val)?;
                if self.ns_bindings.len() >= self.options.max_namespace_declarations {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::OutputLimitExceeded,
                        "CXML_DTD_LIMIT_NS",
                        "Namespace declarations exceeded max_namespace_declarations.",
                    ));
                }
                self.ns_bindings.push(NsBinding {
                    prefix: None,
                    uri: val.clone(),
                    depth: new_depth,
                });
                ns_decls.push((None, val));
            } else if prefix.as_deref() == Some("xmlns") {
                self.validate_ns_binding(Some(&local), &val)?;
                if self.ns_bindings.len() >= self.options.max_namespace_declarations {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::OutputLimitExceeded,
                        "CXML_DTD_LIMIT_NS",
                        "Namespace declarations exceeded max_namespace_declarations.",
                    ));
                }
                self.ns_bindings.push(NsBinding {
                    prefix: Some(local.clone()),
                    uri: val.clone(),
                    depth: new_depth,
                });
                ns_decls.push((Some(local), val));
            } else {
                if regular_attrs.len() >= self.options.max_attributes_per_element {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::OutputLimitExceeded,
                        "CXML_DTD_LIMIT_ATTRS",
                        "Attributes exceeded max_attributes_per_element.",
                    ));
                }
                regular_attrs.push((prefix, local, att_name, val, is_defaulted));
            }
        }

        let elem_ns = self.resolve_elem_ns(elem_prefix.as_deref())?;
        let mut seen_expanded: HashSet<(Option<String>, String)> =
            HashSet::with_capacity(regular_attrs.len());
        let mut checked_attrs: Vec<(String, String, Option<String>, String, bool)> =
            Vec::with_capacity(regular_attrs.len());
        for (prefix, local, raw_att, val, is_defaulted) in regular_attrs {
            let att_ns = self.resolve_attr_ns(prefix.as_deref())?;
            if !seen_expanded.insert((att_ns.clone(), local.clone())) {
                return Err(bad_xml("Duplicate expanded attribute name."));
            }
            checked_attrs.push((raw_att, local, att_ns, val, is_defaulted));
        }

        self.stack.push(OpenFrame {
            prefix: elem_prefix,
            local_name: elem_local.clone(),
            depth: new_depth,
        });

        let elem_path = self.current_path();
        for (_, att_local, att_ns, att_val, is_defaulted) in &checked_attrs {
            if *is_defaulted
                && self.defaulted_attributes.len() < self.options.max_recorded_default_attributes
            {
                self.defaulted_attributes.push(DtdDefaultedAttribute {
                    element_path: elem_path.clone(),
                    element_local_name: elem_local.clone(),
                    element_namespace_uri: elem_ns.clone().unwrap_or_default(),
                    attribute_local_name: att_local.clone(),
                    attribute_namespace_uri: att_ns.clone().unwrap_or_default(),
                    value: att_val.clone(),
                });
            }
        }

        self.saw_root = true;
        self.charge_output(raw_name.len().saturating_add(2))?;
        self.writer
            .write_start_element(&raw_name)
            .map_err(|e| bad_xml_owned(e.message))?;

        for (prefix, uri) in &ns_decls {
            let extra = prefix.as_ref().map_or(5, |p| p.len().saturating_add(6));
            self.charge_output(extra.saturating_add(uri.len()).saturating_add(4))?;
            self.writer
                .write_namespace_decl(prefix.as_deref(), uri)
                .map_err(|e| bad_xml_owned(e.message))?;
        }
        for (raw_att, _, _, att_val, _) in &checked_attrs {
            self.charge_output(
                raw_att
                    .len()
                    .saturating_add(att_val.len())
                    .saturating_add(4),
            )?;
            self.writer
                .write_attribute(raw_att, att_val)
                .map_err(|e| bad_xml_owned(e.message))?;
        }

        if is_empty {
            if let Some(closed) = self.stack.pop() {
                while let Some(last) = self.ns_bindings.last() {
                    if last.depth == closed.depth {
                        let _ = self.ns_bindings.pop();
                    } else {
                        break;
                    }
                }
            }
            self.writer
                .write_end_element()
                .map_err(|e| bad_xml_owned(e.message))?;
        }
        Ok(pos)
    }

    fn expand_and_normalize_attr(
        &mut self,
        input: &str,
        non_cdata: bool,
        from_entity: bool,
        depth: usize,
    ) -> Result<String, DtdInfosetError> {
        let mut raw_out = String::with_capacity(input.len());
        self.expand_attr_inner(input, from_entity, depth, &mut raw_out)?;
        if non_cdata {
            Ok(normalize_non_cdata_spaces(&raw_out))
        } else {
            Ok(raw_out)
        }
    }

    fn expand_attr_inner(
        &mut self,
        input: &str,
        from_entity: bool,
        depth: usize,
        out: &mut String,
    ) -> Result<(), DtdInfosetError> {
        if depth > self.options.max_entity_expansion_depth {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_DEPTH",
                "General entity expansion exceeded max_entity_expansion_depth.",
            ));
        }
        let mut chars = input.chars();
        let mut pos = 0usize;
        while let Some(ch) = chars.next() {
            if ch == '<' {
                return Err(bad_xml("Unescaped '<' inside attribute value."));
            }
            if ch == '&' {
                let after = input.get(pos.saturating_add(1)..).unwrap_or("");
                let Some(semi) = after.find(';') else {
                    return Err(bad_xml("Unterminated entity or character reference."));
                };
                let ref_body = after.get(..semi).unwrap_or("");
                let skip = semi.saturating_add(1);
                for _ in 0..skip {
                    let _ = chars.next();
                }
                pos = pos.saturating_add(1).saturating_add(skip);
                if let Some(num) = ref_body.strip_prefix('#') {
                    // Direct character references are NOT converted to #x20 even for \t/\n/\r.
                    let resolved = parse_char_ref_body(num, self.options.version)?;
                    out.push(resolved);
                } else if let Some(pre) = resolve_predefined_xml_entity(ref_body) {
                    out.push_str(pre);
                } else {
                    if !is_ncname(ref_body, self.options.edition) {
                        return Err(bad_xml("Invalid general entity reference name."));
                    }
                    self.expand_attr_named_entity(ref_body, depth, out)?;
                }
                continue;
            }
            pos = pos.saturating_add(ch.len_utf8());
            if matches!(ch, '\t' | '\n' | '\r') {
                // XML 1.0 §3.3.3: literal whitespace (and whitespace from entity text) -> #x20.
                out.push(' ');
            } else if from_entity && ch == '<' {
                return Err(bad_xml("Entity in attribute value contains '<'."));
            } else {
                out.push(ch);
            }
        }
        Ok(())
    }

    fn expand_attr_named_entity(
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
                    self.charge_expanded(value.len())?;
                    self.expand_attr_inner(&value, true, depth.saturating_add(1), out)
                }
            }
            Some(GeneralEntityDecl::ExternalUnparsed { notation_name, .. }) => {
                Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::UnknownEntityReference,
                    "CXML_DTD_UNPARSED_REF",
                    format!(
                        "Unparsed NDATA entity '&{name};' (notation '{notation_name}') cannot be referenced in an attribute value."
                    ),
                ))
            }
            Some(GeneralEntityDecl::ExternalParsed) => Err(bad_xml(
                "External parsed entity reference is prohibited inside an attribute value.",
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

    fn validate_ns_binding(&self, prefix: Option<&str>, uri: &str) -> Result<(), DtdInfosetError> {
        match prefix {
            None => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(bad_xml(
                        "Default namespace cannot bind reserved xml/xmlns URI.",
                    ));
                }
                Ok(())
            }
            Some("xmlns") => Err(bad_xml("Prefix 'xmlns' cannot be bound.")),
            Some("xml") => {
                if uri != XML_NS_URI {
                    return Err(bad_xml("Prefix 'xml' must bind to the XML namespace URI."));
                }
                Ok(())
            }
            Some(_) => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(bad_xml("Prefix cannot bind reserved xml/xmlns URI."));
                }
                if uri.is_empty() && self.options.version == XmlVersion::Xml10 {
                    return Err(bad_xml(
                        "Namespace prefix unbinding is prohibited in XML 1.0.",
                    ));
                }
                Ok(())
            }
        }
    }

    fn lookup_ns(&self, prefix: Option<&str>) -> Option<&str> {
        self.ns_bindings
            .iter()
            .rev()
            .find(|b| b.prefix.as_deref() == prefix)
            .map(|b| b.uri.as_str())
    }

    fn resolve_elem_ns(&self, prefix: Option<&str>) -> Result<Option<String>, DtdInfosetError> {
        match prefix {
            None => match self.lookup_ns(None) {
                Some("") | None => Ok(None),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
            Some("xml") => Ok(Some(XML_NS_URI.to_owned())),
            Some("xmlns") => Err(bad_xml("Element prefix 'xmlns' is prohibited.")),
            Some(p) => match self.lookup_ns(Some(p)) {
                Some("") | None => Err(bad_xml("Unbound element namespace prefix.")),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
        }
    }

    fn resolve_attr_ns(&self, prefix: Option<&str>) -> Result<Option<String>, DtdInfosetError> {
        match prefix {
            None => Ok(None),
            Some("xml") => Ok(Some(XML_NS_URI.to_owned())),
            Some("xmlns") => Err(bad_xml("Invalid 'xmlns' attribute prefix.")),
            Some(p) => match self.lookup_ns(Some(p)) {
                Some("") | None => Err(bad_xml("Unbound attribute namespace prefix.")),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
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

fn normalize_non_cdata_spaces(raw: &str) -> String {
    let trimmed = raw.trim_matches(' ');
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn skip_ws_slice(slice: &str, pos: &mut usize) -> bool {
    let start = *pos;
    while let Some(&b) = slice.as_bytes().get(*pos) {
        if is_xml_whitespace(b) {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    *pos > start
}

fn read_xml_name_slice(
    slice: &str,
    pos: &mut usize,
    options: &DtdInfosetOptions,
) -> Result<String, DtdInfosetError> {
    let rest = slice.get(*pos..).unwrap_or("");
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return Err(bad_xml("Expected XML Name."));
    };
    if first != ':' && !is_name_start_char(first, options.edition) {
        return Err(bad_xml("Invalid XML NameStartChar."));
    }
    let mut len = first.len_utf8();
    for ch in chars {
        if ch == ':' || is_name_char(ch, options.edition) {
            len = len.saturating_add(ch.len_utf8());
            if len > options.max_name_length {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::OutputLimitExceeded,
                    "CXML_DTD_LIMIT_NAME",
                    "XML name exceeded max_name_length.",
                ));
            }
        } else {
            break;
        }
    }
    let name = rest.get(..len).unwrap_or("").to_owned();
    *pos = pos.saturating_add(len);
    Ok(name)
}

fn read_quoted_attr_slice(slice: &str, pos: &mut usize) -> Result<String, DtdInfosetError> {
    let rest = slice.get(*pos..).unwrap_or("");
    let quote = match rest.chars().next() {
        Some('"') => '"',
        Some('\'') => '\'',
        _ => return Err(bad_xml("Expected quoted attribute value.")),
    };
    *pos = pos.saturating_add(1);
    let start = *pos;
    while let Some(ch) = slice.get(*pos..).and_then(|s| s.chars().next()) {
        if ch == quote {
            let s = slice.get(start..*pos).unwrap_or("").to_owned();
            *pos = pos.saturating_add(1);
            return Ok(s);
        }
        if ch == '<' {
            return Err(bad_xml("Unescaped '<' inside attribute value."));
        }
        *pos = pos.saturating_add(ch.len_utf8());
    }
    Err(bad_xml("Unterminated attribute value."))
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
