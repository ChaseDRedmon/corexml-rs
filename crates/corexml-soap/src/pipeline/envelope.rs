//! Hardened streaming SOAP 1.2 envelope parser and serializer built on `corexml-core`.

use bytes::Bytes;
use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlAttribute,
    XmlEvent, XmlProcessingFailureKind, is_valid_xml_10_char,
};

use super::fault::{SoapFault, parse_soap_fault_from_body, sanitize_xml10};
use super::qname::{
    QName, SOAP_1_1_ENV_NS, SOAP_1_2_ENV_NS, SOAP_1_2_ROLE_NEXT, SOAP_1_2_ROLE_NONE,
    SOAP_1_2_ROLE_ULTIMATE_RECEIVER, WSA_NS,
};
use super::quotas::SoapQuotas;
use super::wsa::{WsAddressingHeaders, WsaBuilder};

/// Parsed SOAP 1.2 `<s:Header>` direct child block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBlock {
    /// Resolved XML namespace URI of the header block element.
    pub namespace: String,
    /// Local name of the header block element.
    pub local_name: String,
    /// Whether `s:mustUnderstand` evaluated to `true` (`"1"` or `"true"`).
    pub must_understand: bool,
    /// Optional `s:role` URI targeting this header block.
    pub role: Option<String>,
    /// Exact raw XML bytes of the header block element from the inbound envelope.
    pub raw_xml: Bytes,
}

impl HeaderBlock {
    /// Returns the [`QName`] identifying this header block.
    #[must_use]
    pub fn qname(&self) -> QName {
        QName::new(self.namespace.clone(), self.local_name.clone())
    }
}

/// Configuration for Layer 3 SOAP 1.2 envelope parsing and `mustUnderstand` routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapEnvelopeConfig {
    /// Hard structural and byte quotas.
    pub quotas: SoapQuotas,
    /// Header block QNames whose `mustUnderstand` enforcement is deferred to Layer 4
    /// (e.g., WS-Security). Defaults to `[QName::wsse_security()]`.
    pub deferred_must_understand: Vec<QName>,
    /// SOAP 1.2 roles played by this node in addition to the implicit ultimate receiver role.
    /// Defaults to `[SOAP_1_2_ROLE_ULTIMATE_RECEIVER, SOAP_1_2_ROLE_NEXT]`.
    pub handled_roles: Vec<String>,
    /// Permit SOAP 1.2 Fault envelopes (`<s:Body><s:Fault>...`) to omit `<wsa:Action>` and
    /// `<wsa:MessageID>` headers (defaults to `true`).
    pub allow_missing_wsa_on_fault: bool,
    /// Cross-check any HTTP `Content-Type` `action="..."` parameter (or MTOM `start-info`
    /// `action="..."` parameter) against `<wsa:Action>` per WS-Addressing 1.0 SOAP Binding §5
    /// (defaults to `true`).
    pub validate_http_action_header: bool,
}

impl Default for SoapEnvelopeConfig {
    fn default() -> Self {
        Self {
            quotas: SoapQuotas::default(),
            deferred_must_understand: vec![QName::wsse_security()],
            handled_roles: vec![
                SOAP_1_2_ROLE_ULTIMATE_RECEIVER.to_owned(),
                SOAP_1_2_ROLE_NEXT.to_owned(),
            ],
            allow_missing_wsa_on_fault: true,
            validate_http_action_header: true,
        }
    }
}

impl SoapEnvelopeConfig {
    /// Returns `true` if `role` targets this SOAP node per SOAP 1.2 Part 1 §2.7.
    fn targets_this_node(&self, role: Option<&str>) -> bool {
        match role {
            None => true,
            Some(SOAP_1_2_ROLE_NONE) => false,
            Some(r) => self.handled_roles.iter().any(|h| h == r),
        }
    }
}

/// Output of parsing a SOAP 1.2 envelope with WS-Addressing 1.0 extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEnvelope {
    /// Validated WS-Addressing 1.0 headers.
    pub wsa: WsAddressingHeaders,
    /// All direct child blocks of `<s:Header>`.
    pub header_blocks: Vec<HeaderBlock>,
    /// QNames of `mustUnderstand` headers targeted at this node and deferred to Layer 4.
    pub deferred_must_understand: Vec<QName>,
    /// Raw inner XML bytes of `<s:Body>`.
    pub body_xml: Bytes,
}

impl ParsedEnvelope {
    /// Returns `true` if `<s:Body>` contains a SOAP 1.2 `<Fault>` root element.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        body_starts_with_soap_fault(self.body_xml.as_ref())
    }

    /// Parses `<s:Body>` as a structured [`SoapFault`] when [`Self::is_fault`] is `true`,
    /// returning `Ok(None)` for non-fault bodies.
    pub fn parse_fault(&self, quotas: &SoapQuotas) -> Result<Option<SoapFault>, SoapFault> {
        if !self.is_fault() {
            return Ok(None);
        }
        parse_soap_fault_from_body(self.body_xml.as_ref(), quotas).map(Some)
    }
}

/// Strips a single leading UTF-8 BOM (`0xEF 0xBB 0xBF`) and optional leading XML declaration
/// (`<?xml ...?>`, plus any immediately following ASCII whitespace) from `input`.
///
/// If no XML declaration is present, preserves any leading whitespace after BOM removal.
/// Unclosed `<?xml ...` declarations are left intact so downstream XML parsers fail closed.
#[must_use]
pub fn strip_xml_decl(input: &[u8]) -> &[u8] {
    let after_bom = input.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(input);
    let trimmed_ws = trim_leading_ascii_ws(after_bom);
    if let Some(rest) = trimmed_ws.strip_prefix(b"<?xml")
        && rest.first().is_some_and(u8::is_ascii_whitespace)
        && let Some(end_idx) = find_pi_end(rest)
    {
        let after_decl = rest.get(end_idx.saturating_add(2)..).unwrap_or(&[]);
        return trim_leading_ascii_ws(after_decl);
    }
    after_bom
}

/// String variant of [`strip_xml_decl`] stripping a leading UTF-8 BOM and optional `<?xml ...?>`
/// declaration.
#[must_use]
pub fn strip_xml_decl_str(input: &str) -> &str {
    let after_bom = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let trimmed_ws = after_bom.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if let Some(rest) = trimmed_ws.strip_prefix("<?xml")
        && rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
        && let Some(end_idx) = rest.find("?>")
    {
        let after_decl = rest.get(end_idx.saturating_add(2)..).unwrap_or("");
        return after_decl.trim_start_matches(|c: char| c.is_ascii_whitespace());
    }
    after_bom
}

fn trim_leading_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn find_pi_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"?>")
}

fn body_starts_with_soap_fault(body_xml: &[u8]) -> bool {
    let trimmed = strip_xml_decl(body_xml);
    let trimmed = trim_leading_ascii_ws(trimmed);
    let Ok(s) = std::str::from_utf8(trimmed) else {
        return false;
    };
    let Some(after_lt) = s.strip_prefix('<') else {
        return false;
    };
    let tag_end = after_lt
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(after_lt.len());
    let Some(qname) = after_lt.get(..tag_end) else {
        return false;
    };
    let local = match qname.split_once(':') {
        Some((_, l)) => l,
        None => qname,
    };
    local == "Fault"
}

/// Parses and validates a SOAP 1.2 envelope using `config`, extracting WS-Addressing 1.0
/// headers, enforcing `s:mustUnderstand`, and returning raw `<s:Body>` inner XML bytes.
///
/// Security invariants:
/// - Enforces `config.quotas.max_envelope_bytes` before XML parsing.
/// - Hard-rejects DTD declarations (`<!DOCTYPE ...>`), Processing Instructions (`<?...?>`),
///   non-predefined entity references, and non-UTF-8 declared encodings.
/// - Allows only an optional leading XML declaration (`<?xml ...?>`).
/// - Rejects SOAP 1.1 envelopes with [`FaultCode::VersionMismatch`](super::FaultCode::VersionMismatch).
pub fn parse_soap_envelope(
    envelope: &Bytes,
    config: &SoapEnvelopeConfig,
) -> Result<ParsedEnvelope, SoapFault> {
    if envelope.len() > config.quotas.max_envelope_bytes {
        return Err(SoapFault::sender(
            None,
            format!(
                "SOAP envelope exceeds maximum size of {} bytes",
                config.quotas.max_envelope_bytes
            ),
        ));
    }

    let xml = std::str::from_utf8(envelope)
        .map_err(|_| SoapFault::sender(None, "SOAP envelope is not valid UTF-8"))?;
    if envelope.starts_with(&[0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF]) {
        return Err(SoapFault::sender(
            None,
            "duplicate UTF-8 BOM in SOAP envelope",
        ));
    }
    let bom_offset: usize = if envelope.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    if xml.chars().any(|c| !is_valid_xml_10_char(c)) {
        return Err(SoapFault::sender(
            None,
            "SOAP envelope contains a disallowed XML 1.0 character",
        ));
    }

    let max_ns_bindings = config
        .quotas
        .max_xml_depth
        .saturating_mul(config.quotas.max_attributes_per_element)
        .max(config.quotas.max_attributes_per_element);
    let reader_opts = Utf8XmlReaderOptions {
        max_depth: config.quotas.max_xml_depth,
        max_document_bytes: config.quotas.max_envelope_bytes,
        max_attributes_per_element: config.quotas.max_attributes_per_element,
        max_namespace_declarations: max_ns_bindings,
        max_char_ref_length: Some(10),
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::from_str(xml, reader_opts).map_err(|err| {
        if err.kind == XmlProcessingFailureKind::InvalidEncoding {
            SoapFault::data_encoding_unknown(format!("unsupported XML encoding: {err}"))
        } else {
            SoapFault::sender(None, format!("malformed XML: {err}"))
        }
    })?;

    let mut state = ParseState::BeforeRoot;
    let mut depth: usize = 0;
    let mut seen_decl = false;
    let mut seen_header = false;
    let mut seen_body = false;
    let mut body_is_empty = false;
    let mut seen_body_first_child = false;
    let mut body_is_fault = false;

    let mut header_blocks = Vec::new();
    let mut wsa_builder = WsaBuilder::default();
    let mut active_header: Option<ActiveHeader> = None;
    let mut body_inner_start: Option<usize> = None;
    let mut body_xml = Bytes::new();

    loop {
        let ev_opt = reader.read_event().map_err(|err| {
            if err.kind == XmlProcessingFailureKind::InvalidEncoding {
                SoapFault::data_encoding_unknown(format!(
                    "unsupported XML encoding; only UTF-8 is accepted: {err}"
                ))
            } else if err.kind == XmlProcessingFailureKind::DtdProhibited {
                SoapFault::sender(None, "XML DTD declarations are forbidden")
            } else {
                SoapFault::sender(None, format!("malformed XML: {err}"))
            }
        })?;
        let pos_before = bom_offset.saturating_add(reader.last_event_start_offset());
        let pos_after = bom_offset.saturating_add(reader.byte_offset());

        let Some(event) = ev_opt else {
            if state != ParseState::AfterRoot || depth != 0 {
                return Err(SoapFault::sender(None, "truncated SOAP envelope XML"));
            }
            break;
        };

        match event {
            XmlEvent::XmlDeclaration(decl) => {
                if seen_decl || state != ParseState::BeforeRoot {
                    return Err(SoapFault::sender(None, "unexpected XML declaration"));
                }
                if let Some(enc) = decl.encoding
                    && !enc.eq_ignore_ascii_case("utf-8")
                {
                    return Err(SoapFault::data_encoding_unknown(
                        "unsupported XML encoding; only UTF-8 is accepted",
                    ));
                }
                seen_decl = true;
            }
            XmlEvent::ProcessingInstruction { .. } => {
                return Err(SoapFault::sender(
                    None,
                    "XML processing instructions are forbidden",
                ));
            }
            XmlEvent::Comment(_) => {}
            XmlEvent::Text(text) => {
                let content = text.as_str();
                match state {
                    ParseState::BeforeRoot
                    | ParseState::AfterRoot
                    | ParseState::InEnvelope
                    | ParseState::InHeader => {
                        if !content.trim().is_empty() {
                            return Err(SoapFault::sender(
                                None,
                                "unexpected character data outside SOAP Body or header block",
                            ));
                        }
                    }
                    ParseState::InHeaderBlock => {
                        if let Some(hdr) = active_header.as_mut() {
                            hdr.capture_text(content);
                        }
                    }
                    ParseState::InBody => {}
                }
            }
            XmlEvent::CData(cdata) => match state {
                ParseState::BeforeRoot
                | ParseState::AfterRoot
                | ParseState::InEnvelope
                | ParseState::InHeader => {
                    return Err(SoapFault::sender(
                        None,
                        "unexpected CDATA section outside SOAP Body or header block",
                    ));
                }
                ParseState::InHeaderBlock => {
                    if let Some(hdr) = active_header.as_mut() {
                        hdr.capture_text(cdata.as_str());
                    }
                }
                ParseState::InBody => {}
            },
            XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                is_empty,
                ..
            } => {
                depth = depth.saturating_add(1);
                if depth > config.quotas.max_xml_depth {
                    return Err(SoapFault::sender(
                        None,
                        format!(
                            "XML nesting depth exceeds maximum of {}",
                            config.quotas.max_xml_depth
                        ),
                    ));
                }
                if attributes.len().saturating_add(namespaces.len())
                    > config.quotas.max_attributes_per_element
                {
                    return Err(SoapFault::sender(
                        None,
                        format!(
                            "element attribute count exceeds maximum of {}",
                            config.quotas.max_attributes_per_element
                        ),
                    ));
                }
                let ns = namespace_uri.unwrap_or_default();
                let local = local_name;

                match state {
                    ParseState::BeforeRoot => {
                        validate_root_envelope(&ns, &local)?;
                        state = ParseState::InEnvelope;
                    }
                    ParseState::InEnvelope => {
                        if ns == SOAP_1_2_ENV_NS && local == "Header" {
                            if seen_header {
                                return Err(SoapFault::sender(None, "duplicate SOAP Header"));
                            }
                            if seen_body {
                                return Err(SoapFault::sender(
                                    None,
                                    "SOAP Header must precede SOAP Body",
                                ));
                            }
                            seen_header = true;
                            state = ParseState::InHeader;
                        } else if ns == SOAP_1_2_ENV_NS && local == "Body" {
                            if seen_body {
                                return Err(SoapFault::sender(None, "duplicate SOAP Body"));
                            }
                            seen_body = true;
                            if is_empty {
                                body_is_empty = true;
                                body_inner_start = None;
                            } else {
                                body_is_empty = false;
                                body_inner_start = Some(pos_after);
                            }
                            state = ParseState::InBody;
                        } else {
                            return Err(SoapFault::sender(
                                None,
                                "unexpected element inside SOAP Envelope",
                            ));
                        }
                    }
                    ParseState::InHeader => {
                        if ns.is_empty() {
                            return Err(SoapFault::sender(
                                None,
                                "SOAP header block must be namespace-qualified",
                            ));
                        }
                        if header_blocks.len() >= config.quotas.max_header_blocks {
                            return Err(SoapFault::sender(
                                None,
                                format!(
                                    "SOAP header block count exceeds maximum of {}",
                                    config.quotas.max_header_blocks
                                ),
                            ));
                        }
                        let (must_understand, role) = parse_header_block_attrs(&attributes)?;
                        let rel_type = if ns == WSA_NS && local == "RelatesTo" {
                            parse_relationship_type(&attributes)
                        } else {
                            None
                        };
                        active_header = Some(ActiveHeader::new(
                            ns,
                            local,
                            must_understand,
                            role,
                            pos_before,
                            rel_type,
                        ));
                        state = ParseState::InHeaderBlock;
                    }
                    ParseState::InHeaderBlock => {
                        if let Some(hdr) = active_header.as_mut() {
                            hdr.on_child_start(depth, &ns, &local, is_empty, pos_after)?;
                        }
                    }
                    ParseState::InBody => {
                        if depth == 3 && !seen_body_first_child {
                            seen_body_first_child = true;
                            body_is_fault = ns == SOAP_1_2_ENV_NS && local == "Fault";
                        }
                    }
                    ParseState::AfterRoot => {
                        return Err(SoapFault::sender(
                            None,
                            "multiple root elements in SOAP message",
                        ));
                    }
                }
            }
            XmlEvent::EndElement { .. } => {
                if depth == 0 {
                    return Err(SoapFault::sender(None, "unexpected closing XML tag"));
                }
                match state {
                    ParseState::InHeaderBlock if depth == 3 => {
                        let Some(hdr) = active_header.take() else {
                            return Err(SoapFault::sender(None, "corrupt header parser state"));
                        };
                        let raw_xml = slice_bytes(envelope, hdr.start_offset, pos_after)?;
                        finalize_header_block(
                            envelope,
                            hdr,
                            raw_xml,
                            &mut header_blocks,
                            &mut wsa_builder,
                        )?;
                        state = ParseState::InHeader;
                    }
                    ParseState::InHeaderBlock => {
                        if let Some(hdr) = active_header.as_mut() {
                            hdr.on_child_end(depth, pos_before);
                        }
                    }
                    ParseState::InHeader if depth == 2 => {
                        state = ParseState::InEnvelope;
                    }
                    ParseState::InBody if depth == 2 => {
                        if body_is_empty {
                            body_xml = Bytes::new();
                            body_is_empty = false;
                        } else {
                            let start = body_inner_start.take().ok_or_else(|| {
                                SoapFault::sender(None, "missing SOAP Body start offset")
                            })?;
                            body_xml = slice_bytes(envelope, start, pos_before)?;
                        }
                        state = ParseState::InEnvelope;
                    }
                    ParseState::InEnvelope if depth == 1 => {
                        state = ParseState::AfterRoot;
                    }
                    _ => {}
                }
                depth -= 1;
            }
        }
    }

    if !seen_body {
        return Err(SoapFault::sender(None, "missing SOAP Body element"));
    }

    // Enforce SOAP 1.2 mustUnderstand across Layer 3 (WS-Addressing 1.0) and
    // configured deferred QNames (Layer 4: wsse:Security by default).
    let mut not_understood = Vec::new();
    let mut deferred_must_understand = Vec::new();
    for block in &header_blocks {
        if !block.must_understand || !config.targets_this_node(block.role.as_deref()) {
            continue;
        }
        let qname = block.qname();
        if is_layer3_understood_header(&qname) {
            continue;
        }
        if config.deferred_must_understand.iter().any(|d| d == &qname) {
            if !deferred_must_understand.contains(&qname) {
                deferred_must_understand.push(qname);
            }
        } else if !not_understood.contains(&qname) {
            not_understood.push(qname);
        }
    }
    if !not_understood.is_empty() {
        return Err(SoapFault::must_understand(
            not_understood,
            "one or more mandatory SOAP 1.2 header blocks were not understood",
        ));
    }

    let wsa = wsa_builder.finish_for_body(body_is_fault && config.allow_missing_wsa_on_fault)?;

    Ok(ParsedEnvelope {
        wsa,
        header_blocks,
        deferred_must_understand,
        body_xml,
    })
}

/// Builds a SOAP 1.2 envelope containing WS-Addressing 1.0 headers and raw `body_xml`
/// (stripping any leading UTF-8 BOM or `<?xml ...?>` declaration from `body_xml`).
#[must_use]
pub fn build_soap_envelope(wsa: &WsAddressingHeaders, body_xml: &[u8]) -> Bytes {
    build_soap_envelope_with_headers(Some(wsa), &[], body_xml)
}

/// Builds a SOAP 1.2 envelope with optional WS-Addressing headers, optional raw extra header
/// XML fragments, and raw `body_xml` (stripping any leading UTF-8 BOM or `<?xml ...?>`
/// declaration from extra headers and `body_xml`).
#[must_use]
pub fn build_soap_envelope_with_headers(
    wsa: Option<&WsAddressingHeaders>,
    extra_headers_xml: &[&[u8]],
    body_xml: &[u8],
) -> Bytes {
    let body_stripped = strip_xml_decl(body_xml);
    let mut writer = Utf8XmlWriter::with_capacity(
        body_stripped.len().saturating_add(512),
        Utf8XmlWriterOptions::default(),
    );
    let _ = writer.write_xml_declaration(Some("UTF-8"), None);
    let _ = writer.write_start_element_ns(Some("s"), "Envelope", Some(SOAP_1_2_ENV_NS));
    if wsa.is_some() {
        let _ = writer.write_namespace_decl(Some("wsa"), WSA_NS);
    }

    if wsa.is_some() || !extra_headers_xml.is_empty() {
        let _ = writer.write_start_element("s:Header");
        if let Some(wsa_headers) = wsa {
            wsa_headers.write_header_elements(&mut writer);
        }
        for raw_hdr in extra_headers_xml {
            let hdr_stripped = strip_xml_decl(raw_hdr);
            if let Ok(text) = std::str::from_utf8(hdr_stripped) {
                // corexml-lint: allow(CXML8020) -- splices XML 1.0 sanitized SOAP header block into `<s:Header>`
                let _ = writer.write_raw_xml(&sanitize_xml10(text));
            }
        }
        let _ = writer.write_end_element(); // s:Header
    }

    let _ = writer.write_start_element("s:Body");
    if let Ok(text) = std::str::from_utf8(body_stripped) {
        // corexml-lint: allow(CXML8020) -- splices XML 1.0 sanitized SOAP body XML into `<s:Body>`
        let _ = writer.write_raw_xml(&sanitize_xml10(text));
    }
    let _ = writer.write_end_element(); // s:Body
    let _ = writer.write_end_element(); // s:Envelope

    writer
        .finish()
        .map(|buf| Bytes::copy_from_slice(buf.as_slice()))
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    BeforeRoot,
    InEnvelope,
    InHeader,
    InHeaderBlock,
    InBody,
    AfterRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EprKind {
    ReplyTo,
    FaultTo,
    From,
}

impl EprKind {
    const fn header_local(self) -> &'static str {
        match self {
            Self::ReplyTo => "ReplyTo",
            Self::FaultTo => "FaultTo",
            Self::From => "From",
        }
    }
}

#[derive(Debug)]
enum WsaCapture {
    None,
    Action(String),
    MessageId(String),
    To(String),
    RelatesTo {
        text: String,
        relationship_type: Option<String>,
    },
    Epr {
        kind: EprKind,
        in_address: bool,
        seen_address: bool,
        address: String,
        in_ref_params: bool,
        ref_params_span: Option<(usize, usize)>,
        in_metadata: bool,
        metadata_span: Option<(usize, usize)>,
    },
}

#[derive(Debug)]
struct ActiveHeader {
    namespace: String,
    local_name: String,
    must_understand: bool,
    role: Option<String>,
    start_offset: usize,
    wsa: WsaCapture,
}

impl ActiveHeader {
    fn new(
        namespace: String,
        local_name: String,
        must_understand: bool,
        role: Option<String>,
        start_offset: usize,
        rel_type: Option<String>,
    ) -> Self {
        let wsa = if namespace == WSA_NS {
            match local_name.as_str() {
                "Action" => WsaCapture::Action(String::new()),
                "MessageID" => WsaCapture::MessageId(String::new()),
                "To" => WsaCapture::To(String::new()),
                "RelatesTo" => WsaCapture::RelatesTo {
                    text: String::new(),
                    relationship_type: rel_type,
                },
                "ReplyTo" => WsaCapture::Epr {
                    kind: EprKind::ReplyTo,
                    in_address: false,
                    seen_address: false,
                    address: String::new(),
                    in_ref_params: false,
                    ref_params_span: None,
                    in_metadata: false,
                    metadata_span: None,
                },
                "FaultTo" => WsaCapture::Epr {
                    kind: EprKind::FaultTo,
                    in_address: false,
                    seen_address: false,
                    address: String::new(),
                    in_ref_params: false,
                    ref_params_span: None,
                    in_metadata: false,
                    metadata_span: None,
                },
                "From" => WsaCapture::Epr {
                    kind: EprKind::From,
                    in_address: false,
                    seen_address: false,
                    address: String::new(),
                    in_ref_params: false,
                    ref_params_span: None,
                    in_metadata: false,
                    metadata_span: None,
                },
                _ => WsaCapture::None,
            }
        } else {
            WsaCapture::None
        };
        Self {
            namespace,
            local_name,
            must_understand,
            role,
            start_offset,
            wsa,
        }
    }

    fn capture_text(&mut self, text: &str) {
        match &mut self.wsa {
            WsaCapture::Action(buf)
            | WsaCapture::MessageId(buf)
            | WsaCapture::To(buf)
            | WsaCapture::RelatesTo { text: buf, .. } => buf.push_str(text),
            WsaCapture::Epr {
                in_address: true,
                address,
                ..
            } => address.push_str(text),
            _ => {}
        }
    }

    fn on_child_start(
        &mut self,
        depth: usize,
        ns: &str,
        local: &str,
        is_empty: bool,
        pos_after: usize,
    ) -> Result<(), SoapFault> {
        if let WsaCapture::Epr {
            kind,
            in_address,
            seen_address,
            in_ref_params,
            ref_params_span,
            in_metadata,
            metadata_span,
            ..
        } = &mut self.wsa
            && depth == 4
            && ns == WSA_NS
        {
            match local {
                "Address" => {
                    if *seen_address {
                        let hdr_name = kind.header_local();
                        return Err(SoapFault::invalid_addressing_header(
                            Some(QName::new(WSA_NS, hdr_name)),
                            format!("duplicate wsa:Address inside wsa:{hdr_name}"),
                        ));
                    }
                    *seen_address = true;
                    *in_address = true;
                }
                "ReferenceParameters" if !is_empty => {
                    *in_ref_params = true;
                    *ref_params_span = Some((pos_after, pos_after));
                }
                "Metadata" if !is_empty => {
                    *in_metadata = true;
                    *metadata_span = Some((pos_after, pos_after));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn on_child_end(&mut self, depth: usize, pos_before: usize) {
        if let WsaCapture::Epr {
            in_address,
            in_ref_params,
            ref_params_span,
            in_metadata,
            metadata_span,
            ..
        } = &mut self.wsa
            && depth == 4
        {
            *in_address = false;
            if *in_ref_params {
                if let Some((start, _)) = *ref_params_span {
                    *ref_params_span = Some((start, pos_before));
                }
                *in_ref_params = false;
            }
            if *in_metadata {
                if let Some((start, _)) = *metadata_span {
                    *metadata_span = Some((start, pos_before));
                }
                *in_metadata = false;
            }
        }
    }
}

fn finalize_header_block(
    envelope: &Bytes,
    hdr: ActiveHeader,
    raw_xml: Bytes,
    header_blocks: &mut Vec<HeaderBlock>,
    wsa_builder: &mut WsaBuilder,
) -> Result<(), SoapFault> {
    let extract_span = |span: Option<(usize, usize)>| -> Result<Option<String>, SoapFault> {
        let Some((s, e)) = span else {
            return Ok(None);
        };
        let sliced = slice_bytes(envelope, s, e)?;
        let text = std::str::from_utf8(sliced.as_ref())
            .map_err(|_| SoapFault::sender(None, "invalid UTF-8 inside WS-Addressing EPR"))?;
        if text.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(text.to_owned()))
        }
    };

    match hdr.wsa {
        WsaCapture::None => {}
        WsaCapture::Action(text) => wsa_builder.set_action(&text)?,
        WsaCapture::MessageId(text) => wsa_builder.set_message_id(&text)?,
        WsaCapture::To(text) => wsa_builder.set_to(&text, hdr.must_understand)?,
        WsaCapture::RelatesTo {
            text,
            relationship_type,
        } => wsa_builder.push_relates_to(&text, relationship_type.as_deref())?,
        WsaCapture::Epr {
            kind,
            seen_address,
            address,
            ref_params_span,
            metadata_span,
            ..
        } => {
            let addr_opt = seen_address.then_some(address.as_str());
            let ref_params = extract_span(ref_params_span)?;
            let metadata = extract_span(metadata_span)?;
            match kind {
                EprKind::ReplyTo => wsa_builder.set_reply_to(addr_opt, ref_params, metadata)?,
                EprKind::FaultTo => wsa_builder.set_fault_to(addr_opt, ref_params, metadata)?,
                EprKind::From => wsa_builder.set_from(addr_opt, ref_params, metadata)?,
            }
        }
    }

    header_blocks.push(HeaderBlock {
        namespace: hdr.namespace,
        local_name: hdr.local_name,
        must_understand: hdr.must_understand,
        role: hdr.role,
        raw_xml,
    });
    Ok(())
}

fn is_layer3_understood_header(qname: &QName) -> bool {
    qname.namespace == WSA_NS
        && matches!(
            qname.local_name.as_str(),
            "Action" | "MessageID" | "To" | "From" | "ReplyTo" | "RelatesTo" | "FaultTo"
        )
}

fn validate_root_envelope(ns: &str, local: &str) -> Result<(), SoapFault> {
    if ns == SOAP_1_1_ENV_NS {
        return Err(SoapFault::version_mismatch(
            "SOAP 1.1 is not supported; SOAP 1.2 is required",
        ));
    }
    if ns != SOAP_1_2_ENV_NS {
        return Err(SoapFault::version_mismatch(
            "unsupported SOAP envelope namespace; SOAP 1.2 is required",
        ));
    }
    if local != "Envelope" {
        return Err(SoapFault::sender(
            None,
            "expected SOAP Envelope root element",
        ));
    }
    Ok(())
}

fn parse_header_block_attrs(attrs: &[XmlAttribute]) -> Result<(bool, Option<String>), SoapFault> {
    let mut must_understand = false;
    let mut seen_mu = false;
    let mut role = None;

    for attr in attrs {
        let ns = attr.namespace_uri.as_deref().unwrap_or("");
        let local_str = attr.local_name.as_str();
        let val = attr.value.as_str();
        if ns == SOAP_1_2_ENV_NS && local_str == "mustUnderstand" {
            if seen_mu {
                return Err(SoapFault::sender(
                    None,
                    "duplicate s:mustUnderstand attribute on header block",
                ));
            }
            seen_mu = true;
            must_understand = match val {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => {
                    return Err(SoapFault::sender(
                        None,
                        "invalid s:mustUnderstand attribute value",
                    ));
                }
            };
        } else if ns == SOAP_1_2_ENV_NS && local_str == "role" {
            if role.is_some() {
                return Err(SoapFault::sender(
                    None,
                    "duplicate s:role attribute on header block",
                ));
            }
            role = Some(val.to_owned());
        }
    }

    Ok((must_understand, role))
}

fn parse_relationship_type(attrs: &[XmlAttribute]) -> Option<String> {
    attrs
        .iter()
        .find(|attr| attr.namespace_uri.is_none() && attr.local_name == "RelationshipType")
        .map(|attr| attr.value.as_str().to_owned())
}

fn slice_bytes(source: &Bytes, start: usize, end: usize) -> Result<Bytes, SoapFault> {
    if start <= end && end <= source.len() {
        Ok(source.slice(start..end))
    } else {
        Err(SoapFault::sender(
            None,
            "invalid XML element byte boundary in SOAP envelope",
        ))
    }
}
