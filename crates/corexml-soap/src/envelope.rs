//! Bounded SOAP 1.1 / 1.2 envelope and W3C WS-Addressing 1.0 header parser and writer.

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::constants::{SOAP11_NS, SOAP12_NS, WSA_ANONYMOUS_URI, WSA_NS, WSSE_NS, WSU_NS};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};

/// Detected or target SOAP envelope version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SoapVersion {
    /// SOAP 1.1 (`http://schemas.xmlsoap.org/soap/envelope/`).
    Soap11,
    /// SOAP 1.2 (`http://www.w3.org/2003/05/soap-envelope`).
    Soap12,
}

impl SoapVersion {
    /// Returns the SOAP envelope namespace URI.
    #[must_use]
    pub const fn namespace_uri(self) -> &'static str {
        match self {
            Self::Soap11 => SOAP11_NS,
            Self::Soap12 => SOAP12_NS,
        }
    }
}

/// Resource limits enforced on SOAP envelope parsing and serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapEnvelopeLimits {
    /// Maximum SOAP XML envelope bytes (default 2 MiB).
    pub max_envelope_bytes: usize,
    /// Maximum XML nesting depth (default 48).
    pub max_depth: usize,
    /// Maximum XML attributes per element (default 64).
    pub max_attributes: usize,
    /// Maximum header blocks scanned (default 64).
    pub max_headers: usize,
}

impl Default for SoapEnvelopeLimits {
    fn default() -> Self {
        Self {
            max_envelope_bytes: 2 * 1024 * 1024,
            max_depth: 48,
            max_attributes: 64,
            max_headers: 64,
        }
    }
}

impl SoapEnvelopeLimits {
    /// Validates all configured quotas are positive.
    pub fn validate(&self) -> Result<(), SoapSecurityError> {
        if self.max_envelope_bytes == 0
            || self.max_depth == 0
            || self.max_attributes == 0
            || self.max_headers == 0
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_SOAP_INVALID_LIMIT",
            ));
        }
        Ok(())
    }
}

/// Minimal WS-Addressing 1.0 `EndpointReferenceType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsAddressingEndpointReference {
    /// `<wsa:Address>` URI.
    pub address: String,
}

/// Extracted or outbound W3C WS-Addressing 1.0 SOAP headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsAddressingHeaders {
    /// `<wsa:Action>`.
    pub action: Option<String>,
    /// `<wsa:To>`.
    pub to: Option<String>,
    /// `<wsa:MessageID>`.
    pub message_id: Option<String>,
    /// `<wsa:RelatesTo>`.
    pub relates_to: Option<String>,
    /// `<wsa:ReplyTo>`.
    pub reply_to: Option<WsAddressingEndpointReference>,
    /// `<wsa:FaultTo>`.
    pub fault_to: Option<WsAddressingEndpointReference>,
    /// `<wsa:From>`.
    pub from: Option<WsAddressingEndpointReference>,
}

impl WsAddressingHeaders {
    /// Validates mandatory presence of `Action` and/or `MessageID`.
    pub fn validate(
        &self,
        require_action: bool,
        require_message_id: bool,
    ) -> Result<(), SoapSecurityError> {
        if require_action && self.action.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSA_MISSING_ACTION",
            ));
        }
        if require_message_id
            && self
                .message_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSA_MISSING_MESSAGE_ID",
            ));
        }
        Ok(())
    }

    /// Constructs correlated reply addressing headers referencing `self.message_id`.
    #[must_use]
    pub fn create_reply_headers(&self, reply_action: &str, reply_message_id: &str) -> Self {
        let to = self
            .reply_to
            .as_ref()
            .map(|epr| epr.address.clone())
            .unwrap_or_else(|| WSA_ANONYMOUS_URI.to_owned());
        Self {
            action: Some(reply_action.to_owned()),
            to: Some(to),
            message_id: Some(reply_message_id.to_owned()),
            relates_to: self.message_id.clone(),
            reply_to: None,
            fault_to: None,
            from: None,
        }
    }
}

/// Parsed SOAP envelope metadata and raw UTF-8 body slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSoapEnvelope {
    /// SOAP 1.1 or 1.2 version.
    pub version: SoapVersion,
    /// Extracted WS-Addressing 1.0 headers.
    pub addressing: WsAddressingHeaders,
    /// Raw UTF-8 bytes of the `<soap:Body>` element.
    pub body_xml_utf8: ScrubbedBuf,
    /// Whether a `<wsse:Security>` header was present.
    pub has_ws_security_header: bool,
}

/// Parses a SOAP envelope strictly under `limits`, enforcing SOAP 1.1 opt-in, optional BSP 1.1
/// numeric `mustUnderstand` (`"1"`/`"0"`), SOAP 1.2 `s:role=".../none"` filtering, duplicate
/// singleton WS-Addressing header rejection, and `understood_headers` `(namespace_uri, local_name)`.
///
/// For streaming SOAP 1.2 services with full WS-Addressing 1.0 and Tower pipeline support,
/// prefer [`crate::pipeline::parse_soap_envelope`].
pub fn parse_soap_envelope(
    utf8_xml: &[u8],
    allow_soap11: bool,
    bsp11_numeric_must_understand: bool,
    understood_headers: &[(&str, &str)],
    limits: &SoapEnvelopeLimits,
) -> Result<ParsedSoapEnvelope, SoapSecurityError> {
    limits.validate()?;
    if utf8_xml.len() > limits.max_envelope_bytes {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_SOAP_LIMIT_BYTES",
        ));
    }
    let reader_options = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_envelope_bytes,
        max_attributes_per_element: limits.max_attributes,
        max_namespace_declarations: 64,
        max_name_length: 1024,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };
    let doc = XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            reader_options,
            max_document_bytes: limits.max_envelope_bytes,
            max_rows: 65_536,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(|e| map_dom_err(e.kind))?;

    let root = doc.root();
    if root.local_name() != "Envelope" {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_NOT_ENVELOPE",
        ));
    }
    let version = match root.namespace_uri() {
        SOAP12_NS => SoapVersion::Soap12,
        SOAP11_NS if allow_soap11 => SoapVersion::Soap11,
        SOAP11_NS => {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::Soap11Unsupported,
                "CXML_WSSEC_SOAP11_UNSUPPORTED",
            ));
        }
        _ => {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_SOAP_BAD_NAMESPACE",
            ));
        }
    };
    let soap_ns = version.namespace_uri();
    let mut addressing = WsAddressingHeaders::default();
    let mut has_ws_security = false;
    let mut body_buf = None;

    for child in root.child_elements() {
        if child.namespace_uri() != soap_ns {
            continue;
        }
        match child.local_name() {
            "Header" => {
                let mut count = 0usize;
                for hdr in child.child_elements() {
                    count = count.saturating_add(1);
                    if count > limits.max_headers {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::LimitExceeded,
                            "CXML_SOAP_LIMIT_HEADERS",
                        ));
                    }
                    let must_understand =
                        check_must_understand(hdr, soap_ns, bsp11_numeric_must_understand)?;
                    let is_role_none = version == SoapVersion::Soap12
                        && hdr.attribute("role", soap_ns).map(str::trim)
                            == Some(crate::pipeline::SOAP_1_2_ROLE_NONE);
                    let enforce_mu = must_understand && !is_role_none;
                    let hns = hdr.namespace_uri();
                    let hlocal = hdr.local_name();
                    if hns == WSSE_NS && hlocal == "Security" {
                        has_ws_security = true;
                    } else if hns == WSA_NS {
                        match hlocal {
                            "Action" => {
                                if addressing.action.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.action = Some(hdr.inner_text().trim().to_owned());
                            }
                            "To" => {
                                if addressing.to.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.to = Some(hdr.inner_text().trim().to_owned());
                            }
                            "MessageID" => {
                                if addressing.message_id.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.message_id = Some(hdr.inner_text().trim().to_owned());
                            }
                            "RelatesTo" => {
                                addressing.relates_to = Some(hdr.inner_text().trim().to_owned());
                            }
                            "ReplyTo" => {
                                if addressing.reply_to.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.reply_to = parse_epr(hdr);
                            }
                            "FaultTo" => {
                                if addressing.fault_to.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.fault_to = parse_epr(hdr);
                            }
                            "From" => {
                                if addressing.from.is_some() {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::InvalidMessage,
                                        "CXML_WSA_DUPLICATE_HEADER",
                                    ));
                                }
                                addressing.from = parse_epr(hdr);
                            }
                            _ => {
                                if enforce_mu && !is_understood(hns, hlocal, understood_headers) {
                                    return Err(SoapSecurityError::new(
                                        SoapSecurityFailureKind::MustUnderstandNotUnderstood,
                                        "CXML_SOAP_MUST_UNDERSTAND",
                                    ));
                                }
                            }
                        }
                    } else if enforce_mu && !is_understood(hns, hlocal, understood_headers) {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::MustUnderstandNotUnderstood,
                            "CXML_SOAP_MUST_UNDERSTAND",
                        ));
                    }
                }
            }
            "Body" => {
                let raw = child.raw_utf8_slice();
                let mut buf = ScrubbedBuf::with_capacity(raw.len());
                buf.extend_from_slice(raw);
                body_buf = Some(buf);
            }
            _ => {}
        }
    }
    let body_xml_utf8 = body_buf.ok_or_else(|| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_MISSING_BODY",
        )
    })?;
    Ok(ParsedSoapEnvelope {
        version,
        addressing,
        body_xml_utf8,
        has_ws_security_header: has_ws_security,
    })
}

fn check_must_understand(
    el: XmlElementView<'_>,
    soap_ns: &str,
    bsp11_numeric: bool,
) -> Result<bool, SoapSecurityError> {
    let Some(val) = el
        .attributes()
        .find(|a| a.namespace_uri() == soap_ns && a.local_name() == "mustUnderstand")
        .map(|a| a.value().trim())
    else {
        return Ok(false);
    };
    if bsp11_numeric {
        match val {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err(SoapSecurityError::new(
                SoapSecurityFailureKind::Bsp11Violation,
                "CXML_BSP11_MUST_UNDERSTAND",
            )),
        }
    } else {
        match val {
            "1" | "true" => Ok(true),
            "0" | "false" => Ok(false),
            _ => Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_SOAP_BAD_MUST_UNDERSTAND",
            )),
        }
    }
}

fn is_understood(ns: &str, local: &str, list: &[(&str, &str)]) -> bool {
    list.iter()
        .any(|&(u_ns, u_local)| u_ns == ns && u_local == local)
}

fn parse_epr(el: XmlElementView<'_>) -> Option<WsAddressingEndpointReference> {
    for c in el.child_elements() {
        if c.namespace_uri() == WSA_NS && c.local_name() == "Address" {
            return Some(WsAddressingEndpointReference {
                address: c.inner_text().trim().to_owned(),
            });
        }
    }
    None
}

/// Serializes a SOAP 1.1 or 1.2 envelope with WS-Addressing 1.0 headers, optional extra header
/// XML (such as `<wsse:Security>`), and caller-supplied `<s:Body>` inner XML.
pub fn write_soap_envelope(
    version: SoapVersion,
    addressing: &WsAddressingHeaders,
    extra_header_xml: Option<&str>,
    body_wsu_id: Option<&str>,
    body_inner_xml: &str,
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    limits.validate()?;
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_WRITE_FAILED",
        )
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: limits.max_depth,
        max_attributes_per_element: limits.max_attributes,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("s:Envelope").map_err(map_err)?;
    w.write_attribute("xmlns:s", version.namespace_uri())
        .map_err(map_err)?;
    w.write_attribute("xmlns:a", WSA_NS).map_err(map_err)?;
    w.write_attribute("xmlns:wsu", WSU_NS).map_err(map_err)?;
    w.write_start_element("s:Header").map_err(map_err)?;
    write_wsa_elem(&mut w, "a:Action", addressing.action.as_deref(), version)?;
    write_wsa_elem(&mut w, "a:To", addressing.to.as_deref(), version)?;
    write_wsa_elem(
        &mut w,
        "a:MessageID",
        addressing.message_id.as_deref(),
        None_ver(),
    )?;
    write_wsa_elem(
        &mut w,
        "a:RelatesTo",
        addressing.relates_to.as_deref(),
        None_ver(),
    )?;
    write_epr(&mut w, "a:ReplyTo", addressing.reply_to.as_ref())?;
    write_epr(&mut w, "a:FaultTo", addressing.fault_to.as_ref())?;
    write_epr(&mut w, "a:From", addressing.from.as_ref())?;
    if let Some(hdr_xml) = extra_header_xml {
        // corexml-lint: allow(CXML8020) -- splices caller-supplied SOAP header XML into `<s:Header>`
        w.write_raw_xml(crate::pipeline::strip_xml_decl_str(hdr_xml))
            .map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    w.write_start_element("s:Body").map_err(map_err)?;
    if let Some(bid) = body_wsu_id {
        w.write_attribute("wsu:Id", bid).map_err(map_err)?;
    }
    // corexml-lint: allow(CXML8020) -- splices SOAP body inner XML fragment into `<s:Body>`
    w.write_raw_xml(crate::pipeline::strip_xml_decl_str(body_inner_xml))
        .map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    let out = w.finish().map_err(map_err)?;
    if out.len() > limits.max_envelope_bytes {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_SOAP_LIMIT_BYTES",
        ));
    }
    Ok(out)
}

#[allow(non_snake_case)]
const fn None_ver() -> SoapVersion {
    SoapVersion::Soap12
}

fn write_wsa_elem(
    w: &mut Utf8XmlWriter,
    tag: &str,
    val: Option<&str>,
    _version: SoapVersion,
) -> Result<(), SoapSecurityError> {
    let Some(v) = val else {
        return Ok(());
    };
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_WRITE_FAILED",
        )
    };
    w.write_start_element(tag).map_err(map_err)?;
    if tag == "a:Action" || tag == "a:To" {
        w.write_attribute("s:mustUnderstand", "1")
            .map_err(map_err)?;
    }
    w.write_text(v).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

fn write_epr(
    w: &mut Utf8XmlWriter,
    tag: &str,
    epr: Option<&WsAddressingEndpointReference>,
) -> Result<(), SoapSecurityError> {
    let Some(e) = epr else {
        return Ok(());
    };
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_WRITE_FAILED",
        )
    };
    w.write_start_element(tag).map_err(map_err)?;
    w.write_start_element("a:Address").map_err(map_err)?;
    w.write_text(&e.address).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    Ok(())
}
