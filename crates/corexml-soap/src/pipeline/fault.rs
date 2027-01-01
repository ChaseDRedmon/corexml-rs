//! Typed SOAP 1.2 Fault model, XML serializer, and HTTP response mapping.

use std::borrow::Cow;
use std::fmt;

use bytes::Bytes;
use corexml_core::{
    Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, is_valid_xml_10_char,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlDomNodeKind, XmlElementView};
use http::header::CONTENT_TYPE;
use http::{Response, StatusCode};

use super::qname::{QName, SOAP_1_2_CONTENT_TYPE, SOAP_1_2_ENV_NS, WSA_NS, is_valid_xml_ncname};
use super::quotas::SoapQuotas;

/// Top-level SOAP 1.2 fault code per W3C SOAP 1.2 Part 1 §5.4.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultCode {
    /// Invalid SOAP envelope namespace/version (`env:VersionMismatch`).
    VersionMismatch,
    /// Mandatory header block not understood (`env:MustUnderstand`).
    MustUnderstand,
    /// Unsupported data encoding (`env:DataEncodingUnknown`).
    DataEncodingUnknown,
    /// Client/sender-attributable error (`env:Sender`).
    Sender,
    /// Server/receiver-attributable error (`env:Receiver`).
    Receiver,
}

impl FaultCode {
    /// Returns the SOAP 1.2 local name of this fault code.
    #[must_use]
    pub const fn as_local_name(self) -> &'static str {
        match self {
            Self::VersionMismatch => "VersionMismatch",
            Self::MustUnderstand => "MustUnderstand",
            Self::DataEncodingUnknown => "DataEncodingUnknown",
            Self::Sender => "Sender",
            Self::Receiver => "Receiver",
        }
    }

    /// Maps this fault code to its HTTP status per SOAP 1.2 Part 2 §7.5.1.1.
    #[must_use]
    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::Sender => StatusCode::BAD_REQUEST,
            Self::VersionMismatch
            | Self::MustUnderstand
            | Self::DataEncodingUnknown
            | Self::Receiver => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for FaultCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_local_name())
    }
}

/// Optional SOAP 1.2 fault subcode (`<s:Subcode><s:Value>...</s:Value></s:Subcode>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subcode {
    /// Namespace URI of the subcode QName.
    pub namespace: String,
    /// Local name of the subcode QName.
    pub local_name: String,
}

impl Subcode {
    /// Creates a new [`Subcode`].
    #[must_use]
    pub fn new(namespace: impl Into<String>, local_name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            local_name: local_name.into(),
        }
    }

    /// Converts this subcode into a [`QName`].
    #[must_use]
    pub fn to_qname(&self) -> QName {
        QName::new(self.namespace.clone(), self.local_name.clone())
    }
}

impl From<QName> for Subcode {
    fn from(qname: QName) -> Self {
        Self {
            namespace: qname.namespace,
            local_name: qname.local_name,
        }
    }
}

impl fmt::Display for Subcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace.is_empty() {
            f.write_str(&self.local_name)
        } else {
            write!(f, "{{{}}}{}", self.namespace, self.local_name)
        }
    }
}

/// Infrequently populated SOAP 1.2 fault fields stored behind an `Option<Box<_>>`
/// so `Result<T, SoapFault>` stays compact on the stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FaultMetadata {
    reason_lang: Option<String>,
    node: Option<String>,
    role: Option<String>,
    detail: Option<String>,
    problem_header_qname: Option<QName>,
    problem_action: Option<String>,
}

/// Typed SOAP 1.2 Fault envelope.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("SOAP 1.2 Fault ({code}): {reason}")]
pub struct SoapFault {
    /// Primary fault code.
    pub code: FaultCode,
    /// Optional qualified subcode (e.g., `wsa:MessageAddressingHeaderRequired`).
    pub subcode: Option<Subcode>,
    /// Human-readable fault reason text (`<s:Reason><s:Text xml:lang="...">`).
    pub reason: String,
    /// Mandatory header QNames emitted as `<s:NotUnderstood qname="..."/>` in `<s:Header>`.
    pub not_understood: Vec<QName>,
    metadata: Option<Box<FaultMetadata>>,
}

impl SoapFault {
    /// Constructs a new [`SoapFault`] with the given primary code and reason.
    #[must_use]
    pub fn new(code: FaultCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            subcode: None,
            reason: reason.into(),
            not_understood: Vec::new(),
            metadata: None,
        }
    }

    /// Constructs a SOAP 1.2 `VersionMismatch` fault (emits `<s:Upgrade>` header).
    #[must_use]
    pub fn version_mismatch(reason: impl Into<String>) -> Self {
        Self::new(FaultCode::VersionMismatch, reason)
    }

    /// Constructs a SOAP 1.2 `MustUnderstand` fault listing each unrecognized QName
    /// in `<s:Header>` as `<s:NotUnderstood qname="..."/>`.
    #[must_use]
    pub fn must_understand(not_understood: Vec<QName>, reason: impl Into<String>) -> Self {
        let mut fault = Self::new(FaultCode::MustUnderstand, reason);
        fault.not_understood = not_understood;
        fault
    }

    /// Constructs a SOAP 1.2 `DataEncodingUnknown` fault.
    #[must_use]
    pub fn data_encoding_unknown(reason: impl Into<String>) -> Self {
        Self::new(FaultCode::DataEncodingUnknown, reason)
    }

    /// Constructs a SOAP 1.2 `Sender` fault with an optional subcode.
    #[must_use]
    pub fn sender(subcode: Option<Subcode>, reason: impl Into<String>) -> Self {
        let mut fault = Self::new(FaultCode::Sender, reason);
        fault.subcode = subcode;
        fault
    }

    /// Constructs a SOAP 1.2 `Receiver` fault with an optional subcode.
    #[must_use]
    pub fn receiver(subcode: Option<Subcode>, reason: impl Into<String>) -> Self {
        let mut fault = Self::new(FaultCode::Receiver, reason);
        fault.subcode = subcode;
        fault
    }

    /// Constructs a WS-Addressing 1.0 `wsa:MessageAddressingHeaderRequired` fault.
    #[must_use]
    pub fn message_addressing_header_required(
        header_qname: QName,
        reason: impl Into<String>,
    ) -> Self {
        let mut fault = Self::sender(
            Some(Subcode::new(WSA_NS, "MessageAddressingHeaderRequired")),
            reason,
        );
        fault.metadata_mut().problem_header_qname = Some(header_qname);
        fault
    }

    /// Constructs a WS-Addressing 1.0 `wsa:InvalidAddressingHeader` fault.
    #[must_use]
    pub fn invalid_addressing_header(
        header_qname: Option<QName>,
        reason: impl Into<String>,
    ) -> Self {
        let mut fault = Self::sender(
            Some(Subcode::new(WSA_NS, "InvalidAddressingHeader")),
            reason,
        );
        if let Some(qname) = header_qname {
            fault.metadata_mut().problem_header_qname = Some(qname);
        }
        fault
    }

    /// Constructs a WS-Addressing 1.0 `wsa:ActionNotSupported` fault.
    #[must_use]
    pub fn action_not_supported(action: impl Into<String>) -> Self {
        let action = action.into();
        let mut fault = Self::sender(
            Some(Subcode::new(WSA_NS, "ActionNotSupported")),
            "The requested WS-Addressing action cannot be processed at the receiver.",
        );
        fault.metadata_mut().problem_action = Some(action);
        fault
    }

    fn metadata_mut(&mut self) -> &mut FaultMetadata {
        self.metadata
            .get_or_insert_with(|| Box::new(FaultMetadata::default()))
    }

    /// Sets the optional fault subcode.
    #[must_use]
    pub fn with_subcode(mut self, subcode: Subcode) -> Self {
        self.subcode = Some(subcode);
        self
    }

    /// Sets the `xml:lang` attribute for the fault reason text.
    #[must_use]
    pub fn with_reason_lang(mut self, lang: impl Into<String>) -> Self {
        self.metadata_mut().reason_lang = Some(lang.into());
        self
    }

    /// Sets the optional `<s:Node>` URI.
    #[must_use]
    pub fn with_node(mut self, node: impl Into<String>) -> Self {
        self.metadata_mut().node = Some(node.into());
        self
    }

    /// Sets the optional `<s:Role>` URI.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.metadata_mut().role = Some(role.into());
        self
    }

    /// Sets the optional plain-text `<s:Detail>` payload.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.metadata_mut().detail = Some(detail.into());
        self
    }

    /// Sets the `<s:NotUnderstood>` QNames.
    #[must_use]
    pub fn with_not_understood(mut self, not_understood: Vec<QName>) -> Self {
        self.not_understood = not_understood;
        self
    }

    /// Returns the BCP 47 language tag for `reason` (defaults to `"en"`).
    #[must_use]
    pub fn reason_lang(&self) -> &str {
        self.metadata
            .as_deref()
            .and_then(|m| m.reason_lang.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("en")
    }

    /// Returns the optional `<s:Node>` URI.
    #[must_use]
    pub fn node(&self) -> Option<&str> {
        self.metadata.as_deref().and_then(|m| m.node.as_deref())
    }

    /// Returns the optional `<s:Role>` URI.
    #[must_use]
    pub fn role(&self) -> Option<&str> {
        self.metadata.as_deref().and_then(|m| m.role.as_deref())
    }

    /// Returns the optional plain-text `<s:Detail>` payload.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.metadata.as_deref().and_then(|m| m.detail.as_deref())
    }

    /// Returns the optional WS-Addressing `<wsa:ProblemHeaderQName>` detail entry.
    #[must_use]
    pub fn problem_header_qname(&self) -> Option<&QName> {
        self.metadata
            .as_deref()
            .and_then(|m| m.problem_header_qname.as_ref())
    }

    /// Returns the optional WS-Addressing `<wsa:ProblemAction>` action URI.
    #[must_use]
    pub fn problem_action(&self) -> Option<&str> {
        self.metadata
            .as_deref()
            .and_then(|m| m.problem_action.as_deref())
    }

    /// Returns the HTTP status code mapped from [`Self::code`].
    #[must_use]
    pub const fn http_status(&self) -> StatusCode {
        self.code.http_status()
    }

    /// Serializes this fault into a well-formed SOAP 1.2 XML envelope.
    #[must_use]
    pub fn to_xml(&self) -> Bytes {
        if let Ok(buf) = self.write_envelope_xml() {
            return Bytes::copy_from_slice(buf.as_slice());
        }
        Bytes::from_static(
            br#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en">SOAP fault serialization error</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
        )
    }

    fn write_envelope_xml(
        &self,
    ) -> Result<corexml_core::ScrubbedBuf, corexml_core::XmlProcessingError> {
        let mut writer = Utf8XmlWriter::with_capacity(512, Utf8XmlWriterOptions::default());
        writer.write_xml_declaration(Some("UTF-8"), None)?;
        writer.write_start_element_ns(Some("s"), "Envelope", Some(SOAP_1_2_ENV_NS))?;

        let emit_upgrade = self.code == FaultCode::VersionMismatch;
        if emit_upgrade || !self.not_understood.is_empty() {
            writer.write_start_element("s:Header")?;
            if emit_upgrade {
                writer.write_start_element("s:Upgrade")?;
                writer.write_start_element("s:SupportedEnvelope")?;
                writer.write_attribute("qname", "s:Envelope")?;
                writer.write_end_element()?;
                writer.write_end_element()?;
            }
            for (idx, qname) in self.not_understood.iter().enumerate() {
                writer.write_start_element("s:NotUnderstood")?;
                let local = sanitize_local_name(&qname.local_name);
                if let Some(ns_uri) = sanitize_ns_uri(&qname.namespace) {
                    let prefix = format!("ns{idx}");
                    let qname_attr = format!("{prefix}:{local}");
                    writer.write_namespace_decl(Some(&prefix), &ns_uri)?;
                    writer.write_attribute("qname", &qname_attr)?;
                } else {
                    writer.write_attribute("qname", local)?;
                }
                writer.write_end_element()?;
            }
            writer.write_end_element()?;
        }

        writer.write_start_element("s:Body")?;
        writer.write_start_element("s:Fault")?;

        // <s:Code>
        writer.write_start_element("s:Code")?;
        write_text_element(
            &mut writer,
            "s:Value",
            &format!("s:{}", self.code.as_local_name()),
        )?;
        if let Some(subcode) = &self.subcode {
            writer.write_start_element("s:Subcode")?;
            let local = sanitize_local_name(&subcode.local_name);
            writer.write_start_element("s:Value")?;
            let val_text = if let Some(ns_uri) = sanitize_ns_uri(&subcode.namespace) {
                writer.write_namespace_decl(Some("sc"), &ns_uri)?;
                format!("sc:{local}")
            } else {
                local.to_owned()
            };
            writer.write_text(&val_text)?;
            writer.write_end_element()?;
            writer.write_end_element()?;
        }
        writer.write_end_element()?; // Code

        // <s:Reason>
        writer.write_start_element("s:Reason")?;
        writer.write_start_element("s:Text")?;
        writer.write_attribute("xml:lang", &sanitize_xml10(self.reason_lang()))?;
        writer.write_text(&sanitize_xml10(&self.reason))?;
        writer.write_end_element()?;
        writer.write_end_element()?; // Reason

        if let Some(node) = self.node() {
            write_text_element(&mut writer, "s:Node", node)?;
        }
        if let Some(role) = self.role() {
            write_text_element(&mut writer, "s:Role", role)?;
        }

        let detail = self.detail();
        let problem_header = self.problem_header_qname();
        let problem_action = self.problem_action();
        if detail.is_some() || problem_header.is_some() || problem_action.is_some() {
            writer.write_start_element("s:Detail")?;
            if let Some(hdr) = problem_header {
                writer.write_start_element_ns(Some("wsa"), "ProblemHeaderQName", Some(WSA_NS))?;
                let local = sanitize_local_name(&hdr.local_name);
                let text = if let Some(ns_uri) = sanitize_ns_uri(&hdr.namespace) {
                    writer.write_namespace_decl(Some("ph"), &ns_uri)?;
                    format!("ph:{local}")
                } else {
                    local.to_owned()
                };
                writer.write_text(&text)?;
                writer.write_end_element()?;
            }
            if let Some(action) = problem_action {
                writer.write_start_element_ns(Some("wsa"), "ProblemAction", Some(WSA_NS))?;
                write_text_element(&mut writer, "wsa:Action", action)?;
                writer.write_end_element()?;
            }
            if let Some(detail_text) = detail {
                writer.write_text(&sanitize_xml10(detail_text))?;
            }
            writer.write_end_element()?; // Detail
        }

        writer.write_end_element()?; // Fault
        writer.write_end_element()?; // Body
        writer.write_end_element()?; // Envelope
        writer.finish()
    }

    /// Serializes this fault into a UTF-8 SOAP 1.2 XML string.
    #[must_use]
    pub fn to_xml_string(&self) -> String {
        String::from_utf8(self.to_xml().to_vec()).unwrap_or_default()
    }

    /// Converts this fault into an HTTP response with `Content-Type: application/soap+xml; charset=utf-8`.
    #[must_use]
    pub fn to_http_response<B: From<Bytes>>(&self) -> Response<B> {
        let status = self.http_status();
        let body = self.to_xml();
        match Response::builder()
            .status(status)
            .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
            .body(B::from(body.clone()))
        {
            Ok(resp) => resp,
            Err(_) => {
                let mut resp = Response::new(B::from(body));
                *resp.status_mut() = status;
                resp
            }
        }
    }

    /// Consumes this fault and returns an HTTP response with
    /// `Content-Type: application/soap+xml; charset=utf-8` and the SOAP 1.2 status code.
    #[must_use]
    pub fn into_http_response<B: From<Bytes>>(self) -> Response<B> {
        self.to_http_response()
    }
}

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for SoapFault {
    fn into_response(self) -> axum::response::Response {
        let status = self.http_status();
        let body = self.to_xml();
        axum::http::Response::builder()
            .status(status)
            .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
            .body(axum::body::Body::from(body))
            .unwrap_or_else(|_| status.into_response())
    }
}

/// Parses a full SOAP 1.2 Fault envelope (`<s:Envelope>...<s:Body><s:Fault>...`) into a
/// structured [`SoapFault`], enforcing `quotas` and resolving all QName prefixes against
/// in-scope namespace bindings.
pub fn parse_soap_fault(envelope_xml: &[u8], quotas: &SoapQuotas) -> Result<SoapFault, SoapFault> {
    let doc = parse_fault_dom(envelope_xml, quotas)?;
    let root = doc.root();
    if root.namespace_uri() != SOAP_1_2_ENV_NS {
        return Err(SoapFault::version_mismatch(
            "unsupported SOAP envelope namespace while parsing Fault",
        ));
    }
    if root.local_name() != "Envelope" {
        return Err(SoapFault::sender(
            None,
            "expected SOAP Envelope root element when parsing Fault",
        ));
    }

    let mut not_understood = Vec::new();
    if let Some(header) = root.first_child_element("Header", SOAP_1_2_ENV_NS) {
        for nu in header.child_elements() {
            if nu.namespace_uri() == SOAP_1_2_ENV_NS
                && nu.local_name() == "NotUnderstood"
                && let Some(raw_qname) = nu.attribute("qname", "")
            {
                let qn = resolve_qname_on_element(nu, raw_qname)?;
                not_understood.push(qn);
            }
        }
    }

    let body = root
        .first_child_element("Body", SOAP_1_2_ENV_NS)
        .ok_or_else(|| SoapFault::sender(None, "SOAP Fault envelope missing Body"))?;
    let fault_el = body
        .first_child_element("Fault", SOAP_1_2_ENV_NS)
        .ok_or_else(|| SoapFault::sender(None, "SOAP Body does not contain a SOAP 1.2 Fault"))?;
    parse_fault_element(fault_el, not_understood)
}

/// Parses a SOAP 1.2 `<s:Fault>` element (or `<s:Body><s:Fault>...</s:Fault></s:Body>`) from
/// raw body XML bytes into a structured [`SoapFault`], enforcing `quotas`.
pub fn parse_soap_fault_from_body(
    body_xml: &[u8],
    quotas: &SoapQuotas,
) -> Result<SoapFault, SoapFault> {
    let doc = parse_fault_dom(body_xml, quotas)?;
    let root = doc.root();
    let fault_el = if root.namespace_uri() == SOAP_1_2_ENV_NS && root.local_name() == "Fault" {
        root
    } else if root.namespace_uri() == SOAP_1_2_ENV_NS && root.local_name() == "Body" {
        root.first_child_element("Fault", SOAP_1_2_ENV_NS)
            .ok_or_else(|| SoapFault::sender(None, "SOAP Body does not contain a SOAP 1.2 Fault"))?
    } else {
        return Err(SoapFault::sender(
            None,
            "expected SOAP 1.2 Fault element in body",
        ));
    };
    parse_fault_element(fault_el, Vec::new())
}

fn parse_fault_dom(xml: &[u8], quotas: &SoapQuotas) -> Result<XmlDocument, SoapFault> {
    if xml.len() > quotas.max_envelope_bytes {
        return Err(SoapFault::sender(
            None,
            "SOAP Fault exceeds maximum envelope byte quota",
        ));
    }
    let max_ns_bindings = quotas
        .max_xml_depth
        .saturating_mul(quotas.max_attributes_per_element)
        .max(quotas.max_attributes_per_element);
    let reader_options = Utf8XmlReaderOptions {
        max_depth: quotas.max_xml_depth,
        max_document_bytes: quotas.max_envelope_bytes,
        max_attributes_per_element: quotas.max_attributes_per_element,
        max_namespace_declarations: max_ns_bindings,
        max_char_ref_length: Some(10),
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    XmlDocument::parse(
        xml,
        XmlDocumentOptions {
            reader_options,
            max_document_bytes: quotas.max_envelope_bytes,
            max_rows: 65_536,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(|err| SoapFault::sender(None, format!("malformed SOAP Fault XML: {err}")))
}

fn parse_fault_element(
    fault_el: XmlElementView<'_>,
    not_understood: Vec<QName>,
) -> Result<SoapFault, SoapFault> {
    let code_el = fault_el
        .first_child_element("Code", SOAP_1_2_ENV_NS)
        .ok_or_else(|| SoapFault::sender(None, "SOAP 1.2 Fault missing Code element"))?;
    let val_el = code_el
        .first_child_element("Value", SOAP_1_2_ENV_NS)
        .ok_or_else(|| SoapFault::sender(None, "SOAP 1.2 Fault Code missing Value element"))?;
    let code_qname = resolve_qname_on_element(val_el, val_el.inner_text().trim())?;
    if code_qname.namespace != SOAP_1_2_ENV_NS {
        return Err(SoapFault::sender(
            None,
            "SOAP 1.2 Fault Code Value must be in the SOAP 1.2 envelope namespace",
        ));
    }
    let code = match code_qname.local_name.as_str() {
        "VersionMismatch" => FaultCode::VersionMismatch,
        "MustUnderstand" => FaultCode::MustUnderstand,
        "DataEncodingUnknown" => FaultCode::DataEncodingUnknown,
        "Sender" => FaultCode::Sender,
        "Receiver" => FaultCode::Receiver,
        _ => {
            return Err(SoapFault::sender(
                None,
                "unrecognized SOAP 1.2 Fault Code Value",
            ));
        }
    };

    let subcode = if let Some(sub_el) = code_el.first_child_element("Subcode", SOAP_1_2_ENV_NS) {
        let sub_val_el = sub_el
            .first_child_element("Value", SOAP_1_2_ENV_NS)
            .ok_or_else(|| {
                SoapFault::sender(None, "SOAP 1.2 Fault Subcode missing Value element")
            })?;
        let sub_qn = resolve_qname_on_element(sub_val_el, sub_val_el.inner_text().trim())?;
        Some(Subcode::from(sub_qn))
    } else {
        None
    };

    let reason_el = fault_el
        .first_child_element("Reason", SOAP_1_2_ENV_NS)
        .ok_or_else(|| SoapFault::sender(None, "SOAP 1.2 Fault missing Reason element"))?;
    let mut chosen_reason: Option<(String, Option<String>)> = None;
    for text_el in reason_el.child_elements() {
        if text_el.namespace_uri() == SOAP_1_2_ENV_NS && text_el.local_name() == "Text" {
            let lang = text_el
                .attribute("lang", RESERVED_XML_NS_URI)
                .map(str::to_owned);
            let txt = text_el.inner_text().as_str().to_owned();
            let is_en = lang.as_deref().is_some_and(|l| {
                l.eq_ignore_ascii_case("en")
                    || l.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("en-"))
            });
            if chosen_reason.is_none() || is_en {
                chosen_reason = Some((txt, lang));
                if is_en {
                    break;
                }
            }
        }
    }
    let (reason, reason_lang) = chosen_reason
        .ok_or_else(|| SoapFault::sender(None, "SOAP 1.2 Fault Reason missing Text element"))?;

    let mut fault = SoapFault::new(code, reason);
    fault.subcode = subcode;
    fault.not_understood = not_understood;
    if let Some(lang) = reason_lang
        && !lang.is_empty()
    {
        fault = fault.with_reason_lang(lang);
    }

    if let Some(node_el) = fault_el.first_child_element("Node", SOAP_1_2_ENV_NS) {
        let txt = node_el.inner_text();
        let trimmed = txt.trim();
        if !trimmed.is_empty() {
            fault = fault.with_node(trimmed.to_owned());
        }
    }
    if let Some(role_el) = fault_el.first_child_element("Role", SOAP_1_2_ENV_NS) {
        let txt = role_el.inner_text();
        let trimmed = txt.trim();
        if !trimmed.is_empty() {
            fault = fault.with_role(trimmed.to_owned());
        }
    }

    if let Some(detail_el) = fault_el.first_child_element("Detail", SOAP_1_2_ENV_NS) {
        let mut direct_text = String::new();
        let mut extra_children = String::new();
        for node in detail_el.child_nodes() {
            match node.kind() {
                XmlDomNodeKind::Text | XmlDomNodeKind::CData => {
                    direct_text.push_str(node.text());
                }
                XmlDomNodeKind::Element => {
                    if let Some(child) = node.as_element() {
                        if child.namespace_uri() == WSA_NS
                            && child.local_name() == "ProblemHeaderQName"
                        {
                            let qn = resolve_qname_on_element(child, child.inner_text().trim())?;
                            fault.metadata_mut().problem_header_qname = Some(qn);
                        } else if child.namespace_uri() == WSA_NS
                            && child.local_name() == "ProblemAction"
                        {
                            if let Some(act_el) = child.first_child_element("Action", WSA_NS) {
                                let act = act_el.inner_text().trim().to_owned();
                                if !act.is_empty() {
                                    fault.metadata_mut().problem_action = Some(act);
                                }
                            }
                        } else if let Ok(raw) = std::str::from_utf8(child.raw_utf8_slice()) {
                            extra_children.push_str(raw);
                        }
                    }
                }
                _ => {}
            }
        }
        if !direct_text.trim().is_empty() {
            fault = fault.with_detail(direct_text);
        } else if !extra_children.is_empty() {
            fault = fault.with_detail(extra_children);
        }
    }

    Ok(fault)
}

fn resolve_qname_on_element(el: XmlElementView<'_>, raw: &str) -> Result<QName, SoapFault> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SoapFault::sender(None, "empty QName in SOAP 1.2 Fault"));
    }
    let in_scope = el.in_scope_namespaces();
    if let Some((prefix, local)) = trimmed.split_once(':') {
        if prefix.is_empty() || local.is_empty() || local.contains(':') {
            return Err(SoapFault::sender(None, "malformed QName in SOAP 1.2 Fault"));
        }
        let ns = in_scope
            .iter()
            .find(|(p, _)| *p == prefix)
            .map(|(_, uri)| *uri)
            .ok_or_else(|| {
                SoapFault::sender(None, "unbound namespace prefix in SOAP 1.2 Fault QName")
            })?;
        Ok(QName::new(ns, local))
    } else {
        let ns = in_scope
            .iter()
            .find(|(p, _)| p.is_empty())
            .map(|(_, uri)| *uri)
            .unwrap_or("");
        Ok(QName::new(ns, trimmed))
    }
}

const RESERVED_XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const RESERVED_XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

pub(crate) fn sanitize_xml10(s: &str) -> Cow<'_, str> {
    if s.chars().all(is_valid_xml_10_char) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.chars().filter(|&c| is_valid_xml_10_char(c)).collect())
    }
}

fn sanitize_ns_uri(uri: &str) -> Option<Cow<'_, str>> {
    let cleaned = sanitize_xml10(uri);
    if cleaned.is_empty()
        || cleaned.as_ref() == RESERVED_XML_NS_URI
        || cleaned.as_ref() == RESERVED_XMLNS_NS_URI
    {
        None
    } else {
        Some(cleaned)
    }
}

fn write_text_element(
    writer: &mut Utf8XmlWriter,
    tag: &str,
    text: &str,
) -> Result<(), corexml_core::XmlProcessingError> {
    writer.write_start_element(tag)?;
    writer.write_text(&sanitize_xml10(text))?;
    writer.write_end_element()
}

fn sanitize_local_name(local_name: &str) -> &str {
    if is_valid_xml_ncname(local_name) {
        local_name
    } else {
        "InvalidQName"
    }
}
