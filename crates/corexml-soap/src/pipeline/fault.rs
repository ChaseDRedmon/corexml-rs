//! Typed SOAP 1.2 Fault model, XML serializer, and HTTP response mapping.

use std::borrow::Cow;
use std::fmt;

use bytes::Bytes;
use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions, is_valid_xml_10_char};
use http::header::CONTENT_TYPE;
use http::{Response, StatusCode};

use super::qname::{QName, SOAP_1_2_CONTENT_TYPE, SOAP_1_2_ENV_NS, WSA_NS, is_valid_xml_ncname};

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
