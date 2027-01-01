//! WS-Addressing 1.0 headers, URI validation, and IHE asynchronous correlation.

use bytes::Bytes;
use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use url::Url;
use uuid::Uuid;

use super::fault::{SoapFault, sanitize_xml10};
use super::qname::{
    QName, SOAP_1_2_ENV_NS, WSA_ANONYMOUS_URI, WSA_DEFAULT_REPLY_RELATIONSHIP, WSA_NONE_URI, WSA_NS,
};

/// WS-Addressing 1.0 Endpoint Reference (`wsa:EndpointReferenceType`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndpointReference {
    /// Target URI value of `<wsa:Address>`.
    pub address: String,
    /// Optional inner XML of `<wsa:ReferenceParameters>` (excluding the wrapper element).
    pub reference_parameters: Option<String>,
    /// Optional inner XML of `<wsa:Metadata>` (excluding the wrapper element).
    pub metadata: Option<String>,
}

impl EndpointReference {
    /// Creates an [`EndpointReference`] with the given URI address and empty optional sections.
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            reference_parameters: None,
            metadata: None,
        }
    }

    /// Attaches inner XML for `<wsa:ReferenceParameters>`.
    #[must_use]
    pub fn with_reference_parameters(mut self, xml: impl Into<String>) -> Self {
        self.reference_parameters = Some(xml.into());
        self
    }

    /// Attaches inner XML for `<wsa:Metadata>`.
    #[must_use]
    pub fn with_metadata(mut self, xml: impl Into<String>) -> Self {
        self.metadata = Some(xml.into());
        self
    }

    /// Returns the WS-Addressing 1.0 anonymous endpoint reference.
    #[must_use]
    pub fn anonymous() -> Self {
        Self::new(WSA_ANONYMOUS_URI)
    }

    /// Returns `true` if `address` is the WS-Addressing 1.0 anonymous URI.
    #[must_use]
    pub fn is_anonymous(&self) -> bool {
        self.address == WSA_ANONYMOUS_URI
    }

    /// Returns `true` if `address` is the WS-Addressing 1.0 `none` URI.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.address == WSA_NONE_URI
    }
}

/// WS-Addressing 1.0 `<wsa:RelatesTo>` correlation header.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelatesTo {
    /// Referenced message ID URI.
    pub message_id: String,
    /// Optional `RelationshipType` URI attribute (defaults to `.../addressing/reply`).
    pub relationship_type: Option<String>,
}

impl RelatesTo {
    /// Creates a reply correlation pointing at `message_id` using the default reply relationship.
    #[must_use]
    pub fn reply(message_id: impl Into<String>) -> Self {
        Self {
            message_id: message_id.into(),
            relationship_type: None,
        }
    }

    /// Returns the effective `RelationshipType` URI, defaulting to
    /// [`WSA_DEFAULT_REPLY_RELATIONSHIP`] when omitted.
    #[must_use]
    pub fn effective_relationship_type(&self) -> &str {
        self.relationship_type
            .as_deref()
            .unwrap_or(WSA_DEFAULT_REPLY_RELATIONSHIP)
    }
}

/// Request-response exchange pattern derived from `wsa:ReplyTo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeMode {
    /// Reply synchronously on the HTTP response (`wsa:ReplyTo` absent or anonymous).
    Synchronous,
    /// Reply asynchronously to the explicit callback EPR.
    Asynchronous {
        /// Explicit callback endpoint reference.
        reply_to: EndpointReference,
    },
}

/// Validated WS-Addressing 1.0 headers extracted from a SOAP 1.2 `<s:Header>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsAddressingHeaders {
    /// Required `<wsa:Action>` URI (may be empty on SOAP 1.2 Fault responses when permitted).
    pub action: String,
    /// Required `<wsa:MessageID>` URI (e.g., `urn:uuid:...`; may be empty on Fault responses).
    pub message_id: String,
    /// Optional `<wsa:To>` destination URI.
    pub to: Option<String>,
    /// Whether `<wsa:To>` carries `s:mustUnderstand="1"` (defaults to `true` on builders/replies).
    pub to_must_understand: bool,
    /// Optional `<wsa:From>` endpoint reference.
    pub from: Option<EndpointReference>,
    /// Optional `<wsa:ReplyTo>` endpoint reference.
    pub reply_to: Option<EndpointReference>,
    /// Zero or more `<wsa:RelatesTo>` correlation headers.
    pub relates_to: Vec<RelatesTo>,
    /// Optional `<wsa:FaultTo>` endpoint reference.
    pub fault_to: Option<EndpointReference>,
}

impl WsAddressingHeaders {
    /// Creates new WS-Addressing 1.0 headers with the given `action` and `message_id`,
    /// defaulting `to_must_understand` to `true`.
    #[must_use]
    pub fn new(action: impl Into<String>, message_id: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            message_id: message_id.into(),
            to: None,
            to_must_understand: true,
            from: None,
            reply_to: None,
            relates_to: Vec::new(),
            fault_to: None,
        }
    }

    /// Sets `<wsa:To>`.
    #[must_use]
    pub fn with_to(mut self, to: impl Into<String>) -> Self {
        self.to = Some(to.into());
        self
    }

    /// Sets whether `<wsa:To>` emits `s:mustUnderstand="1"`.
    #[must_use]
    pub const fn with_to_must_understand(mut self, must_understand: bool) -> Self {
        self.to_must_understand = must_understand;
        self
    }

    /// Sets `<wsa:From>`.
    #[must_use]
    pub fn with_from(mut self, from: EndpointReference) -> Self {
        self.from = Some(from);
        self
    }

    /// Sets `<wsa:ReplyTo>`.
    #[must_use]
    pub fn with_reply_to(mut self, reply_to: EndpointReference) -> Self {
        self.reply_to = Some(reply_to);
        self
    }

    /// Sets `<wsa:FaultTo>`.
    #[must_use]
    pub fn with_fault_to(mut self, fault_to: EndpointReference) -> Self {
        self.fault_to = Some(fault_to);
        self
    }

    /// Appends a `<wsa:RelatesTo>` correlation entry.
    #[must_use]
    pub fn with_relates_to(mut self, relates_to: RelatesTo) -> Self {
        self.relates_to.push(relates_to);
        self
    }

    /// Determines whether the sender expects a synchronous HTTP response or an
    /// asynchronous callback to an explicit `wsa:ReplyTo` endpoint.
    #[must_use]
    pub fn exchange_mode(&self) -> ExchangeMode {
        match &self.reply_to {
            None => ExchangeMode::Synchronous,
            Some(epr) if epr.is_anonymous() => ExchangeMode::Synchronous,
            Some(epr) => ExchangeMode::Asynchronous {
                reply_to: epr.clone(),
            },
        }
    }

    /// Builds correlated response WS-Addressing headers for a reply to `self`.
    ///
    /// Sets `action` to `response_action`, `message_id` to `new_message_id`,
    /// `to` to the sender's `wsa:ReplyTo` address (or anonymous if absent),
    /// `to_must_understand` to `true`, and `relates_to` to `self.message_id`.
    #[must_use]
    pub fn in_reply_to(
        &self,
        response_action: impl Into<String>,
        new_message_id: impl Into<String>,
    ) -> Self {
        let to = self
            .reply_to
            .as_ref()
            .map(|epr| epr.address.clone())
            .or_else(|| Some(WSA_ANONYMOUS_URI.to_owned()));
        Self {
            action: response_action.into(),
            message_id: new_message_id.into(),
            to,
            to_must_understand: true,
            from: None,
            reply_to: None,
            relates_to: vec![RelatesTo::reply(self.message_id.clone())],
            fault_to: None,
        }
    }

    /// Writes these WS-Addressing 1.0 header elements into `writer` assuming
    /// `xmlns:s` and `xmlns:wsa` are declared on an enclosing `<s:Envelope>`.
    pub(crate) fn write_header_elements(&self, writer: &mut Utf8XmlWriter) {
        if !self.action.is_empty() {
            let _ = writer.write_start_element("wsa:Action");
            let _ = writer.write_attribute("s:mustUnderstand", "1");
            let _ = writer.write_text(&sanitize_xml10(&self.action));
            let _ = writer.write_end_element();
        }

        if !self.message_id.is_empty() {
            write_simple(writer, "wsa:MessageID", &self.message_id);
        }

        if let Some(to) = &self.to {
            let _ = writer.write_start_element("wsa:To");
            if self.to_must_understand {
                let _ = writer.write_attribute("s:mustUnderstand", "1");
            }
            let _ = writer.write_text(&sanitize_xml10(to));
            let _ = writer.write_end_element();
        }

        if let Some(from) = &self.from {
            write_epr(writer, "wsa:From", from);
        }

        if let Some(reply_to) = &self.reply_to {
            write_epr(writer, "wsa:ReplyTo", reply_to);
        }

        for rel in &self.relates_to {
            let _ = writer.write_start_element("wsa:RelatesTo");
            if let Some(rel_type) = &rel.relationship_type {
                let _ = writer.write_attribute("RelationshipType", &sanitize_xml10(rel_type));
            }
            let _ = writer.write_text(&sanitize_xml10(&rel.message_id));
            let _ = writer.write_end_element();
        }

        if let Some(fault_to) = &self.fault_to {
            write_epr(writer, "wsa:FaultTo", fault_to);
        }
    }

    /// Serializes these WS-Addressing headers as standalone XML header elements
    /// (each declaring `xmlns:wsa`, and `wsa:Action` / `wsa:To` declaring `xmlns:s` when
    /// `s:mustUnderstand="1"` is emitted).
    #[must_use]
    pub fn to_xml(&self) -> Bytes {
        let mut out = Vec::with_capacity(256);
        let emit = |out: &mut Vec<u8>, f: &dyn Fn(&mut Utf8XmlWriter)| {
            let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
            f(&mut w);
            if let Ok(buf) = w.finish() {
                out.extend_from_slice(buf.as_slice());
            }
        };

        if !self.action.is_empty() {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "Action", Some(WSA_NS));
                let _ = w.write_namespace_decl(Some("s"), SOAP_1_2_ENV_NS);
                let _ = w.write_attribute("s:mustUnderstand", "1");
                let _ = w.write_text(&sanitize_xml10(&self.action));
                let _ = w.write_end_element();
            });
        }

        if !self.message_id.is_empty() {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "MessageID", Some(WSA_NS));
                let _ = w.write_text(&sanitize_xml10(&self.message_id));
                let _ = w.write_end_element();
            });
        }

        if let Some(to) = &self.to {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "To", Some(WSA_NS));
                if self.to_must_understand {
                    let _ = w.write_namespace_decl(Some("s"), SOAP_1_2_ENV_NS);
                    let _ = w.write_attribute("s:mustUnderstand", "1");
                }
                let _ = w.write_text(&sanitize_xml10(to));
                let _ = w.write_end_element();
            });
        }

        if let Some(from) = &self.from {
            emit(&mut out, &|w| {
                write_standalone_epr(w, "From", from);
            });
        }

        if let Some(reply_to) = &self.reply_to {
            emit(&mut out, &|w| {
                write_standalone_epr(w, "ReplyTo", reply_to);
            });
        }

        for rel in &self.relates_to {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "RelatesTo", Some(WSA_NS));
                if let Some(rel_type) = &rel.relationship_type {
                    let _ = w.write_attribute("RelationshipType", &sanitize_xml10(rel_type));
                }
                let _ = w.write_text(&sanitize_xml10(&rel.message_id));
                let _ = w.write_end_element();
            });
        }

        if let Some(fault_to) = &self.fault_to {
            emit(&mut out, &|w| {
                write_standalone_epr(w, "FaultTo", fault_to);
            });
        }

        Bytes::from(out)
    }
}

fn write_simple(writer: &mut Utf8XmlWriter, tag: &str, text: &str) {
    let _ = writer.write_start_element(tag);
    let _ = writer.write_text(&sanitize_xml10(text));
    let _ = writer.write_end_element();
}

fn write_epr_children(writer: &mut Utf8XmlWriter, epr: &EndpointReference) {
    write_simple(writer, "wsa:Address", &epr.address);
    if let Some(ref_params) = &epr.reference_parameters
        && !ref_params.trim().is_empty()
    {
        let _ = writer.write_start_element("wsa:ReferenceParameters");
        let _ = replay_xml_fragment(writer, ref_params);
        let _ = writer.write_end_element();
    }
    if let Some(metadata) = &epr.metadata
        && !metadata.trim().is_empty()
    {
        let _ = writer.write_start_element("wsa:Metadata");
        let _ = replay_xml_fragment(writer, metadata);
        let _ = writer.write_end_element();
    }
}

fn write_epr(writer: &mut Utf8XmlWriter, tag: &str, epr: &EndpointReference) {
    let _ = writer.write_start_element(tag);
    write_epr_children(writer, epr);
    let _ = writer.write_end_element();
}

fn write_standalone_epr(writer: &mut Utf8XmlWriter, local_name: &str, epr: &EndpointReference) {
    let _ = writer.write_start_element_ns(Some("wsa"), local_name, Some(WSA_NS));
    write_epr_children(writer, epr);
    let _ = writer.write_end_element();
}

/// Safely replays a bounded XML fragment (e.g., `<wsa:ReferenceParameters>` children) through
/// `Utf8XmlReader` into `writer` without using raw XML splicing.
fn replay_xml_fragment(writer: &mut Utf8XmlWriter, fragment: &str) -> Result<(), ()> {
    let wrapped = format!("<_corexml_frag>{fragment}</_corexml_frag>");
    let opts = Utf8XmlReaderOptions {
        allow_dtd: false,
        max_depth: 32,
        max_document_bytes: 256 * 1024,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::from_str(&wrapped, opts).map_err(|_| ())?;
    let mut depth = 0usize;
    while let Some(ev) = reader.read_event().map_err(|_| ())? {
        match ev {
            XmlEvent::StartElement {
                prefix,
                local_name,
                attributes,
                namespaces,
                ..
            } => {
                depth = depth.saturating_add(1);
                if depth == 1 {
                    continue;
                }
                let qname = match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
                    _ => local_name,
                };
                writer.write_start_element(&qname).map_err(|_| ())?;
                for ns in &namespaces {
                    writer
                        .write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())
                        .map_err(|_| ())?;
                }
                for attr in &attributes {
                    let aname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name.clone(),
                    };
                    writer
                        .write_attribute(&aname, attr.value.as_str())
                        .map_err(|_| ())?;
                }
            }
            XmlEvent::EndElement { .. } => {
                if depth > 1 {
                    writer.write_end_element().map_err(|_| ())?;
                }
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Text(text) => {
                if depth > 1 {
                    writer.write_text(text.as_str()).map_err(|_| ())?;
                }
            }
            XmlEvent::CData(cdata) => {
                if depth > 1 {
                    writer.write_cdata(cdata.as_str()).map_err(|_| ())?;
                }
            }
            XmlEvent::Comment(comment) => {
                if depth > 1 {
                    writer.write_comment(comment.as_str()).map_err(|_| ())?;
                }
            }
            XmlEvent::XmlDeclaration(_) | XmlEvent::ProcessingInstruction { .. } => {
                return Err(());
            }
        }
    }
    Ok(())
}

/// Validates a WS-Addressing URI (`xs:anyURI`) using `url::Url`.
/// Rejects empty values, embedded whitespace/control chars, and malformed `urn:uuid:` values.
pub(crate) fn validate_wsa_uri(value: &str, header_local: &str) -> Result<String, SoapFault> {
    let trimmed = value.trim();
    let qname = QName::new(WSA_NS, header_local);
    if trimmed.is_empty() {
        return Err(SoapFault::invalid_addressing_header(
            Some(qname),
            format!("wsa:{header_local} must not be empty"),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SoapFault::invalid_addressing_header(
            Some(qname),
            format!("wsa:{header_local} contains whitespace or control characters"),
        ));
    }
    if Url::parse(trimmed).is_err() {
        return Err(SoapFault::invalid_addressing_header(
            Some(qname),
            format!("wsa:{header_local} is not a valid URI"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a `wsa:MessageID` URI, additionally verifying UUID syntax when using `urn:uuid:`.
pub(crate) fn validate_message_id(value: &str) -> Result<String, SoapFault> {
    let validated = validate_wsa_uri(value, "MessageID")?;
    if let Some(prefix) = validated.get(..9)
        && prefix.eq_ignore_ascii_case("urn:uuid:")
        && let Some(uuid_part) = validated.get(9..)
        && Uuid::parse_str(uuid_part).is_err()
    {
        return Err(SoapFault::invalid_addressing_header(
            Some(QName::new(WSA_NS, "MessageID")),
            "wsa:MessageID urn:uuid value is not a valid UUID",
        ));
    }
    Ok(validated)
}

/// Accumulates WS-Addressing 1.0 headers during the streaming SOAP 1.2 envelope pass.
#[derive(Debug, Default)]
pub(crate) struct WsaBuilder {
    action: Option<String>,
    message_id: Option<String>,
    to: Option<String>,
    to_must_understand: bool,
    from: Option<EndpointReference>,
    reply_to: Option<EndpointReference>,
    relates_to: Vec<RelatesTo>,
    fault_to: Option<EndpointReference>,
}

impl WsaBuilder {
    pub(crate) fn set_action(&mut self, raw: &str) -> Result<(), SoapFault> {
        if self.action.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "Action")),
                "duplicate wsa:Action header",
            ));
        }
        self.action = Some(validate_wsa_uri(raw, "Action")?);
        Ok(())
    }

    pub(crate) fn set_message_id(&mut self, raw: &str) -> Result<(), SoapFault> {
        if self.message_id.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "MessageID")),
                "duplicate wsa:MessageID header",
            ));
        }
        self.message_id = Some(validate_message_id(raw)?);
        Ok(())
    }

    pub(crate) fn set_to(&mut self, raw: &str, must_understand: bool) -> Result<(), SoapFault> {
        if self.to.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "To")),
                "duplicate wsa:To header",
            ));
        }
        self.to = Some(validate_wsa_uri(raw, "To")?);
        self.to_must_understand = must_understand;
        Ok(())
    }

    pub(crate) fn set_from(
        &mut self,
        address: Option<&str>,
        reference_parameters: Option<String>,
        metadata: Option<String>,
    ) -> Result<(), SoapFault> {
        if self.from.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "From")),
                "duplicate wsa:From header",
            ));
        }
        let addr = address.ok_or_else(|| {
            SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "From")),
                "wsa:From must contain wsa:Address",
            )
        })?;
        let validated = validate_wsa_uri(addr, "From")?;
        self.from = Some(EndpointReference {
            address: validated,
            reference_parameters,
            metadata,
        });
        Ok(())
    }

    pub(crate) fn set_reply_to(
        &mut self,
        address: Option<&str>,
        reference_parameters: Option<String>,
        metadata: Option<String>,
    ) -> Result<(), SoapFault> {
        if self.reply_to.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "ReplyTo")),
                "duplicate wsa:ReplyTo header",
            ));
        }
        let addr = address.ok_or_else(|| {
            SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "ReplyTo")),
                "wsa:ReplyTo must contain wsa:Address",
            )
        })?;
        let validated = validate_wsa_uri(addr, "ReplyTo")?;
        self.reply_to = Some(EndpointReference {
            address: validated,
            reference_parameters,
            metadata,
        });
        Ok(())
    }

    pub(crate) fn set_fault_to(
        &mut self,
        address: Option<&str>,
        reference_parameters: Option<String>,
        metadata: Option<String>,
    ) -> Result<(), SoapFault> {
        if self.fault_to.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "FaultTo")),
                "duplicate wsa:FaultTo header",
            ));
        }
        let addr = address.ok_or_else(|| {
            SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "FaultTo")),
                "wsa:FaultTo must contain wsa:Address",
            )
        })?;
        let validated = validate_wsa_uri(addr, "FaultTo")?;
        self.fault_to = Some(EndpointReference {
            address: validated,
            reference_parameters,
            metadata,
        });
        Ok(())
    }

    pub(crate) fn push_relates_to(
        &mut self,
        message_id: &str,
        relationship_type: Option<&str>,
    ) -> Result<(), SoapFault> {
        let mid = validate_wsa_uri(message_id, "RelatesTo")?;
        let rel_type = match relationship_type {
            Some(rt) => Some(validate_wsa_uri(rt, "RelatesTo")?),
            None => None,
        };
        self.relates_to.push(RelatesTo {
            message_id: mid,
            relationship_type: rel_type,
        });
        Ok(())
    }

    pub(crate) fn finish_for_body(
        self,
        allow_missing_action_and_id: bool,
    ) -> Result<WsAddressingHeaders, SoapFault> {
        let action = match self.action {
            Some(a) => a,
            None if allow_missing_action_and_id => String::new(),
            None => {
                return Err(SoapFault::message_addressing_header_required(
                    QName::new(WSA_NS, "Action"),
                    "missing required wsa:Action header",
                ));
            }
        };
        let message_id = match self.message_id {
            Some(m) => m,
            None if allow_missing_action_and_id => String::new(),
            None => {
                return Err(SoapFault::message_addressing_header_required(
                    QName::new(WSA_NS, "MessageID"),
                    "missing required wsa:MessageID header",
                ));
            }
        };
        Ok(WsAddressingHeaders {
            action,
            message_id,
            to: self.to,
            to_must_understand: self.to_must_understand,
            from: self.from,
            reply_to: self.reply_to,
            relates_to: self.relates_to,
            fault_to: self.fault_to,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::validate_message_id;

    #[test]
    fn validate_message_id_handles_multibyte_char_at_byte_9_without_panic() {
        // Multi-byte UTF-8 character straddling byte index 9 (bytes 8..11).
        let msg_id = "urn:uui\u{FFFD}suffix";
        let _ = validate_message_id(msg_id);
        let msg_id2 = "a:bcdefg\u{00E9}rest";
        let _ = validate_message_id(msg_id2);
        assert!(validate_message_id("urn:uuid:not-a-uuid").is_err());
        assert!(validate_message_id("urn:uuid:11111111-1111-4111-8111-111111111111").is_ok());
    }
}
