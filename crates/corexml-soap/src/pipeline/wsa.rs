//! WS-Addressing 1.0 headers, URI validation, and IHE asynchronous correlation.

use bytes::Bytes;
use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions};
use url::Url;
use uuid::Uuid;

use super::fault::{SoapFault, sanitize_xml10};
use super::qname::{
    QName, WSA_ANONYMOUS_URI, WSA_DEFAULT_REPLY_RELATIONSHIP, WSA_NONE_URI, WSA_NS,
};

/// WS-Addressing 1.0 Endpoint Reference (`wsa:EndpointReferenceType`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndpointReference {
    /// Target URI value of `<wsa:Address>`.
    pub address: String,
}

impl EndpointReference {
    /// Creates an [`EndpointReference`] with the given URI address.
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
        }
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
    /// Required `<wsa:Action>` URI.
    pub action: String,
    /// Required `<wsa:MessageID>` URI (e.g., `urn:uuid:...`).
    pub message_id: String,
    /// Optional `<wsa:To>` destination URI.
    pub to: Option<String>,
    /// Optional `<wsa:ReplyTo>` endpoint reference.
    pub reply_to: Option<EndpointReference>,
    /// Zero or more `<wsa:RelatesTo>` correlation headers.
    pub relates_to: Vec<RelatesTo>,
    /// Optional `<wsa:FaultTo>` endpoint reference.
    pub fault_to: Option<EndpointReference>,
}

impl WsAddressingHeaders {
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
    /// and `relates_to` to `self.message_id`.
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
            reply_to: None,
            relates_to: vec![RelatesTo::reply(self.message_id.clone())],
            fault_to: None,
        }
    }

    /// Writes these WS-Addressing 1.0 header elements into `writer` assuming
    /// `xmlns:s` and `xmlns:wsa` are declared on an enclosing `<s:Envelope>`.
    pub(crate) fn write_header_elements(&self, writer: &mut Utf8XmlWriter) {
        let _ = writer.write_start_element("wsa:Action");
        let _ = writer.write_attribute("s:mustUnderstand", "1");
        let _ = writer.write_text(&sanitize_xml10(&self.action));
        let _ = writer.write_end_element();

        write_simple(writer, "wsa:MessageID", &self.message_id);

        if let Some(to) = &self.to {
            write_simple(writer, "wsa:To", to);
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
    /// (each declaring `xmlns:wsa`, and `wsa:Action` declaring `xmlns:s` for `s:mustUnderstand`).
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

        emit(&mut out, &|w| {
            let _ = w.write_start_element_ns(Some("wsa"), "Action", Some(WSA_NS));
            let _ = w.write_namespace_decl(Some("s"), super::qname::SOAP_1_2_ENV_NS);
            let _ = w.write_attribute("s:mustUnderstand", "1");
            let _ = w.write_text(&sanitize_xml10(&self.action));
            let _ = w.write_end_element();
        });

        emit(&mut out, &|w| {
            let _ = w.write_start_element_ns(Some("wsa"), "MessageID", Some(WSA_NS));
            let _ = w.write_text(&sanitize_xml10(&self.message_id));
            let _ = w.write_end_element();
        });

        if let Some(to) = &self.to {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "To", Some(WSA_NS));
                let _ = w.write_text(&sanitize_xml10(to));
                let _ = w.write_end_element();
            });
        }

        if let Some(reply_to) = &self.reply_to {
            emit(&mut out, &|w| {
                let _ = w.write_start_element_ns(Some("wsa"), "ReplyTo", Some(WSA_NS));
                write_simple(w, "wsa:Address", &reply_to.address);
                let _ = w.write_end_element();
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
                let _ = w.write_start_element_ns(Some("wsa"), "FaultTo", Some(WSA_NS));
                write_simple(w, "wsa:Address", &fault_to.address);
                let _ = w.write_end_element();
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

fn write_epr(writer: &mut Utf8XmlWriter, tag: &str, epr: &EndpointReference) {
    let _ = writer.write_start_element(tag);
    write_simple(writer, "wsa:Address", &epr.address);
    let _ = writer.write_end_element();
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

    pub(crate) fn set_to(&mut self, raw: &str) -> Result<(), SoapFault> {
        if self.to.is_some() {
            return Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "To")),
                "duplicate wsa:To header",
            ));
        }
        self.to = Some(validate_wsa_uri(raw, "To")?);
        Ok(())
    }

    pub(crate) fn set_reply_to(&mut self, address: Option<&str>) -> Result<(), SoapFault> {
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
        self.reply_to = Some(EndpointReference::new(validated));
        Ok(())
    }

    pub(crate) fn set_fault_to(&mut self, address: Option<&str>) -> Result<(), SoapFault> {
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
        self.fault_to = Some(EndpointReference::new(validated));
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

    pub(crate) fn finish(self) -> Result<WsAddressingHeaders, SoapFault> {
        let action = self.action.ok_or_else(|| {
            SoapFault::message_addressing_header_required(
                QName::new(WSA_NS, "Action"),
                "missing required wsa:Action header",
            )
        })?;
        let message_id = self.message_id.ok_or_else(|| {
            SoapFault::message_addressing_header_required(
                QName::new(WSA_NS, "MessageID"),
                "missing required wsa:MessageID header",
            )
        })?;
        Ok(WsAddressingHeaders {
            action,
            message_id,
            to: self.to,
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
