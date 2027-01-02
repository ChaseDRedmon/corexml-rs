//! Privacy-safe error types and SOAP 1.1 / 1.2 Fault XML builder for `corexml-soap`.

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions, XmlProcessingFailureKind};
use corexml_crypto::{XmlSecurityError, XmlSecurityFailureKind};
use corexml_http::{HttpXmlError, HttpXmlFailureKind};
use corexml_saml2::Saml2Error;
use thiserror::Error;

use crate::constants::{SOAP11_NS, SOAP12_NS};
use crate::envelope::SoapVersion;

/// Structured failure classification for SOAP, WS-Security, WS-Addressing, and WS-Trust.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SoapSecurityFailureKind {
    /// Malformed XML or invalid envelope/header syntax.
    InvalidMessage,
    /// DTD declaration rejected fail-closed.
    DtdProhibited,
    /// SOAP 1.1 envelope rejected by a SOAP 1.2-only profile.
    Soap11Unsupported,
    /// Mandatory `mustUnderstand` header was not understood.
    MustUnderstandNotUnderstood,
    /// WS-I BSP 1.1 compliance violation (non-numeric `mustUnderstand`, non-UTC timestamp, etc.).
    Bsp11Violation,
    /// Configured byte, depth, attribute, or header limit exceeded.
    LimitExceeded,
    /// Signature, encryption, timestamp, or XUA validation failed.
    SecurityViolation,
    /// Replayed message identifier rejected.
    ReplayDetected,
    /// Timestamp expired or outside allowed skew.
    TimestampInvalid,
    /// Unsupported cryptographic algorithm or provider.
    UnsupportedAlgorithm,
    /// Unsupported or missing HTTP media type.
    UnsupportedMediaType,
}

/// Privacy-safe SOAP security error (never echoes raw envelopes, tokens, or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("SOAP security error ({kind:?}): {code}")]
pub struct SoapSecurityError {
    /// Structured failure kind.
    pub kind: SoapSecurityFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl SoapSecurityError {
    /// Constructs a new [`SoapSecurityError`].
    #[must_use]
    pub const fn new(kind: SoapSecurityFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlSecurityError> for SoapSecurityError {
    fn from(err: XmlSecurityError) -> Self {
        let kind = match err.kind {
            XmlSecurityFailureKind::LimitExceeded => SoapSecurityFailureKind::LimitExceeded,
            XmlSecurityFailureKind::UnsupportedAlgorithm
            | XmlSecurityFailureKind::UnsupportedProvider => {
                SoapSecurityFailureKind::UnsupportedAlgorithm
            }
            XmlSecurityFailureKind::InvalidInput => SoapSecurityFailureKind::InvalidMessage,
            _ => SoapSecurityFailureKind::SecurityViolation,
        };
        Self::new(kind, err.code)
    }
}

impl From<HttpXmlError> for SoapSecurityError {
    fn from(err: HttpXmlError) -> Self {
        let kind = match err.kind {
            HttpXmlFailureKind::DtdProhibited => SoapSecurityFailureKind::DtdProhibited,
            HttpXmlFailureKind::LimitExceeded => SoapSecurityFailureKind::LimitExceeded,
            HttpXmlFailureKind::UnsupportedMediaType => {
                SoapSecurityFailureKind::UnsupportedMediaType
            }
            _ => SoapSecurityFailureKind::InvalidMessage,
        };
        Self::new(kind, err.code)
    }
}

impl From<Saml2Error> for SoapSecurityError {
    fn from(err: Saml2Error) -> Self {
        Self::new(SoapSecurityFailureKind::SecurityViolation, err.code)
    }
}

pub(crate) fn map_dom_err(kind: XmlProcessingFailureKind) -> SoapSecurityError {
    match kind {
        XmlProcessingFailureKind::DtdProhibited => SoapSecurityError::new(
            SoapSecurityFailureKind::DtdProhibited,
            "CXML_SOAP_DTD_PROHIBITED",
        ),
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded
        | XmlProcessingFailureKind::MaxNameLengthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_SOAP_LIMIT_XML",
        ),
        _ => SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_INVALID_XML",
        ),
    }
}

/// Builds a privacy-safe SOAP 1.1 or SOAP 1.2 `<Fault>` envelope.
#[must_use]
pub fn build_soap_fault_xml(
    version: SoapVersion,
    fault_code: &str,
    subcode: Option<&str>,
    reason: &str,
    not_understood_qname: Option<(&str, &str)>,
) -> ScrubbedBuf {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: 16,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    let ok = match version {
        SoapVersion::Soap12 => {
            write_soap12_fault(&mut w, fault_code, subcode, reason, not_understood_qname)
        }
        SoapVersion::Soap11 => write_soap11_fault(&mut w, fault_code, reason),
    };
    if ok.is_ok()
        && let Ok(buf) = w.finish()
    {
        return buf;
    }
    let mut fallback = ScrubbedBuf::new();
    fallback.extend_from_slice(
        br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en">SOAP processing failed.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
    );
    fallback
}

fn write_soap12_fault(
    w: &mut Utf8XmlWriter,
    fault_code: &str,
    subcode: Option<&str>,
    reason: &str,
    not_understood: Option<(&str, &str)>,
) -> Result<(), corexml_core::XmlProcessingError> {
    w.write_start_element("s:Envelope")?;
    w.write_attribute("xmlns:s", SOAP12_NS)?;
    if let Some((ns, local)) = not_understood {
        w.write_start_element("s:Header")?;
        w.write_start_element("s:NotUnderstood")?;
        w.write_attribute("xmlns:nu", ns)?;
        w.write_attribute("qname", &format!("nu:{local}"))?;
        w.write_end_element()?;
        w.write_end_element()?;
    }
    w.write_start_element("s:Body")?;
    w.write_start_element("s:Fault")?;
    w.write_start_element("s:Code")?;
    w.write_start_element("s:Value")?;
    w.write_text(&format!("s:{fault_code}"))?;
    w.write_end_element()?;
    if let Some(sc) = subcode {
        w.write_start_element("s:Subcode")?;
        w.write_start_element("s:Value")?;
        w.write_text(sc)?;
        w.write_end_element()?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.write_start_element("s:Reason")?;
    w.write_start_element("s:Text")?;
    w.write_attribute("xml:lang", "en")?;
    w.write_text(reason)?;
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_end_element()?;
    Ok(())
}

fn write_soap11_fault(
    w: &mut Utf8XmlWriter,
    fault_code: &str,
    reason: &str,
) -> Result<(), corexml_core::XmlProcessingError> {
    w.write_start_element("s:Envelope")?;
    w.write_attribute("xmlns:s", SOAP11_NS)?;
    w.write_start_element("s:Body")?;
    w.write_start_element("s:Fault")?;
    w.write_start_element("faultcode")?;
    w.write_text(&format!("s:{fault_code}"))?;
    w.write_end_element()?;
    w.write_start_element("faultstring")?;
    w.write_text(reason)?;
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_end_element()?;
    Ok(())
}
