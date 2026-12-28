//! Strict `<asic:XAdESSignatures>` wrapper writer and raw-byte signature slicer.

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

use crate::constants::{ASIC_NS, XMLDSIG_NS};
use crate::manifest::reject_disallowed_constructs;
use crate::models::{AsicError, AsicFailureKind};

/// Wraps one or more detached `<ds:Signature>` XML payloads inside `<asic:XAdESSignatures>`.
pub fn write_asic_signatures_xml(signatures_utf8: &[&[u8]]) -> Result<ScrubbedBuf, AsicError> {
    if signatures_utf8.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_ZERO_SIGNATURES",
        ));
    }
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("asic:XAdESSignatures")?;
    w.write_attribute("xmlns:asic", ASIC_NS)?;
    for &sig in signatures_utf8 {
        let s = std::str::from_utf8(sig).map_err(|_| {
            AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_BAD_SIG_UTF8",
            )
        })?;
        w.write_raw_xml(s)?;
    }
    w.write_end_element()?;
    w.finish().map_err(AsicError::from)
}

/// Parses `<asic:XAdESSignatures>` rejecting DTDs/PIs/comments, unexpected children, and empty
/// wrappers; returns each exact raw `<ds:Signature>` UTF-8 byte slice unchanged for verification.
pub fn parse_asic_signatures_xml(utf8_xml: &[u8]) -> Result<Vec<ScrubbedBuf>, AsicError> {
    reject_disallowed_constructs(utf8_xml)?;
    let doc = XmlDocument::parse(utf8_xml, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != ASIC_NS || root.local_name() != "XAdESSignatures" {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_BAD_SIG_WRAPPER",
        ));
    }
    let mut out = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() != XMLDSIG_NS || c.local_name() != "Signature" {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_UNEXPECTED_SIG_CHILD",
            ));
        }
        let raw = c.raw_utf8_slice();
        let mut buf = ScrubbedBuf::with_capacity(raw.len());
        buf.extend_from_slice(raw);
        out.push(buf);
    }
    if out.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_ZERO_SIGNATURES",
        ));
    }
    Ok(out)
}
