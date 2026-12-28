//! Strict UTF-8 without byte-order mark (BOM) preamble validator for ISO 20022 messages.

use crate::error::{Iso20022Error, Iso20022ErrorCode, Iso20022ValidationDiagnostic};

/// Validates that `bytes` starts as strict UTF-8 without a BOM and without a non-UTF-8 XML
/// declaration encoding. Returns `None` when the preamble is valid.
#[must_use]
pub fn validate_preamble(bytes: &[u8]) -> Option<Iso20022ValidationDiagnostic> {
    if bytes.is_empty() {
        return Some(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "ISO 20022 XML payload cannot be empty.",
        ));
    }

    // Reject UTF-8 BOM (EF BB BF).
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Some(
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::BomNotAllowed,
                "UTF-8 byte-order mark (EF BB BF) is prohibited for ISO 20022 messages.",
            )
            .with_position(Some(0), None),
        );
    }

    // Reject UTF-32 LE/BE BOM.
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Some(
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::BomNotAllowed,
                "UTF-32 byte-order mark is prohibited for ISO 20022 messages.",
            )
            .with_position(Some(0), None),
        );
    }

    // Reject UTF-16 LE/BE BOM.
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Some(
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::BomNotAllowed,
                "UTF-16 byte-order mark is prohibited for ISO 20022 messages.",
            )
            .with_position(Some(0), None),
        );
    }

    // Reject BOM-less UTF-32 LE/BE starting with '<'.
    if bytes.starts_with(&[b'<', 0x00, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x00, b'<'])
    {
        return Some(
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::InvalidEncoding,
                "UTF-32 encoded XML is prohibited; strict UTF-8 without BOM is required.",
            )
            .with_position(Some(0), None),
        );
    }

    // Reject BOM-less UTF-16 starting with '<'.
    if bytes.starts_with(&[0x00, b'<']) || bytes.starts_with(&[b'<', 0x00]) {
        return Some(
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::InvalidEncoding,
                "UTF-16 encoded XML is prohibited; strict UTF-8 without BOM is required.",
            )
            .with_position(Some(0), None),
        );
    }

    // Validate XML declaration encoding attribute if present (bounded to first 256 bytes).
    if let Some(after_xml) = bytes.strip_prefix(b"<?xml")
        && let Some(&next) = after_xml.first()
        && is_xml_ws_or_q(next)
    {
        let limit = after_xml.len().min(256);
        let head = after_xml.get(..limit).unwrap_or(after_xml);
        let Some(decl_end) = find_pi_end(head) else {
            return Some(
                Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Unterminated XML declaration.",
                )
                .with_position(Some(0), None),
            );
        };
        let decl = head.get(..decl_end).unwrap_or(head);
        if let Some(enc) = extract_encoding(decl)
            && !enc.eq_ignore_ascii_case(b"UTF-8")
        {
            return Some(
                Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::InvalidEncoding,
                    "XML declaration must specify UTF-8 encoding (non-UTF-8 encodings are prohibited).",
                )
                .with_position(Some(0), None),
            );
        }
    }

    None
}

/// Ensures `bytes` passes [`validate_preamble`], returning [`Iso20022Error`] on failure.
pub fn ensure_valid_preamble(bytes: &[u8]) -> Result<(), Iso20022Error> {
    if let Some(diag) = validate_preamble(bytes) {
        return Err(Iso20022Error::from_diagnostic(&diag));
    }
    Ok(())
}

const fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_xml_ws_or_q(b: u8) -> bool {
    is_xml_ws(b) || b == b'?'
}

fn find_pi_end(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"?>")
}

fn extract_encoding(decl: &[u8]) -> Option<&[u8]> {
    let mut rest = decl;
    while !rest.is_empty() {
        let ws_end = rest
            .iter()
            .position(|&b| !is_xml_ws(b))
            .unwrap_or(rest.len());
        rest = rest.get(ws_end..)?;
        if rest.is_empty() {
            break;
        }
        let name_end = rest
            .iter()
            .position(|&b| b == b'=' || is_xml_ws(b))
            .unwrap_or(rest.len());
        let name = rest.get(..name_end)?;
        rest = rest.get(name_end..)?;
        let eq_ws = rest.iter().position(|&b| !is_xml_ws(b))?;
        rest = rest.get(eq_ws..)?;
        rest = rest.strip_prefix(b"=")?;
        let val_ws = rest.iter().position(|&b| !is_xml_ws(b))?;
        rest = rest.get(val_ws..)?;
        let (&quote, after_q) = rest.split_first()?;
        if quote != b'"' && quote != b'\'' {
            break;
        }
        let val_end = after_q.iter().position(|&b| b == quote)?;
        let val = after_q.get(..val_end)?;
        rest = after_q.get(val_end.saturating_add(1)..)?;
        if name == b"encoding" {
            return Some(val);
        }
    }
    None
}
