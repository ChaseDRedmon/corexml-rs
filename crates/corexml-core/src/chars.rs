//! Strict XML 1.0 Fifth Edition character, NCName, and UTF-8 / BOM validation helpers.

use crate::error::{XmlProcessingError, XmlProcessingFailureKind};

/// Returns `true` if `ch` is a valid XML 1.0 §2.2 character (`#x9 | #xA | #xD |
/// [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]`).
#[must_use]
pub const fn is_valid_xml_10_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Returns `true` if `ch` is an XML 1.0 Fifth Edition `NameStartChar` excluding `:`.
#[must_use]
pub const fn is_name_start_char_5e(ch: char) -> bool {
    matches!(
        ch,
        'A'..='Z'
            | '_'
            | 'a'..='z'
            | '\u{00C0}'..='\u{00D6}'
            | '\u{00D8}'..='\u{00F6}'
            | '\u{00F8}'..='\u{02FF}'
            | '\u{0370}'..='\u{037D}'
            | '\u{037F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

/// Returns `true` if `ch` is an XML 1.0 Fifth Edition `NameChar` excluding `:`.
#[must_use]
pub const fn is_name_char_5e(ch: char) -> bool {
    is_name_start_char_5e(ch)
        || matches!(
            ch,
            '-' | '.' | '0'..='9' | '\u{00B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}'
        )
}

/// Returns `true` if `name` is a non-empty XML 1.0 Fifth Edition `NCName`.
#[must_use]
pub fn is_ncname_5e(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => is_name_start_char_5e(first) && chars.all(is_name_char_5e),
        None => false,
    }
}

/// Validates that `bytes` is strict UTF-8 without non-UTF-8 BOMs (`UTF-16LE`, `UTF-16BE`,
/// `UTF-32LE`, `UTF-32BE`), interior/duplicate `U+FEFF` BOMs, or illegal XML 1.0 characters.
///
/// On success, returns the input slice with an optional single leading UTF-8 BOM stripped.
pub fn validate_strict_utf8_no_bom_conflict(bytes: &[u8]) -> Result<&str, XmlProcessingError> {
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0xFF, 0xFE])
    {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }

    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

    // Reject duplicate leading UTF-8 BOM.
    if stripped.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }

    let text = std::str::from_utf8(stripped)
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

    for ch in text.chars() {
        if !is_valid_xml_10_char(ch) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::IllegalCharacter,
            ));
        }
    }

    Ok(text)
}
