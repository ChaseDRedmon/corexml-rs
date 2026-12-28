//! ISO 20022 FIN-X and CBPR+ Extended UTF-8 character set validation.
//!
//! Error messages report position and code point only and never echo sensitive payload text.

/// Supported ISO 20022 character set profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso20022CharacterSet {
    /// SWIFT FIN-X restricted ASCII subset: `[0-9a-zA-Z/\-\?:\(\)\.,'\+ ]` (plus optional CR/LF).
    FinX,
    /// ISO 20022 CBPR+ Extended UTF-8 BMP subset rejecting controls, format chars, emojis,
    /// non-BMP symbols, private-use, noncharacters, and variation selectors.
    ExtendedUtf8,
}

/// Result returned by ISO 20022 character set validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022CharsetValidationResult {
    /// Whether the input satisfied the character set rules.
    pub is_valid: bool,
    /// Zero-based character or byte position of the first violation, if invalid.
    pub position: Option<usize>,
    /// Offending Unicode scalar value (or byte value for invalid UTF-8), if invalid.
    pub offending_code_point: Option<u32>,
    /// Non-sensitive error description (never echoes payload content), if invalid.
    pub error_message: Option<String>,
}

impl Iso20022CharsetValidationResult {
    /// Returns a valid result with no diagnostics.
    #[must_use]
    pub const fn valid() -> Self {
        Self {
            is_valid: true,
            position: None,
            offending_code_point: None,
            error_message: None,
        }
    }

    fn invalid(position: usize, code_point: u32, message: String) -> Self {
        Self {
            is_valid: false,
            position: Some(position),
            offending_code_point: Some(code_point),
            error_message: Some(message),
        }
    }
}

/// Validates a UTF-8 string slice against `character_set`.
#[must_use]
pub fn validate_charset_str(
    value: &str,
    character_set: Iso20022CharacterSet,
    allow_multiline: bool,
) -> Iso20022CharsetValidationResult {
    if value.is_empty() {
        return Iso20022CharsetValidationResult::valid();
    }
    match character_set {
        Iso20022CharacterSet::FinX => {
            for (idx, b) in value.bytes().enumerate() {
                if !is_fin_x_byte(b, allow_multiline) {
                    let cp = value
                        .get(idx..)
                        .and_then(|s| s.chars().next())
                        .map_or(u32::from(b), u32::from);
                    return Iso20022CharsetValidationResult::invalid(
                        idx,
                        cp,
                        format!(
                            "Code point U+{cp:04X} at byte offset {idx} is not permitted in ISO 20022 FIN-X."
                        ),
                    );
                }
            }
            Iso20022CharsetValidationResult::valid()
        }
        Iso20022CharacterSet::ExtendedUtf8 => {
            for (idx, ch) in value.char_indices() {
                if !is_allowed_extended_utf8_char(ch, allow_multiline) {
                    let cp = u32::from(ch);
                    return Iso20022CharsetValidationResult::invalid(
                        idx,
                        cp,
                        format!(
                            "Code point U+{cp:04X} at byte offset {idx} is not permitted in ISO 20022 Extended UTF-8."
                        ),
                    );
                }
            }
            Iso20022CharsetValidationResult::valid()
        }
    }
}

/// Validates raw UTF-8 bytes against `character_set`, rejecting invalid UTF-8 sequences cleanly.
#[must_use]
pub fn validate_charset_utf8(
    utf8_bytes: &[u8],
    character_set: Iso20022CharacterSet,
    allow_multiline: bool,
) -> Iso20022CharsetValidationResult {
    match std::str::from_utf8(utf8_bytes) {
        Ok(s) => validate_charset_str(s, character_set, allow_multiline),
        Err(err) => {
            let pos = err.valid_up_to();
            let bad = utf8_bytes.get(pos).copied().unwrap_or(0);
            Iso20022CharsetValidationResult::invalid(
                pos,
                u32::from(bad),
                format!(
                    "Invalid UTF-8 byte sequence (0x{bad:02X}) at byte offset {pos} is prohibited in ISO 20022."
                ),
            )
        }
    }
}

const fn is_fin_x_byte(b: u8, allow_multiline: bool) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-' | b'?' | b':' | b'(' | b')' | b'.' | b',' | b'\'' | b'+' | b' '
        )
        || (allow_multiline && matches!(b, b'\r' | b'\n'))
}

fn is_allowed_extended_utf8_char(ch: char, allow_multiline: bool) -> bool {
    let v = ch as u32;
    if v < 0x20 {
        return allow_multiline && (v == b'\r' as u32 || v == b'\n' as u32);
    }
    if v <= 0x7E {
        return true;
    }
    // DEL and C1 controls
    if v <= 0x9F {
        return false;
    }
    // Non-BMP code points (emojis, supplementary pictographs, astral plane)
    if v > 0xFFFF {
        return false;
    }
    // Private Use Area (U+E000..=U+F8FF)
    if (0xE000..=0xF8FF).contains(&v) {
        return false;
    }
    // Noncharacters, variation selectors, specials
    if (0xFDD0..=0xFDEF).contains(&v) || (0xFE00..=0xFE0F).contains(&v) || v >= 0xFFF0 {
        return false;
    }
    // Format characters (soft hyphen, bidi marks/overrides, ZWSP/ZWNJ/ZWJ, BOM, word joiner, etc.)
    if v == 0x00AD
        || v == 0x061C
        || v == 0x180E
        || (0x200B..=0x200F).contains(&v)
        || (0x202A..=0x202E).contains(&v)
        || (0x2060..=0x206F).contains(&v)
        || v == 0xFEFF
    {
        return false;
    }
    // Common BMP emoji / pictograph symbol blocks
    if (0x2300..=0x23FF).contains(&v)
        || (0x2600..=0x27BF).contains(&v)
        || (0x2B00..=0x2BFF).contains(&v)
    {
        return false;
    }
    !ch.is_control()
}
