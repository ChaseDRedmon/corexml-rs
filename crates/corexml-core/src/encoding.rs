//! Strict XML encoding detection, `EncName` validation, and zero-replacement byte decoding
//! matching CoreXml's `XmlEncoding`.

#[cfg(feature = "legacy-encodings")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::buffer::ScrubbedString;
use crate::chars::is_xml_whitespace;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};

/// Static diagnostic message returned when an XML declaration names a syntactically valid
/// encoding outside `corexml-core`'s built-in strict codec set.
pub const UNSUPPORTED_ENCODING_MESSAGE: &str = "Unsupported XML character encoding.";

const MAX_ENCODING_NAME_LEN: usize = 64;

/// Character encoding detected from an XML byte stream's BOM or initial markup pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlDetectedEncoding {
    /// UTF-8 without a byte order mark (or ASCII-compatible default).
    Utf8,
    /// UTF-8 preceded by the three-byte BOM (`EF BB BF`).
    Utf8WithBom,
    /// UTF-16 little-endian without a BOM (`3C 00`).
    Utf16LittleEndian,
    /// UTF-16 little-endian preceded by the BOM (`FF FE`).
    Utf16LittleEndianWithBom,
    /// UTF-16 big-endian without a BOM (`00 3C`).
    Utf16BigEndian,
    /// UTF-16 big-endian preceded by the BOM (`FE FF`).
    Utf16BigEndianWithBom,
    /// UTF-32 little-endian preceded by the BOM (`FF FE 00 00`).
    Utf32LittleEndianWithBom,
    /// UTF-32 big-endian preceded by the BOM (`00 00 FE FF`).
    Utf32BigEndianWithBom,
    /// UTF-32 little-endian without a BOM (`3C 00 00 00`).
    Utf32LittleEndian,
    /// UTF-32 big-endian without a BOM (`00 00 00 3C`).
    Utf32BigEndian,
}

impl XmlDetectedEncoding {
    /// Returns `true` if this variant represents any UTF-16 encoding.
    #[must_use]
    pub const fn is_utf16(self) -> bool {
        matches!(
            self,
            Self::Utf16LittleEndian
                | Self::Utf16LittleEndianWithBom
                | Self::Utf16BigEndian
                | Self::Utf16BigEndianWithBom
        )
    }

    /// Returns `true` if this variant represents any UTF-32 encoding.
    #[must_use]
    pub const fn is_utf32(self) -> bool {
        matches!(
            self,
            Self::Utf32LittleEndian
                | Self::Utf32LittleEndianWithBom
                | Self::Utf32BigEndian
                | Self::Utf32BigEndianWithBom
        )
    }
}

/// Detects the XML character encoding from a byte order mark or initial UTF-16/UTF-32 `'<'`
/// pattern.
///
/// Explicitly distinguishes UTF-32 signatures rather than misclassifying them as UTF-16.
#[must_use]
pub fn detect_encoding(bytes: &[u8]) -> XmlDetectedEncoding {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return XmlDetectedEncoding::Utf8WithBom;
    }
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return XmlDetectedEncoding::Utf32LittleEndianWithBom;
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return XmlDetectedEncoding::Utf32BigEndianWithBom;
    }
    if bytes.starts_with(&[0x3C, 0x00, 0x00, 0x00]) {
        return XmlDetectedEncoding::Utf32LittleEndian;
    }
    if bytes.starts_with(&[0x00, 0x00, 0x00, 0x3C]) {
        return XmlDetectedEncoding::Utf32BigEndian;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return XmlDetectedEncoding::Utf16LittleEndianWithBom;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return XmlDetectedEncoding::Utf16BigEndianWithBom;
    }
    if bytes.starts_with(&[0x3C, 0x00]) {
        return XmlDetectedEncoding::Utf16LittleEndian;
    }
    if bytes.starts_with(&[0x00, 0x3C]) {
        return XmlDetectedEncoding::Utf16BigEndian;
    }
    XmlDetectedEncoding::Utf8
}

/// Returns `true` if `name` conforms to XML 1.0 `EncName ::= [A-Za-z] ([A-Za-z0-9._] | '-')*`
/// and does not exceed 64 bytes.
#[must_use]
pub fn is_valid_xml_enc_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENCODING_NAME_LEN {
        return false;
    }
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes
        .iter()
        .skip(1)
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

/// Strictly decodes an XML byte slice into a [`ScrubbedString`] with zero `U+FFFD` replacement,
/// rejecting BOM/XML-declaration contradictions (`DIV-03`) and enforcing `max_bytes`.
///
/// Built-in strict codecs cover `UTF-8`, `UTF-16LE`, `UTF-16BE`, `UTF-32LE`, `UTF-32BE`,
/// `US-ASCII`, and explicit `ISO-8859-1`. Other syntactically valid encoding names fail closed
/// with [`XmlProcessingFailureKind::InvalidEncoding`] and [`UNSUPPORTED_ENCODING_MESSAGE`].
pub fn decode_xml_bytes(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if bytes.len() > max_bytes {
        crate::telemetry::XmlTelemetry::record_failure_kind(
            XmlProcessingFailureKind::MaxSizeExceeded,
        );
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }

    let detected = detect_encoding(bytes);
    match detected {
        XmlDetectedEncoding::Utf8 => decode_utf8_or_declared_single_byte(bytes, false, max_bytes),
        XmlDetectedEncoding::Utf8WithBom => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).ok_or_else(|| {
                XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
            })?;
            if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            }
            decode_utf8_or_declared_single_byte(body, true, max_bytes)
        }
        XmlDetectedEncoding::Utf16LittleEndian | XmlDetectedEncoding::Utf16LittleEndianWithBom => {
            let has_bom = detected == XmlDetectedEncoding::Utf16LittleEndianWithBom;
            let body = if has_bom {
                bytes.strip_prefix(&[0xFF, 0xFE]).ok_or_else(|| {
                    XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
                })?
            } else {
                bytes
            };
            let decoded = decode_utf16(body, false, max_bytes)?;
            validate_wide_declared_encoding(decoded.as_str(), detected)?;
            Ok(decoded)
        }
        XmlDetectedEncoding::Utf16BigEndian | XmlDetectedEncoding::Utf16BigEndianWithBom => {
            let has_bom = detected == XmlDetectedEncoding::Utf16BigEndianWithBom;
            let body = if has_bom {
                bytes.strip_prefix(&[0xFE, 0xFF]).ok_or_else(|| {
                    XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
                })?
            } else {
                bytes
            };
            let decoded = decode_utf16(body, true, max_bytes)?;
            validate_wide_declared_encoding(decoded.as_str(), detected)?;
            Ok(decoded)
        }
        XmlDetectedEncoding::Utf32LittleEndian | XmlDetectedEncoding::Utf32LittleEndianWithBom => {
            let has_bom = detected == XmlDetectedEncoding::Utf32LittleEndianWithBom;
            let body = if has_bom {
                bytes
                    .strip_prefix(&[0xFF, 0xFE, 0x00, 0x00])
                    .ok_or_else(|| {
                        XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
                    })?
            } else {
                bytes
            };
            let decoded = decode_utf32(body, false, max_bytes)?;
            validate_wide_declared_encoding(decoded.as_str(), detected)?;
            Ok(decoded)
        }
        XmlDetectedEncoding::Utf32BigEndian | XmlDetectedEncoding::Utf32BigEndianWithBom => {
            let has_bom = detected == XmlDetectedEncoding::Utf32BigEndianWithBom;
            let body = if has_bom {
                bytes
                    .strip_prefix(&[0x00, 0x00, 0xFE, 0xFF])
                    .ok_or_else(|| {
                        XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
                    })?
            } else {
                bytes
            };
            let decoded = decode_utf32(body, true, max_bytes)?;
            validate_wide_declared_encoding(decoded.as_str(), detected)?;
            Ok(decoded)
        }
    }
}

fn decode_utf8_or_declared_single_byte(
    body: &[u8],
    has_utf8_bom: bool,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if let Some(declared) = peek_declared_encoding_ascii(body) {
        let mut lower = Zeroizing::new([0u8; MAX_ENCODING_NAME_LEN]);
        let lower_slice = ascii_lowercase_into(declared, &mut lower)
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let lower_str = std::str::from_utf8(lower_slice)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

        return match lower_str {
            "utf-8" | "utf8" => decode_strict_utf8(body, max_bytes),
            "us-ascii" | "ascii" => {
                if has_utf8_bom || !body.is_ascii() {
                    Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ))
                } else {
                    decode_strict_utf8(body, max_bytes)
                }
            }
            "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "l1" => {
                if has_utf8_bom {
                    Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ))
                } else {
                    decode_iso_8859_1(body, max_bytes)
                }
            }
            "utf-16" | "utf-16le" | "utf-16be" | "utf-32" | "utf-32le" | "utf-32be" => {
                // Byte stream looked like UTF-8/ASCII (or had a UTF-8 BOM) but declared wide encoding.
                Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ))
            }
            _ => {
                if !is_valid_xml_enc_name(declared) {
                    Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ))
                } else {
                    Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::InvalidEncoding,
                        UNSUPPORTED_ENCODING_MESSAGE,
                    ))
                }
            }
        };
    }

    decode_strict_utf8(body, max_bytes)
}

fn decode_strict_utf8(body: &[u8], max_bytes: usize) -> Result<ScrubbedString, XmlProcessingError> {
    if body.len() > max_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
    let mut out = ScrubbedString::with_capacity(text.len());
    out.push_str(text);
    Ok(out)
}

fn decode_iso_8859_1(body: &[u8], max_bytes: usize) -> Result<ScrubbedString, XmlProcessingError> {
    let mut out = ScrubbedString::with_capacity(body.len());
    for &b in body {
        let ch = char::from(b);
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        out.push(ch);
    }
    Ok(out)
}

fn decode_utf16(
    body: &[u8],
    big_endian: bool,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if !body.len().is_multiple_of(2) {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }
    let (pairs, rem) = body.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }
    let mut out = ScrubbedString::with_capacity(body.len());
    let mut chunks = pairs.iter();
    let mut first_unit = true;
    while let Some(&pair) = chunks.next() {
        let unit = if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        };
        // Reject duplicate leading BOM (U+FEFF).
        if first_unit && unit == 0xFEFF {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        first_unit = false;

        let ch = if (0xD800..=0xDBFF).contains(&unit) {
            let Some(&low_pair) = chunks.next() else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            };
            let low = if big_endian {
                u16::from_be_bytes(low_pair)
            } else {
                u16::from_le_bytes(low_pair)
            };
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            }
            let hi_val = u32::from(unit) - 0xD800;
            let lo_val = u32::from(low) - 0xDC00;
            let scalar = 0x10000 + (hi_val << 10) + lo_val;
            char::from_u32(scalar)
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        } else {
            char::from_u32(u32::from(unit))
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?
        };

        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        out.push(ch);
    }
    Ok(out)
}

fn decode_utf32(
    body: &[u8],
    big_endian: bool,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if !body.len().is_multiple_of(4) {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }
    let (quads, rem) = body.as_chunks::<4>();
    if !rem.is_empty() {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }
    let mut out = ScrubbedString::with_capacity(body.len() / 2);
    let mut first_unit = true;
    for &chunk in quads {
        let scalar = if big_endian {
            u32::from_be_bytes(chunk)
        } else {
            u32::from_le_bytes(chunk)
        };
        if first_unit && scalar == 0xFEFF {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        first_unit = false;
        let ch = char::from_u32(scalar)
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        out.push(ch);
    }
    Ok(out)
}

fn validate_wide_declared_encoding(
    decoded: &str,
    detected: XmlDetectedEncoding,
) -> Result<(), XmlProcessingError> {
    let Some(declared) = peek_declared_encoding_ascii(decoded.as_bytes()) else {
        return Ok(());
    };
    let mut lower = Zeroizing::new([0u8; MAX_ENCODING_NAME_LEN]);
    let lower_slice = ascii_lowercase_into(declared, &mut lower)
        .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
    let lower_str = std::str::from_utf8(lower_slice)
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

    let matches_detected = match detected {
        XmlDetectedEncoding::Utf16LittleEndian | XmlDetectedEncoding::Utf16LittleEndianWithBom => {
            matches!(lower_str, "utf-16" | "utf-16le" | "utf16" | "utf16le")
        }
        XmlDetectedEncoding::Utf16BigEndian | XmlDetectedEncoding::Utf16BigEndianWithBom => {
            matches!(lower_str, "utf-16" | "utf-16be" | "utf16" | "utf16be")
        }
        XmlDetectedEncoding::Utf32LittleEndian | XmlDetectedEncoding::Utf32LittleEndianWithBom => {
            matches!(lower_str, "utf-32" | "utf-32le" | "utf32" | "utf32le")
        }
        XmlDetectedEncoding::Utf32BigEndian | XmlDetectedEncoding::Utf32BigEndianWithBom => {
            matches!(lower_str, "utf-32" | "utf-32be" | "utf32" | "utf32be")
        }
        XmlDetectedEncoding::Utf8 | XmlDetectedEncoding::Utf8WithBom => true,
    };
    if matches_detected {
        Ok(())
    } else {
        Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ))
    }
}

fn ascii_lowercase_into<'a>(
    input: &str,
    out: &'a mut [u8; MAX_ENCODING_NAME_LEN],
) -> Option<&'a [u8]> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENCODING_NAME_LEN {
        return None;
    }
    for (dst, &src) in out.iter_mut().zip(bytes.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    out.get(..bytes.len())
}

/// Extracts the `encoding="..."` pseudo-attribute value from an ASCII/UTF-8 XML declaration
/// prefix (handling a single optional leading UTF-8 BOM) without allocating.
///
/// Returns `None` when no leading `<?xml ...?>` declaration or `encoding` pseudo-attribute is
/// present.
#[must_use]
pub fn try_extract_xml_declaration_encoding(bytes: &[u8]) -> Option<&str> {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    peek_declared_encoding_ascii(body)
}

/// Strips a single leading UTF-8 BOM (`0xEF 0xBB 0xBF`) and optional leading XML declaration
/// (`<?xml ...?>`, plus any immediately following XML whitespace) from `utf8`.
///
/// If no closed XML declaration is present, preserves any leading whitespace after BOM removal
/// so downstream parsers fail closed on malformed declarations.
#[must_use]
pub fn trim_leading_bom_and_xml_declaration(utf8: &[u8]) -> &[u8] {
    let after_bom = utf8.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(utf8);
    let mut pos = 0usize;
    while pos < after_bom.len() && after_bom.get(pos).is_some_and(|&b| is_xml_whitespace(b)) {
        pos = pos.saturating_add(1);
    }
    let trimmed = after_bom.get(pos..).unwrap_or(&[]);
    if let Some(rest) = trimmed.strip_prefix(b"<?xml")
        && rest.first().is_some_and(|&b| is_xml_whitespace(b))
        && let Some(end_rel) = memchr::memmem::find(rest, b"?>")
    {
        let mut after = rest.get(end_rel.saturating_add(2)..).unwrap_or(&[]);
        while after.first().is_some_and(|&b| is_xml_whitespace(b)) {
            after = after.get(1..).unwrap_or(&[]);
        }
        return after;
    }
    after_bom
}

/// String variant of [`trim_leading_bom_and_xml_declaration`] stripping a single leading UTF-8
/// BOM (`U+FEFF`) and optional leading `<?xml ...?>` declaration.
#[must_use]
pub fn trim_leading_bom_and_xml_declaration_str(utf8: &str) -> &str {
    let bytes = trim_leading_bom_and_xml_declaration(utf8.as_bytes());
    let offset = utf8.len().saturating_sub(bytes.len());
    utf8.get(offset..).unwrap_or("")
}

/// Peeks the `encoding="..."` attribute value from an ASCII XML declaration prefix if present.
/// Returns `None` if no XML declaration or no `encoding` pseudo-attribute exists.
pub(crate) fn peek_declared_encoding_ascii(bytes: &[u8]) -> Option<&str> {
    let rest = bytes.strip_prefix(b"<?xml")?;
    let &after_xml = rest.first()?;
    if !is_xml_whitespace(after_xml) {
        return None;
    }
    let close_rel = memchr::memmem::find(rest, b"?>")?;
    // Cap scan to a sensible XML decl size to avoid scanning megabytes before failing.
    let decl_body = rest.get(..close_rel)?;
    if decl_body.len() > 256 {
        return None;
    }
    let mut pos = 0usize;
    while pos < decl_body.len() {
        while let Some(&b) = decl_body.get(pos) {
            if is_xml_whitespace(b) {
                pos += 1;
            } else {
                break;
            }
        }
        let name_start = pos;
        while let Some(&b) = decl_body.get(pos) {
            if b.is_ascii_alphabetic() {
                pos += 1;
            } else {
                break;
            }
        }
        let name = decl_body.get(name_start..pos)?;
        if name.is_empty() {
            return None;
        }
        while let Some(&b) = decl_body.get(pos) {
            if is_xml_whitespace(b) {
                pos += 1;
            } else {
                break;
            }
        }
        if decl_body.get(pos) != Some(&b'=') {
            return None;
        }
        pos += 1;
        while let Some(&b) = decl_body.get(pos) {
            if is_xml_whitespace(b) {
                pos += 1;
            } else {
                break;
            }
        }
        let &quote = decl_body.get(pos)?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        pos += 1;
        let val_start = pos;
        let end_rel = memchr::memchr(quote, decl_body.get(val_start..)?)?;
        let val_end = val_start.checked_add(end_rel)?;
        let val_bytes = decl_body.get(val_start..val_end)?;
        pos = val_end.checked_add(1)?;
        if name == b"encoding" {
            return std::str::from_utf8(val_bytes).ok();
        }
    }
    None
}

/// Strictly decodes XML bytes into a [`ScrubbedString`] supporting built-in encodings plus
/// opt-in WHATWG legacy single-byte and multi-byte charsets (`windows-125x`, `ISO-8859-*`,
/// `Shift_JIS`, `EUC-JP`, `GB18030`, `Big5`, etc.) with zero `U+FFFD` replacement.
///
/// Always rejects BOM/declaration contradictions, `replacement` and `x-user-defined` labels,
/// and any malformed byte sequences.
#[cfg(feature = "legacy-encodings")]
pub fn decode_xml_bytes_with_legacy(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if bytes.len() > max_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }

    let detected = detect_encoding(bytes);
    match detected {
        XmlDetectedEncoding::Utf8 => decode_utf8_or_declared_with_legacy(bytes, false, max_bytes),
        XmlDetectedEncoding::Utf8WithBom => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).ok_or_else(|| {
                XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding)
            })?;
            if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            }
            decode_utf8_or_declared_with_legacy(body, true, max_bytes)
        }
        XmlDetectedEncoding::Utf16LittleEndian
        | XmlDetectedEncoding::Utf16LittleEndianWithBom
        | XmlDetectedEncoding::Utf16BigEndian
        | XmlDetectedEncoding::Utf16BigEndianWithBom
        | XmlDetectedEncoding::Utf32LittleEndian
        | XmlDetectedEncoding::Utf32LittleEndianWithBom
        | XmlDetectedEncoding::Utf32BigEndian
        | XmlDetectedEncoding::Utf32BigEndianWithBom => decode_xml_bytes(bytes, max_bytes),
    }
}

/// Strictly decodes arbitrary text bytes using an explicit XML encoding name (`encoding="..."`)
/// with zero `U+FFFD` replacement.
///
/// Supports built-in encodings (`UTF-8`, `US-ASCII`, `ISO-8859-1`, `UTF-16*`, `UTF-32*`) and
/// WHATWG legacy encodings via `encoding_rs` while rejecting `replacement` and `x-user-defined`.
#[cfg(feature = "legacy-encodings")]
pub fn decode_text_with_encoding(
    bytes: &[u8],
    encoding_name: &str,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if bytes.len() > max_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }
    if !is_valid_xml_enc_name(encoding_name) {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }

    let mut lower = Zeroizing::new([0u8; MAX_ENCODING_NAME_LEN]);
    let lower_slice = ascii_lowercase_into(encoding_name, &mut lower)
        .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
    let lower_str = std::str::from_utf8(lower_slice)
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

    match lower_str {
        "utf-8" | "utf8" => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            decode_strict_utf8(body, max_bytes)
        }
        "us-ascii" | "ascii" => {
            if !bytes.is_ascii() {
                Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ))
            } else {
                decode_strict_utf8(bytes, max_bytes)
            }
        }
        "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "l1" => {
            decode_iso_8859_1(bytes, max_bytes)
        }
        "utf-16" | "utf16" => {
            if let Some(body) = bytes.strip_prefix(&[0xFE, 0xFF]) {
                decode_utf16(body, true, max_bytes)
            } else if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
                decode_utf16(body, false, max_bytes)
            } else {
                decode_utf16(bytes, true, max_bytes)
            }
        }
        "utf-16le" | "utf16le" => {
            let body = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
            decode_utf16(body, false, max_bytes)
        }
        "utf-16be" | "utf16be" => {
            let body = bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes);
            decode_utf16(body, true, max_bytes)
        }
        "utf-32" | "utf32" => {
            if let Some(body) = bytes.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
                decode_utf32(body, true, max_bytes)
            } else if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
                decode_utf32(body, false, max_bytes)
            } else {
                decode_utf32(bytes, true, max_bytes)
            }
        }
        "utf-32le" | "utf32le" => {
            let body = bytes
                .strip_prefix(&[0xFF, 0xFE, 0x00, 0x00])
                .unwrap_or(bytes);
            decode_utf32(body, false, max_bytes)
        }
        "utf-32be" | "utf32be" => {
            let body = bytes
                .strip_prefix(&[0x00, 0x00, 0xFE, 0xFF])
                .unwrap_or(bytes);
            decode_utf32(body, true, max_bytes)
        }
        _ => decode_legacy_single_or_multibyte(bytes, encoding_name, max_bytes),
    }
}

#[cfg(feature = "legacy-encodings")]
fn decode_utf8_or_declared_with_legacy(
    body: &[u8],
    has_utf8_bom: bool,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    if let Some(declared) = peek_declared_encoding_ascii(body) {
        let mut lower = Zeroizing::new([0u8; MAX_ENCODING_NAME_LEN]);
        let lower_slice = ascii_lowercase_into(declared, &mut lower)
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let lower_str = std::str::from_utf8(lower_slice)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

        return match lower_str {
            "utf-8" | "utf8" => decode_strict_utf8(body, max_bytes),
            "us-ascii" | "ascii" => {
                if has_utf8_bom || !body.is_ascii() {
                    Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ))
                } else {
                    decode_strict_utf8(body, max_bytes)
                }
            }
            "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "l1" => {
                if has_utf8_bom {
                    Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ))
                } else {
                    decode_iso_8859_1(body, max_bytes)
                }
            }
            "utf-16" | "utf-16le" | "utf-16be" | "utf-32" | "utf-32le" | "utf-32be" => Err(
                XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding),
            ),
            _ => {
                if has_utf8_bom || !is_valid_xml_enc_name(declared) {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::InvalidEncoding,
                    ));
                }
                decode_legacy_single_or_multibyte(body, declared, max_bytes)
            }
        };
    }

    decode_strict_utf8(body, max_bytes)
}

#[cfg(feature = "legacy-encodings")]
fn decode_legacy_single_or_multibyte(
    body: &[u8],
    declared: &str,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    let Some(encoding) = encoding_rs::Encoding::for_label(declared.as_bytes()) else {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::InvalidEncoding,
            UNSUPPORTED_ENCODING_MESSAGE,
        ));
    };
    if encoding == encoding_rs::REPLACEMENT || encoding == encoding_rs::X_USER_DEFINED {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    }

    let Some(decoded) = encoding.decode_without_bom_handling_and_without_replacement(body) else {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::InvalidEncoding,
        ));
    };

    if decoded.len() > max_bytes {
        if let std::borrow::Cow::Owned(mut owned) = decoded {
            owned.zeroize();
        }
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }

    let mut out = ScrubbedString::with_capacity(decoded.len());
    out.push_str(decoded.as_ref());
    if let std::borrow::Cow::Owned(mut owned) = decoded {
        owned.zeroize();
    }
    Ok(out)
}

#[cfg(all(test, feature = "legacy-encodings"))]
mod legacy_tests {
    use super::*;

    #[test]
    fn decodes_windows_1252_iso_8859_2_and_shift_jis_strictly() {
        let mut win1252 = b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><p>".to_vec();
        win1252.push(0x80); // Euro sign in Windows-1252
        win1252.extend_from_slice(b"</p>");
        let decoded = decode_xml_bytes_with_legacy(&win1252, 4096);
        assert!(decoded.is_ok(), "{decoded:?}");
        if let Ok(s) = decoded {
            assert!(s.as_str().contains("<p>€</p>"), "{}", s.as_str());
        }

        // Default decode_xml_bytes MUST remain fail-closed even with legacy-encodings enabled.
        let default_err = decode_xml_bytes(&win1252, 4096);
        assert_eq!(
            default_err.err().map(|e| (e.kind, e.message)),
            Some((
                XmlProcessingFailureKind::InvalidEncoding,
                UNSUPPORTED_ENCODING_MESSAGE
            ))
        );

        let mut latin2 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-2\"?><p>".to_vec();
        latin2.push(0xA3); // Ł in ISO-8859-2
        latin2.extend_from_slice(b"</p>");
        let decoded_l2 = decode_xml_bytes_with_legacy(&latin2, 4096);
        assert!(decoded_l2.is_ok(), "{decoded_l2:?}");
        if let Ok(s) = decoded_l2 {
            assert!(s.as_str().contains("<p>Ł</p>"), "{}", s.as_str());
        }

        let mut sjis = b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><p>".to_vec();
        sjis.extend_from_slice(&[0x82, 0xA0]); // あ in Shift_JIS
        sjis.extend_from_slice(b"</p>");
        let decoded_sjis = decode_xml_bytes_with_legacy(&sjis, 4096);
        assert!(decoded_sjis.is_ok(), "{decoded_sjis:?}");
        if let Ok(s) = decoded_sjis {
            assert!(s.as_str().contains("<p>あ</p>"), "{}", s.as_str());
        }
    }

    #[test]
    fn rejects_malformed_legacy_bytes_bom_conflicts_banned_labels_and_overflow() {
        // 0x81 is undefined in strict Windows-1252 -> wait: WHATWG maps 0x81 to U+0081 in windows-1252!
        // Use Shift_JIS truncated lead byte 0x82 which is strictly invalid in encoding_rs.
        let mut bad_sjis = b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><p>".to_vec();
        bad_sjis.push(0x82);
        bad_sjis.extend_from_slice(b"</p>");
        assert_eq!(
            decode_xml_bytes_with_legacy(&bad_sjis, 4096)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );

        // ISO-8859-7 has undefined byte 0xAE -> rejected without U+FFFD.
        let mut bad_greek = b"<?xml version=\"1.0\" encoding=\"ISO-8859-7\"?><p>".to_vec();
        bad_greek.push(0xAE);
        bad_greek.extend_from_slice(b"</p>");
        assert_eq!(
            decode_xml_bytes_with_legacy(&bad_greek, 4096)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );

        // UTF-8 BOM + windows-1252 declaration -> rejected.
        let mut bom_conflict = vec![0xEF, 0xBB, 0xBF];
        bom_conflict.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><a/>");
        assert_eq!(
            decode_xml_bytes_with_legacy(&bom_conflict, 4096)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );

        // Banned WHATWG labels: replacement & x-user-defined.
        let repl = b"<?xml version=\"1.0\" encoding=\"replacement\"?><a/>";
        assert_eq!(
            decode_xml_bytes_with_legacy(repl, 4096)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );
        let user_def = b"<?xml version=\"1.0\" encoding=\"x-user-defined\"?><a/>";
        assert_eq!(
            decode_xml_bytes_with_legacy(user_def, 4096)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );

        // Decoded expansion exceeding max_bytes (1 byte 0x80 -> 3 UTF-8 bytes €).
        assert_eq!(
            decode_text_with_encoding(&[0x80, 0x80], "windows-1252", 4)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxSizeExceeded)
        );

        // Valid decode_text_with_encoding.
        let text = decode_text_with_encoding(&[0x80], "windows-1252", 16);
        assert!(text.is_ok(), "{text:?}");
        if let Ok(s) = text {
            assert_eq!(s.as_str(), "€");
        }
    }
}
