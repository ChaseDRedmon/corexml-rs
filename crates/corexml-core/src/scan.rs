//! Zero-`unsafe`, auto-vectorizable byte scanners, ASCII QName validators, and stack-only scalar
//! formatters/parsers shared across `corexml-core`, `corexml-dom`, and `corexml-serialization`.

use core::fmt;

use crate::buffer::ScrubbedBuf;
use crate::chars::{is_valid_xml_11_char_ref, is_valid_xml_11_raw_char};
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::XmlVersion;

#[allow(clippy::indexing_slicing)]
const fn build_ascii_name_start_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut b = b'A';
    while b <= b'Z' {
        lut[b as usize] = 1;
        b += 1;
    }
    b = b'a';
    while b <= b'z' {
        lut[b as usize] = 1;
        b += 1;
    }
    lut[b'_' as usize] = 1;
    lut
}

#[allow(clippy::indexing_slicing)]
const fn build_ascii_name_char_lut() -> [u8; 256] {
    let mut lut = build_ascii_name_start_lut();
    let mut b = b'0';
    while b <= b'9' {
        lut[b as usize] = 1;
        b += 1;
    }
    lut[b'-' as usize] = 1;
    lut[b'.' as usize] = 1;
    lut
}

#[allow(clippy::indexing_slicing)]
const fn build_xml10_write_kind(is_attr: bool) -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut b = 0usize;
    while b < 0x20 {
        lut[b] = 9;
        b += 1;
    }
    lut[b'\n' as usize] = if is_attr { 6 } else { 0 };
    lut[b'\t' as usize] = if is_attr { 7 } else { 0 };
    lut[b'\r' as usize] = 4;
    lut[b'&' as usize] = 1;
    lut[b'<' as usize] = 2;
    lut[b'>' as usize] = 3;
    lut[b'"' as usize] = if is_attr { 5 } else { 0 };
    lut[0xEF] = 8;
    lut
}

const XML10_WRITE_TEXT_KIND: [u8; 256] = build_xml10_write_kind(false);
const XML10_WRITE_ATTR_KIND: [u8; 256] = build_xml10_write_kind(true);

const XML10_ESCAPE_TABLE: [([u8; 8], u8); 8] = [
    ([0; 8], 0),
    (*b"&amp;\0\0\0", 5),
    (*b"&lt;\0\0\0\0", 4),
    (*b"&gt;\0\0\0\0", 4),
    (*b"&#xD;\0\0\0", 5),
    (*b"&quot;\0\0", 6),
    (*b"&#xA;\0\0\0", 5),
    (*b"&#x9;\0\0\0", 5),
];

#[allow(clippy::indexing_slicing)]
const fn build_xml_ws_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    lut[b' ' as usize] = 1;
    lut[b'\t' as usize] = 1;
    lut[b'\r' as usize] = 1;
    lut[b'\n' as usize] = 1;
    lut
}

/// 256-byte lookup table marking ASCII XML `NameStartChar` bytes excluding `:` (`A-Z`, `a-z`, `_`).
///
/// Identical across XML 1.0 Fourth Edition, Fifth Edition, and XML 1.1.
pub const ASCII_NAME_START_LUT: [u8; 256] = build_ascii_name_start_lut();

/// 256-byte lookup table marking ASCII XML `NameChar` bytes excluding `:`
/// (`A-Z`, `a-z`, `0-9`, `_`, `-`, `.`).
///
/// Identical across XML 1.0 Fourth Edition, Fifth Edition, and XML 1.1.
pub const ASCII_NAME_CHAR_LUT: [u8; 256] = build_ascii_name_char_lut();

/// 256-byte lookup table marking XML 1.0 whitespace bytes (`' '`, `'\t'`, `'\r'`, `'\n'`).
pub const XML_WS_LUT: [u8; 256] = build_xml_ws_lut();

const TWO_DIGIT_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline]
fn lut_is_set(lut: &[u8; 256], b: u8) -> bool {
    lut.get(usize::from(b)).copied().unwrap_or(0) != 0
}

#[inline]
const fn is_bad_write_text_xml10(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t'))
        | (b == b'&')
        | (b == b'<')
        | (b == b'>')
        | (b == 0xEF)
}

#[inline]
const fn is_bad_write_attr_xml10(b: u8) -> bool {
    (b < 0x20) | (b == b'&') | (b == b'<') | (b == b'>') | (b == b'"') | (b == 0xEF)
}

#[inline]
const fn is_bad_write_text_xml11(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t'))
        | (b >= 0x7F)
        | (b == b'&')
        | (b == b'<')
        | (b == b'>')
}

#[inline]
const fn is_bad_write_attr_xml11(b: u8) -> bool {
    (b < 0x20) | (b >= 0x7F) | (b == b'&') | (b == b'<') | (b == b'>') | (b == b'"')
}

#[inline]
const fn is_bad_read_text_xml10(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t'))
        | (b == b'<')
        | (b == b'&')
        | (b == b']')
        | (b == 0xEF)
}

#[inline]
const fn is_bad_read_attr_xml10(b: u8, quote: u8) -> bool {
    (b < 0x20) | (b == quote) | (b == b'<') | (b == b'&') | (b == 0xEF)
}

#[inline]
const fn is_bad_read_text_xml11(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t'))
        | (b >= 0x7F)
        | (b == b'<')
        | (b == b'&')
        | (b == b']')
}

#[inline]
const fn is_bad_read_attr_xml11(b: u8, quote: u8) -> bool {
    (b < 0x20) | (b >= 0x7F) | (b == quote) | (b == b'<') | (b == b'&')
}

#[inline]
const fn is_bad_raw_xml10(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t') & (b != b'\r')) | (b == 0xEF)
}

#[inline]
const fn is_bad_raw_xml11(b: u8) -> bool {
    ((b < 0x20) & (b != b'\n') & (b != b'\t') & (b != b'\r')) | (b >= 0x7F)
}

#[inline]
fn scan_prefix_32(bytes: &[u8], is_bad: impl Fn(u8) -> bool) -> usize {
    let mut off = 0usize;
    let (chunks, remainder) = bytes.as_chunks::<32>();
    for chunk in chunks {
        let mut flags = [0u8; 32];
        for (dst, &b) in flags.iter_mut().zip(chunk.iter()) {
            *dst = 0u8.wrapping_sub(u8::from(is_bad(b)));
        }
        let (words, _) = flags.as_chunks::<8>();
        if let [a, b, c, d] = words {
            let w0 = u64::from_le_bytes(*a);
            let w1 = u64::from_le_bytes(*b);
            let w2 = u64::from_le_bytes(*c);
            let w3 = u64::from_le_bytes(*d);
            if (w0 | w1 | w2 | w3) != 0 {
                if w0 != 0 {
                    return off + (w0.trailing_zeros() >> 3) as usize;
                }
                if w1 != 0 {
                    return off + 8 + (w1.trailing_zeros() >> 3) as usize;
                }
                if w2 != 0 {
                    return off + 16 + (w2.trailing_zeros() >> 3) as usize;
                }
                return off + 24 + (w3.trailing_zeros() >> 3) as usize;
            }
        }
        off += 32;
    }
    for &b in remainder {
        if is_bad(b) {
            return off;
        }
        off += 1;
    }
    off
}

/// Returns the byte length of the leading run in valid UTF-8 `bytes` that is unconditionally valid
/// and requires no escaping in XML 1.0 element text.
#[must_use]
#[inline]
pub fn scan_write_text_xml10(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_write_text_xml10)
}

/// Returns the byte length of the leading run in valid UTF-8 `bytes` that is unconditionally valid
/// and requires no escaping in a double-quoted XML 1.0 attribute value.
#[must_use]
#[inline]
pub fn scan_write_attr_xml10(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_write_attr_xml10)
}

/// Returns the byte length of the leading ASCII run safe and unescaped in XML 1.1 element text.
#[must_use]
#[inline]
pub fn scan_write_text_xml11(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_write_text_xml11)
}

/// Returns the byte length of the leading ASCII run safe and unescaped in XML 1.1 attribute text.
#[must_use]
#[inline]
pub fn scan_write_attr_xml11(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_write_attr_xml11)
}

/// Returns the byte length of the leading run in valid UTF-8 `bytes` that is valid, unescaped,
/// and free of `<`, `&`, `]`, `\r`, and `0xEF` in XML 1.0 element text.
#[must_use]
#[inline]
pub fn scan_read_text_xml10(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_read_text_xml10)
}

/// Returns the byte length of the leading run in valid UTF-8 `bytes` that is valid, unescaped,
/// and free of `quote`, `<`, `&`, C0 controls, and `0xEF` in an XML 1.0 attribute value.
#[must_use]
#[inline]
pub fn scan_read_attr_xml10(bytes: &[u8], quote: u8) -> usize {
    scan_prefix_32(bytes, |b| is_bad_read_attr_xml10(b, quote))
}

/// Returns the byte length of the leading ASCII run valid and unescaped in XML 1.1 element text.
#[must_use]
#[inline]
pub fn scan_read_text_xml11(bytes: &[u8]) -> usize {
    scan_prefix_32(bytes, is_bad_read_text_xml11)
}

/// Returns the byte length of the leading ASCII run valid and unescaped in an XML 1.1 attribute.
#[must_use]
#[inline]
pub fn scan_read_attr_xml11(bytes: &[u8], quote: u8) -> usize {
    scan_prefix_32(bytes, |b| is_bad_read_attr_xml11(b, quote))
}

/// Verifies that a `0xEF` UTF-8 lead byte at `offset` in valid UTF-8 `bytes` is NOT `U+FFFE`
/// (`EF BF BE`) or `U+FFFF` (`EF BF BF`).
#[must_use]
#[inline]
pub fn is_valid_ef_sequence(bytes: &[u8], offset: usize) -> bool {
    let b1 = bytes.get(offset.saturating_add(1)).copied();
    let b2 = bytes.get(offset.saturating_add(2)).copied();
    !matches!((b1, b2), (Some(0xBF), Some(0xBE | 0xBF)))
}

/// Validates that every scalar in valid UTF-8 `text` is legal raw character data for `version`.
#[must_use]
pub fn validate_raw_xml_str(text: &str, version: XmlVersion) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    match version {
        XmlVersion::Xml10 => {
            while pos < bytes.len() {
                let Some(rem) = bytes.get(pos..) else {
                    return false;
                };
                let ok = scan_prefix_32(rem, is_bad_raw_xml10);
                pos = pos.saturating_add(ok);
                let Some(&b) = bytes.get(pos) else {
                    break;
                };
                if b == 0xEF {
                    if !is_valid_ef_sequence(bytes, pos) {
                        return false;
                    }
                    pos = pos.saturating_add(3);
                } else {
                    return false;
                }
            }
            true
        }
        XmlVersion::Xml11 => {
            while pos < bytes.len() {
                let Some(rem) = bytes.get(pos..) else {
                    return false;
                };
                let ok = scan_prefix_32(rem, is_bad_raw_xml11);
                pos = pos.saturating_add(ok);
                if pos >= bytes.len() {
                    break;
                }
                let Some(ch) = text.get(pos..).and_then(|s| s.chars().next()) else {
                    return false;
                };
                if !is_valid_xml_11_raw_char(ch) {
                    return false;
                }
                pos = pos.saturating_add(ch.len_utf8());
            }
            true
        }
    }
}

/// Returns the leading byte count of XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
#[must_use]
#[inline]
pub fn scan_xml10_whitespace(bytes: &[u8]) -> usize {
    let Some(&first) = bytes.first() else {
        return 0;
    };
    if !lut_is_set(&XML_WS_LUT, first) {
        return 0;
    }
    let mut i = 1usize;
    while let Some(&b) = bytes.get(i) {
        if !lut_is_set(&XML_WS_LUT, b) {
            return i;
        }
        i += 1;
    }
    i
}

/// Returns `true` if every byte in `bytes` is XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
#[must_use]
#[inline]
pub fn is_all_xml_whitespace_bytes(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return true;
    };
    if first > b' ' || !lut_is_set(&XML_WS_LUT, first) {
        return false;
    }
    if bytes.len() >= 32 {
        return scan_prefix_32(bytes, |b| {
            (b != b' ') & (b != b'\n') & (b != b'\r') & (b != b'\t')
        }) == bytes.len();
    }
    bytes
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .all(|&b| lut_is_set(&XML_WS_LUT, b))
}

/// Scans a pure-ASCII XML `QName` prefix at the start of `bytes`.
///
/// Returns `(len, colon_offset, needs_unicode_or_invalid)`.
/// When `needs_unicode_or_invalid` is `false`, `len > 0` and `bytes[..len]` is guaranteed to be a
/// valid XML `QName` (with optional single `:` splitting non-empty ASCII `NCName`s).
#[must_use]
#[inline]
pub fn scan_ascii_qname(bytes: &[u8]) -> (usize, Option<usize>, bool) {
    let Some(&first) = bytes.first() else {
        return (0, None, true);
    };
    if !lut_is_set(&ASCII_NAME_START_LUT, first) {
        return (0, None, true);
    }
    let mut i = 1usize;
    while let Some(&b) = bytes.get(i) {
        if lut_is_set(&ASCII_NAME_CHAR_LUT, b) {
            i += 1;
            continue;
        }
        if b == b':' {
            let colon = Some(i);
            i += 1;
            let Some(&after_colon) = bytes.get(i) else {
                return (i, colon, true);
            };
            if !lut_is_set(&ASCII_NAME_START_LUT, after_colon) {
                return (i, colon, true);
            }
            i += 1;
            while let Some(&b2) = bytes.get(i) {
                if lut_is_set(&ASCII_NAME_CHAR_LUT, b2) {
                    i += 1;
                    continue;
                }
                return (i, colon, b2 == b':' || b2 >= 0x80);
            }
            return (i, colon, false);
        }
        return (i, None, b >= 0x80);
    }
    (i, None, false)
}

/// Returns `true` if `name` is a non-empty pure-ASCII XML `NCName`.
#[must_use]
#[inline]
pub fn is_ascii_ncname(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !lut_is_set(&ASCII_NAME_START_LUT, first) {
        return false;
    }
    bytes
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .all(|&b| lut_is_set(&ASCII_NAME_CHAR_LUT, b))
}

/// Splits and validates a pure-ASCII XML `QName`, returning `None` for non-ASCII or invalid names.
#[must_use]
#[inline]
pub fn split_ascii_qname(name: &str) -> Option<(Option<&str>, &str)> {
    let (len, colon, needs_unicode) = scan_ascii_qname(name.as_bytes());
    if needs_unicode || len != name.len() {
        return None;
    }
    match colon {
        None => Some((None, name)),
        Some(c) => {
            let p = name.get(..c)?;
            let l = name.get(c.saturating_add(1)..)?;
            Some((Some(p), l))
        }
    }
}

/// Writes XML-escaped element text directly into `out` using 32-byte chunk scanning with a
/// dense-escape fallback.
#[optimize(speed)]
pub fn write_escaped_text_into(
    out: &mut ScrubbedBuf,
    text: &str,
    version: XmlVersion,
) -> Result<(), XmlProcessingError> {
    write_escaped_into(out, text, false, version)
}

/// Writes XML-escaped double-quoted attribute text directly into `out` using 32-byte chunk
/// scanning with a dense-escape fallback.
#[optimize(speed)]
pub fn write_escaped_attr_into(
    out: &mut ScrubbedBuf,
    text: &str,
    version: XmlVersion,
) -> Result<(), XmlProcessingError> {
    write_escaped_into(out, text, true, version)
}

#[optimize(speed)]
fn write_escaped_into(
    out: &mut ScrubbedBuf,
    text: &str,
    is_attr: bool,
    version: XmlVersion,
) -> Result<(), XmlProcessingError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    out.reserve(bytes.len());

    let mut pos = 0usize;
    let mut close_hits = 0u32;

    while pos < bytes.len() {
        let Some(rem) = bytes.get(pos..) else {
            break;
        };
        let safe_len = match (version, is_attr) {
            (XmlVersion::Xml10, false) => scan_write_text_xml10(rem),
            (XmlVersion::Xml10, true) => scan_write_attr_xml10(rem),
            (XmlVersion::Xml11, false) => scan_write_text_xml11(rem),
            (XmlVersion::Xml11, true) => scan_write_attr_xml11(rem),
        };
        if safe_len > 0
            && let Some(clean) = rem.get(..safe_len)
        {
            out.extend_from_slice(clean);
            pos = pos.saturating_add(safe_len);
        }
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        pos = write_one_special(out, text, pos, b, is_attr, version)?;
        close_hits = if safe_len < 8 {
            close_hits.saturating_add(1)
        } else {
            0
        };
        if close_hits >= 3 && version == XmlVersion::Xml10 {
            pos = if is_attr {
                write_dense_xml10::<true>(out, bytes, pos)?
            } else {
                write_dense_xml10::<false>(out, bytes, pos)?
            };
            close_hits = 0;
        }
    }
    Ok(())
}

fn write_one_special(
    out: &mut ScrubbedBuf,
    text: &str,
    pos: usize,
    b: u8,
    is_attr: bool,
    version: XmlVersion,
) -> Result<usize, XmlProcessingError> {
    let bytes = text.as_bytes();
    match b {
        b'&' => {
            out.extend_from_slice(b"&amp;");
            Ok(pos.saturating_add(1))
        }
        b'<' => {
            out.extend_from_slice(b"&lt;");
            Ok(pos.saturating_add(1))
        }
        b'>' => {
            out.extend_from_slice(b"&gt;");
            Ok(pos.saturating_add(1))
        }
        b'\r' => {
            out.extend_from_slice(b"&#xD;");
            Ok(pos.saturating_add(1))
        }
        b'"' if is_attr => {
            out.extend_from_slice(b"&quot;");
            Ok(pos.saturating_add(1))
        }
        b'\n' if is_attr => {
            out.extend_from_slice(b"&#xA;");
            Ok(pos.saturating_add(1))
        }
        b'\t' if is_attr => {
            out.extend_from_slice(b"&#x9;");
            Ok(pos.saturating_add(1))
        }
        0xEF if version == XmlVersion::Xml10 => {
            if !is_valid_ef_sequence(bytes, pos) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            if let Some(seq) = bytes.get(pos..pos.saturating_add(3)) {
                out.extend_from_slice(seq);
            }
            Ok(pos.saturating_add(3))
        }
        _ if version == XmlVersion::Xml10 => Err(XmlProcessingError::new(
            XmlProcessingFailureKind::IllegalCharacter,
        )),
        _ => {
            let Some(ch) = text.get(pos..).and_then(|s| s.chars().next()) else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            };
            if !is_valid_xml_11_char_ref(ch) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            if ch == '\u{0085}' {
                out.extend_from_slice(b"&#x85;");
            } else if ch == '\u{2028}' {
                out.extend_from_slice(b"&#x2028;");
            } else if !is_valid_xml_11_raw_char(ch) {
                let mut fmt_buf = StackFmtBuf::<16>::new();
                let _ = fmt::Write::write_fmt(&mut fmt_buf, format_args!("&#x{:X};", ch as u32));
                out.extend_from_slice(fmt_buf.as_bytes());
            } else if let Some(seq) = bytes.get(pos..pos.saturating_add(ch.len_utf8())) {
                out.extend_from_slice(seq);
            }
            Ok(pos.saturating_add(ch.len_utf8()))
        }
    }
}

fn write_dense_xml10<const IS_ATTR: bool>(
    out: &mut ScrubbedBuf,
    bytes: &[u8],
    mut pos: usize,
) -> Result<usize, XmlProcessingError> {
    out.reserve(bytes.len().saturating_sub(pos).saturating_mul(3));
    let mut stage = zeroize::Zeroizing::new([0u8; 512]);
    let mut w = 0usize;
    let mut plain_run = 0u32;
    let lut = if IS_ATTR {
        &XML10_WRITE_ATTR_KIND
    } else {
        &XML10_WRITE_TEXT_KIND
    };

    while let Some(&b) = bytes.get(pos) {
        if w >= 504 {
            if let Some(chunk) = stage.get(..w) {
                out.extend_from_slice(chunk);
            }
            w = 0;
        }
        let kind = lut.get(usize::from(b)).copied().unwrap_or(9);
        if kind == 0 {
            if let Some(slot) = stage.get_mut(w) {
                *slot = b;
            }
            w += 1;
            pos += 1;
            plain_run += 1;
            if plain_run >= 32 {
                if let Some(chunk) = stage.get(..w) {
                    out.extend_from_slice(chunk);
                }
                return Ok(pos);
            }
            continue;
        }
        if kind <= 7 {
            let (seq, seq_len) = XML10_ESCAPE_TABLE
                .get(usize::from(kind))
                .copied()
                .unwrap_or(([0; 8], 0));
            if let Some(dst) = stage.get_mut(w..w.saturating_add(8)) {
                dst.copy_from_slice(&seq);
            }
            w = w.saturating_add(usize::from(seq_len));
            pos += 1;
            plain_run = 0;
            continue;
        }
        if kind == 8 {
            if !is_valid_ef_sequence(bytes, pos) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            if let Some(seq) = bytes.get(pos..pos.saturating_add(3))
                && let Some(dst) = stage.get_mut(w..w.saturating_add(3))
            {
                dst.copy_from_slice(seq);
            }
            w = w.saturating_add(3);
            pos = pos.saturating_add(3);
            plain_run = 0;
            continue;
        }
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::IllegalCharacter,
        ));
    }
    if w > 0
        && let Some(chunk) = stage.get(..w)
    {
        out.extend_from_slice(chunk);
    }
    Ok(pos)
}

#[inline]
fn write_two_digits(buf: &mut [u8; 40], pos: usize, pair: usize) {
    let idx = pair * 2;
    if let (Some(src), Some(dst)) = (
        TWO_DIGIT_LUT.get(idx..idx.saturating_add(2)),
        buf.get_mut(pos..pos.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
    }
}

/// Formats `value` into `buf` without heap allocation, returning the formatted UTF-8 byte slice.
#[must_use]
#[inline]
pub fn format_u128_stack(mut value: u128, buf: &mut [u8; 40]) -> &[u8] {
    let mut pos = buf.len();
    if value == 0 {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0';
        }
        return buf.get(pos..).unwrap_or(b"0");
    }
    while value >= 100 {
        let pair = (value % 100) as usize;
        value /= 100;
        pos = pos.saturating_sub(2);
        write_two_digits(buf, pos, pair);
    }
    if value >= 10 {
        pos = pos.saturating_sub(2);
        write_two_digits(buf, pos, value as usize);
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (value as u8);
        }
    }
    buf.get(pos..).unwrap_or(b"")
}

/// Formats `value` into `buf` without heap allocation, returning the formatted UTF-8 byte slice.
#[must_use]
#[inline]
pub fn format_i128_stack(value: i128, buf: &mut [u8; 40]) -> &[u8] {
    if value >= 0 {
        return format_u128_stack(value as u128, buf);
    }
    let mag = value.unsigned_abs();
    let mut pos = buf.len();
    let mut v = mag;
    while v >= 100 {
        let pair = (v % 100) as usize;
        v /= 100;
        pos = pos.saturating_sub(2);
        write_two_digits(buf, pos, pair);
    }
    if v >= 10 {
        pos = pos.saturating_sub(2);
        write_two_digits(buf, pos, v as usize);
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0' + (v as u8);
        }
    }
    pos = pos.saturating_sub(1);
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b'-';
    }
    buf.get(pos..).unwrap_or(b"")
}

/// Formats `value` into `buf` without heap allocation.
#[must_use]
#[inline]
pub fn format_u64_stack(value: u64, buf: &mut [u8; 40]) -> &[u8] {
    format_u128_stack(u128::from(value), buf)
}

/// Formats `value` into `buf` without heap allocation.
#[must_use]
#[inline]
pub fn format_i64_stack(value: i64, buf: &mut [u8; 40]) -> &[u8] {
    format_i128_stack(i128::from(value), buf)
}

/// Fixed-capacity stack-allocated [`fmt::Write`] buffer for zero-heap-allocation scalar formatting.
#[derive(Debug)]
pub struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for StackFmtBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StackFmtBuf<N> {
    /// Creates an empty stack buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// Returns the written bytes.
    #[must_use]
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Returns the written bytes as `&str`.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Appends raw ASCII/UTF-8 bytes if they fit.
    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), fmt::Error> {
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

impl<const N: usize> fmt::Write for StackFmtBuf<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes())
    }
}

/// Fast strict ASCII `i32` parser matching `str::parse::<i32>()` identically.
#[inline]
pub fn parse_i32_str(s: &str) -> Option<i32> {
    let bytes = s.as_bytes();
    let (neg, digits) = match bytes.first()? {
        b'-' => (true, bytes.get(1..)?),
        b'+' => (false, bytes.get(1..)?),
        _ => (false, bytes),
    };
    if digits.is_empty() || digits.len() > 9 {
        return s.parse::<i32>().ok();
    }
    let mut acc = 0i32;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + i32::from(d);
    }
    Some(if neg { -acc } else { acc })
}

/// Fast strict ASCII `u32` parser matching `str::parse::<u32>()` identically.
#[inline]
pub fn parse_u32_str(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    let digits = match bytes.first()? {
        b'+' => bytes.get(1..)?,
        _ => bytes,
    };
    if digits.is_empty() || digits.len() > 9 {
        return s.parse::<u32>().ok();
    }
    let mut acc = 0u32;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + u32::from(d);
    }
    Some(acc)
}

/// Fast strict ASCII `i64` parser matching `str::parse::<i64>()` identically.
#[inline]
pub fn parse_i64_str(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let (neg, digits) = match bytes.first()? {
        b'-' => (true, bytes.get(1..)?),
        b'+' => (false, bytes.get(1..)?),
        _ => (false, bytes),
    };
    if digits.is_empty() || digits.len() > 18 {
        return s.parse::<i64>().ok();
    }
    let mut acc = 0i64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + i64::from(d);
    }
    Some(if neg { -acc } else { acc })
}

/// Fast strict ASCII `u64` parser matching `str::parse::<u64>()` identically.
#[inline]
pub fn parse_u64_str(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    let digits = match bytes.first()? {
        b'+' => bytes.get(1..)?,
        _ => bytes,
    };
    if digits.is_empty() || digits.len() > 19 {
        return s.parse::<u64>().ok();
    }
    let mut acc = 0u64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + u64::from(d);
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chars::is_valid_xml_10_char;

    #[test]
    fn byte_scanners_match_scalar_rules_for_all_ascii_and_ef() {
        for b in 0u8..=127u8 {
            let ch = b as char;
            let buf = [b];
            let expected_w_text_10 =
                is_valid_xml_10_char(ch) && !matches!(ch, '&' | '<' | '>' | '\r');
            assert_eq!(scan_write_text_xml10(&buf) == 1, expected_w_text_10);

            let expected_w_attr_10 = is_valid_xml_10_char(ch)
                && !matches!(ch, '&' | '<' | '>' | '"' | '\r' | '\n' | '\t');
            assert_eq!(scan_write_attr_xml10(&buf) == 1, expected_w_attr_10);

            let expected_r_text_10 =
                is_valid_xml_10_char(ch) && !matches!(ch, '<' | '&' | ']' | '\r');
            assert_eq!(scan_read_text_xml10(&buf) == 1, expected_r_text_10);

            let expected_r_attr_10 =
                is_valid_xml_10_char(ch) && !matches!(ch, '"' | '<' | '&' | '\r' | '\n' | '\t');
            assert_eq!(scan_read_attr_xml10(&buf, b'"') == 1, expected_r_attr_10);

            let expected_w_text_11 =
                is_valid_xml_11_raw_char(ch) && !matches!(ch, '&' | '<' | '>' | '\r');
            assert_eq!(scan_write_text_xml11(&buf) == 1, expected_w_text_11);

            let expected_w_attr_11 = is_valid_xml_11_raw_char(ch)
                && !matches!(ch, '&' | '<' | '>' | '"' | '\r' | '\n' | '\t');
            assert_eq!(scan_write_attr_xml11(&buf) == 1, expected_w_attr_11);
        }

        // U+FFFE and U+FFFF must be flagged and rejected by write_escaped_text_into.
        assert!(!is_valid_ef_sequence("\u{FFFE}".as_bytes(), 0));
        assert!(!is_valid_ef_sequence("\u{FFFF}".as_bytes(), 0));
        assert!(is_valid_ef_sequence("\u{FFFD}".as_bytes(), 0));
        let mut out = ScrubbedBuf::new();
        assert!(write_escaped_text_into(&mut out, "ok\u{FFFE}no", XmlVersion::Xml10).is_err());
        out.scrub_clear();
        assert!(write_escaped_text_into(&mut out, "a\u{FFFD}b", XmlVersion::Xml10).is_ok());
        assert_eq!(out.as_slice(), "a\u{FFFD}b".as_bytes());
    }

    #[test]
    fn stack_int_formatters_and_parsers_handle_boundaries() {
        let mut buf = [0u8; 40];
        for v in [
            0i128,
            1,
            -1,
            9,
            -9,
            10,
            -10,
            99,
            -99,
            100,
            -100,
            i64::MIN as i128,
            i64::MAX as i128,
            i128::MIN,
            i128::MAX,
        ] {
            let s = std::str::from_utf8(format_i128_stack(v, &mut buf)).ok();
            assert_eq!(s, Some(v.to_string().as_str()));
        }
        for v in [0u128, 1, 9, 10, 99, 100, u64::MAX as u128, u128::MAX] {
            let s = std::str::from_utf8(format_u128_stack(v, &mut buf)).ok();
            assert_eq!(s, Some(v.to_string().as_str()));
        }
        assert_eq!(parse_i32_str("0"), Some(0));
        assert_eq!(parse_i32_str("-42"), Some(-42));
        assert_eq!(parse_i32_str("+42"), Some(42));
        assert_eq!(parse_i32_str("2147483647"), Some(i32::MAX));
        assert_eq!(parse_i32_str("-2147483648"), Some(i32::MIN));
        assert_eq!(parse_i32_str("2147483648"), None);
        assert_eq!(parse_u32_str("4294967295"), Some(u32::MAX));
        assert_eq!(parse_u32_str("-1"), None);
        assert_eq!(parse_i64_str("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_u64_str("18446744073709551615"), Some(u64::MAX));
    }

    #[test]
    fn ascii_qname_scanner_matches_expected_splits() {
        assert_eq!(scan_ascii_qname(b"Flat>"), (4, None, false));
        assert_eq!(scan_ascii_qname(b"ns:Item attr"), (7, Some(2), false));
        assert_eq!(scan_ascii_qname(b"ns:1bad>"), (3, Some(2), true));
        assert_eq!(scan_ascii_qname(b"a:b:c>"), (3, Some(1), true));
        assert_eq!(split_ascii_qname("xsi:nil"), Some((Some("xsi"), "nil")));
        assert_eq!(split_ascii_qname("xml"), Some((None, "xml")));
        assert!(is_ascii_ncname("_id-1.2"));
        assert!(!is_ascii_ncname("1bad"));
        assert!(!is_ascii_ncname("a:b"));
    }

    #[test]
    fn dense_escape_and_xml11_escaping_work() {
        let mut out = ScrubbedBuf::new();
        let src = "a&<z".repeat(100);
        let expected = "a&amp;&lt;z".repeat(100);
        assert!(write_escaped_text_into(&mut out, &src, XmlVersion::Xml10).is_ok());
        assert_eq!(out.as_slice(), expected.as_bytes());

        out.scrub_clear();
        assert!(
            write_escaped_text_into(&mut out, "x\x01\u{0085}\u{2028}y", XmlVersion::Xml11).is_ok()
        );
        assert_eq!(out.as_slice(), b"x&#x1;&#x85;&#x2028;y");
    }

    #[test]
    fn pass2_dense_escape_unescape_qname_and_dup_attrs() {
        // Dense attr escaping crossing the 512-byte stack stage boundary.
        let mut out = ScrubbedBuf::new();
        let src = "a\"&<>\r\n\tΩ".repeat(200);
        let expected = "a&quot;&amp;&lt;&gt;&#xD;&#xA;&#x9;Ω".repeat(200);
        assert!(write_escaped_attr_into(&mut out, &src, XmlVersion::Xml10).is_ok());
        assert_eq!(out.as_slice(), expected.as_bytes());

        // Dense text unescaping with mixed ASCII, multi-byte UTF-8, CRLF, and entities.
        let escaped = "a&amp;&lt;Ω😀&gt;\r\n&quot;z".repeat(200);
        let expected_unesc = "a&<Ω😀>\n\"z".repeat(200);
        let mut decoded = crate::buffer::ScrubbedString::new();
        assert!(
            crate::token_reader::unescape_text_into(&escaped, XmlVersion::Xml10, &mut decoded)
                .is_ok()
        );
        assert_eq!(decoded.as_str(), expected_unesc);

        // scan_ascii_qname edge cases.
        assert_eq!(scan_ascii_qname(b""), (0, None, true));
        assert_eq!(scan_ascii_qname(b"ns:"), (3, Some(2), true));
        assert_eq!(scan_ascii_qname(b"a:b"), (3, Some(1), false));
        assert_eq!(scan_ascii_qname(b"a\xC3"), (1, None, true));
        assert_eq!(scan_ascii_qname(b"a:b\xC3"), (3, Some(1), true));
        assert!(is_all_xml_whitespace_bytes(
            b" \t\r\n".repeat(16).as_slice()
        ));
        assert!(!is_all_xml_whitespace_bytes(
            b"                                x"
        ));

        // Duplicate short (<=8 byte) and long (>8 byte) attributes in Utf8TokenReader.
        for xml in [
            b"<r a=\"1\" b=\"2\" a=\"3\"/>".as_slice(),
            b"<r longattrname=\"1\" otherlongattr=\"2\" longattrname=\"3\"/>".as_slice(),
        ] {
            let mut reader = crate::token_reader::Utf8TokenReader::new(
                xml,
                crate::Utf8XmlReaderOptions::default(),
            )
            .ok();
            let mut saw_dup = false;
            if let Some(ref mut r) = reader {
                loop {
                    match r.read_token() {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(e) => {
                            saw_dup = e.kind == XmlProcessingFailureKind::DuplicateAttribute;
                            break;
                        }
                    }
                }
            }
            assert!(saw_dup, "expected DuplicateAttribute");
        }
    }
}
