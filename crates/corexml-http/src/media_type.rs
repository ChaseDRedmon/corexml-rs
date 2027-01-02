//! Strict RFC 9110 media-type parsing and RFC 7303 §3.2 / §3.3 XML encoding/BOM handling.

use corexml_core::{ScrubbedBuf, XmlDetectedEncoding, detect_encoding};

use crate::error::{HttpXmlError, HttpXmlFailureKind};

/// Parsed HTTP `Content-Type` header value with normalized lowercase type, subtype, and parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMediaType {
    /// Primary media type (e.g. `"application"`).
    pub media_type: String,
    /// Media subtype (e.g. `"xml"`, `"soap+xml"`, `"related"`).
    pub subtype: String,
    /// Ordered lowercase parameter `(name, value)` pairs (duplicates rejected).
    pub params: Vec<(String, String)>,
    /// Extracted `charset` parameter value (lowercased), if present.
    pub charset: Option<String>,
}

impl ParsedMediaType {
    /// Returns the `type/subtype` essence.
    #[must_use]
    pub fn essence(&self) -> String {
        format!("{}/{}", self.media_type, self.subtype)
    }

    /// Looks up a parameter value by case-insensitive name.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parsed MTOM/XOP `multipart/related; type="application/xop+xml"` header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtomContentType {
    /// MIME boundary token.
    pub boundary: String,
    /// Optional `start` Content-ID (normalized without `<` / `>` / `cid:`).
    pub start: Option<String>,
    /// Optional `start-info` logical media type (e.g. `"application/soap+xml"`).
    pub start_info: Option<String>,
}

/// Outgoing XML character encoding following RFC 7303 §3.3 BOM rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum OutputXmlCharset {
    /// UTF-8 without a byte order mark (default).
    #[default]
    Utf8,
    /// Generic `utf-16`: little-endian preceded by one `FF FE` BOM.
    Utf16WithBom,
    /// Explicit `utf-16le`: little-endian with NO BOM.
    Utf16LeNoBom,
    /// Explicit `utf-16be`: big-endian with NO BOM.
    Utf16BeNoBom,
}

impl OutputXmlCharset {
    /// Returns the HTTP `charset` parameter value corresponding to this encoding.
    #[must_use]
    pub const fn as_http_charset(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16WithBom => "utf-16",
            Self::Utf16LeNoBom => "utf-16le",
            Self::Utf16BeNoBom => "utf-16be",
        }
    }
}

/// Parses an HTTP `Content-Type` header strictly per RFC 9110 §8.3.1, rejecting duplicate
/// parameters, unclosed quotes, and invalid token characters.
pub fn parse_media_type(header_value: &str) -> Result<ParsedMediaType, HttpXmlError> {
    if header_value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F)
    {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_CT",
        ));
    }
    let trimmed = header_value.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_EMPTY_CT",
        ));
    }
    let (essence, rest) = split_unquoted_once(trimmed, ';').unwrap_or((trimmed, ""));
    let Some((raw_type, raw_sub)) = essence.trim_matches([' ', '\t']).split_once('/') else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_CT",
        ));
    };
    let media_type = raw_type.to_ascii_lowercase();
    let subtype = raw_sub.to_ascii_lowercase();
    if !is_http_token(&media_type) || !is_http_token(&subtype) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_CT_TOKEN",
        ));
    }
    let mut params: Vec<(String, String)> = Vec::new();
    let mut charset = None;
    let mut cursor = rest;
    while !cursor.trim().is_empty() {
        let (part, tail) = split_unquoted_once(cursor, ';').unwrap_or((cursor, ""));
        cursor = tail;
        let part_trim = part.trim();
        if part_trim.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = part_trim.split_once('=') else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_BAD_CT_PARAM",
            ));
        };
        let key = raw_k.trim().to_ascii_lowercase();
        if !is_http_token(&key) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_BAD_CT_PARAM",
            ));
        }
        if params.iter().any(|(existing, _)| existing == &key) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_DUP_CT_PARAM",
            ));
        }
        let val = parse_param_value(raw_v.trim())?;
        if key == "charset" {
            charset = Some(val.to_ascii_lowercase());
        }
        params.push((key, val));
    }
    Ok(ParsedMediaType {
        media_type,
        subtype,
        params,
        charset,
    })
}

/// Returns `true` if `header_value` denotes `application/xml`, `text/xml`, `application/*+xml`,
/// or `text/*+xml`.
#[must_use]
pub fn is_xml_media_type(header_value: &str) -> bool {
    let Ok(parsed) = parse_media_type(header_value) else {
        return false;
    };
    is_xml_parsed(&parsed)
}

/// Returns `true` if a parsed media type represents XML.
#[must_use]
pub fn is_xml_parsed(parsed: &ParsedMediaType) -> bool {
    matches!(parsed.media_type.as_str(), "application" | "text")
        && (parsed.subtype == "xml" || parsed.subtype.ends_with("+xml"))
}

/// Parsed `multipart/related` header supporting both MTOM/XOP (`application/xop+xml`) and
/// SOAP-with-Attachments (`application/soap+xml` / `text/xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartRelatedContentType {
    /// MIME `boundary` token.
    pub boundary: String,
    /// Root part `type` parameter (e.g., `"application/xop+xml"` or `"application/soap+xml"`).
    pub root_type: String,
    /// Optional normalized `start` Content-ID (without angle brackets).
    pub start: Option<String>,
    /// Optional `start-info` media type.
    pub start_info: Option<String>,
}

/// Parses a `multipart/related` header accepting `application/xop+xml`, `application/soap+xml`,
/// or `text/xml` as the root part media type.
pub fn parse_multipart_related_content_type(
    header_value: &str,
) -> Result<MultipartRelatedContentType, HttpXmlError> {
    let parsed = parse_media_type(header_value)?;
    if parsed.media_type != "multipart" || parsed.subtype != "related" {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_NOT_MULTIPART_RELATED",
        ));
    }
    let Some(root_type) = parsed.param("type") else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_MISSING_MTOM_TYPE",
        ));
    };
    let canonical_root = if root_type.eq_ignore_ascii_case("application/xop+xml") {
        "application/xop+xml"
    } else if root_type.eq_ignore_ascii_case("application/soap+xml") {
        "application/soap+xml"
    } else if root_type.eq_ignore_ascii_case("text/xml") {
        "text/xml"
    } else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_UNSUPPORTED_MTOM_TYPE",
        ));
    };
    let Some(boundary) = parsed.param("boundary").filter(|b| !b.is_empty()) else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_MISSING_BOUNDARY",
        ));
    };
    if !is_valid_boundary(boundary) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_BOUNDARY",
        ));
    }
    let start = parsed.param("start").map(normalize_cid_str);
    let start_info = parsed.param("start-info").map(str::to_owned);
    Ok(MultipartRelatedContentType {
        boundary: boundary.to_owned(),
        root_type: canonical_root.to_owned(),
        start,
        start_info,
    })
}

/// Parses an MTOM/XOP `multipart/related; type="application/xop+xml"` header.
pub fn parse_mtom_content_type(header_value: &str) -> Result<MtomContentType, HttpXmlError> {
    let parsed = parse_media_type(header_value)?;
    if parsed.media_type != "multipart" || parsed.subtype != "related" {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_NOT_MULTIPART_RELATED",
        ));
    }
    let Some(root_type) = parsed.param("type") else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_MISSING_MTOM_TYPE",
        ));
    };
    if !root_type.eq_ignore_ascii_case("application/xop+xml") {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_UNSUPPORTED_MTOM_TYPE",
        ));
    }
    let Some(boundary) = parsed.param("boundary").filter(|b| !b.is_empty()) else {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_MISSING_BOUNDARY",
        ));
    };
    if !is_valid_boundary(boundary) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_BOUNDARY",
        ));
    }
    let start = parsed.param("start").map(normalize_cid_str);
    let start_info = parsed.param("start-info").map(str::to_owned);
    Ok(MtomContentType {
        boundary: boundary.to_owned(),
        start,
        start_info,
    })
}

pub(crate) fn normalize_cid_str(raw: &str) -> String {
    let s = raw.trim();
    let s = s.strip_prefix("cid:").unwrap_or(s);
    let s = s.strip_prefix('<').unwrap_or(s);
    let s = s.strip_suffix('>').unwrap_or(s);
    s.to_owned()
}

pub(crate) fn is_valid_boundary(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 70
        && !b.ends_with(' ')
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'+' | b'='))
}

/// Decodes HTTP XML payload bytes into strict UTF-8 inside a [`ScrubbedBuf`] following
/// RFC 7303 §3.2 BOM priority and zero-replacement decoding rules.
pub fn decode_http_xml_bytes(
    bytes: &[u8],
    charset_opt: Option<&str>,
    max_bytes: usize,
    allow_legacy_single_byte: bool,
) -> Result<ScrubbedBuf, HttpXmlError> {
    if bytes.len() > max_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_BODY",
        ));
    }
    let detected = detect_encoding(bytes);
    let charset = charset_opt.map(|c| c.trim().to_ascii_lowercase());

    // RFC 7303 §3.2: explicit utf-16le/be rejects opposite-endian BOM.
    if let Some(ref cs) = charset {
        match cs.as_str() {
            "utf-16le" if detected == XmlDetectedEncoding::Utf16BigEndianWithBom => {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_BOM_CONFLICT",
                ));
            }
            "utf-16be" if detected == XmlDetectedEncoding::Utf16LittleEndianWithBom => {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_BOM_CONFLICT",
                ));
            }
            "utf-8" | "utf8" if detected.is_utf16() || detected.is_utf32() => {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_CHARSET_MISMATCH",
                ));
            }
            _ => {}
        }
    }

    // BOM takes precedence over generic utf-16 and single-byte labels (RFC 7303 §3.2).
    // Reject duplicate leading BOMs so a second U+FEFF cannot be smuggled into downstream readers.
    match detected {
        XmlDetectedEncoding::Utf8WithBom => {
            let body = bytes.get(3..).unwrap_or(&[]);
            if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_DUPLICATE_BOM",
                ));
            }
            return copy_strict_utf8(body, max_bytes);
        }
        XmlDetectedEncoding::Utf16LittleEndianWithBom => {
            let body = bytes.get(2..).unwrap_or(&[]);
            if body.starts_with(&[0xFF, 0xFE]) {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_DUPLICATE_BOM",
                ));
            }
            return decode_utf16(body, true, max_bytes);
        }
        XmlDetectedEncoding::Utf16BigEndianWithBom => {
            let body = bytes.get(2..).unwrap_or(&[]);
            if body.starts_with(&[0xFE, 0xFF]) {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_DUPLICATE_BOM",
                ));
            }
            return decode_utf16(body, false, max_bytes);
        }
        XmlDetectedEncoding::Utf32LittleEndianWithBom
        | XmlDetectedEncoding::Utf32BigEndianWithBom
        | XmlDetectedEncoding::Utf32LittleEndian
        | XmlDetectedEncoding::Utf32BigEndian => {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidEncoding,
                "CXML_HTTP_UNSUPPORTED_CHARSET",
            ));
        }
        _ => {}
    }

    match charset.as_deref() {
        None => match detected {
            XmlDetectedEncoding::Utf16LittleEndian => decode_utf16(bytes, true, max_bytes),
            XmlDetectedEncoding::Utf16BigEndian => decode_utf16(bytes, false, max_bytes),
            _ => copy_strict_utf8(bytes, max_bytes),
        },
        Some("utf-8" | "utf8") => copy_strict_utf8(bytes, max_bytes),
        Some("utf-16" | "utf-16le") => decode_utf16(bytes, true, max_bytes),
        Some("utf-16be") => decode_utf16(bytes, false, max_bytes),
        Some("us-ascii" | "ascii") => {
            if !allow_legacy_single_byte {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_LEGACY_CHARSET_DISABLED",
                ));
            }
            if !bytes.iter().all(|b| b.is_ascii()) {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_INVALID_ASCII",
                ));
            }
            copy_strict_utf8(bytes, max_bytes)
        }
        Some("iso-8859-1" | "latin1") => {
            if !allow_legacy_single_byte {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_LEGACY_CHARSET_DISABLED",
                ));
            }
            decode_latin1(bytes, max_bytes)
        }
        Some("windows-1252" | "cp1252") => {
            if !allow_legacy_single_byte {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidEncoding,
                    "CXML_HTTP_LEGACY_CHARSET_DISABLED",
                ));
            }
            decode_windows_1252(bytes, max_bytes)
        }
        Some(_) => Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidEncoding,
            "CXML_HTTP_UNSUPPORTED_CHARSET",
        )),
    }
}

/// Encodes strict UTF-8 XML bytes according to RFC 7303 §3.3 BOM rules.
pub fn encode_http_xml_bytes(
    utf8_xml: &[u8],
    charset: OutputXmlCharset,
) -> Result<ScrubbedBuf, HttpXmlError> {
    let text = std::str::from_utf8(utf8_xml).map_err(|_| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidEncoding,
            "CXML_HTTP_INVALID_UTF8",
        )
    })?;
    match charset {
        OutputXmlCharset::Utf8 => {
            let mut out = ScrubbedBuf::with_capacity(utf8_xml.len());
            out.extend_from_slice(utf8_xml);
            Ok(out)
        }
        OutputXmlCharset::Utf16WithBom => {
            let mut out =
                ScrubbedBuf::with_capacity(utf8_xml.len().saturating_mul(2).saturating_add(2));
            out.extend_from_slice(&[0xFF, 0xFE]);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        OutputXmlCharset::Utf16LeNoBom => {
            let mut out = ScrubbedBuf::with_capacity(utf8_xml.len().saturating_mul(2));
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        OutputXmlCharset::Utf16BeNoBom => {
            let mut out = ScrubbedBuf::with_capacity(utf8_xml.len().saturating_mul(2));
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
            Ok(out)
        }
    }
}

fn copy_strict_utf8(bytes: &[u8], max_bytes: usize) -> Result<ScrubbedBuf, HttpXmlError> {
    if bytes.len() > max_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_BODY",
        ));
    }
    std::str::from_utf8(bytes).map_err(|_| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidEncoding,
            "CXML_HTTP_INVALID_UTF8",
        )
    })?;
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    out.extend_from_slice(bytes);
    Ok(out)
}

fn decode_utf16(
    bytes: &[u8],
    little_endian: bool,
    max_bytes: usize,
) -> Result<ScrubbedBuf, HttpXmlError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidEncoding,
            "CXML_HTTP_ODD_UTF16",
        ));
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for &[a, b] in bytes.as_chunks::<2>().0 {
        let u = if little_endian {
            u16::from_le_bytes([a, b])
        } else {
            u16::from_be_bytes([a, b])
        };
        units.push(u);
    }
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    let mut enc = [0u8; 4];
    for ch_res in char::decode_utf16(units) {
        let ch = ch_res.map_err(|_| {
            HttpXmlError::new(
                HttpXmlFailureKind::InvalidEncoding,
                "CXML_HTTP_BAD_SURROGATE",
            )
        })?;
        let s = ch.encode_utf8(&mut enc);
        if out.len().saturating_add(s.len()) > max_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_BODY",
            ));
        }
        out.extend_from_slice(s.as_bytes());
    }
    validate_utf16_xml_decl_encoding(out.as_slice(), little_endian)?;
    Ok(out)
}

fn validate_utf16_xml_decl_encoding(
    decoded_utf8: &[u8],
    little_endian: bool,
) -> Result<(), HttpXmlError> {
    let Ok(s) = std::str::from_utf8(decoded_utf8) else {
        return Ok(());
    };
    let Some(rest) = s.strip_prefix("<?xml") else {
        return Ok(());
    };
    if !rest
        .bytes()
        .next()
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(());
    }
    let Some(end) = rest.find("?>") else {
        return Ok(());
    };
    let decl = rest.get(..end).unwrap_or("");
    let Some(enc_pos) = decl.find("encoding") else {
        return Ok(());
    };
    let after_enc = decl
        .get(enc_pos + 8..)
        .unwrap_or("")
        .trim_start_matches([' ', '\t', '\r', '\n']);
    let Some(after_eq) = after_enc.strip_prefix('=') else {
        return Ok(());
    };
    let after_eq = after_eq.trim_start_matches([' ', '\t', '\r', '\n']);
    let Some(quote) = after_eq.bytes().next().filter(|&b| b == b'"' || b == b'\'') else {
        return Ok(());
    };
    let tail = after_eq.get(1..).unwrap_or("");
    let Some(q_end) = tail.find(char::from(quote)) else {
        return Ok(());
    };
    let declared = tail.get(..q_end).unwrap_or("").trim().to_ascii_lowercase();
    let compatible = if little_endian {
        matches!(
            declared.as_str(),
            "utf-16" | "utf-16le" | "utf16" | "utf16le"
        )
    } else {
        matches!(
            declared.as_str(),
            "utf-16" | "utf-16be" | "utf16" | "utf16be"
        )
    };
    if !compatible {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidEncoding,
            "CXML_HTTP_BOM_DECL_CONFLICT",
        ));
    }
    Ok(())
}

fn decode_latin1(bytes: &[u8], max_bytes: usize) -> Result<ScrubbedBuf, HttpXmlError> {
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    let mut enc = [0u8; 4];
    for &b in bytes {
        let s = char::from(b).encode_utf8(&mut enc);
        if out.len().saturating_add(s.len()) > max_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_BODY",
            ));
        }
        out.extend_from_slice(s.as_bytes());
    }
    Ok(out)
}

const WIN1252_80_9F: [Option<char>; 32] = [
    Some('\u{20AC}'),
    None,
    Some('\u{201A}'),
    Some('\u{0192}'),
    Some('\u{201E}'),
    Some('\u{2026}'),
    Some('\u{2020}'),
    Some('\u{2021}'),
    Some('\u{02C6}'),
    Some('\u{2030}'),
    Some('\u{0160}'),
    Some('\u{2039}'),
    Some('\u{0152}'),
    None,
    Some('\u{017D}'),
    None,
    None,
    Some('\u{2018}'),
    Some('\u{2019}'),
    Some('\u{201C}'),
    Some('\u{201D}'),
    Some('\u{2022}'),
    Some('\u{2013}'),
    Some('\u{2014}'),
    Some('\u{02DC}'),
    Some('\u{2122}'),
    Some('\u{0161}'),
    Some('\u{203A}'),
    Some('\u{0153}'),
    None,
    Some('\u{017E}'),
    Some('\u{0178}'),
];

fn decode_windows_1252(bytes: &[u8], max_bytes: usize) -> Result<ScrubbedBuf, HttpXmlError> {
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    let mut enc = [0u8; 4];
    for &b in bytes {
        let ch = if (0x80..=0x9F).contains(&b) {
            WIN1252_80_9F
                .get(usize::from(b - 0x80))
                .copied()
                .flatten()
                .ok_or_else(|| {
                    HttpXmlError::new(
                        HttpXmlFailureKind::InvalidEncoding,
                        "CXML_HTTP_INVALID_CP1252",
                    )
                })?
        } else {
            char::from(b)
        };
        let s = ch.encode_utf8(&mut enc);
        if out.len().saturating_add(s.len()) > max_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_BODY",
            ));
        }
        out.extend_from_slice(s.as_bytes());
    }
    Ok(out)
}

fn split_unquoted_once(s: &str, delim: char) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch == delim && !in_quotes {
            return Some((s.get(..idx)?, s.get(idx + ch.len_utf8()..)?));
        }
    }
    None
}

fn parse_param_value(raw: &str) -> Result<String, HttpXmlError> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        let mut closed_at = None;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                if ch.is_control() {
                    return Err(HttpXmlError::new(
                        HttpXmlFailureKind::InvalidMediaType,
                        "CXML_HTTP_BAD_QUOTED_PARAM",
                    ));
                }
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed_at = Some(idx + 1);
                break;
            } else if ch.is_control() {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidMediaType,
                    "CXML_HTTP_BAD_QUOTED_PARAM",
                ));
            } else {
                out.push(ch);
            }
        }
        let Some(end_idx) = closed_at else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_BAD_QUOTED_PARAM",
            ));
        };
        if escaped || !rest.get(end_idx..).unwrap_or("").trim().is_empty() {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_BAD_QUOTED_PARAM",
            ));
        }
        Ok(out)
    } else {
        if !is_http_token(raw) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMediaType,
                "CXML_HTTP_BAD_CT_PARAM",
            ));
        }
        Ok(raw.to_owned())
    }
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}
