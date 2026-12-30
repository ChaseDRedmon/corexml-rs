//! `Content-Type`, MIME boundary, and RFC 2392 / XOP `Content-ID` parsing helpers.

use http::HeaderValue;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use uuid::Uuid;

use super::error::MtomError;

/// Essence for plain SOAP 1.2 XML envelopes.
pub(crate) const SOAP_XML_ESSENCE: &str = "application/soap+xml";
/// Essence for XOP root package parts.
pub(crate) const XOP_XML_ESSENCE: &str = "application/xop+xml";
/// Essence for RFC 2387 related multipart containers.
pub(crate) const MULTIPART_RELATED_ESSENCE: &str = "multipart/related";
/// Default content type assigned to attachment parts that omit `Content-Type`.
pub(crate) const DEFAULT_ATTACHMENT_CONTENT_TYPE: &str = "application/octet-stream";

/// Maximum RFC 2046 boundary length.
const MAX_BOUNDARY_LEN: usize = 70;

/// Characters percent-encoded when formatting an outbound `cid:` URI.
const CID_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'+')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Parsed HTTP or MIME `Content-Type` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType {
    /// Lowercased `type/subtype` essence.
    media_type: String,
    /// Parameters with lowercased names and preserved value casing.
    params: Vec<(String, String)>,
}

impl ContentType {
    /// Returns the lowercased `type/subtype` essence.
    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// Returns `true` if the media type matches `essence` case-insensitively.
    #[must_use]
    pub fn is_essence(&self, essence: &str) -> bool {
        self.media_type.eq_ignore_ascii_case(essence)
    }

    /// Returns the value for parameter `name` (case-insensitive lookup).
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all parsed `(lowercased_name, value)` parameters.
    #[must_use]
    pub fn params(&self) -> &[(String, String)] {
        &self.params
    }
}

/// Validated inbound message framing mode derived from the HTTP `Content-Type` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundMediaType {
    /// Unpackaged SOAP 1.2 XML (`application/soap+xml`).
    SoapXml {
        /// Parsed `Content-Type` header.
        content_type: ContentType,
    },
    /// MTOM/XOP packaged message (`multipart/related; type="application/xop+xml"`).
    MultipartRelated {
        /// Parsed `Content-Type` header.
        content_type: ContentType,
        /// Validated RFC 2046 boundary (without leading `--`).
        boundary: String,
        /// Normalized `start` `Content-ID`, if supplied.
        start: Option<String>,
        /// Raw `start-info` parameter, if supplied.
        start_info: Option<String>,
    },
}

/// Parses an RFC 2045 `Content-Type` header value with quoted and unquoted parameters.
///
/// Media types and parameter names are lowercased; parameter values retain original casing.
/// Duplicate parameter names are rejected to prevent MIME smuggling.
pub fn parse_content_type(raw: &str) -> Result<ContentType, MtomError> {
    let input = raw.trim_matches([' ', '\t']);
    if input.is_empty() {
        return Err(MtomError::MalformedContentType(
            "empty header value".to_owned(),
        ));
    }
    if input.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(MtomError::MalformedContentType(
            "control character in Content-Type".to_owned(),
        ));
    }

    let (essence_raw, mut rest) = match input.split_once(';') {
        Some((e, r)) => (e, r),
        None => (input, ""),
    };

    let essence = essence_raw.trim_matches([' ', '\t']);
    let Some((major, minor)) = essence.split_once('/') else {
        return Err(MtomError::MalformedContentType(format!(
            "invalid media type '{essence}'"
        )));
    };
    if !is_mime_token(major) || !is_mime_token(minor) {
        return Err(MtomError::MalformedContentType(format!(
            "invalid media type '{essence}'"
        )));
    }

    let media_type = format!(
        "{}/{}",
        major.to_ascii_lowercase(),
        minor.to_ascii_lowercase()
    );
    let mut params = Vec::new();

    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            break;
        }
        let Some((name_raw, after_eq)) = rest.split_once('=') else {
            return Err(MtomError::MalformedContentType(format!(
                "parameter missing '=' near '{rest}'"
            )));
        };
        let name = name_raw.trim_matches([' ', '\t']);
        if !is_mime_token(name) {
            return Err(MtomError::MalformedContentType(format!(
                "invalid parameter name '{name}'"
            )));
        }
        let lower_name = name.to_ascii_lowercase();
        if params
            .iter()
            .any(|(existing, _): &(String, String)| existing == &lower_name)
        {
            return Err(MtomError::MalformedContentType(format!(
                "duplicate parameter '{lower_name}'"
            )));
        }

        let after_eq = after_eq.trim_start_matches([' ', '\t']);
        let (value, remaining) = parse_param_value(after_eq)?;
        params.push((lower_name, value));
        rest = remaining;
    }

    Ok(ContentType { media_type, params })
}

/// Validates and classifies an inbound HTTP `Content-Type` header for SOAP/MTOM framing.
pub fn parse_inbound_media_type(raw: &str) -> Result<InboundMediaType, MtomError> {
    let ct = parse_content_type(raw)?;

    if ct.is_essence(SOAP_XML_ESSENCE) {
        return Ok(InboundMediaType::SoapXml { content_type: ct });
    }

    if ct.is_essence(MULTIPART_RELATED_ESSENCE) {
        let Some(root_type_raw) = ct.param("type") else {
            return Err(MtomError::UnsupportedMediaType(
                "multipart/related missing type=\"application/xop+xml\"".to_owned(),
            ));
        };
        let root_type = parse_content_type(root_type_raw)?;
        if !root_type.is_essence(XOP_XML_ESSENCE) {
            return Err(MtomError::UnsupportedMediaType(format!(
                "multipart/related type '{}' is not {XOP_XML_ESSENCE}",
                root_type.media_type()
            )));
        }

        let start_info = ct.param("start-info").map(str::to_owned);
        if let Some(ref si) = start_info {
            let parsed_si = parse_content_type(si)?;
            if !parsed_si.is_essence(SOAP_XML_ESSENCE) {
                return Err(MtomError::UnsupportedMediaType(format!(
                    "multipart/related start-info '{}' is not {SOAP_XML_ESSENCE}",
                    parsed_si.media_type()
                )));
            }
        }

        let Some(boundary_raw) = ct.param("boundary") else {
            return Err(MtomError::MissingBoundary);
        };
        validate_boundary(boundary_raw)?;

        let start = match ct.param("start") {
            Some(s) => Some(normalize_content_id(s)?),
            None => None,
        };

        return Ok(InboundMediaType::MultipartRelated {
            boundary: boundary_raw.to_owned(),
            start,
            start_info,
            content_type: ct,
        });
    }

    Err(MtomError::UnsupportedMediaType(ct.media_type().to_owned()))
}

/// Validates a MIME boundary string against RFC 2046 Section 5.1.1 rules.
pub fn validate_boundary(boundary: &str) -> Result<(), MtomError> {
    if boundary.is_empty() {
        return Err(MtomError::InvalidBoundary(
            "boundary must not be empty".to_owned(),
        ));
    }
    if boundary.len() > MAX_BOUNDARY_LEN {
        return Err(MtomError::InvalidBoundary(format!(
            "boundary length {} exceeds RFC 2046 maximum of {MAX_BOUNDARY_LEN}",
            boundary.len()
        )));
    }
    if boundary.ends_with(' ') {
        return Err(MtomError::InvalidBoundary(
            "boundary must not end with a space".to_owned(),
        ));
    }
    if !boundary.bytes().all(is_bchar) {
        return Err(MtomError::InvalidBoundary(
            "boundary contains characters outside RFC 2046 bchars".to_owned(),
        ));
    }
    Ok(())
}

/// Generates a unique, RFC 2046–compliant MIME boundary string.
#[must_use]
pub fn generate_boundary() -> String {
    format!("tefca-mtom-{}", Uuid::new_v4().simple())
}

/// Normalizes a MIME `Content-ID` or `start` parameter value.
///
/// Strips surrounding ASCII whitespace, one matching pair of enclosing `<...>`,
/// an optional case-insensitive `cid:` scheme prefix, and applies single-pass
/// RFC 2392 / XOP UTF-8 percent-decoding. Rejects empty results, control characters,
/// and unmatched or embedded `<` / `>` brackets.
pub fn normalize_content_id(raw: &str) -> Result<String, MtomError> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    let unwrapped = strip_angle_brackets(trimmed)?;
    let without_scheme = strip_cid_scheme(unwrapped).unwrap_or(unwrapped);
    decode_and_validate_cid(without_scheme, false)
}

/// Parses an `<xop:Include href="cid:..."/>` attribute value into a normalized `Content-ID`.
///
/// Requires a case-insensitive `cid:` scheme prefix, then applies single-pass
/// RFC 2392 / XOP UTF-8 percent-decoding.
pub fn parse_xop_cid_href(href: &str) -> Result<String, MtomError> {
    let trimmed = href.trim_matches(|c: char| c.is_ascii_whitespace());
    let Some(rest) = strip_cid_scheme(trimmed) else {
        return Err(MtomError::InvalidCidHref(
            "href must begin with 'cid:'".to_owned(),
        ));
    };
    decode_and_validate_cid(rest, true)
}

/// Formats a normalized `Content-ID` for use in a MIME `Content-ID` header (`<...>`).
pub fn format_content_id_header(cid: &str) -> Result<String, MtomError> {
    let normalized = normalize_content_id(cid)?;
    Ok(format!("<{normalized}>"))
}

/// Formats a normalized `Content-ID` for use in an `<xop:Include href="cid:..."/>` attribute.
pub fn format_xop_cid_href(cid: &str) -> Result<String, MtomError> {
    let normalized = normalize_content_id(cid)?;
    let encoded = utf8_percent_encode(&normalized, CID_ENCODE_SET);
    Ok(format!("cid:{encoded}"))
}

/// Constructs a valid outbound MTOM/XOP `Content-Type` header value.
pub fn build_mtom_content_type(
    boundary: &str,
    start_cid: &str,
    soap_action: Option<&str>,
) -> Result<HeaderValue, MtomError> {
    validate_boundary(boundary)?;
    let start_header = format_content_id_header(start_cid)?;

    let start_info = match soap_action {
        Some(action) => {
            if action.chars().any(char::is_control) {
                return Err(MtomError::MalformedContentType(
                    "SOAP action contains control characters".to_owned(),
                ));
            }
            format!(
                "{SOAP_XML_ESSENCE}; action=\"{}\"",
                escape_quoted_string(action)
            )
        }
        None => SOAP_XML_ESSENCE.to_owned(),
    };

    let value = format!(
        "{MULTIPART_RELATED_ESSENCE}; type=\"{XOP_XML_ESSENCE}\"; boundary=\"{boundary}\"; \
         start=\"{}\"; start-info=\"{}\"",
        escape_quoted_string(&start_header),
        escape_quoted_string(&start_info),
    );

    HeaderValue::from_str(&value)
        .map_err(|e| MtomError::MalformedContentType(format!("invalid header value: {e}")))
}

fn parse_param_value(input: &str) -> Result<(String, &str), MtomError> {
    if let Some(after_open) = input.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.char_indices();
        let mut closed_at = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let Some((_, escaped)) = chars.next() else {
                        return Err(MtomError::MalformedContentType(
                            "trailing escape in quoted parameter".to_owned(),
                        ));
                    };
                    out.push(escaped);
                }
                '"' => {
                    closed_at = Some(idx + 1);
                    break;
                }
                c if c.is_control() => {
                    return Err(MtomError::MalformedContentType(
                        "control character in quoted parameter".to_owned(),
                    ));
                }
                c => out.push(c),
            }
        }
        let Some(end_idx) = closed_at else {
            return Err(MtomError::MalformedContentType(
                "unterminated quoted parameter".to_owned(),
            ));
        };
        let tail = after_open[end_idx..].trim_start_matches([' ', '\t']);
        if tail.is_empty() {
            return Ok((out, ""));
        }
        let Some(after_semi) = tail.strip_prefix(';') else {
            return Err(MtomError::MalformedContentType(format!(
                "expected ';' after quoted parameter near '{tail}'"
            )));
        };
        Ok((out, after_semi))
    } else {
        let (tok_raw, rest) = match input.split_once(';') {
            Some((t, r)) => (t, r),
            None => (input, ""),
        };
        let tok = tok_raw.trim_matches([' ', '\t']);
        if !is_mime_token(tok) {
            return Err(MtomError::MalformedContentType(format!(
                "invalid unquoted parameter value '{tok}'"
            )));
        }
        Ok((tok.to_owned(), rest))
    }
}

fn strip_angle_brackets(input: &str) -> Result<&str, MtomError> {
    if let Some(rest) = input.strip_prefix('<') {
        let Some(inner) = rest.strip_suffix('>') else {
            return Err(MtomError::InvalidContentId(
                "unmatched '<' in Content-ID".to_owned(),
            ));
        };
        Ok(inner)
    } else if input.ends_with('>') {
        Err(MtomError::InvalidContentId(
            "unmatched '>' in Content-ID".to_owned(),
        ))
    } else {
        Ok(input)
    }
}

fn strip_cid_scheme(input: &str) -> Option<&str> {
    let prefix = input.get(..4)?;
    if prefix.eq_ignore_ascii_case("cid:") {
        input.get(4..)
    } else {
        None
    }
}

fn decode_and_validate_cid(encoded: &str, is_href: bool) -> Result<String, MtomError> {
    let mk_err = |msg: String| {
        if is_href {
            MtomError::InvalidCidHref(msg)
        } else {
            MtomError::InvalidContentId(msg)
        }
    };

    let decoded = percent_decode_str(encoded)
        .decode_utf8()
        .map_err(|e| mk_err(format!("invalid UTF-8 after percent-decoding: {e}")))?
        .into_owned();

    if decoded.is_empty() {
        return Err(mk_err("Content-ID must not be empty".to_owned()));
    }
    if decoded
        .chars()
        .any(|c| c.is_control() || c == '<' || c == '>')
    {
        return Err(mk_err(
            "Content-ID contains forbidden characters".to_owned(),
        ));
    }
    Ok(decoded)
}

fn escape_quoted_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Returns `true` for RFC 2045 token characters (`1*<any CHAR except SPACE, CTLs, or tspecials>`).
pub(crate) fn is_mime_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(b, 0x21..=0x7E)
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                )
        })
}

/// Returns `true` for RFC 2046 Section 5.1.1 `bchars`.
fn is_bchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'\''
                | b'('
                | b')'
                | b'+'
                | b'_'
                | b','
                | b'-'
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b' '
        )
}
