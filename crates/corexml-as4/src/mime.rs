//! Bounded `multipart/related` MIME package writer and parser for AS4 attachments.

use corexml_core::ScrubbedBuf;

use crate::error::{As4Error, As4FailureKind};
use crate::models::As4Limits;

/// Single MIME part inside an AS4 `multipart/related` package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As4MimePart {
    /// Content-ID without surrounding angle brackets or `cid:` prefix.
    pub content_id: String,
    /// `Content-Type` header value.
    pub content_type: String,
    /// Raw part bytes in zero-on-drop memory.
    pub body: ScrubbedBuf,
}

/// Framed AS4 `multipart/related` package (first part is the root SOAP 1.2 envelope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As4MimePackage {
    /// MIME boundary token.
    pub boundary: String,
    /// Ordered parts (part 0 is always the SOAP 1.2 envelope).
    pub parts: Vec<As4MimePart>,
}

impl As4MimePackage {
    /// Returns the `Content-Type` header describing this `multipart/related` package.
    #[must_use]
    pub fn content_type_header(&self) -> String {
        let start = self
            .parts
            .first()
            .map(|p| format!("; start=\"<{}>\"", p.content_id))
            .unwrap_or_default();
        format!(
            "multipart/related; boundary=\"{}\"; type=\"application/soap+xml\"{start}",
            self.boundary
        )
    }

    /// Normalizes a `cid:` URI or `<id>` header and finds the matching part.
    #[must_use]
    pub fn find_by_cid(&self, href: &str) -> Option<&As4MimePart> {
        let norm = normalize_cid(href);
        self.parts
            .iter()
            .find(|p| normalize_cid(&p.content_id) == norm)
    }
}

/// Serializes an [`As4MimePackage`] into raw MIME bytes under bounded quotas.
pub fn format_mime_package(
    package: &As4MimePackage,
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    limits.validate()?;
    validate_boundary(&package.boundary)?;
    if package.parts.is_empty() || package.parts.len() > limits.max_parts {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PARTS",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(1024);
    for (idx, part) in package.parts.iter().enumerate() {
        let max_len = if idx == 0 {
            limits.max_soap_bytes
        } else {
            limits.max_payload_bytes
        };
        if part.body.len() > max_len {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PAYLOAD_BYTES",
            ));
        }
        out.extend_from_slice(b"--");
        out.extend_from_slice(package.boundary.as_bytes());
        out.extend_from_slice(b"\r\nContent-Type: ");
        out.extend_from_slice(part.content_type.as_bytes());
        out.extend_from_slice(b"\r\nContent-ID: <");
        out.extend_from_slice(normalize_cid(&part.content_id).as_bytes());
        out.extend_from_slice(b">\r\nContent-Transfer-Encoding: binary\r\n\r\n");
        out.extend_from_slice(part.body.as_slice());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(package.boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    Ok(out)
}

/// Parses raw `multipart/related` bytes strictly under `limits`.
pub fn parse_mime_package(
    raw: &[u8],
    boundary: &str,
    limits: &As4Limits,
) -> Result<As4MimePackage, As4Error> {
    limits.validate()?;
    validate_boundary(boundary)?;
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let positions = find_all_subslices(raw, delim_bytes);
    if positions.len() < 2 {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MIME",
        ));
    }
    let mut parts = Vec::new();
    for pair in positions.windows(2) {
        let (Some(&start), Some(&next)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let mut cursor = start.saturating_add(delim_bytes.len());
        if raw.get(cursor..cursor + 2) == Some(b"--") {
            break;
        }
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        } else if raw.get(cursor) == Some(&b'\n') {
            cursor += 1;
        } else {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_INVALID_MIME",
            ));
        }
        let part_end = if next >= 2 && raw.get(next - 2..next) == Some(b"\r\n") {
            next - 2
        } else if next >= 1 && raw.get(next - 1) == Some(&b'\n') {
            next - 1
        } else {
            next
        };
        let slice = raw
            .get(cursor..part_end)
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_MIME"))?;
        let sep_pos = find_subslice(slice, b"\r\n\r\n")
            .map(|p| (p, 4usize))
            .or_else(|| find_subslice(slice, b"\n\n").map(|p| (p, 2usize)))
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_MIME"))?;
        let hdr_bytes = slice
            .get(..sep_pos.0)
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_MIME"))?;
        let body_bytes = slice
            .get(sep_pos.0 + sep_pos.1..)
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_MIME"))?;
        if hdr_bytes.len() > limits.max_mime_header_bytes {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_MIME_HEADER",
            ));
        }
        let hdr_str = std::str::from_utf8(hdr_bytes)
            .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_MIME"))?;
        let mut content_id = String::new();
        let mut content_type = String::new();
        for line in hdr_str.lines() {
            let line = line.trim_end_matches('\r');
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-id") {
                    content_id = normalize_cid(v.trim()).to_owned();
                } else if k.trim().eq_ignore_ascii_case("content-type") {
                    content_type = v.trim().to_owned();
                }
            }
        }
        let max_len = if parts.is_empty() {
            limits.max_soap_bytes
        } else {
            limits.max_payload_bytes
        };
        if body_bytes.len() > max_len {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PAYLOAD_BYTES",
            ));
        }
        if parts.len() >= limits.max_parts {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PARTS",
            ));
        }
        let mut body = ScrubbedBuf::with_capacity(body_bytes.len());
        body.extend_from_slice(body_bytes);
        parts.push(As4MimePart {
            content_id,
            content_type,
            body,
        });
    }
    if parts.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MIME",
        ));
    }
    Ok(As4MimePackage {
        boundary: boundary.to_owned(),
        parts,
    })
}

pub(crate) fn normalize_cid(raw: &str) -> &str {
    let s = raw.trim();
    let s = if s.len() >= 4 && s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("cid:")) {
        s.get(4..).unwrap_or(s)
    } else {
        s
    };
    s.strip_prefix('<')
        .and_then(|x| x.strip_suffix('>'))
        .unwrap_or(s)
}

fn validate_boundary(boundary: &str) -> Result<(), As4Error> {
    if boundary.is_empty()
        || boundary.len() > 70
        || boundary
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_BOUNDARY",
        ));
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_all_subslices(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return hits;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if haystack.get(i..i + needle.len()) == Some(needle) {
            hits.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}
