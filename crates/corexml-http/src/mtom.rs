//! Bounded in-memory `multipart/related; type="application/xop+xml"` MTOM/XOP writer and parser
//! using SIMD `memchr::memmem` boundary scanning and zero-on-drop `ScrubbedBuf` storage.
//!
//! For production services or large binary attachments, prefer [`crate::streaming_mtom`] which
//! streams attachment payloads directly to an [`AttachmentStore`](crate::streaming_mtom::AttachmentStore)
//! without buffering the full multipart package in memory.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::ScrubbedBuf;
use http_body::Body;
use memchr::memmem;

use crate::body::collect_bounded_body;
use crate::error::{HttpXmlError, HttpXmlFailureKind};
use crate::media_type::{
    is_valid_boundary, normalize_cid_str, parse_mtom_content_type,
    parse_multipart_related_content_type,
};

/// Security and DoS-prevention bounds for MTOM/XOP multipart framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtomLimits {
    /// Maximum root `application/xop+xml` part size (default 4 MiB).
    pub max_root_xml_bytes: usize,
    /// Maximum single binary attachment size (default 32 MiB).
    pub max_part_bytes: usize,
    /// Maximum total multipart body size across all parts (default 64 MiB).
    pub max_total_bytes: usize,
    /// Maximum total parts including the root XML part (default 64).
    pub max_parts: usize,
    /// Maximum header block bytes per MIME part (default 8 KiB).
    pub max_header_bytes: usize,
    /// Maximum `cid:` resolution depth (default 4).
    pub max_cid_resolution_depth: usize,
}

impl Default for MtomLimits {
    fn default() -> Self {
        Self {
            max_root_xml_bytes: 4 * 1024 * 1024,
            max_part_bytes: 32 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_parts: 64,
            max_header_bytes: 8 * 1024,
            max_cid_resolution_depth: 4,
        }
    }
}

impl MtomLimits {
    /// Validates that all limits are positive.
    pub fn validate(&self) -> Result<(), HttpXmlError> {
        if self.max_root_xml_bytes == 0
            || self.max_part_bytes == 0
            || self.max_total_bytes == 0
            || self.max_parts == 0
            || self.max_header_bytes == 0
            || self.max_cid_resolution_depth == 0
        {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_INVALID_MTOM_LIMIT",
            ));
        }
        Ok(())
    }
}

/// Binary attachment carried inside an [`MtomPackage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtomAttachment {
    /// Normalized Content-ID (without angle brackets or `cid:`).
    pub content_id: String,
    /// Attachment `Content-Type` header value.
    pub content_type: String,
    /// Raw attachment payload bytes in zero-on-drop memory.
    pub body: ScrubbedBuf,
}

/// Structured MTOM/XOP `multipart/related` package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtomPackage {
    /// MIME boundary token.
    pub boundary: String,
    /// Content-ID of the root `application/xop+xml` part.
    pub start_cid: String,
    /// Logical `start-info` media type (e.g. `"application/soap+xml"`).
    pub start_info: String,
    /// Root XML document bytes in zero-on-drop memory.
    pub root_xml: ScrubbedBuf,
    /// Attached binary parts.
    pub attachments: Vec<MtomAttachment>,
}

impl MtomPackage {
    /// Looks up a binary attachment by raw or `cid:`-prefixed Content-ID.
    #[must_use]
    pub fn find_attachment(&self, href: &str) -> Option<&MtomAttachment> {
        let target = normalize_cid_str(href);
        self.attachments
            .iter()
            .find(|a| normalize_cid_str(&a.content_id) == target)
    }
}

/// Formats an [`MtomPackage`] returning `(content_type_header, body_bytes)`.
pub fn write_mtom_package(
    package: &MtomPackage,
    limits: &MtomLimits,
) -> Result<(String, ScrubbedBuf), HttpXmlError> {
    limits.validate()?;
    if !is_valid_boundary(&package.boundary) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_BOUNDARY",
        ));
    }
    let total_parts = package.attachments.len().saturating_add(1);
    if total_parts > limits.max_parts {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_PARTS",
        ));
    }
    if package.root_xml.len() > limits.max_root_xml_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_ROOT",
        ));
    }
    let start_cid = normalize_cid_str(&package.start_cid);
    if start_cid.is_empty() {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_EMPTY_CID",
        ));
    }
    let mut seen = HashSet::new();
    seen.insert(start_cid.clone());

    let mut out = ScrubbedBuf::with_capacity(package.root_xml.len().saturating_add(512));
    write_part(
        &mut out,
        &package.boundary,
        &format!(
            "application/xop+xml; charset=utf-8; type=\"{}\"",
            package.start_info
        ),
        &start_cid,
        package.root_xml.as_slice(),
    );

    for att in &package.attachments {
        let cid = normalize_cid_str(&att.content_id);
        if cid.is_empty() || !seen.insert(cid.clone()) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_DUP_OR_EMPTY_CID",
            ));
        }
        if att.body.len() > limits.max_part_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_PART",
            ));
        }
        write_part(
            &mut out,
            &package.boundary,
            &att.content_type,
            &cid,
            att.body.as_slice(),
        );
        if out.len() > limits.max_total_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_TOTAL",
            ));
        }
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(package.boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    if out.len() > limits.max_total_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_TOTAL",
        ));
    }
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{}\"; start=\"<{start_cid}>\"; start-info=\"{}\"",
        package.boundary, package.start_info
    );
    Ok((ct, out))
}

fn write_part(out: &mut ScrubbedBuf, boundary: &str, ct: &str, cid: &str, body: &[u8]) {
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(ct.as_bytes());
    out.extend_from_slice(b"\r\nContent-ID: <");
    out.extend_from_slice(cid.as_bytes());
    out.extend_from_slice(b">\r\nContent-Transfer-Encoding: binary\r\n\r\n");
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
}

/// Parses an MTOM/XOP `multipart/related` body strictly under `limits`.
pub fn parse_mtom_package(
    content_type: &str,
    raw: &[u8],
    limits: &MtomLimits,
) -> Result<MtomPackage, HttpXmlError> {
    limits.validate()?;
    if raw.len() > limits.max_total_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_TOTAL",
        ));
    }
    let mtom_ct = parse_mtom_content_type(content_type)?;
    let delim = format!("--{}", mtom_ct.boundary);
    let finder = memmem::Finder::new(delim.as_bytes());
    let positions: Vec<usize> = finder.find_iter(raw).collect();
    if positions.len() < 2 {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_BAD_BOUNDARY_FRAMING",
        ));
    }

    let mut seen_cids: HashSet<String> = HashSet::new();
    let mut parts: Vec<(String, String, ScrubbedBuf)> = Vec::new();
    let mut saw_closing = false;

    for pair in positions.windows(2) {
        let (Some(&start), Some(&next)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let mut cursor = start.saturating_add(delim.len());
        if raw.get(cursor..cursor.saturating_add(2)) == Some(b"--") {
            saw_closing = true;
            break;
        }
        if raw.get(cursor..cursor.saturating_add(2)) == Some(b"\r\n") {
            cursor = cursor.saturating_add(2);
        } else if raw.get(cursor) == Some(&b'\n') {
            cursor = cursor.saturating_add(1);
        } else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_PART_PREFIX",
            ));
        }
        let body_end = if next >= 2 && raw.get(next - 2..next) == Some(b"\r\n") {
            next - 2
        } else if next >= 1 && raw.get(next - 1) == Some(&b'\n') {
            next - 1
        } else {
            next
        };
        if cursor > body_end {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_PART_BOUNDS",
            ));
        }
        if parts.len() >= limits.max_parts {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_PARTS",
            ));
        }
        let part_slice = raw.get(cursor..body_end).unwrap_or(&[]);
        let (hdr_bytes, payload_bytes) =
            split_headers_and_body(part_slice, limits.max_header_bytes)?;
        let (ct, cid) = parse_part_headers(hdr_bytes)?;
        if !seen_cids.insert(cid.clone()) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_DUP_CID",
            ));
        }
        if payload_bytes.len() > limits.max_part_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_PART",
            ));
        }
        let mut buf = ScrubbedBuf::with_capacity(payload_bytes.len());
        buf.extend_from_slice(payload_bytes);
        parts.push((cid, ct, buf));
        if raw.get(next.saturating_add(delim.len())..next.saturating_add(delim.len() + 2))
            == Some(b"--")
        {
            saw_closing = true;
            break;
        }
    }
    if !saw_closing || parts.is_empty() {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_MISSING_CLOSING_BOUNDARY",
        ));
    }

    let start_idx = if let Some(ref wanted) = mtom_ct.start {
        parts
            .iter()
            .position(|(cid, _, _)| cid == wanted)
            .ok_or_else(|| {
                HttpXmlError::new(
                    HttpXmlFailureKind::MissingStartPart,
                    "CXML_HTTP_MISSING_START_PART",
                )
            })?
    } else {
        0
    };

    let mut root_xml = ScrubbedBuf::new();
    let mut start_cid = String::new();
    let mut attachments = Vec::with_capacity(parts.len().saturating_sub(1));
    for (idx, (cid, ct, buf)) in parts.into_iter().enumerate() {
        if idx == start_idx {
            if buf.len() > limits.max_root_xml_bytes {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::LimitExceeded,
                    "CXML_HTTP_LIMIT_ROOT",
                ));
            }
            start_cid = cid;
            root_xml = buf;
        } else {
            attachments.push(MtomAttachment {
                content_id: cid,
                content_type: ct,
                body: buf,
            });
        }
    }
    let start_info = mtom_ct
        .start_info
        .unwrap_or_else(|| "application/soap+xml".to_owned());
    Ok(MtomPackage {
        boundary: mtom_ct.boundary,
        start_cid,
        start_info,
        root_xml,
        attachments,
    })
}

/// Streams an HTTP body bounded by `limits.max_total_bytes` and parses it as an [`MtomPackage`].
pub async fn read_mtom_from_body<B>(
    content_type: &str,
    body: B,
    limits: &MtomLimits,
) -> Result<MtomPackage, HttpXmlError>
where
    B: Body + Unpin,
{
    limits.validate()?;
    let raw = collect_bounded_body(body, limits.max_total_bytes).await?;
    parse_mtom_package(content_type, raw.as_slice(), limits)
}

fn split_headers_and_body(
    part: &[u8],
    max_header_bytes: usize,
) -> Result<(&[u8], &[u8]), HttpXmlError> {
    if let Some(pos) = memmem::find(part, b"\r\n\r\n") {
        if pos > max_header_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_HEADERS",
            ));
        }
        return Ok((
            part.get(..pos).unwrap_or(&[]),
            part.get(pos + 4..).unwrap_or(&[]),
        ));
    }
    if let Some(pos) = memmem::find(part, b"\n\n") {
        if pos > max_header_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_HEADERS",
            ));
        }
        return Ok((
            part.get(..pos).unwrap_or(&[]),
            part.get(pos + 2..).unwrap_or(&[]),
        ));
    }
    Err(HttpXmlError::new(
        HttpXmlFailureKind::InvalidMultipart,
        "CXML_HTTP_MISSING_HEADER_END",
    ))
}

fn parse_part_headers(hdr_bytes: &[u8]) -> Result<(String, String), HttpXmlError> {
    let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_BAD_HEADER_UTF8",
        )
    })?;
    let mut content_type = None;
    let mut content_id = None;
    for line in hdr_str.lines() {
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_HEADER_LINE",
            ));
        };
        if name.trim().eq_ignore_ascii_case("content-type") {
            content_type = Some(val.trim().to_owned());
        } else if name.trim().eq_ignore_ascii_case("content-id") {
            content_id = Some(normalize_cid_str(val));
        }
    }
    let ct = content_type.unwrap_or_else(|| "application/octet-stream".to_owned());
    let cid = content_id.filter(|c| !c.is_empty()).ok_or_else(|| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_MISSING_CID",
        )
    })?;
    Ok((ct, cid))
}

/// Supported MIME `Content-Transfer-Encoding` values for SOAP-with-Attachments (SwA) and MTOM/XOP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MimeTransferEncoding {
    /// Raw binary octets (`binary`, default).
    #[default]
    Binary,
    /// 8-bit text/XML octets (`8bit`).
    EightBit,
    /// 7-bit ASCII octets (`7bit`).
    SevenBit,
    /// RFC 2045 Base64-encoded attachment part (`base64`), decoded on receive and encoded on send.
    Base64,
}

impl MimeTransferEncoding {
    /// Returns the normative MIME `Content-Transfer-Encoding` header token.
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::EightBit => "8bit",
            Self::SevenBit => "7bit",
            Self::Base64 => "base64",
        }
    }

    /// Parses a MIME `Content-Transfer-Encoding` value, failing closed on unsupported encodings.
    pub fn from_header_value(raw: &str) -> Result<Self, HttpXmlError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("binary") {
            Ok(Self::Binary)
        } else if trimmed.eq_ignore_ascii_case("8bit") {
            Ok(Self::EightBit)
        } else if trimmed.eq_ignore_ascii_case("7bit") {
            Ok(Self::SevenBit)
        } else if trimmed.eq_ignore_ascii_case("base64") {
            Ok(Self::Base64)
        } else {
            Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_UNSUPPORTED_TRANSFER_ENCODING",
            ))
        }
    }
}

/// Header-preserving MIME part inside a [`MultipartRelatedPackage`] (SwA 1.1.1 & MTOM/XOP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimeMultipartPart {
    /// Normalized Content-ID (without angle brackets or `cid:`).
    pub content_id: String,
    /// Part `Content-Type` header value.
    pub content_type: String,
    /// Part `Content-Transfer-Encoding`.
    pub transfer_encoding: MimeTransferEncoding,
    /// All preserved MIME headers (case preserved, CR/LF-validated).
    pub headers: Vec<(String, String)>,
    /// Decoded attachment payload bytes in zero-on-drop memory.
    pub body: ScrubbedBuf,
}

/// Header-preserving `multipart/related` package supporting both MTOM/XOP (`application/xop+xml`)
/// and SOAP-with-Attachments (`application/soap+xml` / `text/xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartRelatedPackage {
    /// MIME boundary token.
    pub boundary: String,
    /// Root part media type (`"application/xop+xml"` or `"application/soap+xml"`).
    pub root_part_content_type: String,
    /// Content-ID of the root SOAP XML part.
    pub start_cid: String,
    /// Logical `start-info` media type (e.g., `"application/soap+xml"`).
    pub start_info: String,
    /// Root SOAP XML bytes in zero-on-drop memory.
    pub root_xml: ScrubbedBuf,
    /// Attached MIME parts with full header lists.
    pub parts: Vec<MimeMultipartPart>,
}

impl MultipartRelatedPackage {
    /// Looks up a MIME attachment part by raw or `cid:`-prefixed Content-ID.
    #[must_use]
    pub fn find_part(&self, href: &str) -> Option<&MimeMultipartPart> {
        let target = normalize_cid_str(href);
        self.parts
            .iter()
            .find(|p| normalize_cid_str(&p.content_id) == target)
    }
}

/// Formats a [`MultipartRelatedPackage`] returning `(content_type_header, body_bytes)`.
///
/// Enforces boundary syntax, duplicate/empty Content-IDs, header CRLF-injection guards,
/// Base64 transfer encoding when requested, and all [`MtomLimits`].
pub fn write_multipart_related_package(
    package: &MultipartRelatedPackage,
    limits: &MtomLimits,
) -> Result<(String, ScrubbedBuf), HttpXmlError> {
    limits.validate()?;
    if !is_valid_boundary(&package.boundary) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMediaType,
            "CXML_HTTP_BAD_BOUNDARY",
        ));
    }
    let total_parts = package.parts.len().saturating_add(1);
    if total_parts > limits.max_parts {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_PARTS",
        ));
    }
    if package.root_xml.len() > limits.max_root_xml_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_ROOT",
        ));
    }
    let start_cid = normalize_cid_str(&package.start_cid);
    if start_cid.is_empty() || contains_crlf_or_nul(&start_cid) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_EMPTY_CID",
        ));
    }
    if contains_crlf_or_nul(&package.root_part_content_type)
        || contains_crlf_or_nul(&package.start_info)
    {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_HEADER_INJECTION",
        ));
    }
    let mut seen = HashSet::new();
    seen.insert(start_cid.clone());

    let root_ct_hdr = if package
        .root_part_content_type
        .eq_ignore_ascii_case("application/xop+xml")
    {
        format!(
            "application/xop+xml; charset=utf-8; type=\"{}\"",
            package.start_info
        )
    } else {
        format!("{}; charset=utf-8", package.root_part_content_type)
    };

    let mut out = ScrubbedBuf::with_capacity(package.root_xml.len().saturating_add(512));
    write_part(
        &mut out,
        &package.boundary,
        &root_ct_hdr,
        &start_cid,
        package.root_xml.as_slice(),
    );

    for part in &package.parts {
        let cid = normalize_cid_str(&part.content_id);
        if cid.is_empty() || contains_crlf_or_nul(&cid) || !seen.insert(cid.clone()) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_DUP_OR_EMPTY_CID",
            ));
        }
        if contains_crlf_or_nul(&part.content_type) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_HEADER_INJECTION",
            ));
        }
        if part.body.len() > limits.max_part_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_PART",
            ));
        }

        out.extend_from_slice(b"--");
        out.extend_from_slice(package.boundary.as_bytes());
        out.extend_from_slice(b"\r\n");

        let mut wrote_ct = false;
        let mut wrote_cid = false;
        let mut wrote_cte = false;
        for (name, val) in &part.headers {
            if name.trim().is_empty()
                || contains_crlf_or_nul(name)
                || contains_crlf_or_nul(val)
                || name.contains(':')
            {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::InvalidMultipart,
                    "CXML_HTTP_HEADER_INJECTION",
                ));
            }
            if name.eq_ignore_ascii_case("content-type") {
                wrote_ct = true;
            } else if name.eq_ignore_ascii_case("content-id") {
                wrote_cid = true;
            } else if name.eq_ignore_ascii_case("content-transfer-encoding") {
                wrote_cte = true;
                out.extend_from_slice(b"Content-Transfer-Encoding: ");
                out.extend_from_slice(part.transfer_encoding.as_header_value().as_bytes());
                out.extend_from_slice(b"\r\n");
                continue;
            }
            out.extend_from_slice(name.trim().as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.trim().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !wrote_ct {
            out.extend_from_slice(b"Content-Type: ");
            out.extend_from_slice(part.content_type.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !wrote_cid {
            out.extend_from_slice(b"Content-ID: <");
            out.extend_from_slice(cid.as_bytes());
            out.extend_from_slice(b">\r\n");
        }
        if !wrote_cte {
            out.extend_from_slice(b"Content-Transfer-Encoding: ");
            out.extend_from_slice(part.transfer_encoding.as_header_value().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");

        match part.transfer_encoding {
            MimeTransferEncoding::Base64 => {
                let encoded = BASE64_STD.encode(part.body.as_slice());
                out.extend_from_slice(encoded.as_bytes());
            }
            MimeTransferEncoding::Binary
            | MimeTransferEncoding::EightBit
            | MimeTransferEncoding::SevenBit => {
                out.extend_from_slice(part.body.as_slice());
            }
        }
        out.extend_from_slice(b"\r\n");
        if out.len() > limits.max_total_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_TOTAL",
            ));
        }
    }

    out.extend_from_slice(b"--");
    out.extend_from_slice(package.boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    if out.len() > limits.max_total_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_TOTAL",
        ));
    }

    let ct = if package
        .root_part_content_type
        .eq_ignore_ascii_case("application/xop+xml")
    {
        format!(
            "multipart/related; type=\"application/xop+xml\"; boundary=\"{}\"; start=\"<{start_cid}>\"; start-info=\"{}\"",
            package.boundary, package.start_info
        )
    } else {
        format!(
            "multipart/related; type=\"{}\"; boundary=\"{}\"; start=\"<{start_cid}>\"",
            package.root_part_content_type, package.boundary
        )
    };
    Ok((ct, out))
}

/// Parses a `multipart/related` package (MTOM/XOP or SwA) preserving all MIME headers per part
/// and decoding `Content-Transfer-Encoding: base64` strictly under `limits`.
pub fn parse_multipart_related_package(
    content_type: &str,
    raw: &[u8],
    limits: &MtomLimits,
    max_headers_per_part: usize,
) -> Result<MultipartRelatedPackage, HttpXmlError> {
    limits.validate()?;
    if max_headers_per_part == 0 {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_INVALID_MTOM_LIMIT",
        ));
    }
    if raw.len() > limits.max_total_bytes {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_TOTAL",
        ));
    }
    let mp_ct = parse_multipart_related_content_type(content_type)?;
    let delim = format!("--{}", mp_ct.boundary);
    let finder = memmem::Finder::new(delim.as_bytes());
    let positions: Vec<usize> = finder.find_iter(raw).collect();
    if positions.len() < 2 {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_BAD_BOUNDARY_FRAMING",
        ));
    }

    let mut seen_cids: HashSet<String> = HashSet::new();
    let mut parsed_parts: Vec<MimeMultipartPart> = Vec::new();
    let mut saw_closing = false;

    for pair in positions.windows(2) {
        let (Some(&start), Some(&next)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let mut cursor = start.saturating_add(delim.len());
        if raw.get(cursor..cursor.saturating_add(2)) == Some(b"--") {
            saw_closing = true;
            break;
        }
        if raw.get(cursor..cursor.saturating_add(2)) == Some(b"\r\n") {
            cursor = cursor.saturating_add(2);
        } else if raw.get(cursor) == Some(&b'\n') {
            cursor = cursor.saturating_add(1);
        } else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_PART_PREFIX",
            ));
        }
        let body_end = if next >= 2 && raw.get(next - 2..next) == Some(b"\r\n") {
            next - 2
        } else if next >= 1 && raw.get(next - 1) == Some(&b'\n') {
            next - 1
        } else {
            next
        };
        if cursor > body_end {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_PART_BOUNDS",
            ));
        }
        if parsed_parts.len() >= limits.max_parts {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_PARTS",
            ));
        }
        let part_slice = raw.get(cursor..body_end).unwrap_or(&[]);
        let (hdr_bytes, payload_bytes) =
            split_headers_and_body(part_slice, limits.max_header_bytes)?;
        let (ct, cid, cte, headers) = parse_part_headers_full(hdr_bytes, max_headers_per_part)?;
        if !seen_cids.insert(cid.clone()) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_DUP_CID",
            ));
        }
        let body = match cte {
            MimeTransferEncoding::Base64 => {
                let compact: Vec<u8> = payload_bytes
                    .iter()
                    .copied()
                    .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                    .collect();
                let decoded = BASE64_STD.decode(&compact).map_err(|_| {
                    HttpXmlError::new(
                        HttpXmlFailureKind::InvalidMultipart,
                        "CXML_HTTP_BAD_BASE64_PART",
                    )
                })?;
                if decoded.len() > limits.max_part_bytes {
                    return Err(HttpXmlError::new(
                        HttpXmlFailureKind::LimitExceeded,
                        "CXML_HTTP_LIMIT_PART",
                    ));
                }
                let mut buf = ScrubbedBuf::with_capacity(decoded.len());
                buf.extend_from_slice(&decoded);
                buf
            }
            MimeTransferEncoding::Binary
            | MimeTransferEncoding::EightBit
            | MimeTransferEncoding::SevenBit => {
                if payload_bytes.len() > limits.max_part_bytes {
                    return Err(HttpXmlError::new(
                        HttpXmlFailureKind::LimitExceeded,
                        "CXML_HTTP_LIMIT_PART",
                    ));
                }
                let mut buf = ScrubbedBuf::with_capacity(payload_bytes.len());
                buf.extend_from_slice(payload_bytes);
                buf
            }
        };
        parsed_parts.push(MimeMultipartPart {
            content_id: cid,
            content_type: ct,
            transfer_encoding: cte,
            headers,
            body,
        });
        if raw.get(next.saturating_add(delim.len())..next.saturating_add(delim.len() + 2))
            == Some(b"--")
        {
            saw_closing = true;
            break;
        }
    }
    if !saw_closing || parsed_parts.is_empty() {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_MISSING_CLOSING_BOUNDARY",
        ));
    }

    let start_idx = if let Some(ref wanted) = mp_ct.start {
        parsed_parts
            .iter()
            .position(|p| &p.content_id == wanted)
            .ok_or_else(|| {
                HttpXmlError::new(
                    HttpXmlFailureKind::MissingStartPart,
                    "CXML_HTTP_MISSING_START_PART",
                )
            })?
    } else {
        0
    };

    let mut root_xml = ScrubbedBuf::new();
    let mut start_cid = String::new();
    let mut attachments = Vec::with_capacity(parsed_parts.len().saturating_sub(1));
    for (idx, part) in parsed_parts.into_iter().enumerate() {
        if idx == start_idx {
            if part.body.len() > limits.max_root_xml_bytes {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::LimitExceeded,
                    "CXML_HTTP_LIMIT_ROOT",
                ));
            }
            start_cid = part.content_id;
            root_xml = part.body;
        } else {
            attachments.push(part);
        }
    }

    let start_info = mp_ct
        .start_info
        .unwrap_or_else(|| "application/soap+xml".to_owned());
    Ok(MultipartRelatedPackage {
        boundary: mp_ct.boundary,
        root_part_content_type: mp_ct.root_type,
        start_cid,
        start_info,
        root_xml,
        parts: attachments,
    })
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

#[allow(clippy::type_complexity)]
fn parse_part_headers_full(
    hdr_bytes: &[u8],
    max_headers_per_part: usize,
) -> Result<(String, String, MimeTransferEncoding, Vec<(String, String)>), HttpXmlError> {
    let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_BAD_HEADER_UTF8",
        )
    })?;
    let mut content_type = None;
    let mut content_id = None;
    let mut transfer_encoding = MimeTransferEncoding::Binary;
    let mut headers: Vec<(String, String)> = Vec::new();

    for line in hdr_str.lines() {
        if line.is_empty() {
            continue;
        }
        // RFC 2822 header folding continuation line
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some((_, prev_val)) = headers.last_mut()
        {
            prev_val.push(' ');
            prev_val.push_str(line.trim());
            continue;
        }
        if headers.len() >= max_headers_per_part {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_HEADERS",
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_HEADER_LINE",
            ));
        };
        let n = name.trim();
        let v = val.trim();
        if n.is_empty() {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::InvalidMultipart,
                "CXML_HTTP_BAD_HEADER_LINE",
            ));
        }
        if n.eq_ignore_ascii_case("content-type") {
            content_type = Some(v.to_owned());
        } else if n.eq_ignore_ascii_case("content-id") {
            content_id = Some(normalize_cid_str(v));
        } else if n.eq_ignore_ascii_case("content-transfer-encoding") {
            transfer_encoding = MimeTransferEncoding::from_header_value(v)?;
        }
        headers.push((n.to_owned(), v.to_owned()));
    }
    let ct = content_type.unwrap_or_else(|| "application/octet-stream".to_owned());
    let cid = content_id.filter(|c| !c.is_empty()).ok_or_else(|| {
        HttpXmlError::new(
            HttpXmlFailureKind::InvalidMultipart,
            "CXML_HTTP_MISSING_CID",
        )
    })?;
    Ok((ct, cid, transfer_encoding, headers))
}
