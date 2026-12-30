//! Offline URI normalization, scheme prohibition, path-traversal guards, and filesystem jail.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use corexml_core::ScrubbedBuf;

use crate::error::{XmlCatalogError, XmlCatalogFailureKind};
use crate::options::has_windows_drive_prefix;

/// Validates a catalog target URI/path, rejecting NUL bytes, controls, UNC paths, Windows drive
/// prefixes, and all remote/network URI schemes (`http:`, `https:`, `ftp:`, `data:`, etc.).
pub(crate) fn validate_confined_uri(raw: &str) -> Result<(), XmlCatalogError> {
    if raw.is_empty() {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidUri,
            "CXML_CAT_EMPTY_URI",
            "Catalog target URI must not be empty.",
        ));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidUri,
            "CXML_CAT_CONTROL_CHAR",
            "Catalog target URI contains forbidden control or NUL characters.",
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") || has_windows_drive_prefix(raw) {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::UncPathProhibited,
            "CXML_CAT_UNC_OR_DRIVE",
            "UNC paths and Windows drive prefixes are prohibited.",
        ));
    }
    if let Some((scheme, _rest)) = split_uri_scheme(raw) {
        let lower = scheme.to_ascii_lowercase();
        if lower != "file" {
            return Err(XmlCatalogError::new(
                XmlCatalogFailureKind::NetworkSchemeProhibited,
                "CXML_CAT_SCHEME_PROHIBITED",
                "Remote or non-file URI scheme is prohibited in offline catalog resolution.",
            ));
        }
    }
    Ok(())
}

/// Checks whether `raw` begins with an RFC 3986 URI scheme (`scheme:...`) before any `/` or `?`.
pub(crate) fn split_uri_scheme(raw: &str) -> Option<(&str, &str)> {
    let colon = raw.find(':')?;
    let scheme = raw.get(..colon)?;
    if scheme.is_empty() || scheme.contains('/') || scheme.contains('?') || scheme.contains('#') {
        return None;
    }
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    let rest = raw.get(colon.saturating_add(1)..).unwrap_or("");
    Some((scheme, rest))
}

/// Resolves a relative target URI against an optional relative base URI while rejecting
/// scheme escapes, UNC/drive prefixes, and `..` traversal above root.
pub(crate) fn resolve_relative_uri(
    base_uri: Option<&str>,
    target: &str,
) -> Result<String, XmlCatalogError> {
    validate_confined_uri(target)?;

    // Reject file:// URIs with non-empty host authority (e.g. file://evil-host/share).
    if let Some((scheme, rest)) = split_uri_scheme(target)
        && scheme.eq_ignore_ascii_case("file")
    {
        let without_slashes = rest.strip_prefix("//").ok_or_else(|| {
            XmlCatalogError::new(
                XmlCatalogFailureKind::InvalidUri,
                "CXML_CAT_INVALID_FILE_URI",
                "Malformed file: URI in catalog.",
            )
        })?;
        let path_part = if let Some(after_localhost) = without_slashes
            .strip_prefix("localhost/")
            .or_else(|| without_slashes.strip_prefix("LOCALHOST/"))
        {
            after_localhost
        } else if let Some(stripped) = without_slashes.strip_prefix('/') {
            stripped
        } else {
            return Err(XmlCatalogError::new(
                XmlCatalogFailureKind::UncPathProhibited,
                "CXML_CAT_REMOTE_FILE_URI",
                "Remote authority in file: URI is prohibited.",
            ));
        };
        return normalize_relative_path(path_part);
    }

    if target.starts_with('/') || target.starts_with('\\') {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::PathTraversal,
            "CXML_CAT_ABSOLUTE_PATH",
            "Absolute filesystem paths are prohibited in confined catalog entries.",
        ));
    }

    let combined = match base_uri {
        Some(base) if !base.is_empty() => {
            let dir = match base.rfind('/') {
                Some(idx) => base.get(..idx.saturating_add(1)).unwrap_or(""),
                None => "",
            };
            format!("{dir}{target}")
        }
        _ => target.to_owned(),
    };
    normalize_relative_path(&combined)
}

/// Merges a relative URI reference against an optional base URI per RFC 3986 dot-segment removal,
/// leaving absolute URIs with explicit schemes standalone.
#[must_use]
pub fn resolve_base_uri(base_uri: Option<&str>, reference: &str) -> String {
    if reference.is_empty() {
        return base_uri.unwrap_or("").to_owned();
    }
    let Some(base) = base_uri.filter(|b| !b.is_empty()) else {
        return reference.to_owned();
    };
    if split_uri_scheme(reference).is_some()
        || reference.starts_with(r"\\")
        || reference.starts_with("//")
        || reference.starts_with('/')
        || reference.starts_with('\\')
        || has_windows_drive_prefix(reference)
    {
        return reference.to_owned();
    }
    if let Some(scheme_sep) = base.find("://") {
        let after = scheme_sep.saturating_add(3);
        let rest = base.get(after..).unwrap_or("");
        let (authority, base_path) = match rest.find('/') {
            Some(slash) => (
                base.get(..after.saturating_add(slash)).unwrap_or(base),
                rest.get(slash..).unwrap_or("/"),
            ),
            None => (base, "/"),
        };
        let dir = match base_path.rfind('/') {
            Some(idx) => base_path.get(..idx.saturating_add(1)).unwrap_or("/"),
            None => "/",
        };
        let merged = remove_dot_segments(&format!("{dir}{reference}"));
        if merged.starts_with('/') {
            format!("{authority}{merged}")
        } else {
            format!("{authority}/{merged}")
        }
    } else {
        let norm_base = base.replace('\\', "/");
        let dir = match norm_base.rfind('/') {
            Some(idx) => norm_base.get(..idx.saturating_add(1)).unwrap_or(""),
            None => "",
        };
        let norm_ref = reference.replace('\\', "/");
        remove_dot_segments(&format!("{dir}{norm_ref}"))
    }
}

fn remove_dot_segments(path: &str) -> String {
    let rooted = path.starts_with('/');
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
        } else {
            segs.push(seg);
        }
    }
    let mut out = String::new();
    if rooted {
        out.push('/');
    }
    out.push_str(&segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Normalizes a slash-separated relative path, rejecting `..` traversal escaping above root.
pub(crate) fn normalize_relative_path(path: &str) -> Result<String, XmlCatalogError> {
    if path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidUri,
            "CXML_CAT_CONTROL_CHAR",
            "Catalog path contains forbidden control or NUL characters.",
        ));
    }
    let normalized_sep = path.replace('\\', "/");
    if normalized_sep.starts_with('/') || has_windows_drive_prefix(&normalized_sep) {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::PathTraversal,
            "CXML_CAT_PATH_TRAVERSAL",
            "Catalog path must remain relative to the confined root directory.",
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in normalized_sep.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segments.pop().is_none() {
                return Err(XmlCatalogError::new(
                    XmlCatalogFailureKind::PathTraversal,
                    "CXML_CAT_PATH_TRAVERSAL",
                    "Catalog path traversal ('..') escapes confined root directory.",
                ));
            }
            continue;
        }
        if seg.contains('%') {
            // Check percent-encoded traversal sequences (`%2e%2e`, `%2f`, `%5c`).
            let decoded = percent_decode_strict(seg)?;
            if decoded == ".." || decoded == "." || decoded.contains('/') || decoded.contains('\\')
            {
                return Err(XmlCatalogError::new(
                    XmlCatalogFailureKind::PathTraversal,
                    "CXML_CAT_ENCODED_TRAVERSAL",
                    "Percent-encoded path traversal is prohibited.",
                ));
            }
        }
        segments.push(seg);
    }

    let trailing_slash = normalized_sep.ends_with('/') && !segments.is_empty();
    let mut out = segments.join("/");
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

fn percent_decode_strict(input: &str) -> Result<String, XmlCatalogError> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%' {
            let hi = bytes
                .get(i.saturating_add(1))
                .and_then(|&x| hex_val(x))
                .ok_or_else(|| {
                    XmlCatalogError::new(
                        XmlCatalogFailureKind::InvalidUri,
                        "CXML_CAT_BAD_PERCENT",
                        "Invalid percent-escape sequence in catalog path.",
                    )
                })?;
            let lo = bytes
                .get(i.saturating_add(2))
                .and_then(|&x| hex_val(x))
                .ok_or_else(|| {
                    XmlCatalogError::new(
                        XmlCatalogFailureKind::InvalidUri,
                        "CXML_CAT_BAD_PERCENT",
                        "Invalid percent-escape sequence in catalog path.",
                    )
                })?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(XmlCatalogError::new(
                    XmlCatalogFailureKind::PathTraversal,
                    "CXML_CAT_ENCODED_NUL",
                    "Percent-encoded NUL byte is prohibited in catalog path.",
                ));
            }
            out.push(decoded);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| {
        XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidUri,
            "CXML_CAT_BAD_UTF8_PATH",
            "Decoded catalog path is not valid UTF-8.",
        )
    })
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves `relative_uri` strictly inside `canonical_root`, rejecting `..` traversal and
/// symlink escapes pointing outside `canonical_root`.
pub(crate) fn confine_filesystem_path(
    canonical_root: &Path,
    relative_uri: &str,
) -> Result<Option<PathBuf>, XmlCatalogError> {
    let rel = resolve_relative_uri(None, relative_uri)?;
    let mut candidate = canonical_root.to_path_buf();
    for comp in Path::new(&rel).components() {
        match comp {
            Component::Normal(part) => candidate.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(XmlCatalogError::new(
                    XmlCatalogFailureKind::PathTraversal,
                    "CXML_CAT_PATH_TRAVERSAL",
                    "Catalog path escapes confined root directory.",
                ));
            }
        }
    }

    if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
        return Ok(None);
    }

    let resolved = fs::canonicalize(&candidate).map_err(|_| {
        XmlCatalogError::new(
            XmlCatalogFailureKind::SymlinkEscape,
            "CXML_CAT_SYMLINK_ERROR",
            "Failed to canonicalize catalog target path inside confined root.",
        )
    })?;
    if !resolved.starts_with(canonical_root) {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::SymlinkEscape,
            "CXML_CAT_SYMLINK_ESCAPE",
            "Symlink target escapes confined catalog root directory.",
        ));
    }
    Ok(Some(resolved))
}

/// Reads a bounded file into zero-on-drop [`ScrubbedBuf`], failing closed if length exceeds `max_bytes`.
pub(crate) fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
) -> Result<ScrubbedBuf, XmlCatalogError> {
    let file = File::open(path).map_err(|_| {
        XmlCatalogError::new(
            XmlCatalogFailureKind::IoError,
            "CXML_CAT_IO_OPEN",
            "Failed to open confined catalog resource.",
        )
    })?;
    let meta = file.metadata().map_err(|_| {
        XmlCatalogError::new(
            XmlCatalogFailureKind::IoError,
            "CXML_CAT_IO_META",
            "Failed to inspect confined catalog resource metadata.",
        )
    })?;
    if meta.len() > max_bytes as u64 {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::LimitExceeded,
            "CXML_CAT_LIMIT_BYTES",
            "Catalog resource exceeds max_catalog_bytes.",
        ));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0).min(max_bytes);
    let mut buf = ScrubbedBuf::with_capacity(cap);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut chunk = [0u8; 8192];
    loop {
        let n = limited.read(&mut chunk).map_err(|_| {
            XmlCatalogError::new(
                XmlCatalogFailureKind::IoError,
                "CXML_CAT_IO_READ",
                "Failed to read confined catalog resource.",
            )
        })?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(XmlCatalogError::new(
                XmlCatalogFailureKind::LimitExceeded,
                "CXML_CAT_LIMIT_BYTES",
                "Catalog resource exceeds max_catalog_bytes.",
            ));
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    }
    Ok(buf)
}
