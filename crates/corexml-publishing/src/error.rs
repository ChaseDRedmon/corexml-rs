//! Error types, structured diagnostics, and offline virtual path confinement for
//! `corexml-publishing`.

use thiserror::Error;

const MAX_VIRTUAL_PATH_LENGTH: usize = 1_024;

/// Failure categories emitted by `corexml-publishing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishingFailureKind {
    /// Malformed XML or unexpected root element.
    InvalidXml,
    /// Prohibited DTD declaration or entity expansion.
    DtdProhibited,
    /// Prohibited relative path traversal (`..`), absolute path, or backslash.
    PathTraversal,
    /// Prohibited network URI scheme (`http://`, `https://`, `file://`, etc.).
    NetworkSchemeProhibited,
    /// Cycle detected in DITA map/conref, DocBook XInclude, or assembly modules.
    CycleDetected,
    /// Configured byte, depth, topic, key, product, or expansion quota exceeded.
    LimitExceeded,
    /// Referenced topic, resource, or key could not be resolved offline.
    UnresolvedReference,
    /// Duplicate `<Header>`, `xml:id`, or resource identifier detected.
    DuplicateDefinition,
    /// Invalid or unsupported profile or option configuration.
    InvalidProfile,
}

/// Severity level for publishing validation diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishingDiagnosticSeverity {
    /// Blocking error.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational message.
    Information,
}

/// Structured publishing diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishingDiagnostic {
    /// Diagnostic severity.
    pub severity: PublishingDiagnosticSeverity,
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional logical URI or element location.
    pub location: Option<String>,
}

impl PublishingDiagnostic {
    /// Constructs a new [`PublishingDiagnostic`].
    #[must_use]
    pub fn new(
        severity: PublishingDiagnosticSeverity,
        code: impl Into<String>,
        message: impl Into<String>,
        location: Option<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            message: message.into(),
            location,
        }
    }
}

/// Error returned by `corexml-publishing` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct PublishingError {
    /// Failure category.
    pub kind: PublishingFailureKind,
    /// Diagnostic message.
    pub message: String,
    /// Optional logical URI or location.
    pub location: Option<String>,
}

impl PublishingError {
    /// Constructs a new [`PublishingError`].
    #[must_use]
    pub fn new(
        kind: PublishingFailureKind,
        message: impl Into<String>,
        location: Option<String>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            location,
        }
    }
}

fn looks_like_scheme_uri(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for &b in bytes.get(1..).unwrap_or(&[]) {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_percent_encoding(raw: &str, original: &str) -> Result<(), PublishingError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b < 0x20 || b == 0x7F {
            return Err(PublishingError::new(
                PublishingFailureKind::PathTraversal,
                "Reference contains control characters.",
                Some(original.to_owned()),
            ));
        }
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_nibble);
            let lo = bytes.get(i + 2).copied().and_then(hex_nibble);
            let (Some(h), Some(l)) = (hi, lo) else {
                return Err(PublishingError::new(
                    PublishingFailureKind::PathTraversal,
                    "Reference contains malformed percent-encoding.",
                    Some(original.to_owned()),
                ));
            };
            let decoded = (h << 4) | l;
            if decoded < 0x20
                || decoded == 0x7F
                || matches!(decoded, b'/' | b'\\' | b'.' | b'?' | b'#' | b':')
            {
                return Err(PublishingError::new(
                    PublishingFailureKind::PathTraversal,
                    "Percent-encoded control characters or path separators are prohibited.",
                    Some(original.to_owned()),
                ));
            }
            i = i.saturating_add(3);
            continue;
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

pub(crate) fn check_offline_uri(uri: &str) -> Result<(), PublishingError> {
    let trimmed = uri.trim();
    if trimmed.len() > MAX_VIRTUAL_PATH_LENGTH {
        return Err(PublishingError::new(
            PublishingFailureKind::LimitExceeded,
            format!("Reference exceeds max path length ({MAX_VIRTUAL_PATH_LENGTH})."),
            Some(trimmed.to_owned()),
        ));
    }
    if trimmed.starts_with("//") || looks_like_scheme_uri(trimmed) {
        return Err(PublishingError::new(
            PublishingFailureKind::NetworkSchemeProhibited,
            "Network or scheme URI is prohibited in offline publishing mode.",
            Some(trimmed.to_owned()),
        ));
    }
    if trimmed.contains('?') {
        return Err(PublishingError::new(
            PublishingFailureKind::PathTraversal,
            "Query strings are prohibited in offline publishing references.",
            Some(trimmed.to_owned()),
        ));
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.contains(':') {
        return Err(PublishingError::new(
            PublishingFailureKind::PathTraversal,
            "Absolute, drive-prefixed, or backslash path is prohibited.",
            Some(trimmed.to_owned()),
        ));
    }
    validate_percent_encoding(trimmed, trimmed)?;
    Ok(())
}

pub(crate) fn resolve_virtual_reference(
    base_uri: Option<&str>,
    href: &str,
) -> Result<(String, Option<String>), PublishingError> {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return Err(PublishingError::new(
            PublishingFailureKind::PathTraversal,
            "Reference is empty.",
            Some(href.to_owned()),
        ));
    }
    if trimmed.len() > MAX_VIRTUAL_PATH_LENGTH {
        return Err(PublishingError::new(
            PublishingFailureKind::LimitExceeded,
            format!("Reference exceeds max path length ({MAX_VIRTUAL_PATH_LENGTH})."),
            Some(trimmed.to_owned()),
        ));
    }

    let (path_part, fragment) = match trimmed.split_once('#') {
        Some((p, f)) => (p, Some(f.to_owned())),
        None => (trimmed, None),
    };

    if path_part.is_empty() {
        if let Some(base) = base_uri
            && !base.is_empty()
        {
            return Ok((base.to_owned(), fragment));
        }
        return Err(PublishingError::new(
            PublishingFailureKind::UnresolvedReference,
            "Fragment-only reference has no base URI.",
            Some(href.to_owned()),
        ));
    }

    check_offline_uri(path_part)?;

    let base_dir = match base_uri {
        Some(base) => match base.rfind('/') {
            Some(idx) => base.get(..idx).unwrap_or(""),
            None => "",
        },
        None => "",
    };
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in path_part.split('/') {
        if seg.is_empty() {
            return Err(PublishingError::new(
                PublishingFailureKind::PathTraversal,
                "Reference contains an empty path segment.",
                Some(href.to_owned()),
            ));
        }
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(PublishingError::new(
                    PublishingFailureKind::PathTraversal,
                    "Relative URI escapes base root directory.",
                    Some(href.to_owned()),
                ));
            }
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(PublishingError::new(
            PublishingFailureKind::UnresolvedReference,
            "Relative URI resolved to empty path.",
            Some(href.to_owned()),
        ));
    }
    let joined = parts.join("/");
    if joined.len() > MAX_VIRTUAL_PATH_LENGTH {
        return Err(PublishingError::new(
            PublishingFailureKind::LimitExceeded,
            format!("Resolved reference exceeds max path length ({MAX_VIRTUAL_PATH_LENGTH})."),
            Some(href.to_owned()),
        ));
    }
    Ok((joined, fragment))
}
