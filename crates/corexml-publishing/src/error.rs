//! Error types and structured diagnostics for `corexml-publishing`.

use thiserror::Error;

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

pub(crate) fn check_offline_uri(uri: &str) -> Result<(), PublishingError> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("file://")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
    {
        return Err(PublishingError::new(
            PublishingFailureKind::NetworkSchemeProhibited,
            "Network or external URI scheme is prohibited in offline publishing mode.",
            Some(uri.to_owned()),
        ));
    }
    if uri.starts_with('/')
        || uri.starts_with('\\')
        || uri.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return Err(PublishingError::new(
            PublishingFailureKind::PathTraversal,
            "Absolute, backslash, or encoded traversal path is prohibited.",
            Some(uri.to_owned()),
        ));
    }
    Ok(())
}

pub(crate) fn resolve_relative_uri(base_uri: &str, href: &str) -> Result<String, PublishingError> {
    let clean = href.split('#').next().unwrap_or(href);
    check_offline_uri(clean)?;
    let base_dir = match base_uri.rfind('/') {
        Some(idx) => base_uri.get(..idx).unwrap_or(""),
        None => "",
    };
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in clean.split('/') {
        if seg.is_empty() || seg == "." {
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
    Ok(parts.join("/"))
}
