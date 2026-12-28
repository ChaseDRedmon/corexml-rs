//! Privacy-safe error types for `corexml-linking`.

use thiserror::Error;

/// Failure classification for XLink, XPointer, fragment resolution, and external link checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkingFailureKind {
    /// Malformed XML input.
    InvalidXml,
    /// DTD declaration rejected fail-closed.
    DtdProhibited,
    /// Duplicate `xml:id` or custom ID attribute encountered.
    DuplicateId,
    /// Malformed or unsupported XPointer fragment syntax.
    InvalidXPointer,
    /// Cycle detected while traversing an XLink graph.
    CycleDetected,
    /// Graph size, traversal depth, or visited-path expansion limit exceeded.
    LimitExceeded,
    /// External link denied by policy (e.g., `DenyAllLinkPolicy` or unallowlisted host/scheme).
    ExternalLinkDenied,
    /// External link target resolved to a blocked loopback, private, link-local, or ULA IP.
    SsrfBlocked,
}

/// Privacy-safe linking error (never echoes raw document payloads or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("Linking error ({kind:?}): {code}")]
pub struct LinkingError {
    /// Structured failure kind.
    pub kind: LinkingFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl LinkingError {
    /// Constructs a new [`LinkingError`].
    #[must_use]
    pub const fn new(kind: LinkingFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}
