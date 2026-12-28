//! ITAR privacy-safe error types and structured diagnostics for `corexml-s1000d`.

use thiserror::Error;

/// Failure categories emitted by `corexml-s1000d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S1000DFailureKind {
    /// Invalid DMC, PMC, or ICN identifier syntax.
    InvalidIdentifier,
    /// Malformed XML structure or unexpected element.
    InvalidXml,
    /// Prohibited DTD declaration or entity expansion.
    DtdProhibited,
    /// Configured byte, depth, node, rule, or alternate quota exceeded.
    LimitExceeded,
    /// Duplicate identifier, attribute, or element where unique occurrence is required.
    DuplicateElement,
    /// Missing required element or attribute content.
    MissingRequiredContent,
    /// Cycle detected in `<brexDmRef>` inheritance chain.
    BrexCycleDetected,
    /// `<brexDmRef>` chain exceeded `max_brex_depth`.
    BrexDepthExceeded,
    /// Referenced BREX data module could not be resolved offline.
    BrexReferenceNotFound,
    /// Prohibited XSLT binding or element detected.
    XsltProhibited,
    /// Invalid XPath expression in BREX rule.
    InvalidXPath,
    /// External network URI reference rejected fail-closed.
    ExternalReferenceProhibited,
    /// Path traversal, symlink, or root-boundary escape blocked.
    PathTraversalBlocked,
    /// Requested CSDB asset or data module was not found.
    AssetNotFound,
    /// Invalid ZIP container or package layout.
    InvalidPackage,
    /// Invalid ACT/CCT/PCT or `<applic>` syntax or reference.
    InvalidApplicability,
    /// Invalid or rejected SVG graphic ICN.
    InvalidGraphic,
}

/// Structured diagnostic emitted by BREX or CSDB validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1000DDiagnostic {
    /// Failure category.
    pub kind: S1000DFailureKind,
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Privacy-safe diagnostic message.
    pub message: String,
    /// Optional zero-based BREX rule index.
    pub rule_index: Option<usize>,
    /// Optional matching element local name.
    pub element_name: Option<String>,
}

impl S1000DDiagnostic {
    /// Constructs a new [`S1000DDiagnostic`].
    #[must_use]
    pub fn new(
        kind: S1000DFailureKind,
        code: impl Into<String>,
        message: impl Into<String>,
        rule_index: Option<usize>,
        element_name: Option<String>,
    ) -> Self {
        Self {
            kind,
            code: code.into(),
            message: message.into(),
            rule_index,
            element_name,
        }
    }
}

/// Error returned by `corexml-s1000d` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct S1000DError {
    /// Machine-readable failure category.
    pub kind: S1000DFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Privacy-safe diagnostic description.
    pub message: String,
}

impl S1000DError {
    /// Constructs a new [`S1000DError`].
    #[must_use]
    pub fn new(kind: S1000DFailureKind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }
}
