//! Error types for the opt-in `corexml-dtd-infoset` adapter.

use thiserror::Error;

/// Failure categories returned by `corexml-dtd-infoset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DtdInfosetFailureKind {
    /// Syntax error inside a DTD declaration or `<!DOCTYPE>` header.
    MalformedDtd,
    /// An internal DTD subset was encountered when `allow_internal_subset` is `false`.
    DtdNotAllowed,
    /// External DTD or parameter/general entity rejected (no resolver, unmapped, or forbidden URI).
    ExternalResourceRejected,
    /// OASIS catalog policy, traversal, cycle, or symlink violation.
    CatalogError,
    /// Entity expansion exceeded character, depth, or declaration limits (e.g., Billion Laughs).
    EntityExpansionLimitExceeded,
    /// Cyclic entity reference detected.
    CyclicEntityReference,
    /// Attempted to shadow or redefine predefined XML entities (`lt`, `gt`, `amp`, `apos`, `quot`).
    PredefinedEntityShadowing,
    /// Reference to an undeclared or unparsed (`NDATA`) entity.
    UnknownEntityReference,
    /// Violation of XML 1.0 §2.9 `standalone="yes"` rules.
    StandaloneViolation,
    /// Materialized DTD-free output exceeded `max_output_bytes`.
    OutputLimitExceeded,
    /// Malformed XML instance markup or invalid encoding.
    MalformedXml,
    /// Validation error constructing a [`crate::DtdNamedEntityTable`].
    InvalidEntityTable,
    /// Invalid option configuration.
    InvalidOptions,
}

/// Error returned by `corexml-dtd-infoset` (host filesystem paths are never leaked).
#[derive(Debug, Clone, Error)]
#[error("{message} ({code})")]
pub struct DtdInfosetError {
    /// Structured failure category.
    pub kind: DtdInfosetFailureKind,
    /// Machine-readable diagnostic code.
    pub code: &'static str,
    /// 1-based line number (`0` if unavailable).
    pub line: u32,
    /// 1-based column number (`0` if unavailable).
    pub column: u32,
    /// Human-readable error message.
    pub message: String,
}

impl DtdInfosetError {
    /// Creates a new [`DtdInfosetError`] without source coordinates.
    #[must_use]
    pub fn new(
        kind: DtdInfosetFailureKind,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code,
            line: 0,
            column: 0,
            message: message.into(),
        }
    }

    /// Creates a new [`DtdInfosetError`] with 1-based source coordinates.
    #[must_use]
    pub fn at(
        kind: DtdInfosetFailureKind,
        code: &'static str,
        line: u32,
        column: u32,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code,
            line,
            column,
            message: message.into(),
        }
    }
}
