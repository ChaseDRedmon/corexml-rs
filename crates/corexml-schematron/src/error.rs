//! Error types for bounded ISO Schematron compilation and validation.

use thiserror::Error;

/// Failure classification for ISO Schematron compilation and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchematronFailureKind {
    /// Input schema or instance XML was malformed or violated strict XML rules (e.g. DTD).
    SyntaxError,
    /// Schema structure violated ISO Schematron constraints.
    InvalidSchema,
    /// Requested `@queryBinding` (e.g. `xslt2`, `xslt3`, or unregistered `xpath2`) is unsupported.
    UnsupportedQueryBinding,
    /// `<include href="..."/>` could not be resolved offline.
    UnresolvedInclude,
    /// Cycle detected in `<include>` or abstract rule/pattern expansion.
    CycleDetected,
    /// Requested phase ID was not declared in the schema.
    UnknownPhase,
    /// `<active pattern="..."/>` referenced an unknown pattern ID.
    UnknownPattern,
    /// `<extends rule="..."/>` referenced an unknown abstract rule ID.
    UnknownAbstractRule,
    /// XPath / query expression failed to compile.
    ExpressionCompileError,
    /// XPath / query expression failed during validation.
    ExpressionEvaluationError,
    /// Configured compilation or validation quota exceeded.
    LimitExceeded,
}

/// Privacy-safe error returned by `corexml-schematron`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{failure_code}] {message}")]
pub struct SchematronError {
    /// Failure classification.
    pub kind: SchematronFailureKind,
    /// Stable machine-readable error code (e.g. `CXML_SCH_UNSUPPORTED_QUERY_BINDING`).
    pub failure_code: &'static str,
    /// Static or bounded diagnostic description.
    pub message: String,
}

impl SchematronError {
    /// Constructs a new [`SchematronError`].
    #[must_use]
    pub fn new(
        kind: SchematronFailureKind,
        failure_code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            failure_code,
            message: message.into(),
        }
    }
}
