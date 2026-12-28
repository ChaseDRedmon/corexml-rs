//! Error categories, error type, and resource quotas for `corexml-codelists`.

use thiserror::Error;

/// Categorizes failures produced by [`crate::GenericodeReader`], [`crate::CvaCompiler`], and
/// [`crate::CvaValidator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeListsFailureKind {
    /// Malformed XML or invalid genericode/CVA syntax.
    SyntaxError,
    /// A DTD declaration or entity expansion attempt was rejected.
    DtdProhibited,
    /// A configured byte, depth, row, column, context, or diagnostic limit was exceeded.
    LimitExceeded,
    /// The document structure or required attribute violated genericode or CVA rules.
    InvalidDocument,
    /// CVA compilation failed (missing value list, invalid XPath, or cyclic include).
    CompilationError,
    /// An unsupported feature such as an XSLT query binding was requested.
    UnsupportedFeature,
}

/// Error returned when parsing, compiling, or validating genericode or CVA documents fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct CodeListsError {
    /// Machine-readable failure category.
    pub kind: CodeListsFailureKind,
    /// Privacy-safe diagnostic description.
    pub message: String,
}

impl CodeListsError {
    /// Creates a new [`CodeListsError`].
    #[must_use]
    pub fn new(kind: CodeListsFailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Resource limits and diagnostic options for reading OASIS genericode 1.0 (`.gc`) documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeListOptions {
    /// Maximum permitted UTF-8 document byte size (default 64 MiB).
    pub max_bytes: usize,
    /// Maximum permitted XML nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum permitted column definitions (default 256).
    pub max_columns: usize,
    /// Maximum permitted rows (default 500,000).
    pub max_rows: usize,
    /// Maximum permitted values per row (default 256).
    pub max_values_per_row: usize,
    /// Maximum permitted string length per cell or identifier in bytes (default 16,384).
    pub max_string_length: usize,
    /// When `true`, omits raw input values from error diagnostics.
    pub privacy_safe_diagnostics: bool,
}

impl Default for CodeListOptions {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_columns: 256,
            max_rows: 500_000,
            max_values_per_row: 256,
            max_string_length: 16_384,
            privacy_safe_diagnostics: false,
        }
    }
}

impl CodeListOptions {
    /// Validates that every configured quota is strictly positive.
    pub fn validate(&self) -> Result<(), CodeListsError> {
        if self.max_bytes == 0
            || self.max_depth == 0
            || self.max_columns == 0
            || self.max_rows == 0
            || self.max_values_per_row == 0
            || self.max_string_length == 0
        {
            return Err(CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                "CodeListOptions limits must all be positive.",
            ));
        }
        Ok(())
    }
}
