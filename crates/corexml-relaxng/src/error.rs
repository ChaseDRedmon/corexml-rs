//! Diagnostics, validation results, and compilation errors for `corexml-relaxng`.

use std::fmt;

use thiserror::Error;

/// Severity of a RELAX NG or NVDL diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelaxNgSeverity {
    /// Validation or grammar error.
    Error,
    /// Non-fatal warning (for example, ambiguity detection).
    Warning,
}

/// Machine-readable RELAX NG error codes aligned with `CoreXml.RelaxNg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelaxNgErrorCode {
    /// No error.
    None,
    /// General schema compilation error.
    SchemaCompileError,
    /// Malformed XML schema or instance syntax.
    XmlSyntaxError,
    /// Malformed RELAX NG Compact (`.rnc`) syntax.
    CompactSyntaxError,
    /// An external resource or include could not be resolved offline.
    UnresolvedResource,
    /// Cyclic include, externalRef, or unguarded recursive pattern reference.
    CyclicReference,
    /// Violation of ISO/IEC 19757-2 §7 grammar restrictions.
    InvalidGrammarRestriction,
    /// Ambiguous `<choice>` branches with overlapping element name classes.
    AmbiguousGrammar,
    /// Encountered an unexpected element.
    UnexpectedElement,
    /// Missing required child element(s).
    MissingRequiredElement,
    /// Encountered an unexpected attribute.
    UnexpectedAttribute,
    /// Missing required attribute(s).
    MissingRequiredAttribute,
    /// Unexpected or disallowed text content.
    InvalidTextContent,
    /// Attribute value did not satisfy the expected pattern or datatype.
    InvalidAttributeValue,
    /// Text or token value did not satisfy the expected datatype or `<value>`.
    InvalidDatatypeValue,
    /// Content failed to match the active content model.
    ContentNotAllowed,
    /// A safety, size, depth, state, or step budget was exceeded.
    LimitExceeded,
}

/// Error returned during RELAX NG or NVDL schema compilation or resource resolution.
#[derive(Debug, Clone, Error)]
#[error("{message} ({code:?})")]
pub struct RelaxNgError {
    /// Error category.
    pub code: RelaxNgErrorCode,
    /// Optional 1-based line number.
    pub line: u32,
    /// Optional 1-based column number.
    pub column: u32,
    /// Optional sanitized schema URI.
    pub schema_uri: Option<String>,
    /// Human-readable error message.
    pub message: String,
}

impl RelaxNgError {
    /// Creates a new [`RelaxNgError`] without source location.
    #[must_use]
    pub fn new(code: RelaxNgErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            line: 0,
            column: 0,
            schema_uri: None,
            message: message.into(),
        }
    }

    /// Creates a new [`RelaxNgError`] with 1-based line/column and optional schema URI.
    #[must_use]
    pub fn at(
        code: RelaxNgErrorCode,
        line: u32,
        column: u32,
        schema_uri: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            line,
            column,
            schema_uri,
            message: message.into(),
        }
    }
}

/// Diagnostic emitted during RELAX NG compilation or instance validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaxNgDiagnostic {
    /// Severity level.
    pub severity: RelaxNgSeverity,
    /// Diagnostic code.
    pub error_code: RelaxNgErrorCode,
    /// Human-readable description.
    pub message: String,
    /// 1-based line number (`0` if unavailable).
    pub line: u32,
    /// 1-based column number (`0` if unavailable).
    pub column: u32,
    /// Byte offset (`0` if unavailable).
    pub byte_offset: u64,
    /// Element path where the diagnostic occurred.
    pub path: String,
    /// Rule or ISO/IEC 19757-2 section reference.
    pub rule: String,
}

impl fmt::Display for RelaxNgDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} {:?} at {}: {}",
            self.severity, self.error_code, self.path, self.message
        )
    }
}

/// Defaulted attribute reported when `collect_infoset_annotations` is enabled
/// (from `a:defaultValue` on RELAX NG `<attribute>` patterns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaxNgDefaultAttribute {
    /// Element path receiving the default attribute.
    pub path: String,
    /// Attribute namespace URI (empty string when unqualified).
    pub namespace_uri: String,
    /// Attribute local name.
    pub local_name: String,
    /// Default value from `a:defaultValue`.
    pub value: String,
}

impl fmt::Display for RelaxNgDefaultAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace_uri.is_empty() {
            write!(f, "{}@{}={:?}", self.path, self.local_name, self.value)
        } else {
            write!(
                f,
                "{}@{{{}}}{}={:?}",
                self.path, self.namespace_uri, self.local_name, self.value
            )
        }
    }
}

/// Result returned from validating an XML instance against a compiled [`crate::RelaxNgSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaxNgValidationResult {
    /// `true` iff no [`RelaxNgSeverity::Error`] diagnostics were emitted and `!truncated`.
    pub is_valid: bool,
    /// Diagnostics emitted (bounded by `max_diagnostics`).
    pub diagnostics: Vec<RelaxNgDiagnostic>,
    /// `true` when additional diagnostics were suppressed by `max_diagnostics`.
    pub truncated: bool,
    /// Opt-in `a:defaultValue` infoset annotations for omitted attributes.
    pub defaulted_attributes: Vec<RelaxNgDefaultAttribute>,
}

impl RelaxNgValidationResult {
    /// Constructs a valid, empty validation result.
    #[must_use]
    pub const fn valid() -> Self {
        Self {
            is_valid: true,
            diagnostics: Vec::new(),
            truncated: false,
            defaulted_attributes: Vec::new(),
        }
    }
}
