//! Error types and structured diagnostics for W3C XSD 1.0 compilation and validation.

use thiserror::Error;

/// Severity of an XSD 1.0 schema validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSchemaSeverity {
    /// Validation error causing the instance document to fail validation.
    Error,
    /// Non-fatal validation warning.
    Warning,
}

/// Machine-readable diagnostic codes matching CoreXml's `XmlSchemaErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSchemaErrorCode {
    /// Schema compilation failed (invalid XSD syntax, unresolved ref, UPA violation, or redefine).
    SchemaCompileError,
    /// Input XML document is not well-formed.
    XmlSyntaxError,
    /// No global element declaration matched the document root element.
    UnknownRootElement,
    /// Unexpected child element encountered in the current content model.
    UnexpectedElement,
    /// Required child element missing before the parent closed.
    MissingRequiredElement,
    /// Child element exceeded its declared `maxOccurs` bound.
    TooManyElements,
    /// Required attribute missing.
    MissingRequiredAttribute,
    /// Attribute declared `use="prohibited"` was present.
    ProhibitedAttribute,
    /// Undeclared attribute rejected by wildcard policy.
    UnexpectedAttribute,
    /// Attribute value failed lexical or datatype validation.
    InvalidAttributeValue,
    /// Element text content failed lexical or datatype validation.
    InvalidSimpleValue,
    /// Simple-type value violated a constraining facet.
    FacetViolation,
    /// Simple-type value did not match an `xs:pattern` facet.
    PatternMismatch,
    /// Simple-type value was not in the `xs:enumeration` value space.
    EnumerationMismatch,
    /// Element or attribute value did not match its `fixed` constraint.
    FixedValueMismatch,
    /// Disallowed `xsi:nil` or non-empty content inside a nilled element.
    NilViolation,
    /// Unknown, blocked, or non-derived `xsi:type`.
    InvalidXsiType,
    /// Abstract element or abstract type instantiated directly.
    AbstractTypeOrElement,
    /// Non-whitespace text inside an element-only or empty complex type.
    ContentNotAllowed,
    /// `xs:key` missing/nilled field or duplicate key tuple.
    KeyConstraintViolation,
    /// Duplicate `xs:unique` field tuple.
    UniqueConstraintViolation,
    /// `xs:keyref` did not match any key/unique tuple in scope.
    KeyRefConstraintViolation,
    /// Duplicate `xs:ID` value inside the document.
    DuplicateId,
    /// `xs:IDREF` / `xs:IDREFS` token did not match any `xs:ID`.
    UnresolvedIdRef,
    /// Configured compilation or validation quota exceeded.
    LimitExceeded,
}

/// Compilation error returned by `XmlSchemaSet` / `XmlCompiledSchema::compile`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code:?}] {message}")]
pub struct XmlSchemaError {
    /// Machine-readable error code.
    pub code: XmlSchemaErrorCode,
    /// Privacy-safe static diagnostic message.
    pub message: String,
    /// 1-indexed line number if available (`0` otherwise).
    pub line: u32,
    /// 1-indexed column number if available (`0` otherwise).
    pub column: u32,
}

impl XmlSchemaError {
    /// Creates a new [`XmlSchemaError`].
    #[must_use]
    pub fn new(code: XmlSchemaErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            line: 0,
            column: 0,
        }
    }

    /// Creates a new [`XmlSchemaError`] with 1-indexed coordinates.
    #[must_use]
    pub fn at(
        code: XmlSchemaErrorCode,
        message: impl Into<String>,
        line: u32,
        column: u32,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            line,
            column,
        }
    }
}

/// Structured validation finding emitted during streaming XSD 1.0 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSchemaValidationDiagnostic {
    /// Finding severity.
    pub severity: XmlSchemaSeverity,
    /// Machine-readable error code.
    pub error_code: XmlSchemaErrorCode,
    /// Diagnostic explanation.
    pub message: String,
    /// 1-indexed source line number (`0` if unavailable).
    pub line: u32,
    /// 1-indexed source column number (`0` if unavailable).
    pub column: u32,
    /// 0-indexed byte offset in the input stream.
    pub byte_offset: usize,
    /// Element/attribute path (e.g. `/ClinicalDocument[1]/@classCode`).
    pub path: String,
    /// Violated XSD rule identifier.
    pub schema_rule: &'static str,
}

/// Aggregated result of validating an XML instance against an XSD schema.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlSchemaValidationResult {
    /// Emitted diagnostics (bounded by `max_diagnostics`).
    pub diagnostics: Vec<XmlSchemaValidationDiagnostic>,
    /// `true` if additional diagnostics were suppressed due to `max_diagnostics`.
    pub truncated: bool,
}

impl XmlSchemaValidationResult {
    /// Returns `true` when zero error diagnostics were recorded.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.diagnostics
            .iter()
            .all(|d| d.severity != XmlSchemaSeverity::Error)
    }
}
