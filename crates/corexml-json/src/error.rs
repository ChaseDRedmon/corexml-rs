//! Error types for bounded XML↔JSON transcoding.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Classification of `corexml-json` transcoding failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlJsonErrorKind {
    /// Underlying XML reader/writer failure.
    XmlProcessing,
    /// Document Type Definition (DTD) was rejected.
    DtdProhibited,
    /// Processing instruction (`<?...?>`) was rejected.
    ProcessingInstructionProhibited,
    /// Input JSON failed strict RFC 8259 syntax validation.
    JsonSyntax,
    /// Non-finite number (`NaN`, `Infinity`, `-Infinity`) was rejected.
    NonFiniteNumber,
    /// NUL byte (`\0` / `\u0000` / `&#0;`) smuggling attempt was rejected.
    NulSmuggling,
    /// Character disallowed in XML 1.0 was encountered.
    IllegalCharacter,
    /// Duplicate JSON object key or duplicate non-repeating XML member.
    DuplicateKey,
    /// Configured byte, depth, element, attribute, or token limit exceeded.
    LimitExceeded,
    /// Invalid transcoding options configuration.
    InvalidOptions,
    /// Schema-guided transcoding validation failure.
    SchemaViolation,
    /// FHIR R4 Directory profile validation failure.
    FhirViolation,
}

/// Privacy-safe error returned by `corexml-json`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct XmlJsonError {
    /// Failure classification.
    pub kind: XmlJsonErrorKind,
    /// Static or bounded diagnostic message.
    pub message: String,
    /// 1-indexed line number when known (`0` otherwise).
    pub line: u32,
    /// 1-indexed column number when known (`0` otherwise).
    pub column: u32,
}

impl XmlJsonError {
    /// Creates a new [`XmlJsonError`].
    #[must_use]
    pub fn new(kind: XmlJsonErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: 0,
            column: 0,
        }
    }

    /// Creates a new [`XmlJsonError`] with 1-indexed coordinates.
    #[must_use]
    pub fn at(kind: XmlJsonErrorKind, message: impl Into<String>, line: u32, column: u32) -> Self {
        Self {
            kind,
            message: message.into(),
            line,
            column,
        }
    }
}

impl From<XmlProcessingError> for XmlJsonError {
    fn from(err: XmlProcessingError) -> Self {
        let kind = match err.kind {
            XmlProcessingFailureKind::DtdProhibited => XmlJsonErrorKind::DtdProhibited,
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                XmlJsonErrorKind::LimitExceeded
            }
            XmlProcessingFailureKind::IllegalCharacter => XmlJsonErrorKind::IllegalCharacter,
            XmlProcessingFailureKind::DuplicateAttribute => XmlJsonErrorKind::DuplicateKey,
            _ => XmlJsonErrorKind::XmlProcessing,
        };
        Self::at(kind, err.message, err.line, err.column)
    }
}
