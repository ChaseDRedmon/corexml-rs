//! Error types for bounded XML serialization and deserialization.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Classification of `corexml-serialization` failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSerializerErrorKind {
    /// Underlying `corexml-core` reader or writer failure.
    XmlProcessing,
    /// Document Type Definition (DTD) was rejected.
    DtdProhibited,
    /// Processing instruction (`<?...?>`) was rejected.
    ProcessingInstructionProhibited,
    /// Configured byte, depth, element, attribute, text, binary, or collection quota exceeded.
    LimitExceeded,
    /// Required element, attribute, or union variant was missing.
    MissingRequiredMember,
    /// Duplicate non-sequence element or attribute encountered.
    DuplicateMember,
    /// Unexpected element encountered while unknown members are disallowed.
    UnexpectedElement,
    /// Unexpected attribute encountered while unknown members are disallowed.
    UnexpectedAttribute,
    /// Invalid `xsi:nil` usage or non-empty content inside a nilled element.
    NilViolation,
    /// Invalid scalar lexical value or unexpected non-whitespace text.
    InvalidScalar,
    /// Enum variant or union tag not present in the closed allowlist.
    InvalidEnumVariant,
    /// Missing or disallowed polymorphic `xsi:type` / discriminator value.
    UnknownPolymorphicType,
    /// Non-finite floating-point value (`NaN` / `Infinity`) rejected.
    NonFiniteFloat,
    /// Unsupported Rust/serde shape for bounded XML encoding.
    UnsupportedShape,
    /// Invalid `z:Id` / `z:Ref` object reference graph (duplicate ID, missing target, non-empty ref, or type mismatch).
    ReferenceError,
    /// Custom error returned by `serde::Serialize` or `serde::Deserialize` implementations.
    Custom,
}

/// Privacy-safe error returned by `corexml-serialization` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct XmlSerializerError {
    /// Failure classification.
    pub kind: XmlSerializerErrorKind,
    /// Static or bounded diagnostic message.
    pub message: String,
    /// 1-indexed line number when known (`0` otherwise).
    pub line: u32,
    /// 1-indexed column number when known (`0` otherwise).
    pub column: u32,
}

impl XmlSerializerError {
    /// Creates a new [`XmlSerializerError`].
    #[cold]
    #[optimize(size)]
    #[must_use]
    pub fn new(kind: XmlSerializerErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: 0,
            column: 0,
        }
    }

    /// Creates a new [`XmlSerializerError`] with 1-indexed source coordinates.
    #[must_use]
    pub fn at(
        kind: XmlSerializerErrorKind,
        message: impl Into<String>,
        line: u32,
        column: u32,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            line,
            column,
        }
    }
}

impl From<XmlProcessingError> for XmlSerializerError {
    fn from(err: XmlProcessingError) -> Self {
        let kind = match err.kind {
            XmlProcessingFailureKind::DtdProhibited => XmlSerializerErrorKind::DtdProhibited,
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                XmlSerializerErrorKind::LimitExceeded
            }
            XmlProcessingFailureKind::DuplicateAttribute => XmlSerializerErrorKind::DuplicateMember,
            _ => XmlSerializerErrorKind::XmlProcessing,
        };
        Self::at(kind, err.message, err.line, err.column)
    }
}

#[cfg(feature = "serde")]
impl serde::ser::Error for XmlSerializerError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Self::new(XmlSerializerErrorKind::Custom, msg.to_string())
    }
}

#[cfg(feature = "serde")]
impl serde::de::Error for XmlSerializerError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Self::new(XmlSerializerErrorKind::Custom, msg.to_string())
    }
}
