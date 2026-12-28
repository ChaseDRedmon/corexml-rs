//! Privacy-safe error types for `corexml-trivia`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Failure classification for trivia-preserving parsing and span patching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriviaFailureKind {
    /// Malformed XML or invalid UTF-8/BOM encoding.
    InvalidXml,
    /// DTD declaration rejected fail-closed.
    DtdProhibited,
    /// Configured byte, depth, attribute, or name limit exceeded.
    LimitExceeded,
    /// Two pending patch edits overlapped in byte range.
    OverlappingEdit,
    /// Requested element index or span is out of bounds.
    OutOfBoundsSpan,
    /// Inserted raw XML fragment was malformed or contained a DTD.
    InvalidFragment,
}

/// Privacy-safe trivia error (never echoes raw document bytes or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("Trivia error ({kind:?}): {code}")]
pub struct TriviaError {
    /// Structured failure kind.
    pub kind: TriviaFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl TriviaError {
    /// Constructs a new [`TriviaError`].
    #[must_use]
    pub const fn new(kind: TriviaFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlProcessingError> for TriviaError {
    fn from(err: XmlProcessingError) -> Self {
        match err.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                Self::new(TriviaFailureKind::DtdProhibited, "CXML_TRIVIA_DTD")
            }
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                Self::new(TriviaFailureKind::LimitExceeded, "CXML_TRIVIA_LIMIT")
            }
            _ => Self::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_INVALID_XML"),
        }
    }
}
