//! Privacy-safe error types for `corexml-as4`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use corexml_crypto::{XmlSecurityError, XmlSecurityFailureKind};
use thiserror::Error;

/// Failure category for OASIS ebMS 3.0 / AS4 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum As4FailureKind {
    /// Malformed XML, MIME framing, or timestamp.
    InvalidInput,
    /// DTD declaration or entity expansion rejected.
    DtdProhibited,
    /// Configured byte, part, property, or depth cap exceeded.
    LimitExceeded,
    /// Signature, decryption, or structural security failure.
    SecurityViolation,
    /// Duplicate `MessageId` rejected by replay cache.
    ReplayDetected,
    /// GZip bomb size or ratio limit exceeded.
    DecompressionBomb,
    /// NRR receipt `RefToMessageId` or reference digest mismatch.
    ReceiptMismatch,
    /// Disallowed or unsupported cryptographic algorithm.
    UnsupportedAlgorithm,
    /// Incoming message violated PMode policy.
    PModeMismatch,
}

/// Privacy-safe AS4 error (never echoes raw XML, payload bytes, or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("AS4 error ({kind:?}): {code}")]
pub struct As4Error {
    /// Structured failure category.
    pub kind: As4FailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl As4Error {
    /// Constructs a new [`As4Error`].
    #[must_use]
    pub const fn new(kind: As4FailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlSecurityError> for As4Error {
    fn from(err: XmlSecurityError) -> Self {
        let kind = match err.kind {
            XmlSecurityFailureKind::LimitExceeded => As4FailureKind::LimitExceeded,
            XmlSecurityFailureKind::UnsupportedAlgorithm
            | XmlSecurityFailureKind::UnsupportedProvider => As4FailureKind::UnsupportedAlgorithm,
            XmlSecurityFailureKind::InvalidInput => As4FailureKind::InvalidInput,
            _ => As4FailureKind::SecurityViolation,
        };
        Self::new(kind, err.code)
    }
}

impl From<XmlProcessingError> for As4Error {
    fn from(err: XmlProcessingError) -> Self {
        if err.kind == XmlProcessingFailureKind::DtdProhibited {
            return Self::new(As4FailureKind::DtdProhibited, "CXML_AS4_DTD_PROHIBITED");
        }
        Self::from(XmlSecurityError::from(err))
    }
}
