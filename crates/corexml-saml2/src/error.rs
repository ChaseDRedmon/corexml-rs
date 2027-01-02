//! Privacy-safe error types for `corexml-saml2` (never echoes raw XML, assertions, or PHI).

use corexml_core::XmlProcessingError;
use corexml_crypto::{XmlSecurityError, XmlSecurityFailureKind};
use thiserror::Error;

/// High-level failure category for SAML 2.0 parsing, binding, metadata, and verification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Saml2FailureKind {
    /// Malformed XML, invalid timestamp, invalid ID, or invalid encoding.
    InvalidInput,
    /// Resource quota, compression bomb, or certificate cap exceeded.
    LimitExceeded,
    /// XMLDSig / XMLEnc / XSW / replay / query-ordering security violation.
    SecurityViolation,
    /// Untrusted issuer or signing/encryption key.
    UntrustedSigner,
    /// `NotBefore`, `NotOnOrAfter`, or `validUntil` check failed.
    ValidityWindowFailed,
    /// Previously observed assertion or response ID was replayed.
    ReplayDetected,
    /// Audience, recipient, `InResponseTo`, issuer, or status mismatch.
    ClaimMismatch,
    /// Disallowed or unsupported algorithm or binding.
    UnsupportedAlgorithm,
}

/// Privacy-safe SAML 2.0 error carrying only a failure kind and stable diagnostic code.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("SAML 2.0 error ({kind:?}): {code}")]
pub struct Saml2Error {
    /// Structured failure category.
    pub kind: Saml2FailureKind,
    /// Stable diagnostic code (safe for logs/telemetry).
    pub code: &'static str,
}

impl Saml2Error {
    /// Constructs a new privacy-safe [`Saml2Error`].
    #[must_use]
    pub const fn new(kind: Saml2FailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlSecurityError> for Saml2Error {
    fn from(err: XmlSecurityError) -> Self {
        let kind = match err.kind {
            XmlSecurityFailureKind::LimitExceeded => Saml2FailureKind::LimitExceeded,
            XmlSecurityFailureKind::UntrustedSigner => Saml2FailureKind::UntrustedSigner,
            XmlSecurityFailureKind::UnsupportedAlgorithm
            | XmlSecurityFailureKind::UnsupportedProvider => Saml2FailureKind::UnsupportedAlgorithm,
            XmlSecurityFailureKind::InvalidInput => Saml2FailureKind::InvalidInput,
            _ => Saml2FailureKind::SecurityViolation,
        };
        Self::new(kind, err.code)
    }
}

impl From<XmlProcessingError> for Saml2Error {
    fn from(err: XmlProcessingError) -> Self {
        Self::from(XmlSecurityError::from(err))
    }
}
