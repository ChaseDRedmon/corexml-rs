//! Privacy-safe XML security errors mirroring CoreXml's `XmlSecurityFailureKind` and
//! `XmlSecurityException`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Exact 10 failure categories from CoreXml's `XmlSecurityFailureKind`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSecurityFailureKind {
    /// Malformed, truncated, or prohibited XML input (such as DTDs).
    InvalidInput,
    /// Configured byte, structural, cryptographic, or aggregate work limit exceeded.
    LimitExceeded,
    /// Message structure, transforms, or reference form violates the selected profile.
    ProfileMismatch,
    /// Multiple matching elements or duplicate ID attributes make the target ambiguous.
    AmbiguousTarget,
    /// Expected target element or signature was not found at the required location.
    TargetNotFound,
    /// Algorithm URI or parameter set is outside the profile allowlist.
    UnsupportedAlgorithm,
    /// Current platform or cryptographic provider does not support the required algorithm.
    UnsupportedProvider,
    /// Signer did not satisfy the caller-supplied trust policy.
    UntrustedSigner,
    /// Cryptographic signature verification or authenticated decryption failed.
    AuthenticationFailed,
    /// Bounded concurrent security operation gate is saturated.
    ConcurrencyLimitExceeded,
}

impl XmlSecurityFailureKind {
    /// Returns a constant, privacy-safe message containing zero keys, tokens, or PHI.
    #[must_use]
    pub const fn safe_message(self) -> &'static str {
        match self {
            Self::InvalidInput => {
                "The XML security input is invalid or uses a prohibited construct."
            }
            Self::LimitExceeded => "The XML security input exceeded a configured resource limit.",
            Self::ProfileMismatch => {
                "The XML message does not satisfy the required security profile."
            }
            Self::AmbiguousTarget => "The XML security target or identifier is ambiguous.",
            Self::TargetNotFound => "The required XML security target was not found.",
            Self::UnsupportedAlgorithm => {
                "The XML message specifies an algorithm not permitted by the security profile."
            }
            Self::UnsupportedProvider => {
                "The required cryptographic provider or algorithm is unavailable on this platform."
            }
            Self::UntrustedSigner => "The XML signer did not satisfy the configured trust policy.",
            Self::AuthenticationFailed => "XML cryptographic authentication failed.",
            Self::ConcurrencyLimitExceeded => {
                "The configured concurrent XML security admission limit was exceeded."
            }
        }
    }
}

/// Fail-closed XML security error carrying a constant telemetry code and privacy-safe message.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {}", self.kind.safe_message())]
pub struct XmlSecurityError {
    /// Failure category.
    pub kind: XmlSecurityFailureKind,
    /// Constant diagnostic code suitable for telemetry without exposing sensitive data.
    pub code: &'static str,
}

impl XmlSecurityError {
    /// Creates a new [`XmlSecurityError`].
    #[must_use]
    pub const fn new(kind: XmlSecurityFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlProcessingError> for XmlSecurityError {
    fn from(err: XmlProcessingError) -> Self {
        match err.kind {
            XmlProcessingFailureKind::MaxDepthExceeded => Self::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_DEPTH",
            ),
            XmlProcessingFailureKind::MaxAttributesExceeded => Self::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_ATTRIBUTES",
            ),
            XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => Self::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_NAMESPACES",
            ),
            XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded => Self::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_READER",
            ),
            XmlProcessingFailureKind::DtdProhibited => Self::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_DTD_PROHIBITED",
            ),
            _ => Self::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MALFORMED_XML",
            ),
        }
    }
}
