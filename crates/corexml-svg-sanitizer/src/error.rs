//! Privacy-safe error types for `corexml-svg-sanitizer`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Failure classification for fail-closed SVG sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SvgSanitizationFailureKind {
    /// Malformed XML or invalid UTF-8/BOM encoding.
    InvalidXml,
    /// DTD declaration rejected fail-closed.
    DtdProhibited,
    /// Root element is not `<svg>`.
    InvalidRoot,
    /// Duplicate `id` attribute collision detected.
    DuplicateId,
    /// Cyclic `<use>` reference detected.
    UseCycleDetected,
    /// Exponential `<use>` DAG expansion exceeded safe bounds.
    UseExpansionBomb,
    /// Input byte, element, attribute, or depth limit exceeded.
    LimitExceeded,
}

/// Privacy-safe SVG sanitization error (never echoes raw SVG markup).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("SVG sanitization error ({kind:?}): {code}")]
pub struct SvgSanitizationError {
    /// Structured failure kind.
    pub kind: SvgSanitizationFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl SvgSanitizationError {
    /// Constructs a new [`SvgSanitizationError`].
    #[must_use]
    pub const fn new(kind: SvgSanitizationFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlProcessingError> for SvgSanitizationError {
    fn from(err: XmlProcessingError) -> Self {
        match err.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                Self::new(SvgSanitizationFailureKind::DtdProhibited, "CXML_SVG_DTD")
            }
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                Self::new(SvgSanitizationFailureKind::LimitExceeded, "CXML_SVG_LIMIT")
            }
            _ => Self::new(SvgSanitizationFailureKind::InvalidXml, "CXML_SVG_INVALID"),
        }
    }
}
