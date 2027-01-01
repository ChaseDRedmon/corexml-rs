//! Privacy-safe error types for `corexml-compression`.

use corexml_serialization::XmlSerializerError;
use thiserror::Error;

/// Failure classification for Zstandard XML compression and negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionFailureKind {
    /// Invalid limits, dictionary format, or empty input.
    InvalidInput,
    /// Malformed, truncated, or corrupt Zstandard / RFC 9842 frame.
    CorruptStream,
    /// Incremental decompressed byte count or live compression ratio cap exceeded.
    DecompressionBomb,
    /// RFC 9842 `dcz` dictionary header digest mismatch.
    DictionaryMismatch,
    /// Fragment or directory entry exceeded configured byte limit.
    LimitExceeded,
    /// Underlying XML serialization/deserialization failed.
    SerializationFailed,
    /// Malformed HTTP `Accept-Encoding` header.
    InvalidAcceptEncoding,
}

/// Privacy-safe compression error (never echoes raw XML or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("Compression error ({kind:?}): {code}")]
pub struct CompressionError {
    /// Structured failure kind.
    pub kind: CompressionFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl CompressionError {
    /// Constructs a new [`CompressionError`].
    #[must_use]
    pub const fn new(kind: CompressionFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlSerializerError> for CompressionError {
    fn from(_: XmlSerializerError) -> Self {
        Self::new(
            CompressionFailureKind::SerializationFailed,
            "CXML_ZSTD_SERDE_FAILED",
        )
    }
}
