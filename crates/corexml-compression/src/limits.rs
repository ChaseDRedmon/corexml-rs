//! Security and DoS-prevention bounds for `corexml-compression`.

use crate::error::{CompressionError, CompressionFailureKind};

/// Bounded limits enforced across streaming Zstandard XML encoding and decoding.
#[derive(Debug, Clone, PartialEq)]
pub struct ZstdXmlLimits {
    /// Maximum total decompressed bytes across all frames (default 16 MiB).
    pub max_decompressed_bytes: u64,
    /// Maximum compressed input bytes accepted (default 16 MiB).
    pub max_compressed_bytes: u64,
    /// Maximum live decompressed-to-compressed ratio (default `100.0`).
    pub max_compression_ratio: f64,
    /// Maximum decoder window log2 (default `24`, i.e. 16 MiB window).
    pub max_window_log2: u32,
    /// Maximum single directory fragment bytes before compression (default 4 MiB).
    pub max_fragment_bytes: usize,
    /// Zstandard compression level (default `3`).
    pub compression_level: i32,
}

impl Default for ZstdXmlLimits {
    fn default() -> Self {
        Self {
            max_decompressed_bytes: 16 * 1024 * 1024,
            max_compressed_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 100.0,
            max_window_log2: 24,
            max_fragment_bytes: 4 * 1024 * 1024,
            compression_level: 3,
        }
    }
}

impl ZstdXmlLimits {
    /// Validates that all configured limits are positive and within safe bounds.
    pub fn validate(&self) -> Result<(), CompressionError> {
        if self.max_decompressed_bytes == 0
            || self.max_compressed_bytes == 0
            || !self.max_compression_ratio.is_finite()
            || self.max_compression_ratio <= 0.0
            || self.max_window_log2 < 10
            || self.max_window_log2 > 31
            || self.max_fragment_bytes == 0
        {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_INVALID_LIMIT",
            ));
        }
        Ok(())
    }
}
