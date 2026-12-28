//! Resource and security limits enforced across `corexml-zip`.

use crate::error::{ZipError, ZipFailureKind};

/// DoS-prevention limits enforced by [`crate::XmlZipPackageReader`], [`crate::XmlZipPackageWriter`],
/// and [`crate::OpcPackageReader`].
#[derive(Debug, Clone, PartialEq)]
pub struct XmlZipPackageLimits {
    /// Maximum entries permitted in the central directory (default `10_000`).
    pub max_entries: usize,
    /// Maximum decompressed bytes permitted for a single entry (default 64 MiB).
    pub max_entry_bytes: u64,
    /// Maximum aggregate decompressed bytes read across all entries (default 256 MiB).
    pub max_total_bytes: u64,
    /// Maximum allowed decompressed-to-compressed ratio per entry (default `100.0`).
    pub max_compression_ratio: f64,
    /// Maximum allowed entry path length in UTF-8 bytes (default `512`).
    pub max_path_length: usize,
    /// Allow zero-byte stored directory entries ending in `'/'` (default `true`).
    pub allow_directory_entries: bool,
    /// Allow nested archive extensions (`.zip`, `.docx`, `.kmz`, `.asice`, etc.; default `false`).
    pub allow_nested_archives: bool,
}

impl Default for XmlZipPackageLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_entry_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_compression_ratio: 100.0,
            max_path_length: 512,
            allow_directory_entries: true,
            allow_nested_archives: false,
        }
    }
}

impl XmlZipPackageLimits {
    /// Validates that all configured limits are positive and finite.
    pub fn validate(&self) -> Result<(), ZipError> {
        if self.max_entries == 0
            || self.max_entry_bytes == 0
            || self.max_total_bytes == 0
            || self.max_path_length == 0
            || !self.max_compression_ratio.is_finite()
            || self.max_compression_ratio <= 0.0
        {
            return Err(ZipError::new(
                ZipFailureKind::LimitExceeded,
                "CXML_ZIP_INVALID_LIMIT",
            ));
        }
        Ok(())
    }
}
