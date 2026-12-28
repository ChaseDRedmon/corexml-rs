//! Error categories, diagnostics, and bounded package limits for `corexml-epub`.

use corexml_zip::XmlZipPackageLimits;
use thiserror::Error;

/// Failure categories emitted by [`crate::EpubPackage`], [`crate::EpubValidator`], and
/// [`crate::font_deobfuscator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EpubFailureKind {
    /// Invalid or non-stored-first `mimetype` entry.
    InvalidMimetype,
    /// Invalid or missing `META-INF/container.xml`.
    InvalidContainer,
    /// Prohibited path traversal, backslash, absolute path, or symlink.
    InvalidPath,
    /// Malformed or non-EPUB-3.x OPF package document.
    InvalidPackageDocument,
    /// Duplicate manifest or XML identifier.
    DuplicateId,
    /// Duplicate or case-colliding manifest `href`.
    DuplicateHref,
    /// Cycle detected in manifest `fallback` chain.
    FallbackCycle,
    /// Legacy DRM or unsupported algorithm rejected fail-closed.
    UnsupportedLegacyDrm,
    /// Encryption descriptor targets a forbidden OCF control entry.
    ForbiddenEncryptedEntry,
    /// General XML, SSRF, or signature security policy violation.
    SecurityViolation,
    /// Configured quota or bomb limit was exceeded.
    LimitExceeded,
    /// Invalid input supplied to non-cryptographic font de-obfuscation.
    InvalidFontDeobfuscationInput,
}

/// Severity of an [`EpubDiagnostic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EpubSeverity {
    /// Blocking validation failure.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational finding.
    Information,
}

/// Structured validation diagnostic produced by [`crate::EpubValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubDiagnostic {
    /// Diagnostic severity.
    pub severity: EpubSeverity,
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional archive-relative entry path where the finding occurred.
    pub entry_path: Option<String>,
}

impl EpubDiagnostic {
    /// Constructs a new [`EpubDiagnostic`].
    #[must_use]
    pub fn new(
        severity: EpubSeverity,
        code: impl Into<String>,
        message: impl Into<String>,
        entry_path: Option<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            message: message.into(),
            entry_path,
        }
    }
}

/// Error returned by EPUB container loading or font de-obfuscation operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct EpubError {
    /// Machine-readable failure category.
    pub kind: EpubFailureKind,
    /// Diagnostic message.
    pub message: String,
    /// Optional archive-relative entry path.
    pub entry_path: Option<String>,
}

impl EpubError {
    /// Constructs a new [`EpubError`].
    #[must_use]
    pub fn new(
        kind: EpubFailureKind,
        message: impl Into<String>,
        entry_path: Option<String>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            entry_path,
        }
    }
}

/// Security quotas enforced while opening and validating an EPUB 3.3 archive.
#[derive(Debug, Clone, PartialEq)]
pub struct EpubPackageLimits {
    /// Underlying ZIP container limits.
    pub zip_limits: XmlZipPackageLimits,
    /// Maximum byte size of any single XML entry (`container.xml`, OPF, nav, SMIL, etc.).
    pub max_xml_bytes: usize,
    /// Maximum manifest items allowed.
    pub max_manifest_items: usize,
    /// Maximum spine items allowed.
    pub max_spine_items: usize,
    /// Maximum metadata entries allowed.
    pub max_metadata_entries: usize,
    /// Maximum depth permitted in manifest `fallback` chains.
    pub max_fallback_depth: usize,
    /// Maximum navigation TOC links scanned.
    pub max_nav_items: usize,
    /// Maximum SMIL elements scanned per Media Overlay document.
    pub max_smil_nodes: usize,
    /// Maximum SVG byte size passed to `corexml-svg-sanitizer`.
    pub max_svg_bytes: usize,
    /// Maximum `<EncryptedData>` descriptors scanned in `META-INF/encryption.xml`.
    pub max_encrypted_data_entries: usize,
    /// Maximum `<Signature>` entries scanned in `META-INF/signatures.xml`.
    pub max_signatures: usize,
}

impl Default for EpubPackageLimits {
    fn default() -> Self {
        Self {
            zip_limits: XmlZipPackageLimits {
                max_entries: 4_096,
                max_entry_bytes: 64 * 1024 * 1024,
                max_total_bytes: 256 * 1024 * 1024,
                max_compression_ratio: 100.0,
                allow_nested_archives: false,
                allow_directory_entries: true,
                ..XmlZipPackageLimits::default()
            },
            max_xml_bytes: 8 * 1024 * 1024,
            max_manifest_items: 16_384,
            max_spine_items: 16_384,
            max_metadata_entries: 4_096,
            max_fallback_depth: 16,
            max_nav_items: 16_384,
            max_smil_nodes: 65_536,
            max_svg_bytes: 4 * 1024 * 1024,
            max_encrypted_data_entries: 1_024,
            max_signatures: 16,
        }
    }
}

impl EpubPackageLimits {
    /// Validates that every configured quota is strictly positive and valid.
    pub fn validate(&self) -> Result<(), EpubError> {
        self.zip_limits
            .validate()
            .map_err(|e| EpubError::new(EpubFailureKind::LimitExceeded, e.to_string(), None))?;
        if self.max_xml_bytes == 0
            || self.max_manifest_items == 0
            || self.max_spine_items == 0
            || self.max_metadata_entries == 0
            || self.max_fallback_depth == 0
            || self.max_nav_items == 0
            || self.max_smil_nodes == 0
            || self.max_svg_bytes == 0
            || self.max_encrypted_data_entries == 0
            || self.max_signatures == 0
        {
            return Err(EpubError::new(
                EpubFailureKind::LimitExceeded,
                "All EpubPackageLimits quotas must be positive.",
                None,
            ));
        }
        Ok(())
    }
}
