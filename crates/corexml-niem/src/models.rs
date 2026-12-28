//! Core data models, error types, options, and normative namespace/CTAS constants for NIEM 5.2/6.0.

use thiserror::Error;

/// NIEM CTAS 3.0 attribute namespace URI (NIEM 5.2).
pub const CTAS_30_NAMESPACE: &str = "http://release.niem.gov/niem/conformanceTargets/3.0/";

/// NIEMOpen CTAS 6.0 attribute namespace URI (NIEM 6.0).
pub const CTAS_60_NAMESPACE: &str =
    "https://docs.oasis-open.org/niemopen/ns/specification/conformanceTargets/6.0/";

/// NIEM 5.0/5.2 core namespace URI.
pub const NIEM_52_CORE_NAMESPACE: &str = "http://release.niem.gov/niem/niem-core/5.0/";

/// NIEMOpen 6.0 core namespace URI.
pub const NIEM_60_CORE_NAMESPACE: &str =
    "https://docs.oasis-open.org/niemopen/ns/model/niem-core/6.0/";

/// NIEM 5.0/5.2 structures namespace URI.
pub const NIEM_52_STRUCTURES_NAMESPACE: &str = "http://release.niem.gov/niem/structures/5.0/";

/// NIEMOpen 6.0 structures namespace URI.
pub const NIEM_60_STRUCTURES_NAMESPACE: &str =
    "https://docs.oasis-open.org/niemopen/ns/model/structures/6.0/";

/// NIEM 5.2 NDR Reference Schema Document target URI.
pub const CTAS_TARGET_REF_52: &str = "http://reference.niem.gov/niem/specification/naming-and-design-rules/5.0/#ReferenceSchemaDocument";

/// NIEM 5.2 NDR Extension Schema Document target URI.
pub const CTAS_TARGET_EXT_52: &str = "http://reference.niem.gov/niem/specification/naming-and-design-rules/5.0/#ExtensionSchemaDocument";

/// NIEM 5.2 NDR Subset Schema Document target URI.
pub const CTAS_TARGET_SUBSET_52: &str = "http://reference.niem.gov/niem/specification/naming-and-design-rules/5.0/#SubsetSchemaDocument";

/// NIEM 6.0 NDR Reference Schema Document target URI.
pub const CTAS_TARGET_REF_60: &str =
    "https://docs.oasis-open.org/niemopen/ns/specification/NDR/6.0/#ReferenceSchemaDocument";

/// NIEM 6.0 NDR Extension Schema Document target URI.
pub const CTAS_TARGET_EXT_60: &str =
    "https://docs.oasis-open.org/niemopen/ns/specification/NDR/6.0/#ExtensionSchemaDocument";

/// NIEM 6.0 NDR Subset Schema Document target URI.
pub const CTAS_TARGET_SUBSET_60: &str =
    "https://docs.oasis-open.org/niemopen/ns/specification/NDR/6.0/#SubsetSchemaDocument";

/// W3C XML Schema 1.0 namespace URI.
pub const XSD_NAMESPACE: &str = "http://www.w3.org/2001/XMLSchema";

/// Supported NIEM specification versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NiemVersion {
    /// Version could not be determined.
    Unknown,
    /// NIEM 5.2 (NDR 5.0 / CTAS 3.0).
    Niem52,
    /// NIEMOpen 6.0 (NDR 6.0 / CTAS 6.0).
    Niem60,
}

/// Severity level for NIEM conformance diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NiemDiagnosticSeverity {
    /// Blocking conformance failure.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational diagnostic.
    Information,
}

/// Structured diagnostic produced by NIEM IEPD or CTAS validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NiemDiagnostic {
    /// Machine-readable rule or failure code.
    pub code: String,
    /// Diagnostic severity.
    pub severity: NiemDiagnosticSeverity,
    /// Schema path or logical element location.
    pub location: String,
    /// Privacy-safe diagnostic description.
    pub message: String,
}

impl NiemDiagnostic {
    /// Creates a new [`NiemDiagnostic`].
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        severity: NiemDiagnosticSeverity,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            location: location.into(),
            message: message.into(),
        }
    }
}

/// Result returned by [`crate::NiemConformanceTargetValidator`] and
/// [`crate::NiemIepdPackage::validate_all_schemas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NiemValidationResult {
    /// `true` when zero [`NiemDiagnosticSeverity::Error`] diagnostics were emitted.
    pub is_valid: bool,
    /// Detected or validated NIEM version.
    pub version: NiemVersion,
    /// CTAS conformance target URIs observed.
    pub conformance_targets: Vec<String>,
    /// Collected diagnostics.
    pub diagnostics: Vec<NiemDiagnostic>,
    /// Number of schema documents checked.
    pub schemas_checked: usize,
}

impl NiemValidationResult {
    /// Constructs a [`NiemValidationResult`], deriving `is_valid` from error diagnostics.
    #[must_use]
    pub fn new(
        version: NiemVersion,
        conformance_targets: Vec<String>,
        diagnostics: Vec<NiemDiagnostic>,
        schemas_checked: usize,
    ) -> Self {
        let is_valid = !diagnostics
            .iter()
            .any(|d| d.severity == NiemDiagnosticSeverity::Error);
        Self {
            is_valid,
            version,
            conformance_targets,
            diagnostics,
            schemas_checked,
        }
    }
}

/// Error returned when loading, confining, or compiling an offline NIEM IEPD package fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NiemError {
    /// Invalid loading or quota options were supplied.
    #[error("invalid NIEM IEPD options: {0}")]
    InvalidOptions(String),
    /// A path traversal, symlink, reparse point, or root-boundary escape was rejected.
    #[error("NIEM IEPD path policy violation: {0}")]
    PathViolation(String),
    /// A configured byte, entry-count, depth, or compression-ratio quota was exceeded.
    #[error("NIEM IEPD limit exceeded: {0}")]
    LimitExceeded(String),
    /// The IEPD package layout, ZIP container, catalog, or metadata is invalid.
    #[error("invalid NIEM IEPD package: {0}")]
    InvalidPackage(String),
    /// A requested schema or resource was not found inside the offline package.
    #[error("NIEM IEPD resource not found: {0}")]
    NotFound(String),
    /// The root directory passed to `read_from_directory` does not exist.
    #[error("NIEM IEPD directory not found: {0}")]
    DirectoryNotFound(String),
    /// Offline XSD schema compilation failed.
    #[error("NIEM schema compilation error: {0}")]
    SchemaCompile(String),
    /// Underlying filesystem I/O failure.
    #[error("NIEM IEPD I/O error: {0}")]
    Io(String),
}

/// Security quotas and loading options for offline NIEM IEPD packages.
#[derive(Debug, Clone, PartialEq)]
pub struct NiemIepdOptions {
    /// Maximum catalog XML size in bytes (default 4 MiB).
    pub max_catalog_bytes: usize,
    /// Maximum single schema or resource entry size in bytes (default 16 MiB).
    pub max_schema_bytes: u64,
    /// Maximum aggregate uncompressed package size in bytes (default 64 MiB).
    pub max_total_bytes: u64,
    /// Maximum number of entries in an IEPD package (default 256).
    pub max_entries: usize,
    /// Maximum decompression ratio for IEPD ZIP entries (default 100.0).
    pub max_compression_ratio: f64,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Optional explicit relative catalog file path (defaults to `xml-catalog.xml` or `catalog.xml`).
    pub catalog_relative_path: Option<String>,
}

impl Default for NiemIepdOptions {
    fn default() -> Self {
        Self {
            max_catalog_bytes: 4 * 1024 * 1024,
            max_schema_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_entries: 256,
            max_compression_ratio: 100.0,
            max_depth: 64,
            catalog_relative_path: None,
        }
    }
}

impl NiemIepdOptions {
    /// Validates that all configured quotas are positive and finite.
    pub fn validate(&self) -> Result<(), NiemError> {
        if self.max_catalog_bytes == 0
            || self.max_schema_bytes == 0
            || self.max_total_bytes == 0
            || self.max_entries == 0
            || !self.max_compression_ratio.is_finite()
            || self.max_compression_ratio <= 0.0
            || self.max_depth == 0
        {
            return Err(NiemError::InvalidOptions(
                "all NiemIepdOptions quotas must be positive and finite".to_owned(),
            ));
        }
        Ok(())
    }
}
