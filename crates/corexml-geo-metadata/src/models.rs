//! Data models, errors, options, and validation results for ISO 19115-3 / ISO 19139 metadata.

use corexml_schema::{CatalogSchemaResolver, XmlCompiledSchema, XmlSchemaValidationResult};
use corexml_schematron::{SchematronReport, SchematronSchema};
use thiserror::Error;

use crate::namespaces::Iso19115Profile;

/// Categorizes failures raised while reading or validating ISO 19115-3 / ISO 19139 metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso19115FailureKind {
    /// Input XML was malformed, exceeded bounds, or contained a prohibited DTD.
    InvalidXml,
    /// Root element or namespace URI is not a supported ISO 19115-3 / ISO 19139 profile.
    UnsupportedProfile,
    /// Geographic bounding box contained a non-numeric or non-finite coordinate.
    InvalidBoundingBox,
    /// Optional XSD schema compilation or validation failed.
    SchemaError,
    /// Schematron compilation or validation failed.
    SchematronError,
}

/// Error returned by ISO 19115-3 / ISO 19139 metadata reader and validator operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct Iso19115Error {
    /// Machine-readable failure classification.
    pub kind: Iso19115FailureKind,
    /// Human-readable error message.
    pub message: String,
}

impl Iso19115Error {
    /// Constructs a new [`Iso19115Error`].
    #[must_use]
    pub fn new(kind: Iso19115FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// WGS 84 geographic bounding box (`EX_GeographicBoundingBox`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Iso19115GeographicBoundingBox {
    /// West-most coordinate of the dataset extent (`[-180, 180]`).
    pub west: f64,
    /// East-most coordinate of the dataset extent (`[-180, 180]`).
    pub east: f64,
    /// South-most coordinate of the dataset extent (`[-90, north]`).
    pub south: f64,
    /// North-most coordinate of the dataset extent (`[south, 90]`).
    pub north: f64,
}

impl Iso19115GeographicBoundingBox {
    /// Returns `true` when all coordinates are finite and satisfy WGS 84 longitude/latitude bounds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.west.is_finite()
            && self.east.is_finite()
            && self.south.is_finite()
            && self.north.is_finite()
            && (-180.0..=180.0).contains(&self.west)
            && (-180.0..=180.0).contains(&self.east)
            && (-90.0..=90.0).contains(&self.south)
            && (-90.0..=90.0).contains(&self.north)
            && self.south <= self.north
    }
}

impl core::fmt::Display for Iso19115GeographicBoundingBox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "({west}, {south}, {east}, {north})",
            west = self.west,
            south = self.south,
            east = self.east,
            north = self.north,
        )
    }
}

/// Core metadata summary extracted from an ISO 19115-3 or ISO 19139 (`gmd`) document.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Iso19115MetadataRecord {
    /// Detected ISO 19115 / 19139 profile.
    pub profile: Iso19115Profile,
    /// Metadata identifier (`fileIdentifier` or `metadataIdentifier/.../code`).
    pub file_identifier: Option<String>,
    /// Metadata language code.
    pub language: Option<String>,
    /// Hierarchy level / resource scope code.
    pub hierarchy_level: Option<String>,
    /// Metadata date or date-time stamp.
    pub date_stamp: Option<String>,
    /// Metadata contact organization or individual name.
    pub contact_name: Option<String>,
    /// Identified resource title.
    pub title: Option<String>,
    /// Identified resource abstract.
    pub abstract_text: Option<String>,
    /// Resource keywords.
    pub keywords: Vec<String>,
    /// First geographic bounding box extent, if present.
    pub bounding_box: Option<Iso19115GeographicBoundingBox>,
    /// Reference system code, if present.
    pub reference_system_code: Option<String>,
    /// Lineage statement, if present.
    pub lineage_statement: Option<String>,
}

/// Structural or semantic finding emitted by ISO 19115 / 19139 metadata validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso19115ValidationIssue {
    /// Stable diagnostic code.
    pub code: String,
    /// Human-readable message describing the finding.
    pub message: String,
    /// `true` if this finding causes validation failure.
    pub is_error: bool,
}

impl Iso19115ValidationIssue {
    /// Constructs a new error issue.
    #[must_use]
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            is_error: true,
        }
    }
}

/// Bounded options controlling ISO 19115-3 / ISO 19139 validation.
#[derive(Debug, Default)]
pub struct Iso19115ValidationOptions<'a> {
    /// Pre-compiled XSD 1.0 schema to validate against, when provided.
    pub compiled_schema: Option<&'a XmlCompiledSchema>,
    /// Optional root XSD 1.0 XML to compile offline with `catalog_schema_resolver`.
    pub root_schema_xml: Option<&'a str>,
    /// Optional target namespace paired with `root_schema_xml`.
    pub root_schema_target_namespace: Option<&'a str>,
    /// Optional offline catalog-backed schema resolver (`xs:include` / `xs:import`).
    pub catalog_schema_resolver: Option<&'a CatalogSchemaResolver<'a>>,
    /// Custom ISO Schematron schema overriding built-in INSPIRE-aligned rules.
    pub custom_schematron: Option<&'a SchematronSchema>,
    /// Runs built-in INSPIRE-aligned `xpath2` Schematron rules when `custom_schematron` is `None`.
    pub run_inspire_schematron: bool,
    /// Requires a non-empty `reference_system_code`.
    pub require_reference_system: bool,
    /// Maximum UTF-8 bytes accepted when parsing input documents.
    pub max_document_bytes: Option<usize>,
}

impl<'a> Iso19115ValidationOptions<'a> {
    /// Returns default options with built-in INSPIRE-aligned `xpath2` Schematron rules enabled.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            run_inspire_schematron: true,
            ..Self::default()
        }
    }
}

/// Result returned by [`crate::Iso19115MetadataValidator`].
#[derive(Debug)]
pub struct Iso19115ValidationResult {
    /// Extracted metadata summary record.
    pub record: Iso19115MetadataRecord,
    /// Structural/semantic issues reported during validation.
    pub issues: Vec<Iso19115ValidationIssue>,
    /// Optional XSD 1.0 validation result.
    pub schema_result: Option<XmlSchemaValidationResult>,
    /// Optional ISO Schematron validation report.
    pub schematron_report: Option<SchematronReport>,
}

impl Iso19115ValidationResult {
    /// Returns the detected ISO 19115 / 19139 profile.
    #[must_use]
    pub const fn profile(&self) -> Iso19115Profile {
        self.record.profile
    }

    /// Returns `true` when zero error issues, XSD validation (if run), and Schematron (if run) all pass.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let issues_ok = self.issues.iter().all(|i| !i.is_error);
        let schema_ok = self
            .schema_result
            .as_ref()
            .is_none_or(XmlSchemaValidationResult::is_valid);
        let schematron_ok = self.schematron_report.as_ref().is_none_or(|r| r.is_valid);
        issues_ok && schema_ok && schematron_ok
    }
}
