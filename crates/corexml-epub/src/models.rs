//! EPUB 3.3 OCF/OPF constants, package models, accessibility report, and validation options.

use std::collections::BTreeMap;
use std::fmt;

use corexml_crypto::{XmlSignatureProfile, XmlTrustPolicy};
use corexml_linking::AllowlistedLinkPolicy;
use corexml_svg_sanitizer::{SvgSanitizationReport, SvgSanitizerOptions};

use crate::error::{EpubDiagnostic, EpubSeverity};

/// Required EPUB OCF media type for the stored-first `mimetype` entry.
pub const EPUB_MEDIA_TYPE: &str = "application/epub+zip";
/// OCF `mimetype` entry path.
pub const MIMETYPE_PATH: &str = "mimetype";
/// OCF container descriptor path.
pub const CONTAINER_PATH: &str = "META-INF/container.xml";
/// OCF encryption descriptor path.
pub const ENCRYPTION_PATH: &str = "META-INF/encryption.xml";
/// OCF signatures descriptor path.
pub const SIGNATURES_PATH: &str = "META-INF/signatures.xml";

/// OASIS Open Container Format namespace URI.
pub const CONTAINER_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:container";
/// EPUB Open Packaging Format namespace URI.
pub const OPF_NS: &str = "http://www.idpf.org/2007/opf";
/// Dublin Core Elements namespace URI.
pub const DC_NS: &str = "http://purl.org/dc/elements/1.1/";
/// XHTML namespace URI.
pub const XHTML_NS: &str = "http://www.w3.org/1999/xhtml";
/// EPUB structural semantics vocabulary namespace URI.
pub const EPUB_OPS_NS: &str = "http://www.idpf.org/2007/ops";
/// SMIL 3.0 Media Overlays namespace URI.
pub const SMIL_NS: &str = "http://www.w3.org/ns/SMIL";
/// XML Encryption namespace URI.
pub const XMLENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
/// XMLDSig namespace URI.
pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Single metadata property extracted from OPF `<metadata>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubMetadataProperty {
    /// Element local name or prefixed Dublin Core / meta name (e.g. `dc:title`, `meta`).
    pub name: String,
    /// Element text value.
    pub value: String,
    /// Optional OPF `property` attribute (e.g. `dcterms:modified`, `schema:accessMode`).
    pub property: Option<String>,
    /// Optional `refines` attribute.
    pub refines: Option<String>,
    /// Optional `id` attribute.
    pub id: Option<String>,
    /// Optional `xml:lang` attribute.
    pub language: Option<String>,
}

/// Single OPF `<manifest>/<item>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubManifestItem {
    /// Unique manifest item ID.
    pub id: String,
    /// Raw `href` attribute relative to the OPF directory.
    pub href: String,
    /// Normalized archive-relative path.
    pub resolved_path: String,
    /// Declared media type.
    pub media_type: String,
    /// Optional space-separated `properties` attribute.
    pub properties: Option<String>,
    /// Optional `fallback` manifest item ID.
    pub fallback_id: Option<String>,
    /// Optional `media-overlay` manifest item ID.
    pub media_overlay_id: Option<String>,
}

impl EpubManifestItem {
    /// Returns `true` when `properties` contains the whitespace-delimited `token`.
    #[must_use]
    pub fn has_property(&self, token: &str) -> bool {
        self.properties
            .as_deref()
            .is_some_and(|props| props.split_whitespace().any(|t| t == token))
    }
}

/// Single OPF `<spine>/<itemref>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubSpineItem {
    /// Referenced manifest item ID.
    pub id_ref: String,
    /// Whether the item is part of the primary linear reading order.
    pub linear: bool,
    /// Optional spine `properties` attribute.
    pub properties: Option<String>,
}

/// Parsed OPF 3.x package document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubPackageDocument {
    /// Archive-relative OPF path.
    pub path: String,
    /// Package `@version` attribute.
    pub version: String,
    /// Package `@unique-identifier` attribute.
    pub unique_identifier_id: Option<String>,
    /// Text of the `<dc:identifier>` matching `unique_identifier_id`, if present.
    pub unique_identifier_value: Option<String>,
    /// First `<dc:title>` value, if present.
    pub title: Option<String>,
    /// First `<dc:language>` value, if present.
    pub language: Option<String>,
    /// Extracted metadata properties.
    pub metadata: Vec<EpubMetadataProperty>,
    /// Manifest items in document order.
    pub manifest: Vec<EpubManifestItem>,
    /// Spine itemrefs in reading order.
    pub spine: Vec<EpubSpineItem>,
    /// Structural diagnostics recorded during OPF parsing.
    pub parse_diagnostics: Vec<EpubDiagnostic>,
}

/// EPUB Accessibility 1.1 / EU EAA baseline report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubAccessibilityReport {
    /// `true` when all required baseline checks passed.
    pub is_conformant: bool,
    /// Whether at least one non-empty `dc:language` was declared.
    pub has_language: bool,
    /// All declared `dc:language` values.
    pub languages: Vec<String>,
    /// Whether at least one non-empty `dc:title` was declared.
    pub has_title: bool,
    /// Primary `dc:title`, if present.
    pub title: Option<String>,
    /// Whether a valid Navigation Document (`properties="nav"`) TOC was found.
    pub has_navigation_document: bool,
    /// Whether the Navigation Document contains a non-empty `<title>`.
    pub has_nav_title: bool,
    /// `schema:accessMode` values.
    pub access_modes: Vec<String>,
    /// `schema:accessibilityFeature` values.
    pub accessibility_features: Vec<String>,
    /// `schema:accessibilityHazard` values.
    pub accessibility_hazards: Vec<String>,
    /// `schema:accessibilitySummary` text, if present.
    pub accessibility_summary: Option<String>,
    /// `schema:accessModeSufficient` values.
    pub access_modes_sufficient: Vec<String>,
    /// `dcterms:conformsTo` values.
    pub conforms_to: Vec<String>,
    /// `a11y:certifiedBy` values.
    pub certified_by: Vec<String>,
    /// `a11y:certifierCredential` values.
    pub certifier_credentials: Vec<String>,
    /// Missing mandatory requirements.
    pub missing_requirements: Vec<String>,
    /// Non-blocking accessibility warnings.
    pub warnings: Vec<String>,
}

/// Runtime options passed to [`crate::EpubValidator::validate`].
pub struct EpubValidationOptions<'a> {
    /// Optional trust policy enabling verification of `META-INF/signatures.xml`.
    pub signer_trust_policy: Option<&'a dyn XmlTrustPolicy>,
    /// Optional XMLDSig profile override (defaults to strict classical detached profile).
    pub signature_profile: Option<XmlSignatureProfile>,
    /// Optional external link policy for SMIL / stylesheet SSRF checks (deny-all default).
    pub link_policy: Option<&'a AllowlistedLinkPolicy>,
    /// Optional SVG sanitizer bounds.
    pub svg_options: Option<SvgSanitizerOptions>,
    /// Whether to inspect/sanitize XHTML5 and SVG content documents (default `true`).
    pub validate_content_documents: bool,
    /// Whether to sanitize standalone and embedded SVG assets (default `true`).
    pub sanitize_embedded_svg: bool,
    /// Promote missing Accessibility 1.1 metadata items to `Error` severity.
    pub require_accessibility_metadata: bool,
    /// Require `a11y:certifiedBy` in Accessibility 1.1 report.
    pub require_accessibility_certification: bool,
}

impl Default for EpubValidationOptions<'_> {
    fn default() -> Self {
        Self {
            signer_trust_policy: None,
            signature_profile: None,
            link_policy: None,
            svg_options: None,
            validate_content_documents: true,
            sanitize_embedded_svg: true,
            require_accessibility_metadata: false,
            require_accessibility_certification: false,
        }
    }
}

impl fmt::Debug for EpubValidationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpubValidationOptions")
            .field(
                "has_signer_trust_policy",
                &self.signer_trust_policy.is_some(),
            )
            .field("has_signature_profile", &self.signature_profile.is_some())
            .field("has_link_policy", &self.link_policy.is_some())
            .field(
                "validate_content_documents",
                &self.validate_content_documents,
            )
            .field("sanitize_embedded_svg", &self.sanitize_embedded_svg)
            .field(
                "require_accessibility_metadata",
                &self.require_accessibility_metadata,
            )
            .field(
                "require_accessibility_certification",
                &self.require_accessibility_certification,
            )
            .finish()
    }
}

/// Aggregated validation output returned by [`crate::EpubValidator::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubValidationResult {
    /// `true` when zero [`EpubSeverity::Error`] diagnostics were emitted.
    pub is_valid: bool,
    /// All collected diagnostics.
    pub diagnostics: Vec<EpubDiagnostic>,
    /// Accessibility 1.1 / EU EAA report.
    pub accessibility_report: EpubAccessibilityReport,
    /// Sanitization telemetry keyed by archive entry path.
    pub sanitized_svgs: BTreeMap<String, SvgSanitizationReport>,
    /// Count of cryptographically verified detached signatures.
    pub verified_signature_count: usize,
    /// `true` when package contains active markup (XHTML5, MathML, SVG) requiring downstream CSP.
    pub requires_downstream_html_sanitization_and_csp: bool,
}

impl EpubValidationResult {
    /// Constructs a result deriving `is_valid` from error diagnostics.
    #[must_use]
    pub fn new(
        diagnostics: Vec<EpubDiagnostic>,
        accessibility_report: EpubAccessibilityReport,
        sanitized_svgs: BTreeMap<String, SvgSanitizationReport>,
        verified_signature_count: usize,
        requires_downstream_html_sanitization_and_csp: bool,
    ) -> Self {
        let is_valid = !diagnostics
            .iter()
            .any(|d| d.severity == EpubSeverity::Error);
        Self {
            is_valid,
            diagnostics,
            accessibility_report,
            sanitized_svgs,
            verified_signature_count,
            requires_downstream_html_sanitization_and_csp,
        }
    }
}
