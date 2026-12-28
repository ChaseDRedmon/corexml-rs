//! Models, error types, and verification options for ETSI ASiC-S and ASiC-E containers.

use std::fmt;

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use corexml_crypto::{XmlSecurityError, XmlTrustPolicy};
use corexml_xades::{XadesVerificationOptions, XadesVerificationResult};
use corexml_zip::{XmlZipPackageLimits, ZipError, ZipFailureKind};
use thiserror::Error;

/// ETSI EN 319 162-1 container profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AsicContainerProfile {
    /// Simple container (`application/vnd.etsi.asic-s+zip`, exactly one root data object).
    AsicS,
    /// Extended container (`application/vnd.etsi.asic-e+zip`, one or more entries + ODF manifest).
    AsicE,
}

/// Structured failure category for ASiC container creation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AsicFailureKind {
    /// Invalid input or profile layout (e.g., multiple/nested files in ASiC-S).
    InvalidContainer,
    /// Stored-first `mimetype` entry invalid or unrecognized.
    InvalidMimetype,
    /// `META-INF/manifest.xml` invalid or failed 1-to-1 bijection with payload entries.
    ManifestMismatch,
    /// `META-INF/signatures*.xml` missing, malformed, or contained zero signatures.
    InvalidSignaturesWrapper,
    /// DTD, PI, or comment rejected fail-closed inside container metadata XML.
    DisallowedXmlConstruct,
    /// Signature did not cover all required payload entries (or manifest for ASiC-E).
    IncompleteSignatureCoverage,
    /// Underlying XAdES / XMLDSig cryptographic verification failure.
    SignatureInvalid,
    /// Underlying ZIP container / bomb / path-traversal failure.
    ZipFailure,
}

/// Privacy-safe ASiC error (never echoes raw payload bytes or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("ASiC error ({kind:?}): {code}")]
pub struct AsicError {
    /// Structured failure category.
    pub kind: AsicFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl AsicError {
    /// Constructs a new [`AsicError`].
    #[must_use]
    pub const fn new(kind: AsicFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<ZipError> for AsicError {
    fn from(err: ZipError) -> Self {
        let kind = match err.kind {
            ZipFailureKind::InvalidStoredFirstEntry => AsicFailureKind::InvalidMimetype,
            ZipFailureKind::DtdProhibited => AsicFailureKind::DisallowedXmlConstruct,
            _ => AsicFailureKind::ZipFailure,
        };
        Self::new(kind, err.code)
    }
}

impl From<XmlSecurityError> for AsicError {
    fn from(err: XmlSecurityError) -> Self {
        Self::new(AsicFailureKind::SignatureInvalid, err.code)
    }
}

impl From<XmlProcessingError> for AsicError {
    fn from(err: XmlProcessingError) -> Self {
        let kind = match err.kind {
            XmlProcessingFailureKind::DtdProhibited => AsicFailureKind::DisallowedXmlConstruct,
            _ => AsicFailureKind::InvalidContainer,
        };
        Self::new(kind, "CXML_ASIC_XML_ERROR")
    }
}

/// Data object written into an ASiC container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsicDataObject {
    /// Entry path inside the ZIP container (root-level single file for ASiC-S).
    pub entry_path: String,
    /// Logical media type stored in ODF manifest (for ASiC-E).
    pub media_type: String,
    /// Raw payload bytes.
    pub content: Vec<u8>,
}

/// Entry parsed from ODF 1.2 `META-INF/manifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsicManifestEntry {
    /// `manifest:full-path` attribute.
    pub full_path: String,
    /// `manifest:media-type` attribute.
    pub media_type: String,
}

/// Options controlling offline ASiC container verification.
pub struct AsicVerificationOptions<'a> {
    /// Optional expected profile (`None` auto-detects from stored-first `mimetype`).
    pub expected_profile: Option<AsicContainerProfile>,
    /// Underlying ZIP security and bomb limits.
    pub zip_limits: XmlZipPackageLimits,
    /// Trust policy verifying signer certificate(s).
    pub signer_trust_policy: &'a dyn XmlTrustPolicy,
    /// XAdES verification options (`expected_packaging` is forced to `Detached`).
    pub xades_options: &'a XadesVerificationOptions,
}

impl fmt::Debug for AsicVerificationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsicVerificationOptions")
            .field("expected_profile", &self.expected_profile)
            .finish()
    }
}

/// Verified ASiC container summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsicVerificationResult {
    /// Verified container profile (`AsicS` or `AsicE`).
    pub profile: AsicContainerProfile,
    /// Verified media type string from `mimetype`.
    pub media_type: String,
    /// Verified non-`META-INF/` payload entry paths in archive order.
    pub payload_paths: Vec<String>,
    /// Parsed manifest entries (empty for ASiC-S, populated for ASiC-E).
    pub manifest_entries: Vec<AsicManifestEntry>,
    /// Verified XAdES detached signature results.
    pub signatures: Vec<XadesVerificationResult>,
}
