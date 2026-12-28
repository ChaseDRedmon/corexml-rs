//! Zero-`unsafe`, bounded EPUB 3.3 OCF container reader, validator, Accessibility 1.1 / EU EAA
//! reporter, and strictly non-cryptographic font de-obfuscation helper.

#![forbid(unsafe_code)]

pub mod error;
pub mod font_deobfuscator;
pub mod models;
pub mod package;
pub mod validator;

pub use error::{EpubDiagnostic, EpubError, EpubFailureKind, EpubPackageLimits, EpubSeverity};
pub use font_deobfuscator::{
    ADOBE_ALGORITHM_URI, ADOBE_PREFIX_LENGTH, IDPF_ALGORITHM_URI, IDPF_PREFIX_LENGTH,
    apply_adobe_mask, apply_idpf_mask, deobfuscate, deobfuscate_adobe, deobfuscate_idpf,
    derive_adobe_mask_key, derive_idpf_mask_key,
};
pub use models::{
    CONTAINER_NS, CONTAINER_PATH, DC_NS, ENCRYPTION_PATH, EPUB_MEDIA_TYPE, EPUB_OPS_NS,
    EpubAccessibilityReport, EpubManifestItem, EpubMetadataProperty, EpubPackageDocument,
    EpubSpineItem, EpubValidationOptions, EpubValidationResult, MIMETYPE_PATH, OPF_NS,
    SIGNATURES_PATH, SMIL_NS, XHTML_NS, XMLDSIG_NS, XMLENC_NS,
};
pub use package::EpubPackage;
pub use validator::EpubValidator;
