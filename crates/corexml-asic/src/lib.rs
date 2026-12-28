//! Offline-first, zero-`unsafe` ETSI EN 319 162-1 V1.1.1 ASiC-S and ASiC-E signed container
//! writer and verifier over `corexml-zip` and `corexml-xades`.

#![forbid(unsafe_code)]

pub mod constants;
pub mod container;
pub mod manifest;
pub mod models;
pub mod signatures;

pub use constants::{
    ASIC_E_MEDIA_TYPE, ASIC_NS, ASIC_S_MEDIA_TYPE, DEFAULT_SIGNATURES_ENTRY_PATH,
    MANIFEST_ENTRY_PATH, MIMETYPE_ENTRY_PATH, ODF_MANIFEST_NS, XMLDSIG_NS,
};
pub use container::{create_asic_e, create_asic_s, verify_asic_container};
pub use manifest::{parse_odf_manifest, write_odf_manifest};
pub use models::{
    AsicContainerProfile, AsicDataObject, AsicError, AsicFailureKind, AsicManifestEntry,
    AsicVerificationOptions, AsicVerificationResult,
};
pub use signatures::{parse_asic_signatures_xml, write_asic_signatures_xml};
