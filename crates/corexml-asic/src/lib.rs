//! Offline-first, zero-`unsafe` ETSI EN 319 162-1 V1.1.1 ASiC-S and ASiC-E signed container
//! writer and stateful streaming pre-hashed verifier over `corexml-zip` and `corexml-xades`.

#![forbid(unsafe_code)]

pub mod constants;
pub mod container;
pub mod manifest;
pub mod models;
pub mod signatures;
pub mod uri_codec;

pub use constants::{
    ASIC_E_MEDIA_TYPE, ASIC_NS, ASIC_S_MEDIA_TYPE, DEFAULT_SIGNATURES_ENTRY_PATH,
    MANIFEST_ENTRY_PATH, MIMETYPE_ENTRY_PATH, ODF_MANIFEST_NS, XMLDSIG_NS,
};
pub use container::{AsicContainerReader, create_asic_e, create_asic_s, verify_asic_container};
pub use manifest::{parse_odf_manifest, write_odf_manifest};
pub use models::{
    AsicContainerProfile, AsicDataObject, AsicError, AsicFailureKind, AsicLimits,
    AsicManifestEntry, AsicVerificationOptions, AsicVerificationResult, AsicVerifiedEntry,
};
pub use signatures::{parse_asic_signatures_xml, write_asic_signatures_xml};
pub use uri_codec::{
    encode_entry_path_to_reference_uri, is_allowed_signature_entry_path, is_meta_inf_path,
    validate_entry_path, validate_media_type,
};
