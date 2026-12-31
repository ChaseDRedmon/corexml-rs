//! Quarantined, opt-in legacy XMLDSig and XML Encryption interoperability crate ported from
//! `CoreXml.Cryptography.Legacy`.
//!
//! Nothing in this crate modifies `corexml-crypto`'s strict rejection of SHA-1, AES-CBC,
//! RSAES-PKCS1-v1_5, or RSA-OAEP-MGF1P, and there is zero global algorithm registry:
//! callers MUST explicitly opt in by passing a legacy profile or calling a legacy function.
//!
//! All cryptographic primitives delegate strictly to `aws-lc-rs`. Built-in RSA-SHA1 is
//! verify-only (matching `aws-lc-rs` policy); external HSM/legacy signers may implement
//! [`LegacyXmlDigestSigner`].

#![forbid(unsafe_code)]

pub mod cbc;
pub mod digest;
pub mod key_transport;
pub mod policy;
pub mod profiles;
pub mod providers;
pub mod signature;
pub mod uris;
pub mod xmlenc_legacy;

pub use cbc::{LegacyCbcAlgorithm, decrypt_aes_cbc_iso10126, encrypt_aes_cbc_iso10126};
pub use digest::{LegacyDigestAlgorithm, LegacyDigestSink};
pub use key_transport::{
    LegacyKeyTransportAlgorithm, LegacyOaepWireParams, unwrap_key_legacy, wrap_key_legacy,
};
pub use policy::XmlLegacyEncryptionPolicy;
pub use profiles::{XmlLegacyProfiles, with_legacy_aes_cbc_rsa15, with_legacy_rsa_sha1};
pub use providers::{
    XmlLegacyCbcEncryptionProvider, XmlLegacyKeyManagementProvider,
    XmlLegacyRsaSha1SignatureProvider, XmlLegacySha1DigestProvider,
    XmlStage2Aes128GcmEncryptionProvider, XmlStage2ClassicalSignatureProvider,
};
pub use signature::{
    LegacyEcdsaSigner, LegacyRsaSigner, LegacySignatureAlgorithm, LegacySignatureProfile,
    LegacyVerifiedReference, LegacyVerifiedXmlSelection, LegacyXmlDigestSigner,
    sign_legacy_enveloped_xml, verify_legacy_xml_signature,
};
pub use uris::{
    LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI, LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI,
    LEGACY_RSA_SHA1_URI, LEGACY_SHA1_URI, STAGE2_AES128_GCM_URI, STAGE2_ECDSA_SHA256_URI,
    STAGE2_RSA_SHA256_URI,
};
pub use xmlenc_legacy::{
    LegacyDecryptedXmlResult, LegacyXmlEncryptionMode, LegacyXmlEncryptionOptions,
    LegacyXmlEncryptionProfile, decrypt_legacy_xml_document, encrypt_legacy_xml_document,
};
