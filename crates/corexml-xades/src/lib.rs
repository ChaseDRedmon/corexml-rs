//! Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline signing and verification ported from
//! `CoreXml.Cryptography.XAdES`.
//!
//! Supports `B-B`, `B-T`, `B-LT` (embedded X.509 CRL & RFC 6960 OCSP DER validation with zero
//! network calls and strict freshness enforcement), and `B-LTA` (`xades141:ArchiveTimeStamp`
//! chains and cover ordering) across `Enveloped`, `Enveloping`, and `Detached` packaging modes.

#![forbid(unsafe_code)]

pub mod constants;
mod der_codec;
pub mod models;
pub mod revocation;
pub mod signer;
pub mod timestamp;
pub mod verifier;

pub use constants::{
    BASIC_OCSP_RESPONSE_OID, DEFAULT_SYNTHETIC_TSA_POLICY_OID, OCSP_SIGNING_EKU_OID, SHA256_OID,
    SHA384_OID, SHA512_OID, SIGNED_DATA_OID, SIGNED_PROPERTIES_REFERENCE_TYPE,
    TIME_STAMPING_EKU_OID, TST_INFO_CONTENT_TYPE_OID, XADES_132_NS_URI, XADES_141_NS_URI,
    XMLDSIG_NS_URI,
};
pub use models::{
    XadesArchiveTimestampSpec, XadesBoxFuture, XadesDataObjectFormat,
    XadesDetachedBinarySignatureInfo, XadesDetachedContentKind, XadesDetachedReferenceDigest,
    XadesDetachedResource, XadesDetachedTargetReference, XadesLevel, XadesLimits, XadesPackaging,
    XadesRevocationMaterial, XadesRevocationProvider, XadesSigningOptions, XadesTimestampInfo,
    XadesTimestampProvider, XadesTimestampRequest, XadesVerificationOptions,
    XadesVerificationResult,
};
pub use revocation::{
    CrlValidationOutcome, DetailedCrlValidationOutcome, DetailedOcspValidationOutcome,
    OcspCertStatus, OcspValidationOutcome, create_synthetic_crl_der,
    create_synthetic_ocsp_response_der, validate_crl_der, validate_crl_der_detailed,
    validate_ocsp_response_der, validate_ocsp_response_der_detailed,
};
pub use signer::{append_archive_timestamp, sign_xades, sign_xades_detached};
pub use timestamp::{
    create_synthetic_timestamp_token, encode_issuer_serial_v2, parse_and_validate_timestamp_token,
    parse_timestamp_token, verify_issuer_serial_v2_matches,
};
pub use verifier::{
    inspect_detached_binary_signature, verify_xades, verify_xades_detached,
    verify_xades_detached_binary_prehashed,
};
