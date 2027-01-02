//! Fail-closed XMLDSig 1.1 verification and signing, 14-limit resource guards, admission gate,
//! and anti-XSW `VerifiedXmlSelection` ported from `CoreXml.Cryptography`.

#![forbid(unsafe_code)]

pub mod admission;
pub mod algorithms;
pub mod audit;
pub mod crl;
pub mod detached;
pub mod dsig;
pub mod error;
pub mod key_info;
pub mod keys;
pub mod lau;
pub mod lifecycle;
pub mod limits;
pub mod pqc;
pub mod profile;
pub mod providers;
pub mod replay;
pub mod x509_trust;
pub mod xmlenc;
pub mod xmlenc_profile;
pub mod xpath_filter2;

pub use admission::{XmlSecurityAdmissionGate, XmlSecurityAdmissionPermit};
pub use algorithms::{
    DigestSink, ENVELOPED_SIGNATURE_URI, XPATH_FILTER2_URI, XmlDigestAlgorithm,
    XmlSignatureAlgorithm, XmlTransformAlgorithm, c14n_algorithm_from_uri, ecdsa_der_to_raw_rs,
};
pub use audit::{
    COREXML_SECURITY_TELEMETRY_TARGET, CollectingXmlSecurityAuditSink, XmlSecurityAuditEvent,
    XmlSecurityAuditSink, XmlSecurityTelemetry,
};
pub use crl::{
    DEFAULT_MAX_CRL_DER_BYTES, OfflineCrlValidationOptions, OwnedParsedOfflineCrl,
    ParsedOfflineCrl, X509OfflineCrlValidator, constant_time_eq, serial_bytes_eq,
};
pub use detached::{
    DetachedResourceResolver, DirectoryJailedDetachedResourceResolver,
    InMemoryDetachedResourceResolver, XMLDSIG_BASE64_TRANSFORM_URI, XmlDetachedContentKind,
    XmlDetachedDigestResult, XmlDetachedResource,
};
pub use dsig::{
    DetachedVerificationOptions, EnvelopedSignaturePlacement, VerifiedReference,
    VerifiedXmlSelection, XPathFilter2SignClause, find_direct_child_signature,
    find_signature_nodes, sign_detached_resources, sign_detached_xml, sign_enveloped_xml,
    sign_enveloped_xml_async, sign_enveloped_xml_with_placement,
    sign_enveloped_xml_with_placement_async, sign_enveloping_xml,
    sign_multi_reference_enveloped_xml, sign_multi_reference_enveloped_xml_async,
    sign_xpath_filter2_xml, verify_document_signature, verify_element_signature,
    verify_xml_signature, verify_xml_signature_with_audit, verify_xml_signature_with_resources,
    verify_xml_signature_with_resources_and_audit,
};
pub use error::{XmlSecurityError, XmlSecurityFailureKind};
pub use key_info::{XmlKeyInfoMatchMode, XmlKeyInfoMatcher, XmlParsedKeyInfo};
pub use keys::{
    AsyncXmlDigestSigner, AwsLcEcdsaSigner, AwsLcRsaSigner, CryptoBoxFuture, EcCurve,
    PinnedCertificateTrustPolicy, StaticPublicKeyTrustPolicy, X509RequiredKeyUsage,
    XmlDigestSigner, XmlKeyInfo, XmlPublicKey, XmlSigningInput, XmlTrustPolicy,
    XmlX509IssuerSerial, sign_raw_bytes, verify_raw_signature_with_key,
};
pub use lau::{XmlHmacAlgorithm, XmlHmacLauAuthenticator};
pub use lifecycle::{
    ED25519_URI, X25519_URI, XmlAlgorithmLifecycleMetadata, XmlAlgorithmUri,
    XmlCryptoLifecycleStage, XmlCryptoProviderCapabilities, XmlKeyConstraintPolicy,
};
pub use limits::XmlSecurityLimits;
pub use pqc::{
    AwsLcMlDsaSigner, ML_DSA_44_URI, ML_DSA_65_URI, ML_DSA_87_URI, ML_DSA_MAX_CONTEXT_BYTES,
    ML_KEM_512_URI, ML_KEM_768_URI, ML_KEM_1024_URI, MlDsaVariant, MlKemKeyPair, MlKemVariant,
    derive_ml_kem_kek, ml_kem_encapsulate, pq_backend_supported, verify_ml_dsa,
};
pub use profile::XmlSignatureProfile;
pub use providers::{
    ProviderVerifiedReference, ProviderVerifiedXmlSelection, XmlContentEncryptionProvider,
    XmlCryptoProviderSet, XmlDigestAlgorithmProvider, XmlExtendedEncryptionProfile,
    XmlExtendedSignatureProfile, XmlKeyManagementProvider, XmlSignatureAlgorithmProvider,
    verify_xml_signature_with_providers,
};
pub use replay::{
    BoundedXmlReplayCache, ReplayBoxFuture, XmlAsyncReplayCache, XmlReplayCache,
    XmlReplayCheckOutcome, compute_replay_key_hash_hex, compute_replay_key_sha256,
    sha256_hex_upper,
};
pub use x509_trust::{
    ValidatedX509Chain, X509AsyncRevocationChecker, X509ChainTrustPolicy,
    X509ChainTrustPolicyOptions, X509RevocationPolicy, X509RevocationScope, X509RevocationStatus,
};
pub use xmlenc::{
    decrypt_detached_binary, decrypt_xml_document, encrypt_detached_binary,
    encrypt_detached_binary_with_type, encrypt_xml_document, encrypt_xml_element_by_id,
};
pub use xmlenc_profile::{
    AES_128_GCM_URI, AES_128_KW_URI, AES_256_GCM_URI, AES_256_KW_URI, DecryptedXmlResult,
    DetachedDecryptedBinaryResult, DetachedEncryptedBinaryResult, ECDH_ES_URI, HKDF_URI,
    MGF1_SHA256_URI, MGF1_SHA384_URI, MGF1_SHA512_URI, RSA_OAEP_11_URI,
    StaticDecryptionKeyResolver, XMLDSIG11_NS_URI, XMLENC_CONTENT_TYPE, XMLENC_ELEMENT_TYPE,
    XMLENC_NS_URI, XMLENC11_NS_URI, XmlContentEncryptionAlgorithm, XmlDecryptionKeyResolver,
    XmlDecryptionOptions, XmlEncryptedKeyHint, XmlEncryptionMode, XmlEncryptionOptions,
    XmlEncryptionProfile, XmlEncryptionRecipient, XmlKeyManagementAlgorithm,
};
pub use xpath_filter2::{
    XmlDsigXPathFilter, XmlDsigXPathFilterOperation, apply_xpath_filter2_to_document,
    apply_xpath_filter2_utf8, compute_xpath_filter2_digest,
};

/// Security tier telemetry classification matching CoreXml's `XmlAlgorithmSecurityTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XmlAlgorithmSecurityTier {
    /// Post-quantum algorithms (e.g. ML-DSA, ML-KEM).
    PostQuantum,
    /// Hybrid classical + post-quantum compositions.
    Hybrid,
    /// Strong classical algorithms (RSA >= 3072, P-384/P-521, SHA-384/512, AES-256-GCM).
    ClassicalStrong,
    /// Legacy compatibility tier (isolated outside default strict profiles).
    LegacyCompat,
}

#[cfg(test)]
mod tests {
    use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};

    use super::*;

    #[test]
    fn default_limits_match_corexml_and_validate() {
        let limits = XmlSecurityLimits::default();
        assert_eq!(limits.max_input_bytes, 1024 * 1024);
        assert_eq!(limits.max_decoded_characters, 1024 * 1024);
        assert_eq!(limits.max_depth, 64);
        assert_eq!(limits.max_attributes_per_element, 64);
        assert_eq!(limits.max_namespace_bindings, 64);
        assert_eq!(limits.max_ids_in_document, 256);
        assert_eq!(limits.max_references, 8);
        assert_eq!(limits.max_transforms_per_reference, 4);
        assert_eq!(limits.max_certificates_in_key_info, 4);
        assert_eq!(limits.max_decoded_base64_bytes, 256 * 1024);
        assert_eq!(limits.max_encrypted_nodes, 8);
        assert_eq!(limits.max_expanded_canonical_bytes, 2 * 1024 * 1024);
        assert_eq!(limits.max_aggregate_work_units, 500_000);
        assert_eq!(limits.max_candidate_verification_attempts, 16);
        assert!(limits.validate().is_ok());

        let zero_refs = XmlSecurityLimits {
            max_references: 0,
            ..XmlSecurityLimits::default()
        };
        assert!(zero_refs.validate().is_err());

        let bad_depth = XmlSecurityLimits {
            max_depth: 1025,
            ..XmlSecurityLimits::default()
        };
        assert!(bad_depth.validate().is_err());
    }

    #[test]
    fn maps_processing_errors_to_privacy_safe_security_errors() {
        let dtd = XmlSecurityError::from(XmlProcessingError::new(
            XmlProcessingFailureKind::DtdProhibited,
        ));
        assert_eq!(dtd.kind, XmlSecurityFailureKind::InvalidInput);
        assert_eq!(dtd.code, "CXML_SEC_DTD_PROHIBITED");

        let depth = XmlSecurityError::from(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxDepthExceeded,
        ));
        assert_eq!(depth.kind, XmlSecurityFailureKind::LimitExceeded);
        assert_eq!(depth.code, "CXML_SEC_LIMIT_DEPTH");
    }

    #[test]
    fn constant_time_eq_and_serial_bytes_eq_handle_edge_cases() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"corexml", b"corexml"));
        assert!(!constant_time_eq(b"corexml", b"corexmM"));
        assert!(!constant_time_eq(b"corexml", b"corexm"));

        assert!(serial_bytes_eq(&[0x00, 0x00, 0x80, 0x01], &[0x80, 0x01]));
        assert!(serial_bytes_eq(&[0x00, 0x00], &[0x00]));
        assert!(!serial_bytes_eq(&[0x00, 0x80, 0x01], &[0x80, 0x02]));
    }
}
