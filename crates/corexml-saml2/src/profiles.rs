//! Strict classical and post-quantum-ready XMLDSig/XMLEnc profiles tailored for OASIS SAML 2.0
//! using exact `ID` attribute matching (`XmlIdAttributeRule::SAML_ID`).

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    XmlDigestAlgorithm, XmlEncryptionProfile, XmlSignatureAlgorithm, XmlSignatureProfile,
    XmlTransformAlgorithm,
};
use dom::XmlIdAttributeRule;

use corexml_dom as dom;

/// XMLDSig 1.1 enveloped signature profiles tailored for OASIS SAML 2.0.
#[derive(Debug, Clone, Copy)]
pub struct Saml2SignatureProfiles;

impl Saml2SignatureProfiles {
    /// Modern SAML 2.0 profile permitting RSA >= 2048, PSS, and ECDSA P-256/384/521 with SHA-256+.
    #[must_use]
    pub fn modern_v1() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-xmldsig-saml2-enveloped-modern/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha256,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::SAML_ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: corexml_crypto::XmlSecurityLimits::default(),
        }
    }

    /// Strict classical SAML 2.0 profile: RSA >= 3072, P-384/P-521 only, SHA-384/512 only.
    #[must_use]
    pub fn strict_classical_v1() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-xmldsig-saml2-enveloped-strict-classical/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            minimum_rsa_key_size_bits: 3072,
            ..Self::modern_v1()
        }
    }

    /// Post-quantum SAML 2.0 profile allowing `ML-DSA-65/87` with `SHA-384/512`.
    #[must_use]
    pub fn post_quantum_v1() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-xmldsig-saml2-post-quantum/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
            ],
            ..Self::strict_classical_v1()
        }
    }

    /// CNSA 2.0 SAML 2.0 profile allowing ONLY `ML-DSA-87` with `SHA-384/512`.
    #[must_use]
    pub fn cnsa20_v1() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-xmldsig-saml2-cnsa20/v1",
            allowed_signature_algorithms: vec![XmlSignatureAlgorithm::MlDsa87],
            ..Self::strict_classical_v1()
        }
    }

    /// Transition profile accepting `ML-DSA-65/87` or strict classical algorithms.
    #[must_use]
    pub fn transition_pq_strict_classical_v1() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-xmldsig-saml2-transition-pq-classical/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa87,
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
            ],
            ..Self::strict_classical_v1()
        }
    }
}

/// XML Encryption 1.1 profiles supported for SAML 2.0 `<saml:EncryptedAssertion>`.
#[derive(Debug, Clone, Copy)]
pub struct Saml2EncryptionProfiles;

impl Saml2EncryptionProfiles {
    /// AES-256-GCM + RSA-OAEP-SHA256 (RSA >= 2048).
    #[must_use]
    pub fn aes256_gcm_rsa_oaep_sha256_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1()
    }

    /// Strict classical AES-256-GCM + RSA-OAEP-SHA384/512 / ECDH-ES P-384/P-521 (RSA >= 3072).
    #[must_use]
    pub fn strict_classical_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::classical_strong_v1()
    }

    /// AES-256-GCM + ECDH-ES + HKDF + AES-256-KW.
    #[must_use]
    pub fn aes256_gcm_ecdh_es_hkdf_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::aes256_gcm_ecdh_es_hkdf_v1()
    }

    /// Post-quantum AES-256-GCM + ML-KEM-768/1024 + HKDF + AES-256-KW.
    #[must_use]
    pub fn post_quantum_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::post_quantum_v1()
    }

    /// CNSA 2.0 AES-256-GCM + ML-KEM-1024 + HKDF + AES-256-KW.
    #[must_use]
    pub fn cnsa20_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::cnsa20_v1()
    }

    /// Directional transition profile: accepts ML-KEM-768/1024 and strict classical
    /// (`RSA >= 3072` OAEP-SHA384/512, `ECDH-ES P-384/P-521` HKDF-SHA384/512) with `AES-256-GCM`.
    #[must_use]
    pub fn transition_pq_strict_classical_v1() -> XmlEncryptionProfile {
        XmlEncryptionProfile::transition_pq_strict_classical_v1()
    }
}
