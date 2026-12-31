//! Explicit, strictly per-profile opt-in Carequality, TEFCA, legacy encryption, and pre-mirrored
//! Stage-2 classical interoperability profiles mirrored from `CoreXml.Cryptography.Legacy.XmlLegacyProfiles`.
//!
//! Contains **zero** ambient/global registration so attaching a legacy provider to one route can
//! never downgrade any modern or post-quantum route in the same process.

use std::sync::Arc;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AES_256_GCM_URI, EcCurve, XmlContentEncryptionAlgorithm, XmlCryptoProviderSet,
    XmlDigestAlgorithm, XmlEncryptionProfile, XmlExtendedEncryptionProfile,
    XmlExtendedSignatureProfile, XmlKeyManagementAlgorithm, XmlSecurityLimits,
    XmlSignatureAlgorithm, XmlSignatureProfile, XmlTransformAlgorithm,
};
use corexml_dom::XmlIdAttributeRule;

use crate::providers::{
    XmlLegacyCbcEncryptionProvider, XmlLegacyKeyManagementProvider,
    XmlLegacyRsaSha1SignatureProvider, XmlLegacySha1DigestProvider,
    XmlStage2Aes128GcmEncryptionProvider, XmlStage2ClassicalSignatureProvider,
};
use crate::uris::{
    LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI, LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI,
    LEGACY_RSA_SHA1_URI, LEGACY_SHA1_URI, STAGE2_AES128_GCM_URI, STAGE2_ECDSA_SHA256_URI,
    STAGE2_RSA_SHA256_URI,
};

/// Quarantined legacy and pre-mirrored Stage-2 classical XML security profile factory.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlLegacyProfiles;

impl XmlLegacyProfiles {
    /// Creates a per-profile [`XmlCryptoProviderSet`] containing quarantined `RSA-SHA1` and `SHA-1`.
    #[must_use]
    pub fn create_rsa_sha1_provider_set(minimum_rsa_key_size_bits: usize) -> XmlCryptoProviderSet {
        XmlCryptoProviderSet::empty()
            .with_signature_provider(Arc::new(XmlLegacyRsaSha1SignatureProvider::new(
                minimum_rsa_key_size_bits,
            )))
            .with_digest_provider(Arc::new(XmlLegacySha1DigestProvider::new()))
    }

    /// Creates a per-profile [`XmlCryptoProviderSet`] containing quarantined `AES-256/128-CBC`
    /// (ISO 10126) and `RSA-1.5` / `RSA-OAEP-MGF1P`.
    #[must_use]
    pub fn create_legacy_encryption_provider_set() -> XmlCryptoProviderSet {
        XmlCryptoProviderSet::empty()
            .with_content_encryption_provider(Arc::new(XmlLegacyCbcEncryptionProvider::new()))
            .with_key_management_provider(Arc::new(XmlLegacyKeyManagementProvider::default()))
    }

    /// Creates a per-profile [`XmlCryptoProviderSet`] containing pre-mirrored Stage-2 classical
    /// providers (`RSA-2048/SHA-256`, `ECDSA-P256`, and `AES-128-GCM`).
    #[must_use]
    pub fn create_stage2_classical_provider_set() -> XmlCryptoProviderSet {
        XmlCryptoProviderSet::empty()
            .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new()))
            .with_content_encryption_provider(Arc::new(XmlStage2Aes128GcmEncryptionProvider::new()))
    }

    /// Carequality outbound SAML 2.0 assertion profile: `RSA-SHA1` + `SHA-1` digest.
    #[must_use]
    pub fn carequality_saml_outbound() -> XmlExtendedSignatureProfile {
        XmlSignatureProfile::saml2_tefca_enveloped().with_crypto_providers(
            Self::create_rsa_sha1_provider_set(2048),
            vec![LEGACY_RSA_SHA1_URI.to_owned()],
            vec![LEGACY_SHA1_URI.to_owned()],
            Some(LEGACY_RSA_SHA1_URI.to_owned()),
            Some(LEGACY_SHA1_URI.to_owned()),
        )
    }

    /// Carequality inbound SAML 2.0 assertion profile: message-selected `RSA-SHA1 | RSA-SHA256`,
    /// `SHA-1 | SHA-256`.
    #[must_use]
    pub fn carequality_saml_inbound() -> XmlExtendedSignatureProfile {
        XmlSignatureProfile::saml2_tefca_enveloped().with_crypto_providers(
            Self::create_rsa_sha1_provider_set(2048),
            vec![
                LEGACY_RSA_SHA1_URI.to_owned(),
                XmlSignatureAlgorithm::RsaSha256.uri().to_owned(),
            ],
            vec![
                LEGACY_SHA1_URI.to_owned(),
                XmlDigestAlgorithm::Sha256.uri().to_owned(),
            ],
            Some(XmlSignatureAlgorithm::RsaSha256.uri().to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Carequality WCF `Basic256` WS-Security signature profile (`wsu:Id`, multi-ref): outbound
    /// `RSA-SHA1` + `SHA-1`; inbound `RSA-SHA1 | RSA-SHA256`.
    #[must_use]
    pub fn carequality_ws_security_basic256() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile {
            name: "cxml-legacy-carequality-basic256",
            allowed_signature_algorithms: vec![XmlSignatureAlgorithm::RsaSha256],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha256],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::WSU_ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        };
        base.with_crypto_providers(
            Self::create_rsa_sha1_provider_set(2048),
            vec![
                LEGACY_RSA_SHA1_URI.to_owned(),
                XmlSignatureAlgorithm::RsaSha256.uri().to_owned(),
            ],
            vec![
                LEGACY_SHA1_URI.to_owned(),
                XmlDigestAlgorithm::Sha256.uri().to_owned(),
            ],
            Some(LEGACY_RSA_SHA1_URI.to_owned()),
            Some(LEGACY_SHA1_URI.to_owned()),
        )
    }

    /// TEFCA outbound SAML 2.0 assertion profile: `RSA-SHA256` + `SHA-256` (rejects SHA-1).
    #[must_use]
    pub fn tefca_saml_outbound() -> XmlExtendedSignatureProfile {
        XmlSignatureProfile::saml2_tefca_enveloped().with_crypto_providers(
            XmlCryptoProviderSet::empty(),
            vec![XmlSignatureAlgorithm::RsaSha256.uri().to_owned()],
            vec![XmlDigestAlgorithm::Sha256.uri().to_owned()],
            Some(XmlSignatureAlgorithm::RsaSha256.uri().to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// TEFCA inbound SAML 2.0 assertion profile: outbound `RSA-SHA256`; inbound fallback
    /// `RSA-SHA256 | RSA-SHA1`.
    #[must_use]
    pub fn tefca_saml_inbound() -> XmlExtendedSignatureProfile {
        XmlSignatureProfile::saml2_tefca_enveloped().with_crypto_providers(
            Self::create_rsa_sha1_provider_set(2048),
            vec![
                XmlSignatureAlgorithm::RsaSha256.uri().to_owned(),
                LEGACY_RSA_SHA1_URI.to_owned(),
            ],
            vec![
                XmlDigestAlgorithm::Sha256.uri().to_owned(),
                LEGACY_SHA1_URI.to_owned(),
            ],
            Some(XmlSignatureAlgorithm::RsaSha256.uri().to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// TEFCA WCF `Basic256Sha256` WS-Security signature profile (`wsu:Id`, multi-ref):
    /// `RSA-SHA256` + `SHA-256` (rejects SHA-1).
    #[must_use]
    pub fn tefca_ws_security_basic256_sha256() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile {
            name: "cxml-legacy-tefca-basic256sha256",
            allowed_signature_algorithms: vec![XmlSignatureAlgorithm::RsaSha256],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha256],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::WSU_ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty(),
            vec![XmlSignatureAlgorithm::RsaSha256.uri().to_owned()],
            vec![XmlDigestAlgorithm::Sha256.uri().to_owned()],
            Some(XmlSignatureAlgorithm::RsaSha256.uri().to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Carequality / TEFCA legacy encryption profile: unauthenticated `AES-256-CBC` (ISO 10126) +
    /// `RSA-1.5` (inbound also accepts `RSA-OAEP-MGF1P`).
    ///
    /// Guard every usage with [`crate::XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated`]
    /// to satisfy `CXML9006`.
    #[must_use]
    pub fn legacy_aes256_cbc_rsa15_encryption() -> XmlExtendedEncryptionProfile {
        XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1().with_crypto_providers(
            Self::create_legacy_encryption_provider_set(),
            vec![LEGACY_AES256_CBC_URI.to_owned()],
            vec![
                LEGACY_RSA_15_URI.to_owned(),
                LEGACY_RSA_OAEP_MGF1P_URI.to_owned(),
            ],
            Some(LEGACY_AES256_CBC_URI.to_owned()),
            Some(LEGACY_RSA_15_URI.to_owned()),
        )
    }

    /// Stage-4 (`DeprecatedInLegacy`) Carequality alias for [`Self::legacy_aes256_cbc_rsa15_encryption`].
    #[deprecated(
        note = "Stage 4 DeprecatedInLegacy alias; use XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption() instead."
    )]
    #[must_use]
    pub fn carequality_aes256_cbc_rsa15_encryption() -> XmlExtendedEncryptionProfile {
        Self::legacy_aes256_cbc_rsa15_encryption()
    }

    /// Pre-mirrored Stage-2 classical enveloped signature profile (`RSA-2048` `RSA-SHA256`,
    /// `RSA-PSS-SHA256`, and `P-256` `ECDSA-SHA256`, Exc-C14N 1.0).
    #[must_use]
    pub fn stage2_classical_mirror_signature() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile {
            name: "cxml-legacy-stage2-enveloped-exc-c14n/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::RsaPssSha256,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha256],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits: 2048,
            // corexml-lint: allow(CXML6003) -- Stage-2 mirror of core enveloped signature profile
            allow_whole_document_reference: true,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: XmlSecurityLimits::default(),
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty()
                .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new())),
            vec![
                STAGE2_RSA_SHA256_URI.to_owned(),
                STAGE2_ECDSA_SHA256_URI.to_owned(),
                XmlSignatureAlgorithm::RsaPssSha256.uri().to_owned(),
            ],
            vec![XmlDigestAlgorithm::Sha256.uri().to_owned()],
            Some(STAGE2_RSA_SHA256_URI.to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Pre-mirrored Stage-2 classical C14N 1.1 enveloped signature profile (`RSA-2048`
    /// `RSA-SHA256` and `P-256` `ECDSA-SHA256`).
    #[must_use]
    pub fn stage2_classical_mirror_signature_c14n11() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile {
            name: "cxml-legacy-stage2-enveloped-c14n11/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha256],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits: 2048,
            // corexml-lint: allow(CXML6003) -- Stage-2 mirror of core C14N 1.1 enveloped signature profile
            allow_whole_document_reference: true,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: XmlSecurityLimits::default(),
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty()
                .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new())),
            vec![
                STAGE2_RSA_SHA256_URI.to_owned(),
                STAGE2_ECDSA_SHA256_URI.to_owned(),
            ],
            vec![XmlDigestAlgorithm::Sha256.uri().to_owned()],
            Some(STAGE2_RSA_SHA256_URI.to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Pre-mirrored Stage-2 classical SAML 2.0 enveloped signature profile (`ID`, `RSA-2048`,
    /// `P-256`, `RSA-PSS`, `SHA-256/384/512`).
    #[must_use]
    pub fn stage2_classical_mirror_saml2_signature() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile::saml2_tefca_enveloped();
        let sig_uris = base
            .allowed_signature_algorithms
            .iter()
            .map(|a| a.uri().to_owned())
            .collect();
        let dig_uris = base
            .allowed_digest_algorithms
            .iter()
            .map(|d| d.uri().to_owned())
            .collect();
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty()
                .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new())),
            sig_uris,
            dig_uris,
            Some(STAGE2_RSA_SHA256_URI.to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Pre-mirrored Stage-2 classical WS-Security multi-reference signature profile (`wsu:Id`,
    /// `RSA-2048` `RSA-SHA256` + `P-256` `ECDSA-SHA256`).
    #[must_use]
    pub fn stage2_classical_mirror_ws_security_signature() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile {
            name: "cxml-legacy-stage2-wssecurity-signature",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha256],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![XmlTransformAlgorithm::ExclusiveC14n10WithoutComments],
            id_attribute_rules: vec![XmlIdAttributeRule::WSU_ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty()
                .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new())),
            vec![
                STAGE2_RSA_SHA256_URI.to_owned(),
                STAGE2_ECDSA_SHA256_URI.to_owned(),
            ],
            vec![XmlDigestAlgorithm::Sha256.uri().to_owned()],
            Some(STAGE2_RSA_SHA256_URI.to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Pre-mirrored Stage-2 classical multi-reference & detached attachment signature profile.
    #[must_use]
    pub fn stage2_classical_mirror_multi_reference_signature() -> XmlExtendedSignatureProfile {
        let base = XmlSignatureProfile::enveloping_and_detached();
        let sig_uris = base
            .allowed_signature_algorithms
            .iter()
            .map(|a| a.uri().to_owned())
            .collect();
        let dig_uris = base
            .allowed_digest_algorithms
            .iter()
            .map(|d| d.uri().to_owned())
            .collect();
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty()
                .with_signature_provider(Arc::new(XmlStage2ClassicalSignatureProvider::new())),
            sig_uris,
            dig_uris,
            Some(STAGE2_RSA_SHA256_URI.to_owned()),
            Some(XmlDigestAlgorithm::Sha256.uri().to_owned()),
        )
    }

    /// Pre-mirrored Stage-2 classical encryption profile (`AES-128-GCM` outbound, `AES-256-GCM`
    /// inbound, `RSA-OAEP-SHA256 >= 2048`).
    #[must_use]
    pub fn stage2_classical_mirror_encryption() -> XmlExtendedEncryptionProfile {
        XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1().with_crypto_providers(
            XmlCryptoProviderSet::empty().with_content_encryption_provider(Arc::new(
                XmlStage2Aes128GcmEncryptionProvider::new(),
            )),
            vec![AES_256_GCM_URI.to_owned(), STAGE2_AES128_GCM_URI.to_owned()],
            vec![
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256
                    .uri()
                    .to_owned(),
            ],
            Some(STAGE2_AES128_GCM_URI.to_owned()),
            Some(
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256
                    .uri()
                    .to_owned(),
            ),
        )
    }

    /// Pre-mirrored Stage-2 classical ECDH-ES P-256 encryption profile (`AES-256-GCM`/`AES-128-GCM`
    /// with `ECDH-ES HKDF-SHA256`).
    #[must_use]
    pub fn stage2_classical_mirror_ecdh_p256_encryption() -> XmlExtendedEncryptionProfile {
        let base = XmlEncryptionProfile {
            name: "cxml-legacy-stage2-ecdh-p256-encryption".to_owned(),
            allowed_content_algorithms: vec![
                XmlContentEncryptionAlgorithm::Aes256Gcm,
                XmlContentEncryptionAlgorithm::Aes128Gcm,
            ],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes128KeyWrap,
            ],
            allowed_ec_curves: vec![EcCurve::P256, EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 2048,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty().with_content_encryption_provider(Arc::new(
                XmlStage2Aes128GcmEncryptionProvider::new(),
            )),
            vec![AES_256_GCM_URI.to_owned(), STAGE2_AES128_GCM_URI.to_owned()],
            vec![
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap
                    .uri()
                    .to_owned(),
            ],
            Some(AES_256_GCM_URI.to_owned()),
            Some(
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap
                    .uri()
                    .to_owned(),
            ),
        )
    }

    /// Pre-mirrored Stage-2 classical detached binary encryption profile (`AES-256-GCM`/
    /// `AES-128-GCM` with `RSA-OAEP-SHA256 >= 2048` or `ECDH-ES P-256`).
    #[must_use]
    pub fn stage2_classical_mirror_detached_encryption() -> XmlExtendedEncryptionProfile {
        let base = XmlEncryptionProfile {
            name: "cxml-legacy-stage2-detached-encryption".to_owned(),
            allowed_content_algorithms: vec![
                XmlContentEncryptionAlgorithm::Aes256Gcm,
                XmlContentEncryptionAlgorithm::Aes128Gcm,
            ],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap,
            ],
            allowed_ec_curves: vec![EcCurve::P256, EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 2048,
            allow_element_replacement: false,
            allow_content_replacement: false,
            // corexml-lint: allow(CXML6003) -- Stage-2 mirror of core detached binary encryption profile
            allow_detached_cipher_reference: true,
        };
        base.with_crypto_providers(
            XmlCryptoProviderSet::empty().with_content_encryption_provider(Arc::new(
                XmlStage2Aes128GcmEncryptionProvider::new(),
            )),
            vec![AES_256_GCM_URI.to_owned(), STAGE2_AES128_GCM_URI.to_owned()],
            vec![
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256
                    .uri()
                    .to_owned(),
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap
                    .uri()
                    .to_owned(),
            ],
            Some(AES_256_GCM_URI.to_owned()),
            Some(
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256
                    .uri()
                    .to_owned(),
            ),
        )
    }
}

/// Attaches quarantined `RSA-SHA1` and `SHA-1` exclusively to the returned
/// [`XmlExtendedSignatureProfile`] copy (zero global state).
#[must_use]
pub fn with_legacy_rsa_sha1(
    profile: XmlSignatureProfile,
    minimum_rsa_key_size_bits: usize,
) -> XmlExtendedSignatureProfile {
    let mut sig_uris: Vec<String> = profile
        .allowed_signature_algorithms
        .iter()
        .map(|a| a.uri().to_owned())
        .collect();
    if !sig_uris.iter().any(|u| u == LEGACY_RSA_SHA1_URI) {
        sig_uris.push(LEGACY_RSA_SHA1_URI.to_owned());
    }
    let mut dig_uris: Vec<String> = profile
        .allowed_digest_algorithms
        .iter()
        .map(|d| d.uri().to_owned())
        .collect();
    if !dig_uris.iter().any(|u| u == LEGACY_SHA1_URI) {
        dig_uris.push(LEGACY_SHA1_URI.to_owned());
    }
    let outbound_sig = profile
        .allowed_signature_algorithms
        .first()
        .map(|a| a.uri().to_owned());
    let outbound_dig = profile
        .allowed_digest_algorithms
        .first()
        .map(|d| d.uri().to_owned());
    profile.with_crypto_providers(
        XmlLegacyProfiles::create_rsa_sha1_provider_set(minimum_rsa_key_size_bits),
        sig_uris,
        dig_uris,
        outbound_sig,
        outbound_dig,
    )
}

/// Attaches quarantined unauthenticated `AES-256/128-CBC` (ISO 10126) and `RSA-1.5` /
/// `RSA-OAEP-MGF1P` exclusively to the returned [`XmlExtendedEncryptionProfile`] copy
/// (zero global state).
#[must_use]
pub fn with_legacy_aes_cbc_rsa15(profile: XmlEncryptionProfile) -> XmlExtendedEncryptionProfile {
    let mut content_uris: Vec<String> = profile
        .allowed_content_algorithms
        .iter()
        .map(|a| a.uri().to_owned())
        .collect();
    for extra in [LEGACY_AES256_CBC_URI, LEGACY_AES128_CBC_URI] {
        if !content_uris.iter().any(|u| u == extra) {
            content_uris.push(extra.to_owned());
        }
    }
    let mut km_uris: Vec<String> = profile
        .allowed_key_management_algorithms
        .iter()
        .map(|a| a.uri().to_owned())
        .collect();
    for extra in [LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI] {
        if !km_uris.iter().any(|u| u == extra) {
            km_uris.push(extra.to_owned());
        }
    }
    let outbound_content = profile
        .allowed_content_algorithms
        .first()
        .map(|a| a.uri().to_owned());
    let outbound_km = profile
        .allowed_key_management_algorithms
        .first()
        .map(|a| a.uri().to_owned());
    profile.with_crypto_providers(
        XmlLegacyProfiles::create_legacy_encryption_provider_set(),
        content_uris,
        km_uris,
        outbound_content,
        outbound_km,
    )
}
