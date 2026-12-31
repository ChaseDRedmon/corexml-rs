//! Normative XML Encryption 1.1 URIs, algorithms, profiles, recipients, key resolvers,
//! and zero-on-drop result types.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::hkdf::{Algorithm as HkdfAlgorithm, HKDF_SHA256, HKDF_SHA384, HKDF_SHA512};
use aws_lc_rs::key_wrap::{AES_128, AES_256, AesBlockCipher};
use aws_lc_rs::rsa::PrivateDecryptingKey;
use aws_lc_rs::rsa::PublicEncryptingKey;
use aws_lc_rs::rsa::{
    OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384, OAEP_SHA512_MGF1SHA512, OaepAlgorithm,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use x509_cert::Certificate;
use x509_cert::spki::SubjectPublicKeyInfoRef;

use crate::XmlAlgorithmSecurityTier;
use crate::admission::XmlSecurityAdmissionGate;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::EcCurve;
use crate::limits::XmlSecurityLimits;

/// W3C XML Encryption 1.0 namespace URI.
pub const XMLENC_NS_URI: &str = "http://www.w3.org/2001/04/xmlenc#";
/// W3C XML Encryption 1.1 namespace URI.
pub const XMLENC11_NS_URI: &str = "http://www.w3.org/2009/xmlenc11#";
/// W3C XMLDSig 1.1 namespace URI (`dsig11:ECKeyValue`).
pub const XMLDSIG11_NS_URI: &str = "http://www.w3.org/2009/xmldsig11#";
/// W3C XML Encryption `#Element` type URI.
pub const XMLENC_ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";
/// W3C XML Encryption `#Content` type URI.
pub const XMLENC_CONTENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Content";
/// AES-256-GCM content encryption URI.
pub const AES_256_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
/// AES-128-GCM content encryption URI.
pub const AES_128_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
/// RSA-OAEP 1.1 key transport URI.
pub const RSA_OAEP_11_URI: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
/// MGF1-SHA-256 URI.
pub const MGF1_SHA256_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
/// MGF1-SHA-384 URI.
pub const MGF1_SHA384_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha384";
/// MGF1-SHA-512 URI.
pub const MGF1_SHA512_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha512";
/// ECDH-ES key agreement URI.
pub const ECDH_ES_URI: &str = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
/// HKDF key derivation URI (RFC 9231).
pub const HKDF_URI: &str = "http://www.w3.org/2021/04/xmldsig-more#hkdf";
/// AES-128 Key Wrap URI (RFC 3394).
pub const AES_128_KW_URI: &str = "http://www.w3.org/2001/04/xmlenc#kw-aes128";
/// AES-256 Key Wrap URI (RFC 3394).
pub const AES_256_KW_URI: &str = "http://www.w3.org/2001/04/xmlenc#kw-aes256";

pub(crate) const OID_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(crate) const OID_EC_PUBLIC_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub(crate) const OID_SECP256R1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub(crate) const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub(crate) const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// Permitted XML Encryption 1.1 AEAD content encryption algorithms.
///
/// Unauthenticated CBC modes (`aes*-cbc`, `tripledes-cbc`) are permanently rejected in core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlContentEncryptionAlgorithm {
    /// AES-256-GCM (`http://www.w3.org/2009/xmlenc11#aes256-gcm`, 32-byte key).
    Aes256Gcm,
    /// AES-128-GCM (`http://www.w3.org/2009/xmlenc11#aes128-gcm`, 16-byte key).
    Aes128Gcm,
}

impl XmlContentEncryptionAlgorithm {
    /// Parses a normative AEAD URI, permanently rejecting CBC, 3DES, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            AES_256_GCM_URI => Ok(Self::Aes256Gcm),
            AES_128_GCM_URI => Ok(Self::Aes128Gcm),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_ENC_ALG",
            )),
        }
    }

    /// Returns the normative W3C URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Aes256Gcm => AES_256_GCM_URI,
            Self::Aes128Gcm => AES_128_GCM_URI,
        }
    }

    /// Returns the symmetric key length in bytes (`32` or `16`).
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 32,
            Self::Aes128Gcm => 16,
        }
    }

    /// Returns the security tier classification.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        match self {
            Self::Aes256Gcm => XmlAlgorithmSecurityTier::ClassicalStrong,
            Self::Aes128Gcm => XmlAlgorithmSecurityTier::LegacyCompat,
        }
    }

    /// Returns the rolling deprecation lifecycle metadata for this content encryption algorithm.
    #[must_use]
    pub const fn lifecycle(self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};
        match self {
            Self::Aes256Gcm => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "Active quantum-resistant AEAD content encryption algorithm (CNSA 2.0 / NIST IR 8547).",
            },
            Self::Aes128Gcm => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlContentEncryptionAlgorithm::Aes256Gcm"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_encryption"),
                target_eviction_version: Some("2.0"),
                reason: "Prefer AES-256-GCM for strict classical and post-quantum security margins.",
            },
        }
    }
}

/// Permitted XML Encryption 1.1 key transport and key agreement algorithms.
///
/// Legacy `rsa-1_5`, `rsa-oaep-mgf1p`, and SHA-1 OAEP are permanently rejected in core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlKeyManagementAlgorithm {
    /// RSA-OAEP 1.1 with SHA-256 and MGF1-SHA-256.
    RsaOaepSha256Mgf1Sha256,
    /// RSA-OAEP 1.1 with SHA-384 and MGF1-SHA-384.
    RsaOaepSha384Mgf1Sha384,
    /// RSA-OAEP 1.1 with SHA-512 and MGF1-SHA-512.
    RsaOaepSha512Mgf1Sha512,
    /// ECDH-ES + HKDF-SHA-256 + RFC 3394 AES-128-KW.
    EcdhEsHkdfSha256Aes128KeyWrap,
    /// ECDH-ES + HKDF-SHA-256 + RFC 3394 AES-256-KW.
    EcdhEsHkdfSha256Aes256KeyWrap,
    /// ECDH-ES + HKDF-SHA-384 + RFC 3394 AES-256-KW.
    EcdhEsHkdfSha384Aes256KeyWrap,
    /// ECDH-ES + HKDF-SHA-512 + RFC 3394 AES-256-KW.
    EcdhEsHkdfSha512Aes256KeyWrap,
    /// FIPS 203 ML-KEM-512 + HKDF-SHA-384 + RFC 3394 AES-256-KW.
    MlKem512HkdfSha384Aes256KeyWrap,
    /// FIPS 203 ML-KEM-512 + HKDF-SHA-512 + RFC 3394 AES-256-KW.
    MlKem512HkdfSha512Aes256KeyWrap,
    /// FIPS 203 ML-KEM-768 + HKDF-SHA-384 + RFC 3394 AES-256-KW.
    MlKem768HkdfSha384Aes256KeyWrap,
    /// FIPS 203 ML-KEM-768 + HKDF-SHA-512 + RFC 3394 AES-256-KW.
    MlKem768HkdfSha512Aes256KeyWrap,
    /// FIPS 203 ML-KEM-1024 + HKDF-SHA-384 + RFC 3394 AES-256-KW (CNSA 2.0).
    MlKem1024HkdfSha384Aes256KeyWrap,
    /// FIPS 203 ML-KEM-1024 + HKDF-SHA-512 + RFC 3394 AES-256-KW (CNSA 2.0).
    MlKem1024HkdfSha512Aes256KeyWrap,
}

impl XmlKeyManagementAlgorithm {
    /// Parses RSA-OAEP 1.1 URIs, permanently rejecting `rsa-1_5`, `rsa-oaep-mgf1p`, and SHA-1.
    pub fn from_rsa_oaep_uris(
        enc_uri: &str,
        digest_uri: &str,
        mgf_uri: &str,
    ) -> Result<Self, XmlSecurityError> {
        if enc_uri != RSA_OAEP_11_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        }
        match (digest_uri, mgf_uri) {
            ("http://www.w3.org/2001/04/xmlenc#sha256", MGF1_SHA256_URI) => {
                Ok(Self::RsaOaepSha256Mgf1Sha256)
            }
            ("http://www.w3.org/2001/04/xmldsig-more#sha384", MGF1_SHA384_URI) => {
                Ok(Self::RsaOaepSha384Mgf1Sha384)
            }
            ("http://www.w3.org/2001/04/xmlenc#sha512", MGF1_SHA512_URI) => {
                Ok(Self::RsaOaepSha512Mgf1Sha512)
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_OAEP_PARAMS",
            )),
        }
    }

    /// Parses ECDH-ES + HKDF + AES Key Wrap URIs.
    pub fn from_key_agreement_uris(
        agree_uri: &str,
        kdf_uri: &str,
        kdf_digest_uri: &str,
        kw_uri: &str,
    ) -> Result<Self, XmlSecurityError> {
        if agree_uri != ECDH_ES_URI || kdf_uri != HKDF_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        }
        match (kdf_digest_uri, kw_uri) {
            ("http://www.w3.org/2001/04/xmlenc#sha256", AES_128_KW_URI) => {
                Ok(Self::EcdhEsHkdfSha256Aes128KeyWrap)
            }
            ("http://www.w3.org/2001/04/xmlenc#sha256", AES_256_KW_URI) => {
                Ok(Self::EcdhEsHkdfSha256Aes256KeyWrap)
            }
            ("http://www.w3.org/2001/04/xmldsig-more#sha384", AES_256_KW_URI) => {
                Ok(Self::EcdhEsHkdfSha384Aes256KeyWrap)
            }
            ("http://www.w3.org/2001/04/xmlenc#sha512", AES_256_KW_URI) => {
                Ok(Self::EcdhEsHkdfSha512Aes256KeyWrap)
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KA_PARAMS",
            )),
        }
    }

    /// Parses FIPS 203 ML-KEM + HKDF-SHA-384/512 + AES-256-KW URIs.
    pub fn from_ml_kem_uris(
        kem_uri: &str,
        kdf_uri: &str,
        kdf_digest_uri: &str,
    ) -> Result<Self, XmlSecurityError> {
        if kdf_uri != HKDF_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        }
        match (kem_uri, kdf_digest_uri) {
            (crate::pqc::ML_KEM_512_URI, "http://www.w3.org/2001/04/xmldsig-more#sha384") => {
                Ok(Self::MlKem512HkdfSha384Aes256KeyWrap)
            }
            (crate::pqc::ML_KEM_512_URI, "http://www.w3.org/2001/04/xmlenc#sha512") => {
                Ok(Self::MlKem512HkdfSha512Aes256KeyWrap)
            }
            (crate::pqc::ML_KEM_768_URI, "http://www.w3.org/2001/04/xmldsig-more#sha384") => {
                Ok(Self::MlKem768HkdfSha384Aes256KeyWrap)
            }
            (crate::pqc::ML_KEM_768_URI, "http://www.w3.org/2001/04/xmlenc#sha512") => {
                Ok(Self::MlKem768HkdfSha512Aes256KeyWrap)
            }
            (crate::pqc::ML_KEM_1024_URI, "http://www.w3.org/2001/04/xmldsig-more#sha384") => {
                Ok(Self::MlKem1024HkdfSha384Aes256KeyWrap)
            }
            (crate::pqc::ML_KEM_1024_URI, "http://www.w3.org/2001/04/xmlenc#sha512") => {
                Ok(Self::MlKem1024HkdfSha512Aes256KeyWrap)
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            )),
        }
    }

    /// Returns `true` for ECDH-ES key-agreement variants.
    #[must_use]
    pub const fn is_key_agreement(self) -> bool {
        matches!(
            self,
            Self::EcdhEsHkdfSha256Aes128KeyWrap
                | Self::EcdhEsHkdfSha256Aes256KeyWrap
                | Self::EcdhEsHkdfSha384Aes256KeyWrap
                | Self::EcdhEsHkdfSha512Aes256KeyWrap
        )
    }

    /// Returns `true` for FIPS 203 ML-KEM key-encapsulation variants.
    #[must_use]
    pub const fn is_key_encapsulation(self) -> bool {
        self.ml_kem_variant().is_some()
    }

    /// Returns the paired [`crate::pqc::MlKemVariant`] for ML-KEM algorithms.
    #[must_use]
    pub const fn ml_kem_variant(self) -> Option<crate::pqc::MlKemVariant> {
        match self {
            Self::MlKem512HkdfSha384Aes256KeyWrap | Self::MlKem512HkdfSha512Aes256KeyWrap => {
                Some(crate::pqc::MlKemVariant::MlKem512)
            }
            Self::MlKem768HkdfSha384Aes256KeyWrap | Self::MlKem768HkdfSha512Aes256KeyWrap => {
                Some(crate::pqc::MlKemVariant::MlKem768)
            }
            Self::MlKem1024HkdfSha384Aes256KeyWrap | Self::MlKem1024HkdfSha512Aes256KeyWrap => {
                Some(crate::pqc::MlKemVariant::MlKem1024)
            }
            _ => None,
        }
    }

    /// Returns the normative algorithm URI (`rsa-oaep`, `ECDH-ES`, or `ml-kem-*`).
    #[must_use]
    pub const fn uri(self) -> &'static str {
        if let Some(v) = self.ml_kem_variant() {
            v.uri()
        } else if self.is_key_agreement() {
            ECDH_ES_URI
        } else {
            RSA_OAEP_11_URI
        }
    }

    /// Returns the RSA-OAEP digest URI if applicable.
    #[must_use]
    pub const fn oaep_digest_uri(self) -> Option<&'static str> {
        match self {
            Self::RsaOaepSha256Mgf1Sha256 => Some("http://www.w3.org/2001/04/xmlenc#sha256"),
            Self::RsaOaepSha384Mgf1Sha384 => Some("http://www.w3.org/2001/04/xmldsig-more#sha384"),
            Self::RsaOaepSha512Mgf1Sha512 => Some("http://www.w3.org/2001/04/xmlenc#sha512"),
            _ => None,
        }
    }

    /// Returns the RSA-OAEP MGF1 URI if applicable.
    #[must_use]
    pub const fn oaep_mgf_uri(self) -> Option<&'static str> {
        match self {
            Self::RsaOaepSha256Mgf1Sha256 => Some(MGF1_SHA256_URI),
            Self::RsaOaepSha384Mgf1Sha384 => Some(MGF1_SHA384_URI),
            Self::RsaOaepSha512Mgf1Sha512 => Some(MGF1_SHA512_URI),
            _ => None,
        }
    }

    /// Returns the `aws-lc-rs` OAEP algorithm descriptor if applicable.
    #[must_use]
    pub const fn oaep_algorithm(self) -> Option<&'static OaepAlgorithm> {
        match self {
            Self::RsaOaepSha256Mgf1Sha256 => Some(&OAEP_SHA256_MGF1SHA256),
            Self::RsaOaepSha384Mgf1Sha384 => Some(&OAEP_SHA384_MGF1SHA384),
            Self::RsaOaepSha512Mgf1Sha512 => Some(&OAEP_SHA512_MGF1SHA512),
            _ => None,
        }
    }

    /// Returns the RFC 3394 AES Key Wrap URI for key-agreement and key-encapsulation variants.
    #[must_use]
    pub const fn key_wrap_uri(self) -> Option<&'static str> {
        match self {
            Self::EcdhEsHkdfSha256Aes128KeyWrap => Some(AES_128_KW_URI),
            Self::EcdhEsHkdfSha256Aes256KeyWrap
            | Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::EcdhEsHkdfSha512Aes256KeyWrap
            | Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => Some(AES_256_KW_URI),
            _ => None,
        }
    }

    /// Returns the HKDF digest URI for key-agreement and key-encapsulation variants.
    #[must_use]
    pub const fn hkdf_digest_uri(self) -> Option<&'static str> {
        match self {
            Self::EcdhEsHkdfSha256Aes128KeyWrap | Self::EcdhEsHkdfSha256Aes256KeyWrap => {
                Some("http://www.w3.org/2001/04/xmlenc#sha256")
            }
            Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap => {
                Some("http://www.w3.org/2001/04/xmldsig-more#sha384")
            }
            Self::EcdhEsHkdfSha512Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => {
                Some("http://www.w3.org/2001/04/xmlenc#sha512")
            }
            _ => None,
        }
    }

    /// Returns the KEK byte length (`16` or `32`) for key-agreement and key-encapsulation variants.
    #[must_use]
    pub const fn key_wrap_kek_bytes(self) -> Option<usize> {
        match self {
            Self::EcdhEsHkdfSha256Aes128KeyWrap => Some(16),
            Self::EcdhEsHkdfSha256Aes256KeyWrap
            | Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::EcdhEsHkdfSha512Aes256KeyWrap
            | Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => Some(32),
            _ => None,
        }
    }

    pub(crate) const fn hkdf_algorithm(self) -> Option<HkdfAlgorithm> {
        match self {
            Self::EcdhEsHkdfSha256Aes128KeyWrap | Self::EcdhEsHkdfSha256Aes256KeyWrap => {
                Some(HKDF_SHA256)
            }
            Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap => Some(HKDF_SHA384),
            Self::EcdhEsHkdfSha512Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => Some(HKDF_SHA512),
            _ => None,
        }
    }

    pub(crate) const fn aes_kw_cipher(self) -> Option<&'static AesBlockCipher> {
        match self {
            Self::EcdhEsHkdfSha256Aes128KeyWrap => Some(&AES_128),
            Self::EcdhEsHkdfSha256Aes256KeyWrap
            | Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::EcdhEsHkdfSha512Aes256KeyWrap
            | Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => Some(&AES_256),
            _ => None,
        }
    }

    /// Returns the security tier classification.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        match self {
            Self::RsaOaepSha256Mgf1Sha256
            | Self::EcdhEsHkdfSha256Aes128KeyWrap
            | Self::EcdhEsHkdfSha256Aes256KeyWrap => XmlAlgorithmSecurityTier::LegacyCompat,
            Self::RsaOaepSha384Mgf1Sha384
            | Self::RsaOaepSha512Mgf1Sha512
            | Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::EcdhEsHkdfSha512Aes256KeyWrap => XmlAlgorithmSecurityTier::ClassicalStrong,
            Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => XmlAlgorithmSecurityTier::PostQuantum,
        }
    }

    /// Returns the rolling deprecation lifecycle metadata for this key management algorithm.
    #[must_use]
    pub const fn lifecycle(self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};
        match self {
            Self::RsaOaepSha256Mgf1Sha256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_encryption"),
                target_eviction_version: Some("2.0"),
                reason: "Stage-2 SHA-256 RSA-OAEP; migrate to RsaOaepSha384Mgf1Sha384 or ML-KEM.",
            },
            Self::EcdhEsHkdfSha256Aes128KeyWrap | Self::EcdhEsHkdfSha256Aes256KeyWrap => {
                XmlAlgorithmLifecycleMetadata {
                    stage: XmlCryptoLifecycleStage::Deprecated,
                    security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                    replacement: Some("XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap"),
                    legacy_mirror: Some(
                        "XmlLegacyProfiles::stage2_classical_mirror_ecdh_p256_encryption",
                    ),
                    target_eviction_version: Some("2.0"),
                    reason: "Permits NIST P-256 and HKDF-SHA256; migrate to EcdhEsHkdfSha384Aes256KeyWrap.",
                }
            }
            Self::RsaOaepSha384Mgf1Sha384
            | Self::RsaOaepSha512Mgf1Sha512
            | Self::EcdhEsHkdfSha384Aes256KeyWrap
            | Self::EcdhEsHkdfSha512Aes256KeyWrap => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: Some("3.0"),
                reason: "Active strict classical key management (NIST IR 8547 interim hardening through 2030).",
            },
            Self::MlKem512HkdfSha384Aes256KeyWrap
            | Self::MlKem512HkdfSha512Aes256KeyWrap
            | Self::MlKem768HkdfSha384Aes256KeyWrap
            | Self::MlKem768HkdfSha512Aes256KeyWrap
            | Self::MlKem1024HkdfSha384Aes256KeyWrap
            | Self::MlKem1024HkdfSha512Aes256KeyWrap => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Preview,
                security_tier: XmlAlgorithmSecurityTier::PostQuantum,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "Post-quantum FIPS 203 ML-KEM preview aligned with draft-eastlake-rfc9231bis and CNSA 2.0.",
            },
        }
    }
}

/// Target replacement mode for XML Encryption 1.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlEncryptionMode {
    /// Replaces the entire selected element (`http://www.w3.org/2001/04/xmlenc#Element`).
    Element,
    /// Replaces only the inner content of the selected element (`#Content`).
    Content,
}

impl XmlEncryptionMode {
    /// Returns the normative XML Encryption `@Type` URI.
    #[must_use]
    pub const fn type_uri(self) -> &'static str {
        match self {
            Self::Element => XMLENC_ELEMENT_TYPE,
            Self::Content => XMLENC_CONTENT_TYPE,
        }
    }

    /// Parses `@Type` URI.
    pub fn from_type_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            XMLENC_ELEMENT_TYPE => Ok(Self::Element),
            XMLENC_CONTENT_TYPE => Ok(Self::Content),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_INVALID_ENC_TYPE",
            )),
        }
    }
}

/// Explicit allowlist profile governing XML Encryption 1.1 operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlEncryptionProfile {
    /// Profile identifier recorded on decrypted outputs.
    pub name: String,
    /// Allowed content encryption AEAD algorithms.
    pub allowed_content_algorithms: Vec<XmlContentEncryptionAlgorithm>,
    /// Allowed key transport and key agreement algorithms.
    pub allowed_key_management_algorithms: Vec<XmlKeyManagementAlgorithm>,
    /// Allowed NIST elliptic curves for ECDH-ES.
    pub allowed_ec_curves: Vec<EcCurve>,
    /// Minimum RSA modulus size in bits (enforced on both encrypt and decrypt).
    pub minimum_rsa_key_size_bits: usize,
    /// Allow `#Element` replacement.
    pub allow_element_replacement: bool,
    /// Allow `#Content` replacement.
    pub allow_content_replacement: bool,
    /// Allow detached `<xenc:CipherReference>` payloads (default `false`; fail-closed).
    pub allow_detached_cipher_reference: bool,
}

impl Default for XmlEncryptionProfile {
    fn default() -> Self {
        Self::aes256_gcm_rsa_oaep_sha256_v1()
    }
}

impl XmlEncryptionProfile {
    /// Default profile: AES-256-GCM + RSA-OAEP-SHA256, RSA >= 2048, detached disabled.
    #[must_use]
    pub fn aes256_gcm_rsa_oaep_sha256_v1() -> Self {
        Self {
            name: "aes256-gcm-rsa-oaep-sha256-v1".to_owned(),
            allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes256Gcm],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256,
            ],
            allowed_ec_curves: vec![EcCurve::P256, EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 2048,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        }
    }

    /// Key-agreement profile: AES-256-GCM + ECDH-ES + HKDF-SHA256/384/512 + AES-128/256-KW.
    #[must_use]
    pub fn aes256_gcm_ecdh_es_hkdf_v1() -> Self {
        Self {
            name: "aes256-gcm-ecdh-es-hkdf-v1".to_owned(),
            allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes256Gcm],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes128KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes256KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha512Aes256KeyWrap,
            ],
            allowed_ec_curves: vec![EcCurve::P256, EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 2048,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        }
    }

    /// Strict classical profile: AES-256-GCM, RSA >= 3072 (OAEP-SHA384/512), EC P-384/P-521 only.
    #[must_use]
    pub fn classical_strong_v1() -> Self {
        Self {
            name: "classical-strong-v1".to_owned(),
            allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes256Gcm],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384,
                XmlKeyManagementAlgorithm::RsaOaepSha512Mgf1Sha512,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha512Aes256KeyWrap,
            ],
            allowed_ec_curves: vec![EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 3072,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        }
    }

    /// Opt-in detached binary AEAD profile with RSA-OAEP-SHA256.
    #[must_use]
    pub fn detached_aes256_gcm_rsa_oaep_sha256_v1() -> Self {
        Self {
            name: "detached-aes256-gcm-rsa-oaep-sha256-v1".to_owned(),
            allow_detached_cipher_reference: true,
            ..Self::aes256_gcm_rsa_oaep_sha256_v1()
        }
    }

    /// Opt-in detached binary AEAD profile with ECDH-ES + HKDF + AES-KW.
    #[must_use]
    pub fn detached_aes256_gcm_ecdh_es_hkdf_v1() -> Self {
        Self {
            name: "detached-aes256-gcm-ecdh-es-hkdf-v1".to_owned(),
            allow_detached_cipher_reference: true,
            ..Self::aes256_gcm_ecdh_es_hkdf_v1()
        }
    }

    /// Post-quantum profile: AES-256-GCM + ML-KEM-768/1024 + HKDF-SHA384/512 + AES-256-KW
    /// (zero downgrade to classical algorithms).
    #[must_use]
    pub fn post_quantum_v1() -> Self {
        Self {
            name: "post-quantum-v1".to_owned(),
            allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes256Gcm],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem768HkdfSha512Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha512Aes256KeyWrap,
            ],
            allowed_ec_curves: Vec::new(),
            minimum_rsa_key_size_bits: 3072,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        }
    }

    /// Post-quantum profile allowing all three FIPS 203 parameter sets (`ML-KEM-512/768/1024`).
    #[must_use]
    pub fn post_quantum_all_v1() -> Self {
        Self {
            name: "post-quantum-all-v1".to_owned(),
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::MlKem512HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem512HkdfSha512Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem768HkdfSha512Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha512Aes256KeyWrap,
            ],
            ..Self::post_quantum_v1()
        }
    }

    /// CNSA 2.0 strict profile: AES-256-GCM + ML-KEM-1024 + HKDF-SHA384/512 + AES-256-KW.
    #[must_use]
    pub fn cnsa20_v1() -> Self {
        Self {
            name: "cnsa20-v1".to_owned(),
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha512Aes256KeyWrap,
            ],
            ..Self::post_quantum_v1()
        }
    }

    /// Opt-in detached binary AEAD post-quantum profile (`ML-KEM-768/1024`).
    #[must_use]
    pub fn detached_post_quantum_v1() -> Self {
        Self {
            name: "detached-post-quantum-v1".to_owned(),
            allow_detached_cipher_reference: true,
            ..Self::post_quantum_v1()
        }
    }

    /// Directional transition profile accepting post-quantum (`ML-KEM-768/1024`) and strict
    /// classical (`RSA >= 3072` OAEP-SHA384/512, `ECDH-ES P-384/P-521` HKDF-SHA384/512) with
    /// `AES-256-GCM` only.
    #[must_use]
    pub fn transition_pq_strict_classical_v1() -> Self {
        Self {
            name: "transition-pq-strict-classical-v1".to_owned(),
            allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes256Gcm],
            allowed_key_management_algorithms: vec![
                XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem768HkdfSha512Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::MlKem1024HkdfSha512Aes256KeyWrap,
                XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384,
                XmlKeyManagementAlgorithm::RsaOaepSha512Mgf1Sha512,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
                XmlKeyManagementAlgorithm::EcdhEsHkdfSha512Aes256KeyWrap,
            ],
            allowed_ec_curves: vec![EcCurve::P384, EcCurve::P521],
            minimum_rsa_key_size_bits: 3072,
            allow_element_replacement: true,
            allow_content_replacement: true,
            allow_detached_cipher_reference: false,
        }
    }

    /// Wraps this profile with a per-profile [`crate::XmlCryptoProviderSet`] and optional inbound
    /// allowlists / outbound default URIs (zero global state).
    #[must_use]
    pub fn with_crypto_providers(
        self,
        providers: crate::providers::XmlCryptoProviderSet,
        allowed_content_encryption_algorithm_uris: Vec<String>,
        allowed_key_management_algorithm_uris: Vec<String>,
        outbound_content_encryption_algorithm_uri: Option<String>,
        outbound_key_management_algorithm_uri: Option<String>,
    ) -> crate::providers::XmlExtendedEncryptionProfile {
        crate::providers::XmlExtendedEncryptionProfile::new(
            self,
            providers,
            allowed_content_encryption_algorithm_uris,
            allowed_key_management_algorithm_uris,
            outbound_content_encryption_algorithm_uri,
            outbound_key_management_algorithm_uri,
        )
    }

    /// Returns the rolling deprecation lifecycle classification for this encryption profile.
    #[must_use]
    pub fn lifecycle(&self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};

        let all_pq = !self.allowed_key_management_algorithms.is_empty()
            && self
                .allowed_key_management_algorithms
                .iter()
                .all(|a| a.is_key_encapsulation())
            && !self
                .allowed_content_algorithms
                .contains(&XmlContentEncryptionAlgorithm::Aes128Gcm);
        if all_pq {
            return XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Preview,
                security_tier: XmlAlgorithmSecurityTier::PostQuantum,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "Post-quantum ML-KEM + AES-256-GCM encryption profile (Stage 0 preview).",
            };
        }

        let has_stage2 = self.minimum_rsa_key_size_bits < 3072
            || self.allowed_ec_curves.contains(&EcCurve::P256)
            || self
                .allowed_content_algorithms
                .contains(&XmlContentEncryptionAlgorithm::Aes128Gcm)
            || self
                .allowed_key_management_algorithms
                .iter()
                .any(|a| a.security_tier() == XmlAlgorithmSecurityTier::LegacyCompat);
        if has_stage2 {
            XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlEncryptionProfile::classical_strong_v1"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_encryption"),
                target_eviction_version: Some("2.0"),
                reason: "Permits Stage-2 RSA-2048, P-256, SHA-256 OAEP/HKDF, or AES-128-GCM; migrate to classical_strong_v1 or transition_pq_strict_classical_v1.",
            }
        } else {
            XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: Some("XmlEncryptionProfile::transition_pq_strict_classical_v1"),
                legacy_mirror: None,
                target_eviction_version: Some("3.0"),
                reason: "Active strict classical / PQ-transition encryption profile (AES-256-GCM, RSA >= 3072, P-384+).",
            }
        }
    }

    /// Returns `true` if `alg` is permitted.
    #[must_use]
    pub fn is_content_allowed(&self, alg: XmlContentEncryptionAlgorithm) -> bool {
        self.allowed_content_algorithms.contains(&alg)
    }

    /// Returns `true` if `alg` is permitted.
    #[must_use]
    pub fn is_key_management_allowed(&self, alg: XmlKeyManagementAlgorithm) -> bool {
        self.allowed_key_management_algorithms.contains(&alg)
    }

    /// Returns `true` if `curve` meets this profile's EC curve floor.
    #[must_use]
    pub fn is_ec_curve_allowed(&self, curve: EcCurve) -> bool {
        self.allowed_ec_curves.contains(&curve)
    }
}

/// Public-key descriptor of an XML Encryption recipient.
#[derive(Debug, Clone)]
pub struct XmlEncryptionRecipient {
    pub(crate) key: RecipientPublicKey,
    /// Optional `ds:KeyName` written into `KeyInfo`.
    pub key_name: Option<String>,
    /// Optional DER-encoded X.509 recipient certificate embedded when requested.
    pub certificate_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) enum RecipientPublicKey {
    Rsa {
        spki_der: Vec<u8>,
        modulus_bits: usize,
    },
    Ecdh {
        curve: EcCurve,
        uncompressed_point: Vec<u8>,
    },
    MlKem {
        variant: crate::pqc::MlKemVariant,
        encapsulation_key: Vec<u8>,
    },
}

impl XmlEncryptionRecipient {
    /// Constructs a recipient from an `aws-lc-rs` [`PublicEncryptingKey`].
    pub fn from_rsa_public_key(
        key: &PublicEncryptingKey,
        key_name: Option<String>,
        certificate_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let der: PublicKeyX509Der<'_> = key.as_der().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_SPKI",
            )
        })?;
        Ok(Self {
            key: RecipientPublicKey::Rsa {
                spki_der: der.as_ref().to_vec(),
                modulus_bits: key.key_size_bits(),
            },
            key_name,
            certificate_der,
        })
    }

    /// Constructs a recipient from RSA X.509 `SubjectPublicKeyInfo` DER bytes.
    pub fn from_rsa_spki_der(
        spki_der: &[u8],
        key_name: Option<String>,
        certificate_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let pub_key = PublicEncryptingKey::from_der(spki_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_SPKI",
            )
        })?;
        Ok(Self {
            key: RecipientPublicKey::Rsa {
                spki_der: spki_der.to_vec(),
                modulus_bits: pub_key.key_size_bits(),
            },
            key_name,
            certificate_der,
        })
    }

    /// Constructs an ECDH recipient from a NIST curve and uncompressed SEC1 point (`0x04 || x || y`).
    pub fn from_ecdh_public_key(
        curve: EcCurve,
        uncompressed_point: Vec<u8>,
        key_name: Option<String>,
        certificate_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let expected_len = 1usize.saturating_add(curve.coord_len().saturating_mul(2));
        if uncompressed_point.len() != expected_len || uncompressed_point.first() != Some(&0x04) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_EC_POINT",
            ));
        }
        Ok(Self {
            key: RecipientPublicKey::Ecdh {
                curve,
                uncompressed_point,
            },
            key_name,
            certificate_der,
        })
    }

    /// Constructs a post-quantum FIPS 203 ML-KEM recipient from raw encapsulation key bytes.
    pub fn from_ml_kem_public_key(
        variant: crate::pqc::MlKemVariant,
        encapsulation_key: Vec<u8>,
        key_name: Option<String>,
    ) -> Result<Self, XmlSecurityError> {
        if encapsulation_key.len() != variant.encapsulation_key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_MLKEM_KEY",
            ));
        }
        Ok(Self {
            key: RecipientPublicKey::MlKem {
                variant,
                encapsulation_key,
            },
            key_name,
            certificate_der: None,
        })
    }

    /// Extracts an RSA or ECDH recipient public key from a DER-encoded X.509 certificate.
    pub fn from_x509_der(
        cert_der: &[u8],
        key_name: Option<String>,
    ) -> Result<Self, XmlSecurityError> {
        let cert = Certificate::from_der(cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_CERT_DER",
            )
        })?;
        let spki_der = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_SPKI",
                )
            })?;
        let spki = SubjectPublicKeyInfoRef::try_from(spki_der.as_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_SPKI",
            )
        })?;
        if spki.algorithm.oid == OID_RSA_ENCRYPTION {
            Self::from_rsa_spki_der(&spki_der, key_name, Some(cert_der.to_vec()))
        } else if spki.algorithm.oid == OID_EC_PUBLIC_KEY {
            let curve_oid: ObjectIdentifier = spki
                .algorithm
                .parameters
                .ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_MISSING_EC_CURVE",
                    )
                })?
                .decode_as()
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_INVALID_EC_CURVE",
                    )
                })?;
            let curve = curve_from_oid(curve_oid)?;
            Self::from_ecdh_public_key(
                curve,
                spki.subject_public_key.raw_bytes().to_vec(),
                key_name,
                Some(cert_der.to_vec()),
            )
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KEY_TYPE",
            ))
        }
    }
}

/// Untrusted recipient key hint parsed from `xenc:EncryptedKey`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlEncryptedKeyHint {
    /// Optional `ds:KeyName` value.
    pub key_name: Option<String>,
    /// Optional raw DER `ds:X509Certificate` value.
    pub raw_certificate_der: Option<Vec<u8>>,
}

/// Caller-supplied decryption key resolver (keeps HSM/KMS custody outside `corexml-crypto`).
pub trait XmlDecryptionKeyResolver: Send + Sync + fmt::Debug {
    /// Resolves an RSA private decrypting key matching `hint`.
    fn resolve_rsa_private_key(
        &self,
        hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, Arc<PrivateDecryptingKey>)>;

    /// Resolves an ECDH private key matching `hint`.
    fn resolve_ecdh_private_key(
        &self,
        hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, EcCurve, Arc<EcdhPrivateKey>)>;

    /// Resolves a FIPS 203 ML-KEM decapsulation key pair matching `hint`.
    fn resolve_ml_kem_private_key(
        &self,
        _hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, Arc<crate::pqc::MlKemKeyPair>)> {
        None
    }
}

#[derive(Debug)]
struct MlKemKeyEntry {
    key_id: String,
    key: Arc<crate::pqc::MlKemKeyPair>,
}

#[derive(Debug)]
struct RsaKeyEntry {
    key_id: String,
    key: Arc<PrivateDecryptingKey>,
    cert_der: Option<Vec<u8>>,
}

#[derive(Debug)]
struct EcdhKeyEntry {
    key_id: String,
    curve: EcCurve,
    key: Arc<EcdhPrivateKey>,
    cert_der: Option<Vec<u8>>,
}

/// In-memory decryption key ring supporting RSA and ECDH keys.
#[derive(Debug, Default)]
pub struct StaticDecryptionKeyResolver {
    rsa_keys: Vec<RsaKeyEntry>,
    ecdh_keys: Vec<EcdhKeyEntry>,
    ml_kem_keys: Vec<MlKemKeyEntry>,
    allow_fallback_to_first: bool,
}

impl StaticDecryptionKeyResolver {
    /// Creates an empty key ring.
    #[must_use]
    pub fn new(allow_fallback_to_first: bool) -> Self {
        Self {
            rsa_keys: Vec::new(),
            ecdh_keys: Vec::new(),
            ml_kem_keys: Vec::new(),
            allow_fallback_to_first,
        }
    }

    /// Creates a resolver holding a single FIPS 203 ML-KEM key pair.
    #[must_use]
    pub fn from_ml_kem(key_id: impl Into<String>, key: Arc<crate::pqc::MlKemKeyPair>) -> Self {
        let mut s = Self::new(true);
        s.add_ml_kem(key_id, key);
        s
    }

    /// Registers a FIPS 203 ML-KEM key pair entry.
    pub fn add_ml_kem(&mut self, key_id: impl Into<String>, key: Arc<crate::pqc::MlKemKeyPair>) {
        self.ml_kem_keys.push(MlKemKeyEntry {
            key_id: key_id.into(),
            key,
        });
    }

    /// Creates a resolver holding a single RSA private key.
    #[must_use]
    pub fn from_rsa(key_id: impl Into<String>, key: Arc<PrivateDecryptingKey>) -> Self {
        let mut s = Self::new(true);
        s.add_rsa(key_id, key, None);
        s
    }

    /// Creates a resolver holding a single ECDH private key.
    #[must_use]
    pub fn from_ecdh(key_id: impl Into<String>, curve: EcCurve, key: Arc<EcdhPrivateKey>) -> Self {
        let mut s = Self::new(true);
        s.add_ecdh(key_id, curve, key, None);
        s
    }

    /// Registers an RSA private key entry.
    pub fn add_rsa(
        &mut self,
        key_id: impl Into<String>,
        key: Arc<PrivateDecryptingKey>,
        cert_der: Option<Vec<u8>>,
    ) {
        self.rsa_keys.push(RsaKeyEntry {
            key_id: key_id.into(),
            key,
            cert_der,
        });
    }

    /// Registers an ECDH private key entry.
    pub fn add_ecdh(
        &mut self,
        key_id: impl Into<String>,
        curve: EcCurve,
        key: Arc<EcdhPrivateKey>,
        cert_der: Option<Vec<u8>>,
    ) {
        self.ecdh_keys.push(EcdhKeyEntry {
            key_id: key_id.into(),
            curve,
            key,
            cert_der,
        });
    }
}

impl XmlDecryptionKeyResolver for StaticDecryptionKeyResolver {
    fn resolve_rsa_private_key(
        &self,
        hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, Arc<PrivateDecryptingKey>)> {
        let matched = self
            .rsa_keys
            .iter()
            .find(|e| {
                hint.key_name.as_deref() == Some(e.key_id.as_str())
                    || (hint.raw_certificate_der.is_some()
                        && hint.raw_certificate_der == e.cert_der)
            })
            .or_else(|| {
                self.allow_fallback_to_first
                    .then(|| self.rsa_keys.first())
                    .flatten()
            })?;
        Some((matched.key_id.clone(), Arc::clone(&matched.key)))
    }

    fn resolve_ecdh_private_key(
        &self,
        hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, EcCurve, Arc<EcdhPrivateKey>)> {
        let matched = self
            .ecdh_keys
            .iter()
            .find(|e| {
                hint.key_name.as_deref() == Some(e.key_id.as_str())
                    || (hint.raw_certificate_der.is_some()
                        && hint.raw_certificate_der == e.cert_der)
            })
            .or_else(|| {
                self.allow_fallback_to_first
                    .then(|| self.ecdh_keys.first())
                    .flatten()
            })?;
        Some((
            matched.key_id.clone(),
            matched.curve,
            Arc::clone(&matched.key),
        ))
    }

    fn resolve_ml_kem_private_key(
        &self,
        hint: &XmlEncryptedKeyHint,
    ) -> Option<(String, Arc<crate::pqc::MlKemKeyPair>)> {
        let matched = self
            .ml_kem_keys
            .iter()
            .find(|e| hint.key_name.as_deref() == Some(e.key_id.as_str()))
            .or_else(|| {
                self.allow_fallback_to_first
                    .then(|| self.ml_kem_keys.first())
                    .flatten()
            })?;
        Some((matched.key_id.clone(), Arc::clone(&matched.key)))
    }
}

/// Options controlling XML Encryption 1.1 encryption calls.
#[derive(Debug, Clone)]
pub struct XmlEncryptionOptions {
    /// Active encryption profile allowlist.
    pub profile: XmlEncryptionProfile,
    /// Content encryption AEAD algorithm.
    pub content_algorithm: XmlContentEncryptionAlgorithm,
    /// Key management algorithm.
    pub key_management_algorithm: XmlKeyManagementAlgorithm,
    /// Resource limits enforced before crypto work.
    pub limits: XmlSecurityLimits,
    /// Include recipient `ds:X509Certificate` when present on recipient.
    pub include_recipient_certificate: bool,
    /// Optional bounded admission gate.
    pub admission_gate: Option<Arc<XmlSecurityAdmissionGate>>,
}

impl Default for XmlEncryptionOptions {
    fn default() -> Self {
        Self {
            profile: XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1(),
            content_algorithm: XmlContentEncryptionAlgorithm::Aes256Gcm,
            key_management_algorithm: XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256,
            limits: XmlSecurityLimits::default(),
            include_recipient_certificate: false,
            admission_gate: None,
        }
    }
}

/// Options controlling XML Encryption 1.1 decryption calls.
#[derive(Debug, Clone, Default)]
pub struct XmlDecryptionOptions {
    /// Active decryption profile allowlist.
    pub profile: XmlEncryptionProfile,
    /// Resource limits enforced before crypto work.
    pub limits: XmlSecurityLimits,
    /// Optional bounded admission gate.
    pub admission_gate: Option<Arc<XmlSecurityAdmissionGate>>,
    /// Optional privacy-safe security audit sink receiving decryption outcomes.
    pub audit_sink: Option<Arc<dyn crate::audit::XmlSecurityAuditSink>>,
}

/// Authenticated decrypted XML document backed by a zero-on-drop [`ScrubbedBuf`].
#[derive(Debug)]
pub struct DecryptedXmlResult {
    plaintext_utf8: ScrubbedBuf,
    profile_name: String,
    recipient_key_id: String,
    mode: XmlEncryptionMode,
    content_algorithm: XmlContentEncryptionAlgorithm,
    key_management_algorithm: XmlKeyManagementAlgorithm,
}

impl DecryptedXmlResult {
    pub(crate) fn new(
        plaintext_utf8: ScrubbedBuf,
        profile_name: String,
        recipient_key_id: String,
        mode: XmlEncryptionMode,
        content_algorithm: XmlContentEncryptionAlgorithm,
        key_management_algorithm: XmlKeyManagementAlgorithm,
    ) -> Self {
        Self {
            plaintext_utf8,
            profile_name,
            recipient_key_id,
            mode,
            content_algorithm,
            key_management_algorithm,
        }
    }

    /// Returns the authenticated plaintext UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.plaintext_utf8.as_slice()
    }

    /// Returns the authenticated plaintext as a UTF-8 string slice.
    pub fn as_str(&self) -> Result<&str, XmlSecurityError> {
        std::str::from_utf8(self.plaintext_utf8.as_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_UTF8",
            )
        })
    }

    /// Returns plaintext length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plaintext_utf8.len()
    }

    /// Returns `true` when plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plaintext_utf8.is_empty()
    }

    /// Parses the decrypted UTF-8 bytes into a read-only [`XmlDocument`] (DTDs prohibited).
    pub fn open_decrypted_document(&self) -> Result<XmlDocument, XmlSecurityError> {
        let opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                allow_dtd: false,
                max_document_bytes: self.plaintext_utf8.len().max(1024),
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: self.plaintext_utf8.len().max(1024),
            ..XmlDocumentOptions::default()
        };
        XmlDocument::parse(self.plaintext_utf8.as_slice(), opts).map_err(XmlSecurityError::from)
    }

    /// Returns the profile name that authorized decryption.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Returns the resolved recipient key ID.
    #[must_use]
    pub fn recipient_key_id(&self) -> &str {
        &self.recipient_key_id
    }

    /// Returns the decrypted replacement mode (`Element` or `Content`).
    #[must_use]
    pub const fn mode(&self) -> XmlEncryptionMode {
        self.mode
    }

    /// Returns the verified content encryption algorithm.
    #[must_use]
    pub const fn content_algorithm(&self) -> XmlContentEncryptionAlgorithm {
        self.content_algorithm
    }

    /// Returns the verified key management algorithm.
    #[must_use]
    pub const fn key_management_algorithm(&self) -> XmlKeyManagementAlgorithm {
        self.key_management_algorithm
    }

    /// Returns the security tier between content and key-management algorithms, preserving
    /// post-quantum/hybrid tier when paired with AES-256-GCM (128-bit Grover margin).
    #[must_use]
    pub fn security_tier(&self) -> XmlAlgorithmSecurityTier {
        let content_tier = self.content_algorithm.security_tier();
        let km_tier = self.key_management_algorithm.security_tier();
        if matches!(
            km_tier,
            XmlAlgorithmSecurityTier::PostQuantum | XmlAlgorithmSecurityTier::Hybrid
        ) && self.content_algorithm == XmlContentEncryptionAlgorithm::Aes256Gcm
        {
            return km_tier;
        }
        content_tier.max(km_tier)
    }
}

/// Detached binary AEAD encryption result carrying the `<xenc:EncryptedData>` XML descriptor
/// and raw `IV[12] || Ciphertext || Tag[16]` payload in a zero-on-drop buffer.
#[derive(Debug)]
pub struct DetachedEncryptedBinaryResult {
    encrypted_data_xml_utf8: ScrubbedBuf,
    cipher_payload: ScrubbedBuf,
}

impl DetachedEncryptedBinaryResult {
    pub(crate) fn new(encrypted_data_xml_utf8: ScrubbedBuf, cipher_payload: ScrubbedBuf) -> Self {
        Self {
            encrypted_data_xml_utf8,
            cipher_payload,
        }
    }

    /// Returns the UTF-8 `<xenc:EncryptedData>` XML descriptor carrying `<xenc:CipherReference>`.
    #[must_use]
    pub fn encrypted_data_xml_utf8(&self) -> &[u8] {
        self.encrypted_data_xml_utf8.as_slice()
    }

    /// Returns the raw binary AEAD payload (`IV[12] || CT || TAG[16]`).
    #[must_use]
    pub fn cipher_payload(&self) -> &[u8] {
        self.cipher_payload.as_slice()
    }
}

/// Authenticated detached binary decryption output backed by a zero-on-drop [`ScrubbedBuf`].
#[derive(Debug)]
pub struct DetachedDecryptedBinaryResult {
    plaintext: ScrubbedBuf,
    recipient_key_id: String,
    content_algorithm: XmlContentEncryptionAlgorithm,
    key_management_algorithm: XmlKeyManagementAlgorithm,
}

impl DetachedDecryptedBinaryResult {
    pub(crate) fn new(
        plaintext: ScrubbedBuf,
        recipient_key_id: String,
        content_algorithm: XmlContentEncryptionAlgorithm,
        key_management_algorithm: XmlKeyManagementAlgorithm,
    ) -> Self {
        Self {
            plaintext,
            recipient_key_id,
            content_algorithm,
            key_management_algorithm,
        }
    }

    /// Returns the authenticated decrypted binary bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Returns plaintext byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plaintext.len()
    }

    /// Returns `true` when plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plaintext.is_empty()
    }

    /// Returns the resolved recipient key ID.
    #[must_use]
    pub fn recipient_key_id(&self) -> &str {
        &self.recipient_key_id
    }

    /// Returns the verified content encryption algorithm.
    #[must_use]
    pub const fn content_algorithm(&self) -> XmlContentEncryptionAlgorithm {
        self.content_algorithm
    }

    /// Returns the verified key management algorithm.
    #[must_use]
    pub const fn key_management_algorithm(&self) -> XmlKeyManagementAlgorithm {
        self.key_management_algorithm
    }

    /// Returns the security tier between content and key-management algorithms, preserving
    /// post-quantum/hybrid tier when paired with AES-256-GCM (128-bit Grover margin).
    #[must_use]
    pub fn security_tier(&self) -> XmlAlgorithmSecurityTier {
        let content_tier = self.content_algorithm.security_tier();
        let km_tier = self.key_management_algorithm.security_tier();
        if matches!(
            km_tier,
            XmlAlgorithmSecurityTier::PostQuantum | XmlAlgorithmSecurityTier::Hybrid
        ) && self.content_algorithm == XmlContentEncryptionAlgorithm::Aes256Gcm
        {
            return km_tier;
        }
        content_tier.max(km_tier)
    }
}

pub(crate) fn curve_from_oid(oid: ObjectIdentifier) -> Result<EcCurve, XmlSecurityError> {
    if oid == OID_SECP256R1 {
        Ok(EcCurve::P256)
    } else if oid == OID_SECP384R1 {
        Ok(EcCurve::P384)
    } else if oid == OID_SECP521R1 {
        Ok(EcCurve::P521)
    } else {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_EC_CURVE",
        ))
    }
}

pub(crate) fn curve_oid_uri(curve: EcCurve) -> &'static str {
    match curve {
        EcCurve::P256 => "urn:oid:1.2.840.10045.3.1.7",
        EcCurve::P384 => "urn:oid:1.3.132.0.34",
        EcCurve::P521 => "urn:oid:1.3.132.0.35",
    }
}

pub(crate) fn curve_from_oid_uri(uri: &str) -> Result<EcCurve, XmlSecurityError> {
    let raw = uri.strip_prefix("urn:oid:").unwrap_or(uri);
    let oid = ObjectIdentifier::new(raw).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_EC_CURVE",
        )
    })?;
    curve_from_oid(oid)
}

pub(crate) fn ecdh_algorithm(curve: EcCurve) -> &'static aws_lc_rs::agreement::Algorithm {
    match curve {
        EcCurve::P256 => &ECDH_P256,
        EcCurve::P384 => &ECDH_P384,
        EcCurve::P521 => &ECDH_P521,
    }
}
