//! Quarantined legacy RSA key transport (`#rsa-1_5` and `#rsa-oaep-mgf1p` with SHA-1) backed
//! strictly by `aws-lc-rs`, returning uniform `AuthenticationFailed` (`CXML_SEC_DECRYPTION_FAILED`)
//! across all unwrap failures to mitigate Bleichenbacher/MMA adaptive oracle leaks.

use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
};
use corexml_crypto::{XmlAlgorithmSecurityTier, XmlSecurityError, XmlSecurityFailureKind};
use zeroize::Zeroizing;

use crate::cbc::uniform_failure;
use crate::uris::{LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI, LEGACY_SHA1_URI};

/// Legacy RSA key transport algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyKeyTransportAlgorithm {
    /// RSAES-PKCS1-v1_5 (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`).
    Rsa15,
    /// RSA-OAEP-MGF1P with SHA-1 (`http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`).
    RsaOaepMgf1p,
}

impl LegacyKeyTransportAlgorithm {
    /// Parses a legacy RSA key transport URI.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            LEGACY_RSA_15_URI => Ok(Self::Rsa15),
            LEGACY_RSA_OAEP_MGF1P_URI => Ok(Self::RsaOaepMgf1p),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KEYMGMT_ALG",
            )),
        }
    }

    /// Returns the normative XML Encryption 1.0 URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Rsa15 => LEGACY_RSA_15_URI,
            Self::RsaOaepMgf1p => LEGACY_RSA_OAEP_MGF1P_URI,
        }
    }

    /// Always returns [`XmlAlgorithmSecurityTier::LegacyCompat`].
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        XmlAlgorithmSecurityTier::LegacyCompat
    }
}

/// Optional `<ds:DigestMethod>` and `<xenc11:MGF>` attributes observed on the wire inside
/// `<xenc:EncryptedKey>/<xenc:EncryptionMethod>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyOaepWireParams {
    /// Optional `<ds:DigestMethod Algorithm="..."/>` URI.
    pub oaep_digest_method_uri: Option<String>,
    /// Optional `<xenc11:MGF Algorithm="..."/>` URI.
    pub mgf_algorithm_uri: Option<String>,
}

/// Wraps a symmetric `cek` using `recipient_spki_der` and the selected legacy RSA algorithm.
pub fn wrap_key_legacy(
    cek: &[u8],
    recipient_spki_der: &[u8],
    algorithm: LegacyKeyTransportAlgorithm,
    minimum_rsa_key_bits: usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    if cek.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_KEY",
        ));
    }
    let pub_key = PublicEncryptingKey::from_der(recipient_spki_der).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_SPKI",
        )
    })?;
    if pub_key.key_size_bits() < minimum_rsa_key_bits {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_KEY_SIZE_TOO_SMALL",
        ));
    }
    let mut out = vec![0u8; pub_key.key_size_bytes()];
    let written = match algorithm {
        LegacyKeyTransportAlgorithm::Rsa15 => {
            let pkcs1 = Pkcs1PublicEncryptingKey::new(pub_key).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_ENCRYPTION_FAILED",
                )
            })?;
            pkcs1
                .encrypt(cek, &mut out)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_ENCRYPTION_FAILED",
                    )
                })?
                .len()
        }
        LegacyKeyTransportAlgorithm::RsaOaepMgf1p => {
            let oaep = OaepPublicEncryptingKey::new(pub_key).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_ENCRYPTION_FAILED",
                )
            })?;
            oaep.encrypt(&OAEP_SHA1_MGF1SHA1, cek, &mut out, None)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_ENCRYPTION_FAILED",
                    )
                })?
                .len()
        }
    };
    out.truncate(written);
    Ok(out)
}

/// Unwraps `wrapped_cek` using `recipient_pkcs8_der`, validating wire OAEP/MGF metadata and
/// returning a zero-on-drop CEK or a uniform `AuthenticationFailed` (`CXML_SEC_DECRYPTION_FAILED`).
pub fn unwrap_key_legacy(
    wrapped_cek: &[u8],
    recipient_pkcs8_der: &[u8],
    algorithm: LegacyKeyTransportAlgorithm,
    expected_cek_len: usize,
    minimum_rsa_key_bits: usize,
    wire_params: &LegacyOaepWireParams,
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    if expected_cek_len == 0 {
        return Err(uniform_failure());
    }
    match algorithm {
        LegacyKeyTransportAlgorithm::Rsa15 => {
            if wire_params.oaep_digest_method_uri.is_some()
                || wire_params.mgf_algorithm_uri.is_some()
            {
                return Err(uniform_failure());
            }
        }
        LegacyKeyTransportAlgorithm::RsaOaepMgf1p => {
            if let Some(digest_uri) = wire_params.oaep_digest_method_uri.as_deref()
                && digest_uri != LEGACY_SHA1_URI
            {
                return Err(uniform_failure());
            }
            if wire_params.mgf_algorithm_uri.is_some() {
                return Err(uniform_failure());
            }
        }
    }

    let priv_key =
        PrivateDecryptingKey::from_pkcs8(recipient_pkcs8_der).map_err(|_| uniform_failure())?;
    if priv_key.key_size_bits() < minimum_rsa_key_bits {
        return Err(uniform_failure());
    }
    let mut out = Zeroizing::new(vec![0u8; priv_key.key_size_bytes()]);
    let plain_len = match algorithm {
        LegacyKeyTransportAlgorithm::Rsa15 => {
            let pkcs1 = Pkcs1PrivateDecryptingKey::new(priv_key).map_err(|_| uniform_failure())?;
            pkcs1
                .decrypt(wrapped_cek, out.as_mut_slice())
                .map_err(|_| uniform_failure())?
                .len()
        }
        LegacyKeyTransportAlgorithm::RsaOaepMgf1p => {
            let oaep = OaepPrivateDecryptingKey::new(priv_key).map_err(|_| uniform_failure())?;
            oaep.decrypt(&OAEP_SHA1_MGF1SHA1, wrapped_cek, out.as_mut_slice(), None)
                .map_err(|_| uniform_failure())?
                .len()
        }
    };
    if plain_len != expected_cek_len {
        return Err(uniform_failure());
    }
    out.truncate(plain_len);
    Ok(out)
}
