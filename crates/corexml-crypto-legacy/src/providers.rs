//! Per-profile URI-keyed [`corexml_crypto::XmlCryptoProviderSet`] implementations for
//! quarantined legacy (`RSA-SHA1`, `SHA-1`, `AES-CBC` ISO 10126, `RSA-1.5`, `RSA-OAEP-MGF1P`)
//! and pre-mirrored Stage-2 classical (`RSA-2048/SHA-256`, `ECDSA-P256`, `AES-128-GCM`)
//! interoperability.
//!
//! Zero global or static mutable registration: attaching any provider below affects strictly the
//! single [`corexml_crypto::XmlExtendedSignatureProfile`] or
//! [`corexml_crypto::XmlExtendedEncryptionProfile`] to which it is bound.

use std::fmt;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    EcCurve, XmlAlgorithmSecurityTier, XmlAlgorithmUri, XmlContentEncryptionProvider,
    XmlCryptoLifecycleStage, XmlDigestAlgorithmProvider, XmlEncryptedKeyHint,
    XmlKeyConstraintPolicy, XmlKeyManagementProvider, XmlPublicKey, XmlSecurityError,
    XmlSecurityFailureKind, XmlSignatureAlgorithmProvider,
};
use zeroize::Zeroizing;

use crate::cbc::{LegacyCbcAlgorithm, decrypt_aes_cbc_iso10126, encrypt_aes_cbc_iso10126};
use crate::digest::LegacyDigestAlgorithm;
use crate::key_transport::{
    LegacyKeyTransportAlgorithm, LegacyOaepWireParams, unwrap_key_legacy, wrap_key_legacy,
};
use crate::uris::{
    LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI, LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI,
    LEGACY_RSA_SHA1_URI, LEGACY_SHA1_URI, STAGE2_AES128_GCM_URI, STAGE2_ECDSA_SHA256_URI,
    STAGE2_RSA_SHA256_URI,
};

fn make_uri(
    uri: &str,
    tier: XmlAlgorithmSecurityTier,
    stage: XmlCryptoLifecycleStage,
) -> XmlAlgorithmUri {
    XmlAlgorithmUri::new(uri, tier, stage)
        .unwrap_or_else(|_| unreachable!("hardcoded non-empty algorithm URI"))
}

/// Quarantined Stage-3 (`Evicted`) RSA-SHA1 signature verification provider.
#[derive(Debug, Clone)]
pub struct XmlLegacyRsaSha1SignatureProvider {
    minimum_rsa_key_size_bits: usize,
    supported: [XmlAlgorithmUri; 1],
}

impl Default for XmlLegacyRsaSha1SignatureProvider {
    fn default() -> Self {
        Self::new(2048)
    }
}

impl XmlLegacyRsaSha1SignatureProvider {
    /// Creates a quarantined RSA-SHA1 provider enforcing `minimum_rsa_key_size_bits.max(1024)`.
    #[must_use]
    pub fn new(minimum_rsa_key_size_bits: usize) -> Self {
        Self {
            minimum_rsa_key_size_bits: minimum_rsa_key_size_bits.max(1024),
            supported: [make_uri(
                LEGACY_RSA_SHA1_URI,
                XmlAlgorithmSecurityTier::LegacyCompat,
                XmlCryptoLifecycleStage::Evicted,
            )],
        }
    }

    /// Returns the minimum RSA modulus length enforced by this provider.
    #[must_use]
    pub const fn minimum_rsa_key_size_bits(&self) -> usize {
        self.minimum_rsa_key_size_bits
    }
}

impl XmlSignatureAlgorithmProvider for XmlLegacyRsaSha1SignatureProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn verify(
        &self,
        canonical_signed_info: &[u8],
        signature_bytes: &[u8],
        algorithm_uri: &str,
        key: &XmlPublicKey,
        _constraints: &XmlKeyConstraintPolicy,
    ) -> Result<(), XmlSecurityError> {
        if algorithm_uri != LEGACY_RSA_SHA1_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_SIG_ALG",
            ));
        }
        let XmlPublicKey::Rsa {
            rsa_pubkey_der,
            modulus_bits,
        } = key
        else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_KEY_ALG_MISMATCH",
            ));
        };
        if *modulus_bits < self.minimum_rsa_key_size_bits {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_KEY_SIZE_TOO_SMALL",
            ));
        }
        let alg = if self.minimum_rsa_key_size_bits >= 2048 {
            &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
        } else {
            &RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
        };
        UnparsedPublicKey::new(alg, rsa_pubkey_der.as_slice())
            .verify(canonical_signed_info, signature_bytes)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIGNATURE_INVALID",
                )
            })
    }
}

/// Quarantined Stage-3 (`Evicted`) SHA-1 XMLDSig digest provider.
#[derive(Debug, Clone)]
pub struct XmlLegacySha1DigestProvider {
    supported: [XmlAlgorithmUri; 1],
}

impl Default for XmlLegacySha1DigestProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlLegacySha1DigestProvider {
    /// Creates a new quarantined SHA-1 digest provider.
    #[must_use]
    pub fn new() -> Self {
        Self {
            supported: [make_uri(
                LEGACY_SHA1_URI,
                XmlAlgorithmSecurityTier::LegacyCompat,
                XmlCryptoLifecycleStage::Evicted,
            )],
        }
    }
}

impl XmlDigestAlgorithmProvider for XmlLegacySha1DigestProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn digest_byte_len(&self, algorithm_uri: &str) -> Option<usize> {
        (algorithm_uri == LEGACY_SHA1_URI).then_some(20)
    }

    fn digest_bytes(&self, algorithm_uri: &str, data: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
        if algorithm_uri != LEGACY_SHA1_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_DIGEST",
            ));
        }
        Ok(LegacyDigestAlgorithm::Sha1
            .digest_bytes(data)
            .as_ref()
            .to_vec())
    }
}

/// Quarantined Stage-3 (`Evicted`) unauthenticated `AES-256-CBC` / `AES-128-CBC` (ISO 10126)
/// content encryption provider.
#[derive(Debug, Clone)]
pub struct XmlLegacyCbcEncryptionProvider {
    supported: Vec<XmlAlgorithmUri>,
}

impl Default for XmlLegacyCbcEncryptionProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlLegacyCbcEncryptionProvider {
    /// Creates a provider supporting both `AES-256-CBC` and `AES-128-CBC`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            supported: vec![
                make_uri(
                    LEGACY_AES256_CBC_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Evicted,
                ),
                make_uri(
                    LEGACY_AES128_CBC_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Evicted,
                ),
            ],
        }
    }

    /// Creates a provider supporting `AES-256-CBC` exclusively.
    #[must_use]
    pub fn aes256_only() -> Self {
        Self {
            supported: vec![make_uri(
                LEGACY_AES256_CBC_URI,
                XmlAlgorithmSecurityTier::LegacyCompat,
                XmlCryptoLifecycleStage::Evicted,
            )],
        }
    }
}

impl XmlContentEncryptionProvider for XmlLegacyCbcEncryptionProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn is_authenticated_encryption(&self, _algorithm_uri: &str) -> bool {
        false
    }

    fn key_byte_len(&self, algorithm_uri: &str) -> Option<usize> {
        if !self.supports(algorithm_uri) {
            return None;
        }
        LegacyCbcAlgorithm::from_uri(algorithm_uri)
            .ok()
            .map(LegacyCbcAlgorithm::key_len)
    }

    fn encrypt(
        &self,
        plaintext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        if !self.supports(algorithm_uri) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_ENC_ALG",
            ));
        }
        let alg = LegacyCbcAlgorithm::from_uri(algorithm_uri)?;
        let bytes = encrypt_aes_cbc_iso10126(plaintext, key, alg)?;
        Ok(ScrubbedBuf::from_vec(bytes))
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        if !self.supports(algorithm_uri) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_ENC_ALG",
            ));
        }
        let alg = LegacyCbcAlgorithm::from_uri(algorithm_uri)?;
        decrypt_aes_cbc_iso10126(ciphertext, key, alg)
    }
}

/// Quarantined Stage-3 (`Evicted`) legacy RSA key transport (`RSA-1.5` and `RSA-OAEP-MGF1P`)
/// provider.
pub struct XmlLegacyKeyManagementProvider {
    supported: [XmlAlgorithmUri; 2],
    decrypt_pkcs8_der: Option<Zeroizing<Vec<u8>>>,
    expected_cek_len: usize,
    minimum_rsa_key_size_bits: usize,
}

impl fmt::Debug for XmlLegacyKeyManagementProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlLegacyKeyManagementProvider")
            .field("supported", &self.supported)
            .field("has_decrypt_key", &self.decrypt_pkcs8_der.is_some())
            .field("expected_cek_len", &self.expected_cek_len)
            .field("minimum_rsa_key_size_bits", &self.minimum_rsa_key_size_bits)
            .finish()
    }
}

impl Default for XmlLegacyKeyManagementProvider {
    fn default() -> Self {
        Self::new(None, 32, 2048)
    }
}

impl XmlLegacyKeyManagementProvider {
    /// Creates a legacy key management provider (`RSA-1.5` & `RSA-OAEP-MGF1P`) with optional
    /// recipient PKCS#8 DER private key (stored in `Zeroizing` memory) for unwrapping.
    #[must_use]
    pub fn new(
        decrypt_pkcs8_der: Option<Zeroizing<Vec<u8>>>,
        expected_cek_len: usize,
        minimum_rsa_key_size_bits: usize,
    ) -> Self {
        Self {
            supported: [
                make_uri(
                    LEGACY_RSA_15_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Evicted,
                ),
                make_uri(
                    LEGACY_RSA_OAEP_MGF1P_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Evicted,
                ),
            ],
            decrypt_pkcs8_der,
            expected_cek_len: expected_cek_len.max(16),
            minimum_rsa_key_size_bits: minimum_rsa_key_size_bits.max(1024),
        }
    }
}

impl XmlKeyManagementProvider for XmlLegacyKeyManagementProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn wrap_key(
        &self,
        cek: &[u8],
        recipient_spki_der: &[u8],
        algorithm_uri: &str,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        let alg = LegacyKeyTransportAlgorithm::from_uri(algorithm_uri)?;
        let floor = self
            .minimum_rsa_key_size_bits
            .min(constraints.minimum_rsa_key_size_bits());
        let wrapped = wrap_key_legacy(cek, recipient_spki_der, alg, floor)?;
        Ok(ScrubbedBuf::from_vec(wrapped))
    }

    fn unwrap_key(
        &self,
        wrapped_key: &[u8],
        algorithm_uri: &str,
        _hint: &XmlEncryptedKeyHint,
        _constraints: &XmlKeyConstraintPolicy,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        let alg = LegacyKeyTransportAlgorithm::from_uri(algorithm_uri)?;
        let Some(ref pkcs8) = self.decrypt_pkcs8_der else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        let cek = unwrap_key_legacy(
            wrapped_key,
            pkcs8.as_slice(),
            alg,
            self.expected_cek_len,
            self.minimum_rsa_key_size_bits,
            &LegacyOaepWireParams::default(),
        )?;
        Ok(ScrubbedBuf::from_vec(cek.to_vec()))
    }
}

/// Pre-mirrored Stage-2 classical signature provider (`RSA-2048/SHA-256` and `ECDSA-P256/SHA-256`)
/// allowing partner-locked routes to verify the rolling eviction seam before core `2.0`.
#[derive(Debug, Clone)]
pub struct XmlStage2ClassicalSignatureProvider {
    supported: [XmlAlgorithmUri; 2],
}

impl Default for XmlStage2ClassicalSignatureProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlStage2ClassicalSignatureProvider {
    /// Creates a new pre-mirrored Stage-2 classical signature provider.
    #[must_use]
    pub fn new() -> Self {
        Self {
            supported: [
                make_uri(
                    STAGE2_RSA_SHA256_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Deprecated,
                ),
                make_uri(
                    STAGE2_ECDSA_SHA256_URI,
                    XmlAlgorithmSecurityTier::LegacyCompat,
                    XmlCryptoLifecycleStage::Deprecated,
                ),
            ],
        }
    }
}

impl XmlSignatureAlgorithmProvider for XmlStage2ClassicalSignatureProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn verify(
        &self,
        canonical_signed_info: &[u8],
        signature_bytes: &[u8],
        algorithm_uri: &str,
        key: &XmlPublicKey,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<(), XmlSecurityError> {
        match algorithm_uri {
            STAGE2_RSA_SHA256_URI => {
                let XmlPublicKey::Rsa {
                    rsa_pubkey_der,
                    modulus_bits,
                } = key
                else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_KEY_ALG_MISMATCH",
                    ));
                };
                if !constraints.is_rsa_key_size_allowed(*modulus_bits) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_KEY_SIZE_TOO_SMALL",
                    ));
                }
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_pubkey_der.as_slice())
                    .verify(canonical_signed_info, signature_bytes)
                    .map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::AuthenticationFailed,
                            "CXML_SEC_SIGNATURE_INVALID",
                        )
                    })
            }
            STAGE2_ECDSA_SHA256_URI => {
                let XmlPublicKey::Ecdsa {
                    curve: EcCurve::P256,
                    uncompressed_point,
                } = key
                else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_KEY_ALG_MISMATCH",
                    ));
                };
                if !constraints.is_ec_curve_allowed(EcCurve::P256) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_DISALLOWED_EC_CURVE",
                    ));
                }
                if signature_bytes.len() != 64 {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIGNATURE_INVALID",
                    ));
                }
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed_point.as_slice())
                    .verify(canonical_signed_info, signature_bytes)
                    .map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::AuthenticationFailed,
                            "CXML_SEC_SIGNATURE_INVALID",
                        )
                    })
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_SIG_ALG",
            )),
        }
    }
}

/// Pre-mirrored Stage-2 classical `AES-128-GCM` AEAD content encryption provider backed by
/// `aws-lc-rs`.
#[derive(Debug, Clone)]
pub struct XmlStage2Aes128GcmEncryptionProvider {
    supported: [XmlAlgorithmUri; 1],
}

impl Default for XmlStage2Aes128GcmEncryptionProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlStage2Aes128GcmEncryptionProvider {
    /// Creates a new pre-mirrored Stage-2 `AES-128-GCM` provider.
    #[must_use]
    pub fn new() -> Self {
        Self {
            supported: [make_uri(
                STAGE2_AES128_GCM_URI,
                XmlAlgorithmSecurityTier::LegacyCompat,
                XmlCryptoLifecycleStage::Deprecated,
            )],
        }
    }
}

impl XmlContentEncryptionProvider for XmlStage2Aes128GcmEncryptionProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn is_authenticated_encryption(&self, algorithm_uri: &str) -> bool {
        algorithm_uri == STAGE2_AES128_GCM_URI
    }

    fn key_byte_len(&self, algorithm_uri: &str) -> Option<usize> {
        (algorithm_uri == STAGE2_AES128_GCM_URI).then_some(16)
    }

    fn encrypt(
        &self,
        plaintext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        if algorithm_uri != STAGE2_AES128_GCM_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_ENC_ALG",
            ));
        }
        let unbound = UnboundKey::new(&AES_128_GCM, key).map_err(|_| {
            XmlSecurityError::new(XmlSecurityFailureKind::InvalidInput, "CXML_SEC_INVALID_KEY")
        })?;
        let key_obj = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0u8; 12];
        SystemRandom::new().fill(&mut nonce_bytes).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_RNG_FAILED",
            )
        })?;
        let mut in_out = Vec::with_capacity(12 + plaintext.len() + 16);
        in_out.extend_from_slice(&nonce_bytes);
        let ct_start = in_out.len();
        in_out.extend_from_slice(plaintext);
        let tag = key_obj
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::empty(),
                in_out.get_mut(ct_start..).unwrap_or(&mut []),
            )
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_ENCRYPTION_FAILED",
                )
            })?;
        in_out.extend_from_slice(tag.as_ref());
        Ok(ScrubbedBuf::from_vec(in_out))
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        if algorithm_uri != STAGE2_AES128_GCM_URI || ciphertext.len() < 28 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        let unbound = UnboundKey::new(&AES_128_GCM, key).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            )
        })?;
        let key_obj = LessSafeKey::new(unbound);
        let Some(nonce_slice) = ciphertext.get(..12) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        let nonce_arr: [u8; 12] = nonce_slice.try_into().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            )
        })?;
        let Some(ct_and_tag) = ciphertext.get(12..) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        let mut buf = ScrubbedBuf::from_vec(ct_and_tag.to_vec());
        let plain_len = key_obj
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::empty(),
                buf.as_mut_slice(),
            )
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_DECRYPTION_FAILED",
                )
            })?
            .len();
        let mut out = ScrubbedBuf::with_capacity(plain_len);
        if let Some(plain) = buf.as_slice().get(..plain_len) {
            out.extend_from_slice(plain);
        }
        Ok(out)
    }
}
