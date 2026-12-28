//! Quarantined XML Encryption 1.0 §5.2 `AES-128-CBC` / `AES-256-CBC` with **ISO 10126 padding**,
//! branchless constant-time pad-length validation, and uniform authentication errors.
//!
//! **Warning:** AES-CBC provides NO integrity/MAC authentication. Always prefer AES-256-GCM in
//! `corexml-crypto` unless a legacy partner requires CBC interoperability.

use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{XmlAlgorithmSecurityTier, XmlSecurityError, XmlSecurityFailureKind};
use zeroize::Zeroizing;

use crate::uris::{LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI};

const BLOCK_SIZE: usize = 16;

/// Legacy unauthenticated AES-CBC content encryption algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyCbcAlgorithm {
    /// AES-128-CBC with ISO 10126 padding (`http://www.w3.org/2001/04/xmlenc#aes128-cbc`).
    Aes128Cbc,
    /// AES-256-CBC with ISO 10126 padding (`http://www.w3.org/2001/04/xmlenc#aes256-cbc`).
    Aes256Cbc,
}

impl LegacyCbcAlgorithm {
    /// Parses a legacy AES-CBC algorithm URI.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            LEGACY_AES128_CBC_URI => Ok(Self::Aes128Cbc),
            LEGACY_AES256_CBC_URI => Ok(Self::Aes256Cbc),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_ENC_ALG",
            )),
        }
    }

    /// Returns the normative XML Encryption 1.0 URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Aes128Cbc => LEGACY_AES128_CBC_URI,
            Self::Aes256Cbc => LEGACY_AES256_CBC_URI,
        }
    }

    /// Returns the required symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc => 16,
            Self::Aes256Cbc => 32,
        }
    }

    /// Always returns [`XmlAlgorithmSecurityTier::LegacyCompat`].
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        XmlAlgorithmSecurityTier::LegacyCompat
    }
}

/// Encrypts `plaintext` using AES-CBC with a CSPRNG 16-byte IV and ISO 10126 padding.
/// Returns `IV[16] || Ciphertext`.
pub fn encrypt_aes_cbc_iso10126(
    plaintext: &[u8],
    key: &[u8],
    algorithm: LegacyCbcAlgorithm,
) -> Result<Vec<u8>, XmlSecurityError> {
    if key.len() != algorithm.key_len() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_KEY",
        ));
    }

    let pad_len = BLOCK_SIZE - (plaintext.len() & (BLOCK_SIZE - 1));
    let padded_len = plaintext.len().checked_add(pad_len).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        )
    })?;
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    if let Some(dst) = padded.get_mut(..plaintext.len()) {
        dst.copy_from_slice(plaintext);
    }
    if pad_len > 1
        && let Some(rand_pad) = padded.get_mut(plaintext.len()..padded_len - 1)
    {
        SystemRandom::new().fill(rand_pad).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_ENCRYPTION_FAILED",
            )
        })?;
    }
    if let Some(last) = padded.last_mut() {
        *last = u8::try_from(pad_len).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_ENCRYPTION_FAILED",
            )
        })?;
    }

    let cipher_alg = match algorithm {
        LegacyCbcAlgorithm::Aes128Cbc => &AES_128,
        LegacyCbcAlgorithm::Aes256Cbc => &AES_256,
    };
    let unbound = UnboundCipherKey::new(cipher_alg, key).map_err(|_| {
        XmlSecurityError::new(XmlSecurityFailureKind::InvalidInput, "CXML_SEC_INVALID_KEY")
    })?;
    let enc_key = EncryptingKey::cbc(unbound).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_ENCRYPTION_FAILED",
        )
    })?;
    let dec_ctx = enc_key.encrypt(padded.as_mut_slice()).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_ENCRYPTION_FAILED",
        )
    })?;
    let iv: &[u8] = (&dec_ctx).try_into().map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_ENCRYPTION_FAILED",
        )
    })?;

    let mut out = Vec::with_capacity(BLOCK_SIZE.saturating_add(padded_len));
    out.extend_from_slice(iv);
    out.extend_from_slice(padded.as_slice());
    Ok(out)
}

/// Decrypts `IV[16] || Ciphertext` using AES-CBC with branchless constant-time ISO 10126 pad
/// validation and uniform `AuthenticationFailed` (`CXML_SEC_DECRYPTION_FAILED`) on all errors.
pub fn decrypt_aes_cbc_iso10126(
    ciphertext: &[u8],
    key: &[u8],
    algorithm: LegacyCbcAlgorithm,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if key.len() != algorithm.key_len() {
        return Err(uniform_failure());
    }
    if ciphertext.len() < BLOCK_SIZE * 2 || (ciphertext.len() & (BLOCK_SIZE - 1)) != 0 {
        return Err(uniform_failure());
    }
    let Some(iv_slice) = ciphertext.get(..BLOCK_SIZE) else {
        return Err(uniform_failure());
    };
    let Some(body_slice) = ciphertext.get(BLOCK_SIZE..) else {
        return Err(uniform_failure());
    };
    let mut iv_arr = [0u8; IV_LEN_128_BIT];
    iv_arr.copy_from_slice(iv_slice);

    let cipher_alg = match algorithm {
        LegacyCbcAlgorithm::Aes128Cbc => &AES_128,
        LegacyCbcAlgorithm::Aes256Cbc => &AES_256,
    };
    let unbound = UnboundCipherKey::new(cipher_alg, key).map_err(|_| uniform_failure())?;
    let dec_key = DecryptingKey::cbc(unbound).map_err(|_| uniform_failure())?;
    let mut decrypted = Zeroizing::new(body_slice.to_vec());
    let body_len = decrypted.len();
    let plain_bytes = dec_key
        .decrypt(
            decrypted.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(iv_arr)),
        )
        .map_err(|_| uniform_failure())?;
    let written = plain_bytes.len();

    // Branchless constant-time ISO 10126 pad-length validation mirroring C# XmlLegacyCbcEncryptionProvider.
    let len_diff = (written ^ body_len) as i64;
    let len_match = (len_diff.wrapping_sub(1)) >> 63; // -1 when written == body_len, else 0
    let last_byte = i64::from(plain_bytes.last().copied().unwrap_or(0));
    let ge_one = 0i64.wrapping_sub(last_byte) >> 63; // -1 when last_byte >= 1
    let le_block = last_byte.wrapping_sub((BLOCK_SIZE + 1) as i64) >> 63; // -1 when last_byte <= 16
    let valid_mask = len_match & ge_one & le_block; // -1 when valid, else 0

    let safe_pad_len = ((last_byte & valid_mask) | (1i64 & !valid_mask)) as usize;
    let plain_len_signed = (body_len as i64).wrapping_sub(safe_pad_len as i64);
    let non_negative = (!plain_len_signed) >> 63; // -1 when plain_len >= 0
    let ok = valid_mask & non_negative;
    if ok == 0 {
        return Err(uniform_failure());
    }

    let plain_len = plain_len_signed as usize;
    let Some(slice) = decrypted.get(..plain_len) else {
        return Err(uniform_failure());
    };
    let mut out = ScrubbedBuf::with_capacity(plain_len);
    out.extend_from_slice(slice);
    Ok(out)
}

pub(crate) fn uniform_failure() -> XmlSecurityError {
    XmlSecurityError::new(
        XmlSecurityFailureKind::AuthenticationFailed,
        "CXML_SEC_DECRYPTION_FAILED",
    )
}
