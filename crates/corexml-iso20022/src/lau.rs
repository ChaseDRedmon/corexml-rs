//! ISO 20022 HMAC Local Authentication (LAU) helper backed by `aws-lc-rs`.
//!
//! Legacy algorithms (`HMAC-SHA1`, `SHA-1`, `MD5`) are permanently rejected fail-closed.

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_utf8};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions};
use zeroize::Zeroizing;

use crate::error::{Iso20022Error, Iso20022ErrorCode};
use crate::utf8_guard::ensure_valid_preamble;

/// Permitted HMAC algorithms for ISO 20022 Local Authentication (LAU).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso20022HmacAlgorithm {
    /// HMAC-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha256`).
    HmacSha256,
    /// HMAC-SHA384 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha384`).
    HmacSha384,
    /// HMAC-SHA512 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha512`).
    HmacSha512,
}

impl Iso20022HmacAlgorithm {
    /// Returns the required tag byte length and minimum key length in bytes.
    #[must_use]
    pub const fn tag_byte_len(self) -> usize {
        match self {
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    /// Returns the normative W3C algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::HmacSha256 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            Self::HmacSha384 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",
            Self::HmacSha512 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512",
        }
    }

    /// Parses an allowlisted W3C HMAC URI, rejecting SHA-1, MD5, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self, Iso20022Error> {
        match uri {
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256" => Ok(Self::HmacSha256),
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384" => Ok(Self::HmacSha384),
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512" => Ok(Self::HmacSha512),
            _ => Err(Iso20022Error::new(
                Iso20022ErrorCode::WeakAlgorithmRejected,
                "HMAC LAU algorithm URI is not in the secure allowlist (SHA-1, HMAC-SHA1, and MD5 are permanently rejected).",
            )),
        }
    }

    fn aws_lc_algorithm(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

/// Constant-time HMAC Local Authentication (LAU) helper for ISO 20022 envelopes.
#[derive(Debug, Clone, Copy)]
pub struct Iso20022LauAuthenticator;

impl Iso20022LauAuthenticator {
    /// Computes an HMAC LAU tag over exact UTF-8 envelope bytes (rejecting BOM/non-UTF-8).
    pub fn compute_exact_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<ScrubbedBuf, Iso20022Error> {
        ensure_valid_preamble(utf8_envelope)?;
        validate_key_length(key, algorithm)?;
        let hmac_key = hmac::Key::new(algorithm.aws_lc_algorithm(), key);
        let tag = hmac::sign(&hmac_key, utf8_envelope);
        let mut out = ScrubbedBuf::with_capacity(tag.as_ref().len());
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Computes a Base64-encoded HMAC LAU tag over exact UTF-8 envelope bytes.
    pub fn compute_exact_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<String, Iso20022Error> {
        let mac = Self::compute_exact_mac(utf8_envelope, key, algorithm)?;
        Ok(BASE64_STD.encode(mac.as_slice()))
    }

    /// Verifies an HMAC LAU tag over exact UTF-8 envelope bytes in constant time.
    pub fn verify_exact_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        ensure_valid_preamble(utf8_envelope)?;
        validate_key_length(key, algorithm)?;
        if expected_mac.len() != algorithm.tag_byte_len() {
            return Ok(false);
        }
        let hmac_key = hmac::Key::new(algorithm.aws_lc_algorithm(), key);
        Ok(hmac::verify(&hmac_key, utf8_envelope, expected_mac).is_ok())
    }

    /// Verifies an HMAC LAU tag using an allowlisted W3C algorithm URI.
    pub fn verify_exact_mac_by_uri(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm_uri: &str,
    ) -> Result<bool, Iso20022Error> {
        let algorithm = Iso20022HmacAlgorithm::from_uri(algorithm_uri)?;
        Self::verify_exact_mac(utf8_envelope, key, expected_mac, algorithm)
    }

    /// Verifies a Base64-encoded HMAC LAU tag over exact UTF-8 envelope bytes in constant time.
    pub fn verify_exact_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac_b64: &str,
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        ensure_valid_preamble(utf8_envelope)?;
        validate_key_length(key, algorithm)?;
        let Ok(decoded) = BASE64_STD
            .decode(expected_mac_b64.as_bytes())
            .map(Zeroizing::new)
        else {
            return Ok(false);
        };
        Self::verify_exact_mac(utf8_envelope, key, &decoded, algorithm)
    }

    /// Computes an HMAC LAU tag over canonicalized UTF-8 envelope bytes.
    pub fn compute_canonical_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<ScrubbedBuf, Iso20022Error> {
        let canonical = canonicalize_envelope(utf8_envelope, c14n_algorithm)?;
        Self::compute_exact_mac(canonical.as_slice(), key, algorithm)
    }

    /// Computes a Base64-encoded HMAC LAU tag over canonicalized UTF-8 envelope bytes.
    pub fn compute_canonical_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<String, Iso20022Error> {
        let mac = Self::compute_canonical_mac(utf8_envelope, key, algorithm, c14n_algorithm)?;
        Ok(BASE64_STD.encode(mac.as_slice()))
    }

    /// Verifies an HMAC LAU tag over canonicalized UTF-8 envelope bytes in constant time.
    pub fn verify_canonical_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        let canonical = canonicalize_envelope(utf8_envelope, c14n_algorithm)?;
        Self::verify_exact_mac(canonical.as_slice(), key, expected_mac, algorithm)
    }

    /// Verifies an HMAC LAU tag over canonicalized UTF-8 bytes using an allowlisted W3C URI.
    pub fn verify_canonical_mac_by_uri(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm_uri: &str,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        let algorithm = Iso20022HmacAlgorithm::from_uri(algorithm_uri)?;
        Self::verify_canonical_mac(utf8_envelope, key, expected_mac, algorithm, c14n_algorithm)
    }

    /// Verifies a Base64-encoded HMAC LAU tag over canonicalized UTF-8 envelope bytes.
    pub fn verify_canonical_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac_b64: &str,
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        let canonical = canonicalize_envelope(utf8_envelope, c14n_algorithm)?;
        Self::verify_exact_mac_base64(canonical.as_slice(), key, expected_mac_b64, algorithm)
    }
}

fn validate_key_length(key: &[u8], algorithm: Iso20022HmacAlgorithm) -> Result<(), Iso20022Error> {
    if key.len() < algorithm.tag_byte_len() {
        return Err(Iso20022Error::new(
            Iso20022ErrorCode::WeakAlgorithmRejected,
            format!(
                "HMAC LAU key length ({} bytes) is shorter than required {} bytes.",
                key.len(),
                algorithm.tag_byte_len()
            ),
        ));
    }
    Ok(())
}

fn canonicalize_envelope(
    utf8_envelope: &[u8],
    c14n_algorithm: XmlCanonicalizationAlgorithm,
) -> Result<ScrubbedBuf, Iso20022Error> {
    ensure_valid_preamble(utf8_envelope)?;
    if !matches!(
        c14n_algorithm,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments
            | XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments
    ) {
        return Err(Iso20022Error::new(
            Iso20022ErrorCode::WeakAlgorithmRejected,
            "ISO 20022 LAU canonicalization requires Exc-C14N 1.0 or C14N 1.1 without comments.",
        ));
    }
    canonicalize_utf8(
        utf8_envelope,
        &XmlCanonicalizationOptions::new(c14n_algorithm),
        Utf8XmlReaderOptions::default(),
    )
    .map_err(|e| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            format!("Failed to canonicalize ISO 20022 envelope: {e}"),
        )
    })
}
