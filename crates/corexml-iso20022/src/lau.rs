//! ISO 20022 HMAC Local Authentication (LAU) helper delegating cryptographic operations to
//! [`corexml_crypto::XmlHmacLauAuthenticator`] (`aws-lc-rs`).
//!
//! Legacy algorithms (`HMAC-SHA1`, `SHA-1`, `MD5`) are permanently rejected fail-closed.

use corexml_c14n::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlHmacAlgorithm, XmlHmacLauAuthenticator, XmlSecurityError, XmlSecurityFailureKind,
};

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
        self.to_crypto().tag_byte_len()
    }

    /// Returns the normative W3C algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        self.to_crypto().uri()
    }

    /// Parses an allowlisted W3C HMAC URI, rejecting SHA-1, MD5, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self, Iso20022Error> {
        let alg = XmlHmacAlgorithm::from_uri(uri).map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::WeakAlgorithmRejected,
                "HMAC LAU algorithm URI is not in the secure allowlist (SHA-1, HMAC-SHA1, and MD5 are permanently rejected).",
            )
        })?;
        Ok(match alg {
            XmlHmacAlgorithm::HmacSha256 => Self::HmacSha256,
            XmlHmacAlgorithm::HmacSha384 => Self::HmacSha384,
            XmlHmacAlgorithm::HmacSha512 => Self::HmacSha512,
        })
    }

    const fn to_crypto(self) -> XmlHmacAlgorithm {
        match self {
            Self::HmacSha256 => XmlHmacAlgorithm::HmacSha256,
            Self::HmacSha384 => XmlHmacAlgorithm::HmacSha384,
            Self::HmacSha512 => XmlHmacAlgorithm::HmacSha512,
        }
    }
}

/// Constant-time HMAC Local Authentication (LAU) helper for ISO 20022 envelopes delegating to
/// [`XmlHmacLauAuthenticator`].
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
        XmlHmacLauAuthenticator::compute_mac(utf8_envelope, key, algorithm.to_crypto())
            .map_err(|e| map_lau_error(e, algorithm))
    }

    /// Computes a Base64-encoded HMAC LAU tag over exact UTF-8 envelope bytes.
    pub fn compute_exact_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<String, Iso20022Error> {
        ensure_valid_preamble(utf8_envelope)?;
        XmlHmacLauAuthenticator::compute_mac_base64(utf8_envelope, key, algorithm.to_crypto())
            .map_err(|e| map_lau_error(e, algorithm))
    }

    /// Verifies an HMAC LAU tag over exact UTF-8 envelope bytes in constant time.
    pub fn verify_exact_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: Iso20022HmacAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        ensure_valid_preamble(utf8_envelope)?;
        XmlHmacLauAuthenticator::verify_mac(utf8_envelope, key, expected_mac, algorithm.to_crypto())
            .map_err(|e| map_lau_error(e, algorithm))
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
        XmlHmacLauAuthenticator::verify_mac_base64(
            utf8_envelope,
            key,
            expected_mac_b64,
            algorithm.to_crypto(),
        )
        .map_err(|e| map_lau_error(e, algorithm))
    }

    /// Computes an HMAC LAU tag over streaming canonicalized UTF-8 envelope bytes.
    pub fn compute_canonical_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<ScrubbedBuf, Iso20022Error> {
        let c14n_opts = validated_c14n_options(utf8_envelope, c14n_algorithm)?;
        XmlHmacLauAuthenticator::compute_canonical_mac(
            utf8_envelope,
            key,
            algorithm.to_crypto(),
            &c14n_opts,
        )
        .map_err(|e| map_lau_error(e, algorithm))
    }

    /// Computes a Base64-encoded HMAC LAU tag over streaming canonicalized UTF-8 envelope bytes.
    pub fn compute_canonical_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<String, Iso20022Error> {
        let c14n_opts = validated_c14n_options(utf8_envelope, c14n_algorithm)?;
        XmlHmacLauAuthenticator::compute_canonical_mac_base64(
            utf8_envelope,
            key,
            algorithm.to_crypto(),
            &c14n_opts,
        )
        .map_err(|e| map_lau_error(e, algorithm))
    }

    /// Verifies an HMAC LAU tag over streaming canonicalized UTF-8 envelope bytes in constant time.
    pub fn verify_canonical_mac(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        let c14n_opts = validated_c14n_options(utf8_envelope, c14n_algorithm)?;
        XmlHmacLauAuthenticator::verify_canonical_mac(
            utf8_envelope,
            key,
            expected_mac,
            algorithm.to_crypto(),
            &c14n_opts,
        )
        .map_err(|e| map_lau_error(e, algorithm))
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

    /// Verifies a Base64-encoded HMAC LAU tag over streaming canonicalized UTF-8 envelope bytes.
    pub fn verify_canonical_mac_base64(
        utf8_envelope: &[u8],
        key: &[u8],
        expected_mac_b64: &str,
        algorithm: Iso20022HmacAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
    ) -> Result<bool, Iso20022Error> {
        let c14n_opts = validated_c14n_options(utf8_envelope, c14n_algorithm)?;
        XmlHmacLauAuthenticator::verify_canonical_mac_base64(
            utf8_envelope,
            key,
            expected_mac_b64,
            algorithm.to_crypto(),
            &c14n_opts,
        )
        .map_err(|e| map_lau_error(e, algorithm))
    }
}

fn validated_c14n_options(
    utf8_envelope: &[u8],
    c14n_algorithm: XmlCanonicalizationAlgorithm,
) -> Result<XmlCanonicalizationOptions, Iso20022Error> {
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
    Ok(XmlCanonicalizationOptions::new(c14n_algorithm))
}

fn map_lau_error(err: XmlSecurityError, algorithm: Iso20022HmacAlgorithm) -> Iso20022Error {
    if err.code == "CXML_SEC_HMAC_KEY_TOO_SHORT"
        || err.kind == XmlSecurityFailureKind::UnsupportedAlgorithm
    {
        Iso20022Error::new(
            Iso20022ErrorCode::WeakAlgorithmRejected,
            format!(
                "HMAC LAU rejected ({}) — key must be at least {} bytes and use an allowlisted SHA-2 HMAC.",
                err.code,
                algorithm.tag_byte_len()
            ),
        )
    } else {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            format!("Failed to authenticate ISO 20022 envelope: {err}"),
        )
    }
}
