//! Reusable constant-time HMAC-SHA256/384/512 Local Authentication (LAU) authenticator backed
//! by `aws-lc-rs` with zero-copy streaming XML canonicalization.
//!
//! Legacy algorithms (`HMAC-SHA1`, `SHA-1`, `MD5`) are permanently rejected fail-closed.

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{CanonicalSink, XmlCanonicalizationOptions, canonicalize_utf8_to_sink};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingError};
use zeroize::Zeroizing;

use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// Permitted HMAC algorithms for XML Local Authentication (LAU).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlHmacAlgorithm {
    /// HMAC-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha256`).
    HmacSha256,
    /// HMAC-SHA384 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha384`).
    HmacSha384,
    /// HMAC-SHA512 (`http://www.w3.org/2001/04/xmldsig-more#hmac-sha512`).
    HmacSha512,
}

impl XmlHmacAlgorithm {
    /// Returns the exact MAC tag byte length and required minimum key length in bytes.
    #[must_use]
    pub const fn tag_byte_len(self) -> usize {
        match self {
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    /// Returns the normative W3C XMLDSig HMAC algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::HmacSha256 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            Self::HmacSha384 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",
            Self::HmacSha512 => "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512",
        }
    }

    /// Parses an allowlisted W3C HMAC algorithm URI, permanently rejecting SHA-1, MD5, and
    /// unknown URIs fail-closed.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256" => Ok(Self::HmacSha256),
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384" => Ok(Self::HmacSha384),
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512" => Ok(Self::HmacSha512),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_HMAC_ALG",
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

struct HmacSink {
    ctx: hmac::Context,
}

impl CanonicalSink for HmacSink {
    fn write_canonical_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError> {
        self.ctx.update(bytes);
        Ok(())
    }
}

/// Constant-time HMAC-SHA256/384/512 Local Authentication (LAU) helper for raw bytes and
/// streaming canonicalized UTF-8 XML.
///
/// Enforces minimum key length equal to the algorithm's output length and constant-time tag
/// verification via `aws-lc-rs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlHmacLauAuthenticator;

impl XmlHmacLauAuthenticator {
    /// Computes an HMAC-SHA256/384/512 authentication tag over `data`.
    pub fn compute_mac(
        data: &[u8],
        key: &[u8],
        algorithm: XmlHmacAlgorithm,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        let hmac_key = hmac::Key::new(algorithm.aws_lc_algorithm(), key);
        let tag = hmac::sign(&hmac_key, data);
        let mut out = ScrubbedBuf::with_capacity(tag.as_ref().len());
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Computes a Base64-encoded HMAC-SHA256/384/512 tag over `data`.
    pub fn compute_mac_base64(
        data: &[u8],
        key: &[u8],
        algorithm: XmlHmacAlgorithm,
    ) -> Result<String, XmlSecurityError> {
        let mac = Self::compute_mac(data, key, algorithm)?;
        Ok(BASE64_STD.encode(mac.as_slice()))
    }

    /// Verifies an HMAC-SHA256/384/512 tag over `data` in constant time, rejecting truncated,
    /// extended, or mismatched tags.
    pub fn verify_mac(
        data: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: XmlHmacAlgorithm,
    ) -> Result<bool, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        if expected_mac.len() != algorithm.tag_byte_len() {
            return Ok(false);
        }
        let hmac_key = hmac::Key::new(algorithm.aws_lc_algorithm(), key);
        Ok(hmac::verify(&hmac_key, data, expected_mac).is_ok())
    }

    /// Verifies an HMAC tag using an allowlisted W3C HMAC algorithm URI.
    pub fn verify_mac_by_uri(
        data: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm_uri: &str,
    ) -> Result<bool, XmlSecurityError> {
        let algorithm = XmlHmacAlgorithm::from_uri(algorithm_uri)?;
        Self::verify_mac(data, key, expected_mac, algorithm)
    }

    /// Verifies a Base64-encoded HMAC-SHA256/384/512 tag over `data` in constant time.
    pub fn verify_mac_base64(
        data: &[u8],
        key: &[u8],
        expected_mac_b64: &str,
        algorithm: XmlHmacAlgorithm,
    ) -> Result<bool, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        let Ok(decoded) = BASE64_STD
            .decode(expected_mac_b64.as_bytes())
            .map(Zeroizing::new)
        else {
            return Ok(false);
        };
        Self::verify_mac(data, key, decoded.as_slice(), algorithm)
    }

    /// Streams canonicalized UTF-8 XML directly into an HMAC-SHA256/384/512 context (without
    /// materializing the full canonical document) and returns the tag in zero-on-drop memory.
    pub fn compute_canonical_mac(
        utf8_xml: &[u8],
        key: &[u8],
        algorithm: XmlHmacAlgorithm,
        c14n_options: &XmlCanonicalizationOptions,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        let hmac_key = hmac::Key::new(algorithm.aws_lc_algorithm(), key);
        let mut sink = HmacSink {
            ctx: hmac::Context::with_key(&hmac_key),
        };
        let _written = canonicalize_utf8_to_sink(
            utf8_xml,
            c14n_options,
            Utf8XmlReaderOptions::default(),
            &mut sink,
        )
        .map_err(XmlSecurityError::from)?;
        let tag = sink.ctx.sign();
        let mut out = ScrubbedBuf::with_capacity(tag.as_ref().len());
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Computes a Base64-encoded HMAC tag over streaming canonicalized UTF-8 XML.
    pub fn compute_canonical_mac_base64(
        utf8_xml: &[u8],
        key: &[u8],
        algorithm: XmlHmacAlgorithm,
        c14n_options: &XmlCanonicalizationOptions,
    ) -> Result<String, XmlSecurityError> {
        let mac = Self::compute_canonical_mac(utf8_xml, key, algorithm, c14n_options)?;
        Ok(BASE64_STD.encode(mac.as_slice()))
    }

    /// Verifies an HMAC-SHA256/384/512 tag over streaming canonicalized UTF-8 XML in constant time.
    pub fn verify_canonical_mac(
        utf8_xml: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm: XmlHmacAlgorithm,
        c14n_options: &XmlCanonicalizationOptions,
    ) -> Result<bool, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        let computed = Self::compute_canonical_mac(utf8_xml, key, algorithm, c14n_options)?;
        if expected_mac.len() != algorithm.tag_byte_len() {
            return Ok(false);
        }
        Ok(
            aws_lc_rs::constant_time::verify_slices_are_equal(computed.as_slice(), expected_mac)
                .is_ok(),
        )
    }

    /// Verifies an HMAC tag over canonicalized UTF-8 XML using an allowlisted W3C HMAC URI.
    pub fn verify_canonical_mac_by_uri(
        utf8_xml: &[u8],
        key: &[u8],
        expected_mac: &[u8],
        algorithm_uri: &str,
        c14n_options: &XmlCanonicalizationOptions,
    ) -> Result<bool, XmlSecurityError> {
        let algorithm = XmlHmacAlgorithm::from_uri(algorithm_uri)?;
        Self::verify_canonical_mac(utf8_xml, key, expected_mac, algorithm, c14n_options)
    }

    /// Verifies a Base64-encoded HMAC tag over streaming canonicalized UTF-8 XML in constant time.
    pub fn verify_canonical_mac_base64(
        utf8_xml: &[u8],
        key: &[u8],
        expected_mac_b64: &str,
        algorithm: XmlHmacAlgorithm,
        c14n_options: &XmlCanonicalizationOptions,
    ) -> Result<bool, XmlSecurityError> {
        validate_key_length(key, algorithm)?;
        let Ok(decoded) = BASE64_STD
            .decode(expected_mac_b64.as_bytes())
            .map(Zeroizing::new)
        else {
            return Ok(false);
        };
        Self::verify_canonical_mac(utf8_xml, key, decoded.as_slice(), algorithm, c14n_options)
    }
}

fn validate_key_length(key: &[u8], algorithm: XmlHmacAlgorithm) -> Result<(), XmlSecurityError> {
    if key.len() < algorithm.tag_byte_len() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_HMAC_KEY_TOO_SHORT",
        ));
    }
    Ok(())
}
