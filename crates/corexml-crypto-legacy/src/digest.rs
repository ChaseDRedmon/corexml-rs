//! Quarantined digest algorithms (including SHA-1 for explicit legacy interop) and streaming
//! canonicalization digest sink.

use std::fmt;

use aws_lc_rs::digest::{self, Context, Digest, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512};
use corexml_c14n::CanonicalSink;
use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use corexml_crypto::{XmlAlgorithmSecurityTier, XmlSecurityError, XmlSecurityFailureKind};

use crate::uris::LEGACY_SHA1_URI;

/// Legacy-capable XMLDSig digest algorithms.
///
/// SHA-1 is quarantined strictly inside `corexml-crypto-legacy` and tagged
/// [`XmlAlgorithmSecurityTier::LegacyCompat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyDigestAlgorithm {
    /// Legacy SHA-1 (`http://www.w3.org/2000/09/xmldsig#sha1`).
    Sha1,
    /// SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`).
    Sha256,
    /// SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#sha384`).
    Sha384,
    /// SHA-512 (`http://www.w3.org/2001/04/xmlenc#sha512`).
    Sha512,
}

impl LegacyDigestAlgorithm {
    /// Parses a normative W3C XMLDSig digest URI (including quarantined SHA-1).
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            LEGACY_SHA1_URI => Ok(Self::Sha1),
            "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(Self::Sha256),
            "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(Self::Sha384),
            "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(Self::Sha512),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_DIGEST",
            )),
        }
    }

    /// Returns the normative W3C XMLDSig URI for this digest algorithm.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Sha1 => LEGACY_SHA1_URI,
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Self::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Self::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }

    /// Returns the corresponding `aws-lc-rs` digest algorithm descriptor.
    #[must_use]
    pub const fn aws_lc_algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha1 => &SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &SHA256,
            Self::Sha384 => &SHA384,
            Self::Sha512 => &SHA512,
        }
    }

    /// Returns the security tier classification for telemetry.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        match self {
            Self::Sha1 => XmlAlgorithmSecurityTier::LegacyCompat,
            Self::Sha256 | Self::Sha384 | Self::Sha512 => XmlAlgorithmSecurityTier::ClassicalStrong,
        }
    }

    /// Computes a one-shot digest over `data`.
    #[must_use]
    pub fn digest_bytes(self, data: &[u8]) -> Digest {
        digest::digest(self.aws_lc_algorithm(), data)
    }
}

/// Bounded streaming [`CanonicalSink`] feeding canonical UTF-8 bytes directly into `aws-lc-rs`.
pub struct LegacyDigestSink {
    context: Context,
    bytes_written: usize,
    max_bytes: usize,
}

impl fmt::Debug for LegacyDigestSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyDigestSink")
            .field("bytes_written", &self.bytes_written)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl LegacyDigestSink {
    /// Creates a bounded streaming digest sink for `algorithm`.
    #[must_use]
    pub fn new(algorithm: LegacyDigestAlgorithm, max_bytes: usize) -> Self {
        Self {
            context: Context::new(algorithm.aws_lc_algorithm()),
            bytes_written: 0,
            max_bytes,
        }
    }

    /// Finalizes and returns the digest.
    #[must_use]
    pub fn finish(self) -> Digest {
        self.context.finish()
    }
}

impl CanonicalSink for LegacyDigestSink {
    fn write_canonical_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError> {
        let next = self
            .bytes_written
            .checked_add(bytes.len())
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        if next > self.max_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        self.context.update(bytes);
        self.bytes_written = next;
        Ok(())
    }
}
