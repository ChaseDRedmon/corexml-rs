//! Normative XMLDSig 1.1 algorithm allowlists, streaming digest sink, and strict ASN.1 DER
//! ECDSA `r || s` conversion.

use std::fmt;

use aws_lc_rs::digest::{self, Context, Digest, SHA256, SHA384, SHA512};
use corexml_c14n::{CanonicalSink, XmlCanonicalizationAlgorithm};
use corexml_core::{ScrubbedBuf, XmlProcessingError};
use der::asn1::UintRef;
use der::{Decode, Reader, SliceReader};

use crate::XmlAlgorithmSecurityTier;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// XMLDSig `enveloped-signature` transform URI.
pub const ENVELOPED_SIGNATURE_URI: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// W3C XML-Signature XPath Filter 2.0 transform URI (`REC-xmldsig-filter2-20021108`).
pub const XPATH_FILTER2_URI: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

/// Permitted XMLDSig digest algorithms (SHA-1 and MD5 are permanently rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlDigestAlgorithm {
    /// SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`).
    Sha256,
    /// SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#sha384`).
    Sha384,
    /// SHA-512 (`http://www.w3.org/2001/04/xmlenc#sha512`).
    Sha512,
}

impl XmlDigestAlgorithm {
    /// Parses a normative W3C XMLDSig digest URI, rejecting SHA-1, MD5, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(Self::Sha256),
            "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(Self::Sha384),
            "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(Self::Sha512),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_DIGEST",
            )),
        }
    }

    /// Returns the normative W3C URI for this digest algorithm.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Self::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Self::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }

    /// Returns the security tier classification for this digest algorithm.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        match self {
            Self::Sha256 => XmlAlgorithmSecurityTier::LegacyCompat,
            Self::Sha384 | Self::Sha512 => XmlAlgorithmSecurityTier::ClassicalStrong,
        }
    }

    /// Returns the rolling deprecation lifecycle metadata for this digest algorithm.
    #[must_use]
    pub const fn lifecycle(self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};
        match self {
            Self::Sha256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlDigestAlgorithm::Sha384"),
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "SHA-256 remains active for compatibility; prefer SHA-384 or SHA-512 for CNSA 2.0 and strict classical profiles.",
            },
            Self::Sha384 | Self::Sha512 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "Active quantum-resistant hash family (CNSA 2.0 / NIST IR 8547).",
            },
        }
    }

    /// Returns the underlying `aws-lc-rs` digest algorithm descriptor.
    #[must_use]
    pub fn aws_lc_algorithm(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &SHA256,
            Self::Sha384 => &SHA384,
            Self::Sha512 => &SHA512,
        }
    }

    /// Computes the digest of `data` using `aws-lc-rs`.
    #[must_use]
    pub fn digest_bytes(self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.aws_lc_algorithm(), data)
            .as_ref()
            .to_vec()
    }
}

/// Streaming [`CanonicalSink`] forwarding canonical UTF-8 bytes directly into `aws-lc-rs`
/// incremental hashing without buffering the full canonical document.
pub struct DigestSink {
    ctx: Context,
}

impl fmt::Debug for DigestSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestSink").finish_non_exhaustive()
    }
}

impl DigestSink {
    /// Creates a new incremental digest sink for `algorithm`.
    #[must_use]
    pub fn new(algorithm: XmlDigestAlgorithm) -> Self {
        Self {
            ctx: Context::new(algorithm.aws_lc_algorithm()),
        }
    }

    /// Finalizes and returns the computed digest.
    #[must_use]
    pub fn finish(self) -> Digest {
        self.ctx.finish()
    }
}

impl CanonicalSink for DigestSink {
    fn write_canonical_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError> {
        self.ctx.update(bytes);
        Ok(())
    }
}

/// Permitted XMLDSig 1.1 asymmetric signature algorithms (RSA-SHA1, HMAC-SHA1, DSA rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaSha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaSha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaSha512,
    /// RSASSA-PSS with SHA-256 and MGF1-SHA-256 (RFC 6931).
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384 and MGF1-SHA-384 (RFC 6931).
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512 and MGF1-SHA-512 (RFC 6931).
    RsaPssSha512,
    /// ECDSA over P-256 with SHA-256 (raw 64-byte `r || s`).
    EcdsaP256Sha256,
    /// ECDSA over P-384 with SHA-384 (raw 96-byte `r || s`).
    EcdsaP384Sha384,
    /// ECDSA over P-521 with SHA-512 (raw 132-byte `r || s`).
    EcdsaP521Sha512,
    /// Post-quantum FIPS 204 ML-DSA-44 (`draft-eastlake-rfc9231bis`).
    MlDsa44,
    /// Post-quantum FIPS 204 ML-DSA-65 (`draft-eastlake-rfc9231bis`).
    MlDsa65,
    /// Post-quantum FIPS 204 ML-DSA-87 (`draft-eastlake-rfc9231bis`, CNSA 2.0).
    MlDsa87,
}

impl XmlSignatureAlgorithm {
    /// Parses a normative W3C XMLDSig 1.1 / RFC 6931 / preview PQ signature URI, permanently
    /// rejecting legacy algorithms (`rsa-sha1`, `hmac-sha1`, `dsa-*`, MD5, unknown URIs).
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Ok(Self::RsaSha256),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Ok(Self::RsaSha384),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Ok(Self::RsaSha512),
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => Ok(Self::RsaPssSha256),
            "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" => Ok(Self::RsaPssSha384),
            "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => Ok(Self::RsaPssSha512),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Ok(Self::EcdsaP256Sha256),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Ok(Self::EcdsaP384Sha384),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => Ok(Self::EcdsaP521Sha512),
            crate::pqc::ML_DSA_44_URI => Ok(Self::MlDsa44),
            crate::pqc::ML_DSA_65_URI => Ok(Self::MlDsa65),
            crate::pqc::ML_DSA_87_URI => Ok(Self::MlDsa87),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_SIG_ALG",
            )),
        }
    }

    /// Returns the normative W3C / RFC 6931 / preview PQ algorithm URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Self::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            Self::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            Self::RsaPssSha256 => "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
            Self::RsaPssSha384 => "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
            Self::RsaPssSha512 => "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
            Self::EcdsaP256Sha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            Self::EcdsaP384Sha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            Self::EcdsaP521Sha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
            Self::MlDsa44 => crate::pqc::ML_DSA_44_URI,
            Self::MlDsa65 => crate::pqc::ML_DSA_65_URI,
            Self::MlDsa87 => crate::pqc::ML_DSA_87_URI,
        }
    }

    /// Returns the paired digest algorithm.
    #[must_use]
    pub const fn digest_algorithm(self) -> XmlDigestAlgorithm {
        match self {
            Self::RsaSha256 | Self::RsaPssSha256 | Self::EcdsaP256Sha256 => {
                XmlDigestAlgorithm::Sha256
            }
            Self::RsaSha384
            | Self::RsaPssSha384
            | Self::EcdsaP384Sha384
            | Self::MlDsa44
            | Self::MlDsa65 => XmlDigestAlgorithm::Sha384,
            Self::RsaSha512 | Self::RsaPssSha512 | Self::EcdsaP521Sha512 | Self::MlDsa87 => {
                XmlDigestAlgorithm::Sha512
            }
        }
    }

    /// Returns the fixed coordinate width (`r` and `s`) for ECDSA algorithms, or `None` otherwise.
    #[must_use]
    pub const fn ecdsa_coord_len(self) -> Option<usize> {
        match self {
            Self::EcdsaP256Sha256 => Some(32),
            Self::EcdsaP384Sha384 => Some(48),
            Self::EcdsaP521Sha512 => Some(66),
            _ => None,
        }
    }

    /// Returns `true` for RSA signature algorithms.
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RsaSha256
                | Self::RsaSha384
                | Self::RsaSha512
                | Self::RsaPssSha256
                | Self::RsaPssSha384
                | Self::RsaPssSha512
        )
    }

    /// Returns `true` for post-quantum ML-DSA signature algorithms.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Returns the security tier classification for this signature algorithm.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        match self {
            Self::RsaSha256 | Self::RsaPssSha256 | Self::EcdsaP256Sha256 => {
                XmlAlgorithmSecurityTier::LegacyCompat
            }
            Self::RsaSha384
            | Self::RsaSha512
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::EcdsaP384Sha384
            | Self::EcdsaP521Sha512 => XmlAlgorithmSecurityTier::ClassicalStrong,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => XmlAlgorithmSecurityTier::PostQuantum,
        }
    }

    /// Returns the rolling deprecation lifecycle metadata for this signature algorithm.
    #[must_use]
    pub const fn lifecycle(self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};
        match self {
            Self::RsaSha256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlSignatureAlgorithm::RsaPssSha384"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_signature"),
                target_eviction_version: Some("2.0"),
                reason: "RSASSA-PKCS1-v1_5 with SHA-256; prefer RSASSA-PSS or ECDSA P-384+.",
            },
            Self::RsaSha384 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: Some("XmlSignatureAlgorithm::RsaPssSha384"),
                legacy_mirror: None,
                target_eviction_version: Some("2.0"),
                reason: "RSASSA-PKCS1-v1_5; prefer RSASSA-PSS or ECDSA P-384+.",
            },
            Self::RsaSha512 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: Some("XmlSignatureAlgorithm::RsaPssSha512"),
                legacy_mirror: None,
                target_eviction_version: Some("2.0"),
                reason: "RSASSA-PKCS1-v1_5; prefer RSASSA-PSS or ECDSA P-384+.",
            },
            Self::RsaPssSha256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlSignatureAlgorithm::RsaPssSha384"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_signature"),
                target_eviction_version: Some("2.0"),
                reason: "Uses SHA-256 / Stage-2 RSA floor; migrate to RsaPssSha384.",
            },
            Self::EcdsaP256Sha256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("XmlSignatureAlgorithm::EcdsaP384Sha384"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_signature"),
                target_eviction_version: Some("2.0"),
                reason: "ECDSA-SHA256 permits NIST P-256; migrate to EcdsaP384Sha384.",
            },
            Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::EcdsaP384Sha384
            | Self::EcdsaP521Sha512 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: Some("3.0"),
                reason: "Active strict classical signature algorithm (NIST IR 8547 interim hardening through 2030).",
            },
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Preview,
                security_tier: XmlAlgorithmSecurityTier::PostQuantum,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: None,
                reason: "Post-quantum FIPS 204 ML-DSA preview aligned with draft-eastlake-rfc9231bis and CNSA 2.0.",
            },
        }
    }
}

/// Permitted XMLDSig reference transform algorithms (legacy XPath 1.0, XSLT, and Base64
/// transforms are permanently rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlTransformAlgorithm {
    /// Enveloped signature transform (`http://www.w3.org/2000/09/xmldsig#enveloped-signature`).
    EnvelopedSignature,
    /// W3C XML-Signature XPath Filter 2.0 (`http://www.w3.org/2002/06/xmldsig-filter2`).
    XPathFilter2,
    /// Exclusive C14N 1.0 without comments.
    ExclusiveC14n10WithoutComments,
    /// Exclusive C14N 1.0 with comments.
    ExclusiveC14n10WithComments,
    /// Inclusive C14N 1.0 without comments.
    InclusiveC14n10WithoutComments,
    /// Inclusive C14N 1.0 with comments.
    InclusiveC14n10WithComments,
    /// Inclusive C14N 1.1 without comments.
    InclusiveC14n11WithoutComments,
    /// Inclusive C14N 1.1 with comments.
    InclusiveC14n11WithComments,
}

impl XmlTransformAlgorithm {
    /// Parses a normative transform URI, rejecting XPath 1.0, XSLT, Base64, and unknown URIs.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            ENVELOPED_SIGNATURE_URI => Ok(Self::EnvelopedSignature),
            XPATH_FILTER2_URI => Ok(Self::XPathFilter2),
            "http://www.w3.org/2001/10/xml-exc-c14n#" => Ok(Self::ExclusiveC14n10WithoutComments),
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments" => {
                Ok(Self::ExclusiveC14n10WithComments)
            }
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315" => {
                Ok(Self::InclusiveC14n10WithoutComments)
            }
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments" => {
                Ok(Self::InclusiveC14n10WithComments)
            }
            "http://www.w3.org/2006/12/xml-c14n11" => Ok(Self::InclusiveC14n11WithoutComments),
            "http://www.w3.org/2006/12/xml-c14n11#WithComments" => {
                Ok(Self::InclusiveC14n11WithComments)
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_TRANSFORM",
            )),
        }
    }

    /// Returns the canonicalization algorithm corresponding to this transform, if any.
    #[must_use]
    pub const fn as_c14n_algorithm(self) -> Option<XmlCanonicalizationAlgorithm> {
        match self {
            Self::EnvelopedSignature | Self::XPathFilter2 => None,
            Self::ExclusiveC14n10WithoutComments => {
                Some(XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments)
            }
            Self::ExclusiveC14n10WithComments => {
                Some(XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments)
            }
            Self::InclusiveC14n10WithoutComments => {
                Some(XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments)
            }
            Self::InclusiveC14n10WithComments => {
                Some(XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments)
            }
            Self::InclusiveC14n11WithoutComments => {
                Some(XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments)
            }
            Self::InclusiveC14n11WithComments => {
                Some(XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments)
            }
        }
    }

    /// Converts a canonicalization algorithm to its matching transform variant.
    #[must_use]
    pub const fn from_c14n_algorithm(alg: XmlCanonicalizationAlgorithm) -> Self {
        match alg {
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments => {
                Self::ExclusiveC14n10WithoutComments
            }
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments => {
                Self::ExclusiveC14n10WithComments
            }
            XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments => {
                Self::InclusiveC14n10WithoutComments
            }
            XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments => {
                Self::InclusiveC14n10WithComments
            }
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
                Self::InclusiveC14n11WithoutComments
            }
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments => {
                Self::InclusiveC14n11WithComments
            }
        }
    }

    /// Returns the normative W3C URI for this transform.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::EnvelopedSignature => ENVELOPED_SIGNATURE_URI,
            Self::XPathFilter2 => XPATH_FILTER2_URI,
            Self::ExclusiveC14n10WithoutComments => "http://www.w3.org/2001/10/xml-exc-c14n#",
            Self::ExclusiveC14n10WithComments => {
                "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
            }
            Self::InclusiveC14n10WithoutComments => {
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
            }
            Self::InclusiveC14n10WithComments => {
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
            }
            Self::InclusiveC14n11WithoutComments => "http://www.w3.org/2006/12/xml-c14n11",
            Self::InclusiveC14n11WithComments => {
                "http://www.w3.org/2006/12/xml-c14n11#WithComments"
            }
        }
    }
}

/// Parses a W3C Canonicalization algorithm URI into [`XmlCanonicalizationAlgorithm`].
pub fn c14n_algorithm_from_uri(
    uri: &str,
) -> Result<XmlCanonicalizationAlgorithm, XmlSecurityError> {
    XmlTransformAlgorithm::from_uri(uri)?
        .as_c14n_algorithm()
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_C14N",
            )
        })
}

/// Converts an ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) into fixed-width
/// raw `r || s` bytes (`2 * coord_len`) as required by XMLDSig 1.1.
///
/// Rejects malformed DER, trailing bytes, non-positive integers, and components exceeding
/// `coord_len`.
pub fn ecdsa_der_to_raw_rs(
    der_sig: &[u8],
    coord_len: usize,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if coord_len == 0 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_ECDSA_WIDTH",
        ));
    }
    let mut reader = SliceReader::new(der_sig).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_DER_SIG",
        )
    })?;
    let (r_uint, s_uint) = reader
        .sequence(|seq| {
            let r = UintRef::decode(seq)?;
            let s = UintRef::decode(seq)?;
            Ok((r, s))
        })
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_DER_SIG",
            )
        })?;
    if !reader.is_finished() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_DER_SIG",
        ));
    }

    let total = coord_len.checked_mul(2).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_SIG_SIZE",
        )
    })?;
    let mut out = ScrubbedBuf::from_vec(vec![0u8; total]);
    let (r_dst, s_dst) = out
        .as_mut_slice()
        .split_at_mut_checked(coord_len)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_DER_SIG",
            )
        })?;
    copy_ecdsa_coord(r_uint.as_bytes(), r_dst)?;
    copy_ecdsa_coord(s_uint.as_bytes(), s_dst)?;
    Ok(out)
}

fn copy_ecdsa_coord(raw: &[u8], dst: &mut [u8]) -> Result<(), XmlSecurityError> {
    if raw.is_empty() || raw.iter().all(|&b| b == 0) || raw.len() > dst.len() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_DER_SIG",
        ));
    }
    let offset = dst.len().saturating_sub(raw.len());
    let target = dst.get_mut(offset..).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_DER_SIG",
        )
    })?;
    target.copy_from_slice(raw);
    Ok(())
}
