//! Rolling cryptography deprecation lifecycle metadata, key-strength policy, and platform
//! capability probes mirrored from `CoreXml.Cryptography`.
//!
//! Algorithms progress through five stages aligned with NIST IR 8547 and CNSA 2.0:
//! 0. [`XmlCryptoLifecycleStage::Preview`] (opt-in PQ while RFC/interop converges)
//! 1. [`XmlCryptoLifecycleStage::Active`] (recommended in `corexml-crypto`)
//! 2. [`XmlCryptoLifecycleStage::Deprecated`] (deprecated in core + pre-mirrored in `corexml-crypto-legacy`)
//! 3. [`XmlCryptoLifecycleStage::Evicted`] (removed from core defaults; quarantined in `corexml-crypto-legacy`)
//! 4. [`XmlCryptoLifecycleStage::DeprecatedInLegacy`] (scheduled for removal from `corexml-crypto-legacy`)

use std::fmt;

use crate::XmlAlgorithmSecurityTier;
use crate::algorithms::{XmlDigestAlgorithm, XmlSignatureAlgorithm};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::EcCurve;
use crate::pqc::pq_backend_supported;
use crate::xmlenc_profile::{XmlContentEncryptionAlgorithm, XmlKeyManagementAlgorithm};

/// Normative RFC 9231 URI for EdDSA with Ed25519 (fails closed by default in core; pluggable via
/// [`crate::XmlCryptoProviderSet`]).
pub const ED25519_URI: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";

/// Normative RFC 9231 URI for X25519 key agreement (fails closed by default in core; pluggable
/// via [`crate::XmlCryptoProviderSet`]).
pub const X25519_URI: &str = "http://www.w3.org/2021/04/xmldsig-more#x25519";

/// Stage in the 5-stage rolling cryptography deprecation lifecycle mirrored from `CoreXml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XmlCryptoLifecycleStage {
    /// Stage 0: opt-in preview while wire URIs or cross-implementation interop converge.
    Preview = 0,
    /// Stage 1: active, supported, and recommended in `corexml-crypto`.
    Active = 1,
    /// Stage 2: deprecated in core, pre-mirrored in `corexml-crypto-legacy`, scheduled for eviction.
    Deprecated = 2,
    /// Stage 3: evicted from core defaults; supplied exclusively by `corexml-crypto-legacy`.
    Evicted = 3,
    /// Stage 4: deprecated inside `corexml-crypto-legacy` and scheduled for final removal.
    DeprecatedInLegacy = 4,
}

impl XmlCryptoLifecycleStage {
    /// Returns a constant lowercase telemetry label for this stage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Active => "active",
            Self::Deprecated => "deprecated",
            Self::Evicted => "evicted",
            Self::DeprecatedInLegacy => "deprecated-in-legacy",
        }
    }
}

impl fmt::Display for XmlCryptoLifecycleStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rolling deprecation metadata for an XML cryptographic algorithm, curve, or profile preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlAlgorithmLifecycleMetadata {
    /// Current lifecycle stage (0–4).
    pub stage: XmlCryptoLifecycleStage,
    /// Security tier classification.
    pub security_tier: XmlAlgorithmSecurityTier,
    /// Recommended replacement symbol or algorithm name, if any.
    pub replacement: Option<&'static str>,
    /// Pre-eviction `corexml-crypto-legacy` mirror symbol name for partner-locked routes, if any.
    pub legacy_mirror: Option<&'static str>,
    /// Target major version for core eviction (e.g. `"2.0"` or `"3.0"`), if scheduled.
    pub target_eviction_version: Option<&'static str>,
    /// Concise rationale describing the lifecycle posture.
    pub reason: &'static str,
}

/// Immutable descriptor binding an exact ordinal XML algorithm URI to its security tier and
/// rolling lifecycle stage.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XmlAlgorithmUri {
    value: String,
    security_tier: XmlAlgorithmSecurityTier,
    lifecycle_stage: XmlCryptoLifecycleStage,
}

impl XmlAlgorithmUri {
    /// Creates a new validated [`XmlAlgorithmUri`], rejecting empty or whitespace-only URIs.
    pub fn new(
        value: impl Into<String>,
        security_tier: XmlAlgorithmSecurityTier,
        lifecycle_stage: XmlCryptoLifecycleStage,
    ) -> Result<Self, XmlSecurityError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_EMPTY_ALGORITHM_URI",
            ));
        }
        Ok(Self {
            value,
            security_tier,
            lifecycle_stage,
        })
    }

    /// Returns the exact ordinal algorithm URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns the algorithm security tier classification.
    #[must_use]
    pub const fn security_tier(&self) -> XmlAlgorithmSecurityTier {
        self.security_tier
    }

    /// Returns the rolling deprecation lifecycle stage.
    #[must_use]
    pub const fn lifecycle_stage(&self) -> XmlCryptoLifecycleStage {
        self.lifecycle_stage
    }
}

impl fmt::Display for XmlAlgorithmUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

/// Immutable key-strength constraints enforced across signing, verification, encryption,
/// decryption, and `<ds:KeyInfo>` parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlKeyConstraintPolicy {
    minimum_rsa_key_size_bits: usize,
    allowed_ec_curves: Vec<EcCurve>,
}

impl Default for XmlKeyConstraintPolicy {
    fn default() -> Self {
        Self::default_stage2()
    }
}

impl XmlKeyConstraintPolicy {
    /// Creates a validated [`XmlKeyConstraintPolicy`], requiring `minimum_rsa_key_size_bits >= 2048`
    /// and a non-empty list of permitted NIST elliptic curves.
    pub fn new(
        minimum_rsa_key_size_bits: usize,
        allowed_ec_curves: Vec<EcCurve>,
    ) -> Result<Self, XmlSecurityError> {
        if minimum_rsa_key_size_bits < 2048 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_WEAK_RSA_FLOOR",
            ));
        }
        if allowed_ec_curves.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_EMPTY_EC_CURVES",
            ));
        }
        let mut dedup = Vec::with_capacity(allowed_ec_curves.len());
        for curve in allowed_ec_curves {
            if !dedup.contains(&curve) {
                dedup.push(curve);
            }
        }
        Ok(Self {
            minimum_rsa_key_size_bits,
            allowed_ec_curves: dedup,
        })
    }

    /// Default Stage-2 compatibility constraint policy (`RSA >= 2048`, `P-256`/`P-384`/`P-521`).
    #[must_use]
    pub fn default_stage2() -> Self {
        Self {
            minimum_rsa_key_size_bits: 2048,
            allowed_ec_curves: vec![EcCurve::P256, EcCurve::P384, EcCurve::P521],
        }
    }

    /// Strict classical constraint policy (`RSA >= 3072`, `P-384`/`P-521` only; rejects `P-256`).
    ///
    /// Aligned with NIST IR 8547 (interim classical hardening: deprecated after 2030, disallowed
    /// after 2035) and CNSA 2.0 transition guidance.
    #[must_use]
    pub fn strict_classical() -> Self {
        Self {
            minimum_rsa_key_size_bits: 3072,
            allowed_ec_curves: vec![EcCurve::P384, EcCurve::P521],
        }
    }

    /// Returns the minimum permitted RSA modulus size in bits (at least `2048`).
    #[must_use]
    pub const fn minimum_rsa_key_size_bits(&self) -> usize {
        self.minimum_rsa_key_size_bits
    }

    /// Returns the allowlisted NIST elliptic curves.
    #[must_use]
    pub fn allowed_ec_curves(&self) -> &[EcCurve] {
        &self.allowed_ec_curves
    }

    /// Returns the smallest permitted EC curve bit size (`256`, `384`, or `521`).
    #[must_use]
    pub fn minimum_ec_curve_bits(&self) -> usize {
        self.allowed_ec_curves
            .iter()
            .map(|c| match c {
                EcCurve::P256 => 256,
                EcCurve::P384 => 384,
                EcCurve::P521 => 521,
            })
            .min()
            .unwrap_or(384)
    }

    /// Returns `true` when `curve` is allowed by this policy.
    #[must_use]
    pub fn is_ec_curve_allowed(&self, curve: EcCurve) -> bool {
        self.allowed_ec_curves.contains(&curve)
    }

    /// Returns `true` when an RSA modulus of `bits` satisfies this policy.
    #[must_use]
    pub const fn is_rsa_key_size_allowed(&self, bits: usize) -> bool {
        bits >= self.minimum_rsa_key_size_bits
    }
}

/// Runtime capability probes for built-in core cryptographic providers.
///
/// Mirrors `CoreXml.Cryptography.XmlCryptoProviderCapabilities`: post-quantum primitives fail
/// closed unless compiled with `features = ["post-quantum"]`, and `Ed25519`/`X25519` URIs fail
/// closed by default unless an explicit custom provider is attached via
/// [`crate::XmlCryptoProviderSet`].
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlCryptoProviderCapabilities;

impl XmlCryptoProviderCapabilities {
    /// Returns `true` when FIPS 204 `ML-DSA` is enabled on this build (`post-quantum` feature).
    #[must_use]
    pub const fn is_ml_dsa_supported() -> bool {
        pq_backend_supported()
    }

    /// Fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] when `ML-DSA` is unavailable.
    pub const fn ensure_ml_dsa_supported() -> Result<(), XmlSecurityError> {
        if Self::is_ml_dsa_supported() {
            Ok(())
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_PQ_UNSUPPORTED",
            ))
        }
    }

    /// Returns `true` when FIPS 203 `ML-KEM` is enabled on this build (`post-quantum` feature).
    #[must_use]
    pub const fn is_ml_kem_supported() -> bool {
        pq_backend_supported()
    }

    /// Fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] when `ML-KEM` is unavailable.
    pub const fn ensure_ml_kem_supported() -> Result<(), XmlSecurityError> {
        if Self::is_ml_kem_supported() {
            Ok(())
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_PQ_UNSUPPORTED",
            ))
        }
    }

    /// Returns `true` when `alg` is supported by built-in `corexml-crypto` on this build.
    #[must_use]
    pub const fn is_signature_algorithm_supported(alg: XmlSignatureAlgorithm) -> bool {
        if alg.is_post_quantum() {
            Self::is_ml_dsa_supported()
        } else {
            true
        }
    }

    /// Fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] if `alg` is unavailable.
    pub const fn ensure_signature_algorithm_supported(
        alg: XmlSignatureAlgorithm,
    ) -> Result<(), XmlSecurityError> {
        if Self::is_signature_algorithm_supported(alg) {
            Ok(())
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER",
            ))
        }
    }

    /// Returns `true` when `alg` is supported by built-in `corexml-crypto` on this build.
    #[must_use]
    pub const fn is_key_management_algorithm_supported(alg: XmlKeyManagementAlgorithm) -> bool {
        if alg.is_key_encapsulation() {
            Self::is_ml_kem_supported()
        } else {
            true
        }
    }

    /// Fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] if `alg` is unavailable.
    pub const fn ensure_key_management_algorithm_supported(
        alg: XmlKeyManagementAlgorithm,
    ) -> Result<(), XmlSecurityError> {
        if Self::is_key_management_algorithm_supported(alg) {
            Ok(())
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER",
            ))
        }
    }

    /// Returns `true` for all built-in AEAD content encryption algorithms (`AES-256-GCM`/`AES-128-GCM`).
    #[must_use]
    pub const fn is_content_encryption_algorithm_supported(
        _alg: XmlContentEncryptionAlgorithm,
    ) -> bool {
        true
    }

    /// Returns `true` for all built-in XMLDSig digest algorithms (`SHA-256`/`384`/`512`).
    #[must_use]
    pub const fn is_digest_algorithm_supported(_alg: XmlDigestAlgorithm) -> bool {
        true
    }

    /// Returns `true` when `uri` is handled natively by `corexml-crypto` on this build.
    ///
    /// Returns `false` for `ED25519_URI`, `X25519_URI`, evicted legacy URIs (`rsa-sha1`, `sha1`,
    /// `aes*-cbc`, `rsa-1_5`, `rsa-oaep-mgf1p`), and `ML-DSA`/`ML-KEM` when `post-quantum` is off.
    #[must_use]
    pub fn is_uri_supported(uri: &str) -> bool {
        if uri == ED25519_URI || uri == X25519_URI {
            return false;
        }
        if let Ok(sig) = XmlSignatureAlgorithm::from_uri(uri) {
            return Self::is_signature_algorithm_supported(sig);
        }
        if XmlDigestAlgorithm::from_uri(uri).is_ok() {
            return true;
        }
        if XmlContentEncryptionAlgorithm::from_uri(uri).is_ok() {
            return true;
        }
        if matches!(
            uri,
            crate::pqc::ML_KEM_512_URI | crate::pqc::ML_KEM_768_URI | crate::pqc::ML_KEM_1024_URI
        ) {
            return Self::is_ml_kem_supported();
        }
        matches!(
            uri,
            crate::xmlenc_profile::RSA_OAEP_11_URI | crate::xmlenc_profile::ECDH_ES_URI
        )
    }
}
