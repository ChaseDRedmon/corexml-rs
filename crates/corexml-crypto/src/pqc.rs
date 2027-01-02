//! Feature-gated Post-Quantum Cryptography (FIPS 204 ML-DSA & FIPS 203 ML-KEM) support
//! aligned with `draft-eastlake-rfc9231bis` and CNSA 2.0.
//!
//! When the `post-quantum` Cargo feature is disabled, all types and profile presets still
//! compile, [`pq_backend_supported`] returns `false`, and every PQ sign, verify, encrypt, or
//! decrypt operation fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] with
//! zero downgrade to classical algorithms.

use aws_lc_rs::hkdf::{Algorithm as HkdfAlgorithm, KeyType, Salt};
use zeroize::Zeroizing;

use crate::algorithms::XmlSignatureAlgorithm;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::XmlKeyInfo;
#[cfg(feature = "post-quantum")]
use crate::keys::{XmlDigestSigner, XmlPublicKey, XmlSigningInput};

/// Normative preview URI for FIPS 204 ML-DSA-44 (`draft-eastlake-rfc9231bis`).
pub const ML_DSA_44_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
/// Normative preview URI for FIPS 204 ML-DSA-65 (`draft-eastlake-rfc9231bis`).
pub const ML_DSA_65_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
/// Normative preview URI for FIPS 204 ML-DSA-87 (`draft-eastlake-rfc9231bis`).
pub const ML_DSA_87_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";

/// Normative preview URI for FIPS 203 ML-KEM-512 (`draft-eastlake-rfc9231bis`).
pub const ML_KEM_512_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
/// Normative preview URI for FIPS 203 ML-KEM-768 (`draft-eastlake-rfc9231bis`).
pub const ML_KEM_768_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
/// Normative preview URI for FIPS 203 ML-KEM-1024 (`draft-eastlake-rfc9231bis`).
pub const ML_KEM_1024_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";

/// Maximum permitted FIPS 204 signature context length in bytes.
pub const ML_DSA_MAX_CONTEXT_BYTES: usize = 255;

/// Returns `true` when compiled with the opt-in `post-quantum` feature backed by `aws-lc-rs`.
#[must_use]
pub const fn pq_backend_supported() -> bool {
    cfg!(feature = "post-quantum")
}

/// FIPS 204 ML-DSA parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaVariant {
    /// NIST Security Category 2 (`ML-DSA-44`).
    MlDsa44,
    /// NIST Security Category 3 (`ML-DSA-65`).
    MlDsa65,
    /// NIST Security Category 5 (`ML-DSA-87`, CNSA 2.0).
    MlDsa87,
}

impl MlDsaVariant {
    /// Returns the raw FIPS 204 public key byte length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Returns the exact FIPS 204 signature byte length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// Returns the preview W3C XMLDSig URI for this parameter set.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::MlDsa44 => ML_DSA_44_URI,
            Self::MlDsa65 => ML_DSA_65_URI,
            Self::MlDsa87 => ML_DSA_87_URI,
        }
    }

    /// Maps this parameter set to its corresponding [`XmlSignatureAlgorithm`].
    #[must_use]
    pub const fn to_signature_algorithm(self) -> XmlSignatureAlgorithm {
        match self {
            Self::MlDsa44 => XmlSignatureAlgorithm::MlDsa44,
            Self::MlDsa65 => XmlSignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => XmlSignatureAlgorithm::MlDsa87,
        }
    }

    /// Returns the matching [`MlDsaVariant`] for an ML-DSA [`XmlSignatureAlgorithm`].
    #[must_use]
    pub const fn for_algorithm(alg: XmlSignatureAlgorithm) -> Option<Self> {
        match alg {
            XmlSignatureAlgorithm::MlDsa44 => Some(Self::MlDsa44),
            XmlSignatureAlgorithm::MlDsa65 => Some(Self::MlDsa65),
            XmlSignatureAlgorithm::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }
}

/// FIPS 203 ML-KEM parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlKemVariant {
    /// NIST Security Category 1 (`ML-KEM-512`).
    MlKem512,
    /// NIST Security Category 3 (`ML-KEM-768`).
    MlKem768,
    /// NIST Security Category 5 (`ML-KEM-1024`, CNSA 2.0).
    MlKem1024,
}

impl MlKemVariant {
    /// Returns the raw FIPS 203 encapsulation (public) key byte length.
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// Returns the raw FIPS 203 ciphertext byte length.
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// Returns the preview W3C XML Encryption URI for this parameter set.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::MlKem512 => ML_KEM_512_URI,
            Self::MlKem768 => ML_KEM_768_URI,
            Self::MlKem1024 => ML_KEM_1024_URI,
        }
    }

    /// Parses an ML-KEM preview algorithm URI.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            ML_KEM_512_URI => Some(Self::MlKem512),
            ML_KEM_768_URI => Some(Self::MlKem768),
            ML_KEM_1024_URI => Some(Self::MlKem1024),
            _ => None,
        }
    }
}

/// Feature-gated `aws-lc-rs` FIPS 204 ML-DSA signer implementing [`XmlDigestSigner`].
#[cfg(feature = "post-quantum")]
pub struct AwsLcMlDsaSigner {
    key_pair: aws_lc_rs::signature::PqdsaKeyPair,
    variant: MlDsaVariant,
    context: Vec<u8>,
    key_info: XmlKeyInfo,
}

#[cfg(feature = "post-quantum")]
impl std::fmt::Debug for AwsLcMlDsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsLcMlDsaSigner")
            .field("variant", &self.variant)
            .field("context_len", &self.context.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "post-quantum")]
impl AwsLcMlDsaSigner {
    /// Generates a new FIPS 204 ML-DSA signing key pair.
    pub fn generate(
        variant: MlDsaVariant,
        key_info: Option<XmlKeyInfo>,
    ) -> Result<Self, XmlSecurityError> {
        let alg = match variant {
            MlDsaVariant::MlDsa44 => &aws_lc_rs::signature::ML_DSA_44_SIGNING,
            MlDsaVariant::MlDsa65 => &aws_lc_rs::signature::ML_DSA_65_SIGNING,
            MlDsaVariant::MlDsa87 => &aws_lc_rs::signature::ML_DSA_87_SIGNING,
        };
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::generate(alg).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLDSA",
            )
        })?;
        Ok(Self {
            key_pair,
            variant,
            context: Vec::new(),
            key_info: key_info.unwrap_or_default(),
        })
    }

    /// Attaches an optional FIPS 204 signature context string (at most 255 bytes).
    pub fn with_context(mut self, context: Vec<u8>) -> Result<Self, XmlSecurityError> {
        if context.len() > ML_DSA_MAX_CONTEXT_BYTES {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_SIGNATURE_CONTEXT",
            ));
        }
        self.context = context;
        Ok(self)
    }

    /// Attaches a leaf-first DER-encoded X.509 certificate chain for `<ds:KeyInfo><ds:X509Data>`.
    #[must_use]
    pub fn with_x509_certificate_chain_der(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.key_info.x509_certificates_der = chain;
        self
    }

    /// Returns this signer's ML-DSA parameter set.
    #[must_use]
    pub const fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// Returns the corresponding [`XmlPublicKey::MlDsa`].
    #[must_use]
    pub fn public_key(&self) -> XmlPublicKey {
        use aws_lc_rs::signature::KeyPair as _;
        XmlPublicKey::MlDsa {
            variant: self.variant,
            raw_public_key: self.key_pair.public_key().as_ref().to_vec(),
        }
    }

    /// Signs `message` directly with the configured context string.
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, XmlSecurityError> {
        if context.len() > ML_DSA_MAX_CONTEXT_BYTES {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_SIGNATURE_CONTEXT",
            ));
        }
        let mut sig = vec![0u8; self.variant.signature_len()];
        let len = if context.is_empty() {
            self.key_pair.sign(message, &mut sig)
        } else {
            self.key_pair.sign_with_context(message, context, &mut sig)
        }
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_MLDSA_SIGN_FAILED",
            )
        })?;
        sig.truncate(len);
        Ok(sig)
    }
}

#[cfg(feature = "post-quantum")]
impl XmlDigestSigner for AwsLcMlDsaSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.variant.to_signature_algorithm()
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.key_info
            .x509_certificates_der
            .first()
            .map(Vec::as_slice)
    }

    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.key_info.x509_certificates_der
    }

    fn sign_signed_info(&self, input: XmlSigningInput<'_>) -> Result<Vec<u8>, XmlSecurityError> {
        self.sign_with_context(input.canonical_signed_info, &self.context)
    }
}

/// Fail-closed stub exposed when the `post-quantum` feature is disabled.
#[cfg(not(feature = "post-quantum"))]
#[derive(Debug)]
pub struct AwsLcMlDsaSigner {
    _private: (),
}

#[cfg(not(feature = "post-quantum"))]
impl AwsLcMlDsaSigner {
    /// Always fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] when
    /// `post-quantum` is not enabled.
    pub fn generate(
        _variant: MlDsaVariant,
        _key_info: Option<XmlKeyInfo>,
    ) -> Result<Self, XmlSecurityError> {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLDSA",
        ))
    }
}

/// Verifies a FIPS 204 ML-DSA signature over `message` with optional `context`.
pub fn verify_ml_dsa(
    variant: MlDsaVariant,
    raw_public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), XmlSecurityError> {
    if context.len() > ML_DSA_MAX_CONTEXT_BYTES {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_SIGNATURE_CONTEXT",
        ));
    }
    #[cfg(not(feature = "post-quantum"))]
    {
        let _ = (variant, raw_public_key, message, signature);
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLDSA",
        ))
    }
    #[cfg(feature = "post-quantum")]
    {
        if raw_public_key.len() != variant.public_key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_MLDSA_PUBKEY_LEN",
            ));
        }
        if signature.len() != variant.signature_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_SIG_LEN_INVALID",
            ));
        }
        let alg: &'static dyn aws_lc_rs::signature::VerificationAlgorithm = match variant {
            MlDsaVariant::MlDsa44 => &aws_lc_rs::signature::ML_DSA_44,
            MlDsaVariant::MlDsa65 => &aws_lc_rs::signature::ML_DSA_65,
            MlDsaVariant::MlDsa87 => &aws_lc_rs::signature::ML_DSA_87,
        };
        if context.is_empty() {
            aws_lc_rs::signature::UnparsedPublicKey::new(alg, raw_public_key)
                .verify(message, signature)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIG_VERIFY_FAILED",
                    )
                })
        } else {
            let parsed =
                aws_lc_rs::signature::ParsedPublicKey::new(alg, raw_public_key).map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_MLDSA_PUBKEY_INVALID",
                    )
                })?;
            let verifier = aws_lc_rs::signature::PqdsaVerifier::new(&parsed).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_MLDSA_PUBKEY_INVALID",
                )
            })?;
            verifier
                .verify_with_context(message, context, signature)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIG_VERIFY_FAILED",
                    )
                })
        }
    }
}

/// Feature-gated `aws-lc-rs` FIPS 203 ML-KEM key pair for recipient decapsulation.
#[cfg(feature = "post-quantum")]
pub struct MlKemKeyPair {
    decapsulation_key: aws_lc_rs::kem::DecapsulationKey<aws_lc_rs::kem::AlgorithmId>,
    variant: MlKemVariant,
}

#[cfg(feature = "post-quantum")]
impl std::fmt::Debug for MlKemKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemKeyPair")
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "post-quantum")]
impl MlKemKeyPair {
    /// Generates a new FIPS 203 ML-KEM decapsulation/encapsulation key pair.
    pub fn generate(variant: MlKemVariant) -> Result<Self, XmlSecurityError> {
        let alg = ml_kem_alg(variant);
        let decapsulation_key = aws_lc_rs::kem::DecapsulationKey::generate(alg).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
            )
        })?;
        Ok(Self {
            decapsulation_key,
            variant,
        })
    }

    /// Returns this key pair's ML-KEM parameter set.
    #[must_use]
    pub const fn variant(&self) -> MlKemVariant {
        self.variant
    }

    /// Returns the raw FIPS 203 encapsulation (public) key bytes.
    pub fn encapsulation_key_bytes(&self) -> Result<Vec<u8>, XmlSecurityError> {
        let ek = self.decapsulation_key.encapsulation_key().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
            )
        })?;
        let bytes = ek.key_bytes().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
            )
        })?;
        Ok(bytes.as_ref().to_vec())
    }

    /// Decapsulates `ciphertext` into a zero-on-drop 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
        if ciphertext.len() != self.variant.ciphertext_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        let ss = self
            .decapsulation_key
            .decapsulate(aws_lc_rs::kem::Ciphertext::from(ciphertext))
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_DECRYPTION_FAILED",
                )
            })?;
        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }
}

/// Fail-closed stub exposed when the `post-quantum` feature is disabled.
#[cfg(not(feature = "post-quantum"))]
#[derive(Debug)]
pub struct MlKemKeyPair {
    _private: (),
}

#[cfg(not(feature = "post-quantum"))]
impl MlKemKeyPair {
    /// Always fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`] when
    /// `post-quantum` is not enabled.
    pub fn generate(_variant: MlKemVariant) -> Result<Self, XmlSecurityError> {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
        ))
    }

    /// Unreachable stub returning `MlKem1024`.
    #[must_use]
    pub const fn variant(&self) -> MlKemVariant {
        MlKemVariant::MlKem1024
    }

    /// Always fails closed with [`XmlSecurityFailureKind::UnsupportedProvider`].
    pub fn decapsulate(&self, _ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
        ))
    }
}

#[cfg(feature = "post-quantum")]
const fn ml_kem_alg(
    variant: MlKemVariant,
) -> &'static aws_lc_rs::kem::Algorithm<aws_lc_rs::kem::AlgorithmId> {
    match variant {
        MlKemVariant::MlKem512 => &aws_lc_rs::kem::ML_KEM_512,
        MlKemVariant::MlKem768 => &aws_lc_rs::kem::ML_KEM_768,
        MlKemVariant::MlKem1024 => &aws_lc_rs::kem::ML_KEM_1024,
    }
}

/// Encapsulates a fresh 32-byte shared secret against `recipient_ek_bytes`.
pub fn ml_kem_encapsulate(
    variant: MlKemVariant,
    recipient_ek_bytes: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), XmlSecurityError> {
    #[cfg(not(feature = "post-quantum"))]
    {
        let _ = (variant, recipient_ek_bytes);
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
        ))
    }
    #[cfg(feature = "post-quantum")]
    {
        if recipient_ek_bytes.len() != variant.encapsulation_key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_MLKEM_KEY",
            ));
        }
        let ek = aws_lc_rs::kem::EncapsulationKey::new(ml_kem_alg(variant), recipient_ek_bytes)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_MLKEM_KEY",
                )
            })?;
        let (ct, ss) = ek.encapsulate().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
            )
        })?;
        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }
}

struct Kek32;

impl KeyType for Kek32 {
    fn len(&self) -> usize {
        32
    }
}

/// Derives a 32-byte AES-256-KW KEK from an ML-KEM shared secret using domain separation
/// identical to `CoreXml.Cryptography` (`stx-xmlenc-mlkem-v1|{kem_uri}|{content_enc_uri}`).
pub fn derive_ml_kem_kek(
    hkdf_alg: HkdfAlgorithm,
    shared_secret: &[u8],
    kem_uri: &str,
    content_enc_uri: &str,
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    let info_str = format!("stx-xmlenc-mlkem-v1|{kem_uri}|{content_enc_uri}");
    let prk = Salt::new(hkdf_alg, &[]).extract(shared_secret);
    let info = [info_str.as_bytes()];
    let okm = prk.expand(&info, Kek32).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_HKDF_FAILED",
        )
    })?;
    let mut kek = Zeroizing::new(vec![0u8; 32]);
    okm.fill(&mut kek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_HKDF_FAILED",
        )
    })?;
    Ok(kek)
}
