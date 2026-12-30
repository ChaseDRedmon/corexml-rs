//! Quarantined legacy XMLDSig verification (including `RSA-SHA1` + `SHA-1`) and Stage-2
//! classical mirror signing/verification (`RSA-2048/SHA-256`, `ECDSA-P256/SHA-256`).
//!
//! Built-in RSA-SHA1 is **verify-only** because `aws-lc-rs` intentionally omits RSA-SHA1
//! signing encodings. Adopters requiring outbound RSA-SHA1 signing may supply an external
//! HSM/signer implementing [`LegacyXmlDigestSigner`].

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RsaKeyPair, UnparsedPublicKey,
    VerificationAlgorithm,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_document,
    canonicalize_element, canonicalize_element_to_sink,
};
use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlProcessingFailureKind,
};
use corexml_crypto::{
    ENVELOPED_SIGNATURE_URI, EcCurve, XmlAlgorithmSecurityTier, XmlKeyInfo, XmlPublicKey,
    XmlSecurityError, XmlSecurityFailureKind, XmlSecurityLimits, XmlTrustPolicy,
    c14n_algorithm_from_uri,
};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};
use der::Decode;
use x509_cert::Certificate;

use crate::digest::{LegacyDigestAlgorithm, LegacyDigestSink};
use crate::uris::{LEGACY_RSA_SHA1_URI, STAGE2_ECDSA_SHA256_URI, STAGE2_RSA_SHA256_URI};

const DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N_NS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Legacy and Stage-2 classical XMLDSig signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacySignatureAlgorithm {
    /// Quarantined RSA-SHA1 (`http://www.w3.org/2000/09/xmldsig#rsa-sha1`), verify-only built-in.
    RsaSha1,
    /// Stage-2 RSA-SHA256 (`RSA >= 2048`).
    RsaSha256,
    /// RSA-SHA384 (`RSA >= 2048`).
    RsaSha384,
    /// RSA-SHA512 (`RSA >= 2048`).
    RsaSha512,
    /// Stage-2 ECDSA-P256-SHA256.
    EcdsaP256Sha256,
}

impl LegacySignatureAlgorithm {
    /// Parses a legacy or Stage-2 XMLDSig signature algorithm URI.
    pub fn from_uri(uri: &str) -> Result<Self, XmlSecurityError> {
        match uri {
            LEGACY_RSA_SHA1_URI => Ok(Self::RsaSha1),
            STAGE2_RSA_SHA256_URI => Ok(Self::RsaSha256),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Ok(Self::RsaSha384),
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Ok(Self::RsaSha512),
            STAGE2_ECDSA_SHA256_URI => Ok(Self::EcdsaP256Sha256),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_SIGNATURE_ALG",
            )),
        }
    }

    /// Returns the normative W3C XMLDSig URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::RsaSha1 => LEGACY_RSA_SHA1_URI,
            Self::RsaSha256 => STAGE2_RSA_SHA256_URI,
            Self::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            Self::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            Self::EcdsaP256Sha256 => STAGE2_ECDSA_SHA256_URI,
        }
    }

    /// Always returns [`XmlAlgorithmSecurityTier::LegacyCompat`] for quarantined/Stage-2 usage.
    #[must_use]
    pub const fn security_tier(self) -> XmlAlgorithmSecurityTier {
        XmlAlgorithmSecurityTier::LegacyCompat
    }
}

/// Explicit opt-in verification profile for `corexml-crypto-legacy` (zero global registry).
#[derive(Debug, Clone)]
pub struct LegacySignatureProfile {
    /// Allowed canonicalization algorithms for `<ds:SignedInfo>` and transforms.
    pub allowed_c14n_algorithms: Vec<XmlCanonicalizationAlgorithm>,
    /// Allowed signature algorithms.
    pub allowed_signature_algorithms: Vec<LegacySignatureAlgorithm>,
    /// Allowed digest algorithms.
    pub allowed_digest_algorithms: Vec<LegacyDigestAlgorithm>,
    /// Minimum permitted RSA modulus length in bits (must be `>= 1024`).
    pub minimum_rsa_key_size_bits: usize,
    /// Resource limits enforced during parsing, canonicalization, and verification.
    pub limits: XmlSecurityLimits,
    /// Allow multiple `<ds:Reference>` elements inside `<ds:SignedInfo>`.
    pub allow_multiple_references: bool,
}

impl LegacySignatureProfile {
    /// Explicit Carequality/TEFCA inbound legacy fallback profile allowing `RSA-SHA1` + `SHA-1`
    /// (with RSA >= 2048 floor) alongside Stage-2 SHA-256 mirrors.
    #[must_use]
    pub fn carequality_rsa_sha1_fallback() -> Self {
        Self {
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_signature_algorithms: vec![
                LegacySignatureAlgorithm::RsaSha1,
                LegacySignatureAlgorithm::RsaSha256,
                LegacySignatureAlgorithm::RsaSha384,
                LegacySignatureAlgorithm::RsaSha512,
                LegacySignatureAlgorithm::EcdsaP256Sha256,
            ],
            allowed_digest_algorithms: vec![
                LegacyDigestAlgorithm::Sha1,
                LegacyDigestAlgorithm::Sha256,
                LegacyDigestAlgorithm::Sha384,
                LegacyDigestAlgorithm::Sha512,
            ],
            minimum_rsa_key_size_bits: 2048,
            limits: XmlSecurityLimits::default(),
            allow_multiple_references: true,
        }
    }

    /// Stage-2 classical mirror profile (`RSA >= 2048` + `ECDSA P-256` + `SHA-256/384/512`).
    #[must_use]
    pub fn stage2_classical_mirror() -> Self {
        Self {
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_signature_algorithms: vec![
                LegacySignatureAlgorithm::RsaSha256,
                LegacySignatureAlgorithm::RsaSha384,
                LegacySignatureAlgorithm::RsaSha512,
                LegacySignatureAlgorithm::EcdsaP256Sha256,
            ],
            allowed_digest_algorithms: vec![
                LegacyDigestAlgorithm::Sha256,
                LegacyDigestAlgorithm::Sha384,
                LegacyDigestAlgorithm::Sha512,
            ],
            minimum_rsa_key_size_bits: 2048,
            limits: XmlSecurityLimits::default(),
            allow_multiple_references: true,
        }
    }
}

/// Pluggable signer trait allowing external HSM/legacy signers to supply RSA-SHA1 signatures
/// while built-in `aws-lc-rs` signers remain restricted to SHA-256/384/512.
pub trait LegacyXmlDigestSigner: fmt::Debug + Send + Sync {
    /// Returns the signature algorithm emitted in `<ds:SignatureMethod>`.
    fn algorithm(&self) -> LegacySignatureAlgorithm;

    /// Optional DER-encoded X.509 certificate embedded inside `<ds:KeyInfo>`.
    fn x509_certificate_der(&self) -> Option<&[u8]> {
        None
    }

    /// Signs canonical UTF-8 `<ds:SignedInfo>` bytes.
    fn sign_signed_info(&self, canonical_signed_info: &[u8]) -> Result<Vec<u8>, XmlSecurityError>;
}

/// Built-in Stage-2 `aws-lc-rs` RSA signer (`RsaSha256`/`RsaSha384`/`RsaSha512`).
///
/// Attempting to construct this signer with [`LegacySignatureAlgorithm::RsaSha1`] fails closed
/// with [`XmlSecurityFailureKind::UnsupportedProvider`] (`CXML_SEC_LEGACY_SHA1_SIGN_EXTERNAL_ONLY`).
pub struct LegacyRsaSigner {
    key_pair: RsaKeyPair,
    algorithm: LegacySignatureAlgorithm,
    x509_cert_der: Option<Vec<u8>>,
}

impl fmt::Debug for LegacyRsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyRsaSigner")
            .field("algorithm", &self.algorithm)
            .field("has_cert", &self.x509_cert_der.is_some())
            .finish_non_exhaustive()
    }
}

impl LegacyRsaSigner {
    /// Constructs a Stage-2 RSA signer from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(
        pkcs8_der: &[u8],
        algorithm: LegacySignatureAlgorithm,
        x509_cert_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        ensure_rsa_sign_alg(algorithm)?;
        let key_pair = RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_RSA_KEY",
            )
        })?;
        Ok(Self {
            key_pair,
            algorithm,
            x509_cert_der,
        })
    }

    /// Rejects `RsaSha1` fail-closed; adopters needing RSA-SHA1 signing must implement
    /// [`LegacyXmlDigestSigner`] externally.
    pub fn reject_sha1_builtin() -> Result<Self, XmlSecurityError> {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_LEGACY_SHA1_SIGN_EXTERNAL_ONLY",
        ))
    }

    /// Returns the public key corresponding to this signer.
    pub fn public_key(&self) -> Result<XmlPublicKey, XmlSecurityError> {
        Ok(XmlPublicKey::Rsa {
            rsa_pubkey_der: self.key_pair.public_key().as_ref().to_vec(),
            modulus_bits: self.key_pair.public_modulus_len().saturating_mul(8),
        })
    }
}

impl LegacyXmlDigestSigner for LegacyRsaSigner {
    fn algorithm(&self) -> LegacySignatureAlgorithm {
        self.algorithm
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn sign_signed_info(&self, canonical_signed_info: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
        let encoding = match self.algorithm {
            LegacySignatureAlgorithm::RsaSha1 => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedProvider,
                    "CXML_SEC_LEGACY_SHA1_SIGN_EXTERNAL_ONLY",
                ));
            }
            LegacySignatureAlgorithm::RsaSha256 => &RSA_PKCS1_SHA256,
            LegacySignatureAlgorithm::RsaSha384 => &RSA_PKCS1_SHA384,
            LegacySignatureAlgorithm::RsaSha512 => &RSA_PKCS1_SHA512,
            LegacySignatureAlgorithm::EcdsaP256Sha256 => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_UNSUPPORTED_SIGNATURE_ALG",
                ));
            }
        };
        let mut sig = vec![0u8; self.key_pair.public_modulus_len()];
        self.key_pair
            .sign(
                encoding,
                &SystemRandom::new(),
                canonical_signed_info,
                &mut sig,
            )
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIGN_FAILED",
                )
            })?;
        Ok(sig)
    }
}

fn ensure_rsa_sign_alg(alg: LegacySignatureAlgorithm) -> Result<(), XmlSecurityError> {
    match alg {
        LegacySignatureAlgorithm::RsaSha1 => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_LEGACY_SHA1_SIGN_EXTERNAL_ONLY",
        )),
        LegacySignatureAlgorithm::RsaSha256
        | LegacySignatureAlgorithm::RsaSha384
        | LegacySignatureAlgorithm::RsaSha512 => Ok(()),
        LegacySignatureAlgorithm::EcdsaP256Sha256 => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_SIGNATURE_ALG",
        )),
    }
}

/// Built-in Stage-2 `aws-lc-rs` ECDSA P-256 SHA-256 signer.
pub struct LegacyEcdsaSigner {
    key_pair: EcdsaKeyPair,
    x509_cert_der: Option<Vec<u8>>,
}

impl fmt::Debug for LegacyEcdsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyEcdsaSigner")
            .field("has_cert", &self.x509_cert_der.is_some())
            .finish_non_exhaustive()
    }
}

impl LegacyEcdsaSigner {
    /// Generates a fresh NIST P-256 signing key pair.
    pub fn generate(x509_cert_der: Option<Vec<u8>>) -> Result<Self, XmlSecurityError> {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_KEYGEN_FAILED",
                )
            })?;
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_EC_KEY",
            )
        })?;
        Ok(Self {
            key_pair,
            x509_cert_der,
        })
    }

    /// Returns the public key corresponding to this signer.
    #[must_use]
    pub fn public_key(&self) -> XmlPublicKey {
        XmlPublicKey::Ecdsa {
            curve: EcCurve::P256,
            uncompressed_point: self.key_pair.public_key().as_ref().to_vec(),
        }
    }
}

impl LegacyXmlDigestSigner for LegacyEcdsaSigner {
    fn algorithm(&self) -> LegacySignatureAlgorithm {
        LegacySignatureAlgorithm::EcdsaP256Sha256
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn sign_signed_info(&self, canonical_signed_info: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
        let sig = self
            .key_pair
            .sign(&SystemRandom::new(), canonical_signed_info)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIGN_FAILED",
                )
            })?;
        Ok(sig.as_ref().to_vec())
    }
}

/// Verified reference entry returned by [`verify_legacy_xml_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyVerifiedReference {
    /// Original `<ds:Reference/@URI>` value.
    pub uri: String,
    /// Verified element [`NodeId`], if same-document.
    pub target_node: Option<NodeId>,
    /// Verified digest algorithm.
    pub digest_algorithm: LegacyDigestAlgorithm,
    /// Exact digested canonical UTF-8 bytes in zero-on-drop memory.
    pub verified_target_xml_utf8: ScrubbedBuf,
}

/// Verified legacy XMLDSig selection (always tagged [`XmlAlgorithmSecurityTier::LegacyCompat`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyVerifiedXmlSelection {
    /// Preorder [`NodeId`] of the verified `<ds:Signature>` element.
    pub signature_node: NodeId,
    /// Verified signature algorithm.
    pub signature_algorithm: LegacySignatureAlgorithm,
    /// Verified canonicalization algorithm.
    pub c14n_algorithm: XmlCanonicalizationAlgorithm,
    /// Verified references.
    pub references: Vec<LegacyVerifiedReference>,
    /// Extracted `<ds:KeyInfo>` metadata.
    pub signing_key_info: XmlKeyInfo,
    /// Always [`XmlAlgorithmSecurityTier::LegacyCompat`].
    pub security_tier: XmlAlgorithmSecurityTier,
}

/// Signs `xml_bytes` with an enveloped legacy/Stage-2 `<ds:Signature>`.
pub fn sign_legacy_enveloped_xml(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: LegacyDigestAlgorithm,
    signer: &dyn LegacyXmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let sig_alg = signer.algorithm();
    let limits = XmlSecurityLimits::default();
    let doc = parse_bounded(xml_bytes, &limits)?;
    let target_elem = match reference_id {
        Some(id) => {
            let id_map = doc
                .validate_unique_ids(
                    XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                    limits.max_ids_in_document,
                )
                .map_err(XmlSecurityError::from)?;
            let Some(&node_id) = id_map.get(id) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                ));
            };
            doc.element(node_id).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                )
            })?
        }
        None => doc.root(),
    };

    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg)
        .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes);
    let mut sink = LegacyDigestSink::new(digest_alg, limits.max_expanded_canonical_bytes);
    canonicalize_element_to_sink(target_elem, &c14n_opts, &mut sink)
        .map_err(XmlSecurityError::from)?;
    let digest_b64 = BASE64_STD.encode(sink.finish().as_ref());

    let uri_attr = match reference_id {
        Some(id) => format!("#{id}"),
        None => String::new(),
    };
    let si_xml = format!(
        r#"<ds:SignedInfo xmlns:ds="{DSIG_NS_URI}"><ds:CanonicalizationMethod Algorithm="{}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="{uri_attr}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE_URI}"/><ds:Transform Algorithm="{}"/></ds:Transforms><ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
        c14n_uri_str(c14n_alg),
        sig_alg.uri(),
        c14n_uri_str(c14n_alg),
        digest_alg.uri(),
    );
    let si_doc = parse_bounded(si_xml.as_bytes(), &limits)?;
    let canonical_si =
        canonicalize_element(si_doc.root(), &c14n_opts).map_err(XmlSecurityError::from)?;
    let sig_bytes = signer.sign_signed_info(canonical_si.as_slice())?;
    let sig_b64 = BASE64_STD.encode(&sig_bytes);

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("ds:Signature")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("xmlns:ds", DSIG_NS_URI)
        .map_err(XmlSecurityError::from)?;
    // corexml-lint: allow(CXML8020) -- writes internally constructed and parsed `<ds:SignedInfo>` XML
    w.write_raw_xml(si_xml.as_str())
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignatureValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(sig_b64.as_str())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    if let Some(cert_der) = signer.x509_certificate_der() {
        w.write_start_element("ds:KeyInfo")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:X509Data")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:X509Certificate")
            .map_err(XmlSecurityError::from)?;
        w.write_text(BASE64_STD.encode(cert_der).as_str())
            .map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?;
    let sig_fragment = w.finish().map_err(XmlSecurityError::from)?;

    let insert_pos = find_root_close_tag_start(xml_bytes)?;
    let Some(prefix) = xml_bytes.get(..insert_pos) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_XML",
        ));
    };
    let Some(suffix) = xml_bytes.get(insert_pos..) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_XML",
        ));
    };
    let mut out = ScrubbedBuf::with_capacity(
        prefix
            .len()
            .saturating_add(sig_fragment.len())
            .saturating_add(suffix.len()),
    );
    out.extend_from_slice(prefix);
    out.extend_from_slice(sig_fragment.as_slice());
    out.extend_from_slice(suffix);
    Ok(out)
}

/// Verifies the unique `<ds:Signature>` element inside `xml_bytes` against an explicit
/// [`LegacySignatureProfile`] and caller-supplied [`XmlTrustPolicy`].
pub fn verify_legacy_xml_signature(
    xml_bytes: &[u8],
    profile: &LegacySignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
) -> Result<LegacyVerifiedXmlSelection, XmlSecurityError> {
    if profile.minimum_rsa_key_size_bits < 1024 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_PROFILE",
        ));
    }
    profile.limits.validate()?;
    if xml_bytes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_INPUT",
        ));
    }
    if xml_bytes.len() > profile.limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }

    let doc = parse_bounded(xml_bytes, &profile.limits)?;
    let id_map = doc
        .validate_unique_ids(
            XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
            profile.limits.max_ids_in_document,
        )
        .map_err(|err| match err.kind {
            XmlProcessingFailureKind::DuplicateAttribute => XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_SEC_DUPLICATE_ID",
            ),
            XmlProcessingFailureKind::MaxSizeExceeded => {
                XmlSecurityError::new(XmlSecurityFailureKind::LimitExceeded, "CXML_SEC_LIMIT_IDS")
            }
            _ => XmlSecurityError::from(err),
        })?;

    let sig_nodes: Vec<NodeId> = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == DSIG_NS_URI)
        .map(|e| e.node_id())
        .collect();
    if sig_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    }
    if sig_nodes.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_MULTIPLE_SIGNATURES",
        ));
    }
    let Some(&sig_node_id) = sig_nodes.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    };
    let sig_elem = doc.element(sig_node_id).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        )
    })?;

    let signed_info_elem = single_child(sig_elem, "SignedInfo", DSIG_NS_URI)?;
    let sig_val_elem = single_child(sig_elem, "SignatureValue", DSIG_NS_URI)?;
    let c14n_elem = single_child(signed_info_elem, "CanonicalizationMethod", DSIG_NS_URI)?;
    let c14n_uri = c14n_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_C14N_ALG",
        )
    })?;
    let c14n_alg = c14n_algorithm_from_uri(c14n_uri)?;
    if !profile.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_C14N_NOT_ALLOWED",
        ));
    }
    let si_inclusive = read_inclusive_prefixes(c14n_elem);

    let sig_method_elem = single_child(signed_info_elem, "SignatureMethod", DSIG_NS_URI)?;
    let sig_alg_uri = sig_method_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_SIG_ALG",
        )
    })?;
    let sig_alg = LegacySignatureAlgorithm::from_uri(sig_alg_uri)?;
    if !profile.allowed_signature_algorithms.contains(&sig_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_SIG_ALG_NOT_ALLOWED",
        ));
    }

    let ref_elems: Vec<XmlElementView<'_>> = signed_info_elem
        .child_elements()
        .filter(|e| e.local_name() == "Reference" && e.namespace_uri() == DSIG_NS_URI)
        .collect();
    if ref_elems.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_REFERENCE",
        ));
    }
    if ref_elems.len() > profile.limits.max_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_REFERENCES",
        ));
    }
    if ref_elems.len() > 1 && !profile.allow_multiple_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MULTIPLE_REFERENCES",
        ));
    }

    let mut b64_budget = profile.limits.max_decoded_base64_bytes;
    let mut verified_refs = Vec::with_capacity(ref_elems.len());
    for ref_elem in ref_elems {
        let uri = ref_elem.attribute("URI", "").unwrap_or("");
        let (target_node, target_elem_opt) = if uri.is_empty() {
            (Some(doc.root().node_id()), None)
        } else if let Some(id) = uri.strip_prefix('#') {
            let Some(&nid) = id_map.get(id) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                ));
            };
            (Some(nid), doc.element(nid))
        } else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_EXTERNAL_REF_DISALLOWED",
            ));
        };

        let mut exclude_enveloped = false;
        let mut ref_c14n = c14n_alg;
        let mut ref_inclusive: Vec<String> = Vec::new();
        if let Some(transforms_elem) = ref_elem.first_child_element("Transforms", DSIG_NS_URI) {
            let mut tx_count = 0usize;
            for tx in transforms_elem.child_elements() {
                if tx.local_name() != "Transform" || tx.namespace_uri() != DSIG_NS_URI {
                    continue;
                }
                tx_count = tx_count.saturating_add(1);
                if tx_count > profile.limits.max_transforms_per_reference {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_SEC_LIMIT_TRANSFORMS",
                    ));
                }
                let tx_uri = tx.attribute("Algorithm", "").unwrap_or("");
                if tx_uri == ENVELOPED_SIGNATURE_URI {
                    exclude_enveloped = true;
                } else {
                    let parsed = c14n_algorithm_from_uri(tx_uri)?;
                    if !profile.allowed_c14n_algorithms.contains(&parsed) {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UnsupportedAlgorithm,
                            "CXML_SEC_UNSUPPORTED_TRANSFORM",
                        ));
                    }
                    ref_c14n = parsed;
                    ref_inclusive = read_inclusive_prefixes(tx);
                }
            }
        }

        let digest_method = single_child(ref_elem, "DigestMethod", DSIG_NS_URI)?;
        let digest_uri = digest_method.attribute("Algorithm", "").unwrap_or("");
        let digest_alg = LegacyDigestAlgorithm::from_uri(digest_uri)?;
        if !profile.allowed_digest_algorithms.contains(&digest_alg) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_DIGEST_NOT_ALLOWED",
            ));
        }

        let digest_val_elem = single_child(ref_elem, "DigestValue", DSIG_NS_URI)?;
        let expected_digest =
            decode_b64_budgeted(digest_val_elem.inner_text().as_str(), &mut b64_budget)?;

        let mut opts = XmlCanonicalizationOptions::new(ref_c14n)
            .with_max_expanded_canonical_bytes(profile.limits.max_expanded_canonical_bytes)
            .with_exclude_enveloped_signature(exclude_enveloped);
        if ref_c14n.is_exclusive() && !ref_inclusive.is_empty() {
            opts = opts
                .with_inclusive_namespace_prefixes(ref_inclusive.iter().map(String::as_str))
                .map_err(XmlSecurityError::from)?;
        }
        let canonical_target = match target_elem_opt {
            Some(el) => canonicalize_element(el, &opts).map_err(XmlSecurityError::from)?,
            None => canonicalize_document(&doc, &opts).map_err(XmlSecurityError::from)?,
        };
        let actual_digest = digest_alg.digest_bytes(canonical_target.as_slice());
        if !ct_eq(actual_digest.as_ref(), expected_digest.as_slice()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DIGEST_MISMATCH",
            ));
        }
        verified_refs.push(LegacyVerifiedReference {
            uri: uri.to_owned(),
            target_node,
            digest_algorithm: digest_alg,
            verified_target_xml_utf8: canonical_target,
        });
    }

    let key_info = extract_key_info(sig_elem, &profile.limits, &mut b64_budget)?;
    let sig_bytes = decode_b64_budgeted(sig_val_elem.inner_text().as_str(), &mut b64_budget)?;

    let mut si_opts = XmlCanonicalizationOptions::new(c14n_alg)
        .with_max_expanded_canonical_bytes(profile.limits.max_expanded_canonical_bytes);
    if c14n_alg.is_exclusive() && !si_inclusive.is_empty() {
        si_opts = si_opts
            .with_inclusive_namespace_prefixes(si_inclusive.iter().map(String::as_str))
            .map_err(XmlSecurityError::from)?;
    }
    let canonical_si =
        canonicalize_element(signed_info_elem, &si_opts).map_err(XmlSecurityError::from)?;

    let trusted_keys = trust_policy.resolve_verification_keys(&key_info)?;
    if trusted_keys.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_SEC_NO_TRUSTED_KEYS",
        ));
    }

    let mut verified = false;
    for (attempt, key) in trusted_keys.iter().enumerate() {
        if attempt >= profile.limits.max_candidate_verification_attempts {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_VERIFY_ATTEMPTS",
            ));
        }
        if verify_with_legacy_key(
            key,
            sig_alg,
            profile.minimum_rsa_key_size_bits,
            canonical_si.as_slice(),
            sig_bytes.as_slice(),
        )
        .is_ok()
        {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_SIG_VERIFY_FAILED",
        ));
    }

    Ok(LegacyVerifiedXmlSelection {
        signature_node: sig_node_id,
        signature_algorithm: sig_alg,
        c14n_algorithm: c14n_alg,
        references: verified_refs,
        signing_key_info: key_info,
        security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
    })
}

fn verify_with_legacy_key(
    key: &XmlPublicKey,
    alg: LegacySignatureAlgorithm,
    min_rsa_bits: usize,
    message: &[u8],
    signature: &[u8],
) -> Result<(), XmlSecurityError> {
    match (key, alg) {
        (
            XmlPublicKey::Rsa {
                rsa_pubkey_der,
                modulus_bits,
            },
            LegacySignatureAlgorithm::RsaSha1,
        ) => {
            if *modulus_bits < min_rsa_bits {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_SIZE_TOO_SMALL",
                ));
            }
            let verifier: &'static dyn VerificationAlgorithm = if min_rsa_bits >= 2048 {
                &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
            } else {
                &RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
            };
            UnparsedPublicKey::new(verifier, rsa_pubkey_der)
                .verify(message, signature)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIG_VERIFY_FAILED",
                    )
                })
        }
        (
            XmlPublicKey::Rsa {
                rsa_pubkey_der,
                modulus_bits,
            },
            LegacySignatureAlgorithm::RsaSha256
            | LegacySignatureAlgorithm::RsaSha384
            | LegacySignatureAlgorithm::RsaSha512,
        ) => {
            if *modulus_bits < min_rsa_bits.max(2048) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_SIZE_TOO_SMALL",
                ));
            }
            let verifier: &'static dyn VerificationAlgorithm = match alg {
                LegacySignatureAlgorithm::RsaSha256 => &RSA_PKCS1_2048_8192_SHA256,
                LegacySignatureAlgorithm::RsaSha384 => &RSA_PKCS1_2048_8192_SHA384,
                LegacySignatureAlgorithm::RsaSha512 => &RSA_PKCS1_2048_8192_SHA512,
                _ => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_UNSUPPORTED_SIGNATURE_ALG",
                    ));
                }
            };
            UnparsedPublicKey::new(verifier, rsa_pubkey_der)
                .verify(message, signature)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIG_VERIFY_FAILED",
                    )
                })
        }
        (
            XmlPublicKey::Ecdsa {
                curve: EcCurve::P256,
                uncompressed_point,
            },
            LegacySignatureAlgorithm::EcdsaP256Sha256,
        ) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed_point)
            .verify(message, signature)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIG_VERIFY_FAILED",
                )
            }),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_KEY_ALG_MISMATCH",
        )),
    }
}

pub(crate) fn parse_bounded(
    xml_bytes: &[u8],
    limits: &XmlSecurityLimits,
) -> Result<XmlDocument, XmlSecurityError> {
    XmlDocument::parse(
        xml_bytes,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_input_bytes,
                max_attributes_per_element: limits.max_attributes_per_element,
                max_namespace_declarations: limits.max_namespace_bindings,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_input_bytes,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(XmlSecurityError::from)
}

fn single_child<'a>(
    parent: XmlElementView<'a>,
    local: &str,
    ns: &str,
) -> Result<XmlElementView<'a>, XmlSecurityError> {
    let mut found = None;
    for ch in parent.child_elements() {
        if ch.local_name() == local && ch.namespace_uri() == ns {
            if found.is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_SEC_DUPLICATE_ELEMENT",
                ));
            }
            found = Some(ch);
        }
    }
    found.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_ELEMENT",
        )
    })
}

fn read_inclusive_prefixes(elem: XmlElementView<'_>) -> Vec<String> {
    let Some(inc) = elem.first_child_element("InclusiveNamespaces", EXC_C14N_NS_URI) else {
        return Vec::new();
    };
    let Some(list) = inc.attribute("PrefixList", "") else {
        return Vec::new();
    };
    list.split_ascii_whitespace().map(str::to_owned).collect()
}

pub(crate) fn extract_key_info(
    parent: XmlElementView<'_>,
    limits: &XmlSecurityLimits,
    b64_budget: &mut usize,
) -> Result<XmlKeyInfo, XmlSecurityError> {
    let mut info = XmlKeyInfo::default();
    let Some(ki) = parent.first_child_element("KeyInfo", DSIG_NS_URI) else {
        return Ok(info);
    };
    for ch in ki.child_elements() {
        if ch.namespace_uri() != DSIG_NS_URI {
            continue;
        }
        if ch.local_name() == "RetrievalMethod" {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_RETRIEVAL_METHOD_DISALLOWED",
            ));
        }
        if ch.local_name() == "KeyName" {
            info.key_name = Some(ch.inner_text().as_str().trim().to_owned());
        } else if ch.local_name() == "X509Data" {
            for x in ch.child_elements() {
                if x.local_name() == "X509Certificate" && x.namespace_uri() == DSIG_NS_URI {
                    if info.x509_certificates_der.len() >= limits.max_certificates_in_key_info {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_SEC_LIMIT_CERTS",
                        ));
                    }
                    let der = decode_b64_budgeted(x.inner_text().as_str(), b64_budget)?;
                    let _ = Certificate::from_der(der.as_slice()).map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_SEC_INVALID_CERT",
                        )
                    })?;
                    info.x509_certificates_der.push(der.as_slice().to_vec());
                }
            }
        }
    }
    Ok(info)
}

pub(crate) fn decode_b64_budgeted(
    input: &str,
    remaining_budget: &mut usize,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let est = compact.len().saturating_div(4).saturating_mul(3);
    if est > remaining_budget.saturating_add(3) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_BASE64",
        ));
    }
    let decoded = BASE64_STD.decode(compact.as_bytes()).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_BASE64",
        )
    })?;
    if decoded.len() > *remaining_budget {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_BASE64",
        ));
    }
    *remaining_budget = remaining_budget.saturating_sub(decoded.len());
    let mut out = ScrubbedBuf::with_capacity(decoded.len());
    out.extend_from_slice(&decoded);
    Ok(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

fn c14n_uri_str(alg: XmlCanonicalizationAlgorithm) -> &'static str {
    match alg {
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#"
        }
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
            "http://www.w3.org/2006/12/xml-c14n11"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments => {
            "http://www.w3.org/2006/12/xml-c14n11#WithComments"
        }
    }
}

fn find_root_close_tag_start(xml_bytes: &[u8]) -> Result<usize, XmlSecurityError> {
    let mut idx = xml_bytes.len();
    while idx > 0 {
        idx -= 1;
        if xml_bytes.get(idx) == Some(&b'<') && xml_bytes.get(idx + 1) == Some(&b'/') {
            return Ok(idx);
        }
    }
    Err(XmlSecurityError::new(
        XmlSecurityFailureKind::InvalidInput,
        "CXML_SEC_SELF_CLOSING_ROOT",
    ))
}
