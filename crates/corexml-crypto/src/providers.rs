//! Zero-global-registry per-profile URI-keyed cryptographic provider seam (`XmlCryptoProviderSet`)
//! and extended signature/encryption profiles supporting zero-downtime rolling migration windows.
//!
//! Nothing in this module registers any global or static mutable algorithm table: attaching a
//! custom or quarantined legacy provider to one [`XmlExtendedSignatureProfile`] or
//! [`XmlExtendedEncryptionProfile`] can never weaken or alter any other profile in the process.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_element,
    canonicalize_element_excluding_to_sink,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, decode_xsd_base64};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::XmlAlgorithmSecurityTier;
use crate::algorithms::{
    ENVELOPED_SIGNATURE_URI, XmlDigestAlgorithm, XmlSignatureAlgorithm, XmlTransformAlgorithm,
    c14n_algorithm_from_uri,
};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::{EcCurve, XmlKeyInfo, XmlPublicKey, XmlTrustPolicy};
use crate::lifecycle::{XmlAlgorithmUri, XmlKeyConstraintPolicy};
use crate::profile::XmlSignatureProfile;
use crate::xmlenc_profile::{
    XmlContentEncryptionAlgorithm, XmlEncryptedKeyHint, XmlEncryptionProfile,
};

const DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N_NS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// URI-keyed signature verification provider attached per-profile via [`XmlCryptoProviderSet`].
pub trait XmlSignatureAlgorithmProvider: fmt::Debug + Send + Sync {
    /// Returns the algorithm URIs implemented by this provider.
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri];

    /// Returns `true` when this provider handles `algorithm_uri`.
    fn supports(&self, algorithm_uri: &str) -> bool {
        self.supported_algorithms()
            .iter()
            .any(|a| a.as_str() == algorithm_uri)
    }

    /// Returns `true` when `algorithm_uri` is available on the current platform/build.
    fn is_supported_on_current_platform(&self, algorithm_uri: &str) -> bool {
        self.supports(algorithm_uri)
    }

    /// Verifies `signature_bytes` over `canonical_signed_info` using `algorithm_uri` and `key`.
    fn verify(
        &self,
        canonical_signed_info: &[u8],
        signature_bytes: &[u8],
        algorithm_uri: &str,
        key: &XmlPublicKey,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<(), XmlSecurityError>;
}

/// URI-keyed digest provider attached per-profile via [`XmlCryptoProviderSet`].
pub trait XmlDigestAlgorithmProvider: fmt::Debug + Send + Sync {
    /// Returns the digest algorithm URIs implemented by this provider.
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri];

    /// Returns `true` when this provider handles `algorithm_uri`.
    fn supports(&self, algorithm_uri: &str) -> bool {
        self.supported_algorithms()
            .iter()
            .any(|a| a.as_str() == algorithm_uri)
    }

    /// Returns the fixed digest output byte length for `algorithm_uri`, if supported.
    fn digest_byte_len(&self, algorithm_uri: &str) -> Option<usize>;

    /// Computes the digest of `data` using `algorithm_uri`.
    fn digest_bytes(&self, algorithm_uri: &str, data: &[u8]) -> Result<Vec<u8>, XmlSecurityError>;
}

/// URI-keyed content encryption provider attached per-profile via [`XmlCryptoProviderSet`].
pub trait XmlContentEncryptionProvider: fmt::Debug + Send + Sync {
    /// Returns the content encryption algorithm URIs implemented by this provider.
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri];

    /// Returns `true` when this provider handles `algorithm_uri`.
    fn supports(&self, algorithm_uri: &str) -> bool {
        self.supported_algorithms()
            .iter()
            .any(|a| a.as_str() == algorithm_uri)
    }

    /// Returns `true` when `algorithm_uri` is supported on the current platform/build.
    fn is_supported_on_current_platform(&self, algorithm_uri: &str) -> bool {
        self.supports(algorithm_uri)
    }

    /// Returns `true` when `algorithm_uri` provides authenticated encryption (AEAD).
    fn is_authenticated_encryption(&self, algorithm_uri: &str) -> bool;

    /// Returns the required symmetric content encryption key byte length.
    fn key_byte_len(&self, algorithm_uri: &str) -> Option<usize>;

    /// Encrypts `plaintext` using `key` and returns wire ciphertext bytes in zero-on-drop memory.
    fn encrypt(
        &self,
        plaintext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError>;

    /// Decrypts `ciphertext` using `key` and returns plaintext bytes in zero-on-drop memory.
    fn decrypt(
        &self,
        ciphertext: &[u8],
        key: &[u8],
        algorithm_uri: &str,
    ) -> Result<ScrubbedBuf, XmlSecurityError>;
}

/// URI-keyed key transport, key agreement, or KEM provider attached per-profile via
/// [`XmlCryptoProviderSet`].
pub trait XmlKeyManagementProvider: fmt::Debug + Send + Sync {
    /// Returns the key management algorithm URIs implemented by this provider.
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri];

    /// Returns `true` when this provider handles `algorithm_uri`.
    fn supports(&self, algorithm_uri: &str) -> bool {
        self.supported_algorithms()
            .iter()
            .any(|a| a.as_str() == algorithm_uri)
    }

    /// Returns `true` when `algorithm_uri` is supported on the current platform/build.
    fn is_supported_on_current_platform(&self, algorithm_uri: &str) -> bool {
        self.supports(algorithm_uri)
    }

    /// Wraps or encapsulates `cek` for `recipient_spki_der`.
    fn wrap_key(
        &self,
        cek: &[u8],
        recipient_spki_der: &[u8],
        algorithm_uri: &str,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<ScrubbedBuf, XmlSecurityError>;

    /// Unwraps or decapsulates `wrapped_key` using caller-bound key material.
    fn unwrap_key(
        &self,
        wrapped_key: &[u8],
        algorithm_uri: &str,
        hint: &XmlEncryptedKeyHint,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<ScrubbedBuf, XmlSecurityError>;
}

/// Immutable, per-profile set of URI-keyed cryptographic providers (zero global registry).
#[derive(Debug, Clone, Default)]
pub struct XmlCryptoProviderSet {
    signature_providers: BTreeMap<String, Arc<dyn XmlSignatureAlgorithmProvider>>,
    digest_providers: BTreeMap<String, Arc<dyn XmlDigestAlgorithmProvider>>,
    content_encryption_providers: BTreeMap<String, Arc<dyn XmlContentEncryptionProvider>>,
    key_management_providers: BTreeMap<String, Arc<dyn XmlKeyManagementProvider>>,
    descriptors: BTreeMap<String, XmlAlgorithmUri>,
}

impl XmlCryptoProviderSet {
    /// Returns an empty provider set.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns `true` when no custom/legacy providers are registered in this set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signature_providers.is_empty()
            && self.digest_providers.is_empty()
            && self.content_encryption_providers.is_empty()
            && self.key_management_providers.is_empty()
    }

    /// Returns a cloned set with `provider` attached for every URI in `provider.supported_algorithms()`.
    #[must_use]
    pub fn with_signature_provider(
        mut self,
        provider: Arc<dyn XmlSignatureAlgorithmProvider>,
    ) -> Self {
        for desc in provider.supported_algorithms() {
            let key = desc.as_str().to_owned();
            self.signature_providers
                .insert(key.clone(), Arc::clone(&provider));
            self.descriptors.insert(key, desc.clone());
        }
        self
    }

    /// Returns a cloned set with `provider` attached for every URI in `provider.supported_algorithms()`.
    #[must_use]
    pub fn with_digest_provider(mut self, provider: Arc<dyn XmlDigestAlgorithmProvider>) -> Self {
        for desc in provider.supported_algorithms() {
            let key = desc.as_str().to_owned();
            self.digest_providers
                .insert(key.clone(), Arc::clone(&provider));
            self.descriptors.insert(key, desc.clone());
        }
        self
    }

    /// Returns a cloned set with `provider` attached for every URI in `provider.supported_algorithms()`.
    #[must_use]
    pub fn with_content_encryption_provider(
        mut self,
        provider: Arc<dyn XmlContentEncryptionProvider>,
    ) -> Self {
        for desc in provider.supported_algorithms() {
            let key = desc.as_str().to_owned();
            self.content_encryption_providers
                .insert(key.clone(), Arc::clone(&provider));
            self.descriptors.insert(key, desc.clone());
        }
        self
    }

    /// Returns a cloned set with `provider` attached for every URI in `provider.supported_algorithms()`.
    #[must_use]
    pub fn with_key_management_provider(
        mut self,
        provider: Arc<dyn XmlKeyManagementProvider>,
    ) -> Self {
        for desc in provider.supported_algorithms() {
            let key = desc.as_str().to_owned();
            self.key_management_providers
                .insert(key.clone(), Arc::clone(&provider));
            self.descriptors.insert(key, desc.clone());
        }
        self
    }

    /// Looks up a registered signature provider by exact ordinal URI.
    #[must_use]
    pub fn signature_provider(&self, uri: &str) -> Option<&dyn XmlSignatureAlgorithmProvider> {
        self.signature_providers.get(uri).map(Arc::as_ref)
    }

    /// Looks up a registered digest provider by exact ordinal URI.
    #[must_use]
    pub fn digest_provider(&self, uri: &str) -> Option<&dyn XmlDigestAlgorithmProvider> {
        self.digest_providers.get(uri).map(Arc::as_ref)
    }

    /// Looks up a registered content encryption provider by exact ordinal URI.
    #[must_use]
    pub fn content_encryption_provider(
        &self,
        uri: &str,
    ) -> Option<&dyn XmlContentEncryptionProvider> {
        self.content_encryption_providers.get(uri).map(Arc::as_ref)
    }

    /// Looks up a registered key management provider by exact ordinal URI.
    #[must_use]
    pub fn key_management_provider(&self, uri: &str) -> Option<&dyn XmlKeyManagementProvider> {
        self.key_management_providers.get(uri).map(Arc::as_ref)
    }

    /// Looks up the [`XmlAlgorithmUri`] descriptor registered for `uri`.
    #[must_use]
    pub fn descriptor(&self, uri: &str) -> Option<&XmlAlgorithmUri> {
        self.descriptors.get(uri)
    }

    /// Returns all algorithm URIs registered in this provider set in sorted order.
    #[must_use]
    pub fn supported_uris(&self) -> Vec<&str> {
        self.descriptors.keys().map(String::as_str).collect()
    }
}

/// Immutable per-profile XMLDSig policy combining a base [`XmlSignatureProfile`], an attached
/// [`XmlCryptoProviderSet`], separate inbound URI allowlists, and optional outbound default URIs
/// for zero-downtime rolling migration windows.
#[derive(Debug, Clone)]
pub struct XmlExtendedSignatureProfile {
    /// Underlying core XMLDSig profile (bounds, C14N, transforms, ID rules, RSA floor).
    pub base: XmlSignatureProfile,
    /// Per-profile URI-keyed cryptographic provider set (zero global state).
    pub providers: XmlCryptoProviderSet,
    /// Inbound allowed `<ds:SignatureMethod/@Algorithm>` URIs.
    pub allowed_signature_algorithm_uris: Vec<String>,
    /// Inbound allowed `<ds:DigestMethod/@Algorithm>` URIs.
    pub allowed_digest_algorithm_uris: Vec<String>,
    /// Preferred outbound `<ds:SignatureMethod/@Algorithm>` URI for signing, if specified.
    pub outbound_signature_algorithm_uri: Option<String>,
    /// Preferred outbound `<ds:DigestMethod/@Algorithm>` URI for signing, if specified.
    pub outbound_digest_algorithm_uri: Option<String>,
}

impl XmlExtendedSignatureProfile {
    /// Creates an extended signature profile from `base` and `providers` with explicit inbound
    /// allowlists and optional outbound defaults.
    #[must_use]
    pub fn new(
        base: XmlSignatureProfile,
        providers: XmlCryptoProviderSet,
        allowed_signature_algorithm_uris: Vec<String>,
        allowed_digest_algorithm_uris: Vec<String>,
        outbound_signature_algorithm_uri: Option<String>,
        outbound_digest_algorithm_uri: Option<String>,
    ) -> Self {
        let sig_uris = if allowed_signature_algorithm_uris.is_empty() {
            base.allowed_signature_algorithms
                .iter()
                .map(|a| a.uri().to_owned())
                .collect()
        } else {
            allowed_signature_algorithm_uris
        };
        let dig_uris = if allowed_digest_algorithm_uris.is_empty() {
            base.allowed_digest_algorithms
                .iter()
                .map(|d| d.uri().to_owned())
                .collect()
        } else {
            allowed_digest_algorithm_uris
        };
        Self {
            base,
            providers,
            allowed_signature_algorithm_uris: sig_uris,
            allowed_digest_algorithm_uris: dig_uris,
            outbound_signature_algorithm_uri,
            outbound_digest_algorithm_uri,
        }
    }

    /// Returns `true` when `uri` is permitted by this profile's inbound signature allowlist.
    #[must_use]
    pub fn is_signature_uri_allowed(&self, uri: &str) -> bool {
        self.allowed_signature_algorithm_uris
            .iter()
            .any(|u| u == uri)
    }

    /// Returns `true` when `uri` is permitted by this profile's inbound digest allowlist.
    #[must_use]
    pub fn is_digest_uri_allowed(&self, uri: &str) -> bool {
        self.allowed_digest_algorithm_uris.iter().any(|u| u == uri)
    }

    /// Resolves the [`XmlAlgorithmSecurityTier`] for signature `uri` (provider descriptor first,
    /// falling back to built-in core algorithm classification).
    #[must_use]
    pub fn resolve_signature_tier(&self, uri: &str) -> Option<XmlAlgorithmSecurityTier> {
        if let Some(desc) = self.providers.descriptor(uri) {
            return Some(desc.security_tier());
        }
        XmlSignatureAlgorithm::from_uri(uri)
            .ok()
            .map(XmlSignatureAlgorithm::security_tier)
    }

    /// Returns the effective [`XmlKeyConstraintPolicy`] derived from `base`.
    #[must_use]
    pub fn key_constraints(&self) -> XmlKeyConstraintPolicy {
        let min_rsa = self.base.minimum_rsa_key_size_bits.max(2048);
        let allows_p256 = self
            .base
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP256Sha256)
            || self
                .allowed_signature_algorithm_uris
                .iter()
                .any(|u| u == XmlSignatureAlgorithm::EcdsaP256Sha256.uri());
        let curves = if allows_p256 {
            vec![EcCurve::P256, EcCurve::P384, EcCurve::P521]
        } else {
            vec![EcCurve::P384, EcCurve::P521]
        };
        XmlKeyConstraintPolicy::new(min_rsa, curves)
            .unwrap_or_else(|_| XmlKeyConstraintPolicy::strict_classical())
    }
}

/// Immutable per-profile XML Encryption policy combining a base [`XmlEncryptionProfile`], an
/// attached [`XmlCryptoProviderSet`], separate inbound URI allowlists, and optional outbound
/// default URIs for zero-downtime rolling migration windows.
#[derive(Debug, Clone)]
pub struct XmlExtendedEncryptionProfile {
    /// Underlying core XML Encryption profile.
    pub base: XmlEncryptionProfile,
    /// Per-profile URI-keyed cryptographic provider set (zero global state).
    pub providers: XmlCryptoProviderSet,
    /// Inbound allowed content encryption URIs.
    pub allowed_content_encryption_algorithm_uris: Vec<String>,
    /// Inbound allowed key management URIs.
    pub allowed_key_management_algorithm_uris: Vec<String>,
    /// Preferred outbound content encryption URI, if specified.
    pub outbound_content_encryption_algorithm_uri: Option<String>,
    /// Preferred outbound key management URI, if specified.
    pub outbound_key_management_algorithm_uri: Option<String>,
}

impl XmlExtendedEncryptionProfile {
    /// Creates an extended encryption profile from `base` and `providers`.
    #[must_use]
    pub fn new(
        base: XmlEncryptionProfile,
        providers: XmlCryptoProviderSet,
        allowed_content_encryption_algorithm_uris: Vec<String>,
        allowed_key_management_algorithm_uris: Vec<String>,
        outbound_content_encryption_algorithm_uri: Option<String>,
        outbound_key_management_algorithm_uri: Option<String>,
    ) -> Self {
        let content_uris = if allowed_content_encryption_algorithm_uris.is_empty() {
            base.allowed_content_algorithms
                .iter()
                .map(|a| a.uri().to_owned())
                .collect()
        } else {
            allowed_content_encryption_algorithm_uris
        };
        let km_uris = if allowed_key_management_algorithm_uris.is_empty() {
            base.allowed_key_management_algorithms
                .iter()
                .map(|a| a.uri().to_owned())
                .collect()
        } else {
            allowed_key_management_algorithm_uris
        };
        Self {
            base,
            providers,
            allowed_content_encryption_algorithm_uris: content_uris,
            allowed_key_management_algorithm_uris: km_uris,
            outbound_content_encryption_algorithm_uri,
            outbound_key_management_algorithm_uri,
        }
    }

    /// Returns `true` when content encryption `uri` is permitted by this profile.
    #[must_use]
    pub fn is_content_uri_allowed(&self, uri: &str) -> bool {
        self.allowed_content_encryption_algorithm_uris
            .iter()
            .any(|u| u == uri)
    }

    /// Returns `true` when key management `uri` is permitted by this profile.
    #[must_use]
    pub fn is_key_management_uri_allowed(&self, uri: &str) -> bool {
        self.allowed_key_management_algorithm_uris
            .iter()
            .any(|u| u == uri)
    }

    /// Resolves the [`XmlAlgorithmSecurityTier`] for content encryption `uri`.
    #[must_use]
    pub fn resolve_content_tier(&self, uri: &str) -> Option<XmlAlgorithmSecurityTier> {
        if let Some(desc) = self.providers.descriptor(uri) {
            return Some(desc.security_tier());
        }
        XmlContentEncryptionAlgorithm::from_uri(uri)
            .ok()
            .map(XmlContentEncryptionAlgorithm::security_tier)
    }

    /// Resolves the [`XmlAlgorithmSecurityTier`] for key management `uri`.
    #[must_use]
    pub fn resolve_key_management_tier(&self, uri: &str) -> Option<XmlAlgorithmSecurityTier> {
        if let Some(desc) = self.providers.descriptor(uri) {
            return Some(desc.security_tier());
        }
        match uri {
            crate::xmlenc_profile::RSA_OAEP_11_URI | crate::xmlenc_profile::ECDH_ES_URI => {
                Some(XmlAlgorithmSecurityTier::ClassicalStrong)
            }
            crate::pqc::ML_KEM_512_URI
            | crate::pqc::ML_KEM_768_URI
            | crate::pqc::ML_KEM_1024_URI => Some(XmlAlgorithmSecurityTier::PostQuantum),
            _ => None,
        }
    }

    /// Returns the effective [`XmlKeyConstraintPolicy`] derived from `base`.
    #[must_use]
    pub fn key_constraints(&self) -> XmlKeyConstraintPolicy {
        let curves = if self.base.allowed_ec_curves.is_empty() {
            vec![EcCurve::P384, EcCurve::P521]
        } else {
            self.base.allowed_ec_curves.clone()
        };
        XmlKeyConstraintPolicy::new(self.base.minimum_rsa_key_size_bits.max(2048), curves)
            .unwrap_or_else(|_| XmlKeyConstraintPolicy::strict_classical())
    }
}

/// Cryptographically verified reference produced by [`verify_xml_signature_with_providers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderVerifiedReference {
    /// Original `<ds:Reference/@URI>` value.
    pub uri: String,
    /// Exact preorder [`NodeId`] of the verified element.
    pub target_node: NodeId,
    /// Verified `<ds:DigestMethod/@Algorithm>` URI.
    pub digest_algorithm_uri: String,
    /// Exact canonical UTF-8 bytes that were digested, stored in zero-on-drop memory.
    pub verified_target_xml_utf8: ScrubbedBuf,
}

/// Anti-XSW verification result produced by [`verify_xml_signature_with_providers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderVerifiedXmlSelection {
    /// Preorder [`NodeId`] of the verified `<ds:Signature>` element.
    pub signature_node: NodeId,
    /// Verified `<ds:SignatureMethod/@Algorithm>` URI.
    pub signature_algorithm_uri: String,
    /// Security tier classification of the verified signature algorithm (weakest-link with digest).
    pub security_tier: XmlAlgorithmSecurityTier,
    /// Verified `<ds:SignedInfo>` canonicalization algorithm.
    pub c14n_algorithm: XmlCanonicalizationAlgorithm,
    /// Verified references in document order.
    pub references: Vec<ProviderVerifiedReference>,
    /// Extracted `<ds:KeyInfo>` metadata matched against the caller's trust policy.
    pub signing_key_info: XmlKeyInfo,
}

impl ProviderVerifiedXmlSelection {
    /// Returns the verified bytes of the first reference, if present.
    #[must_use]
    pub fn primary_target_xml_utf8(&self) -> Option<&[u8]> {
        self.references
            .first()
            .map(|r| r.verified_target_xml_utf8.as_slice())
    }
}

/// Verifies an enveloped/same-document `<ds:Signature>` using an [`XmlExtendedSignatureProfile`]
/// with per-profile URI-keyed providers (zero global registry).
///
/// Any algorithm URI not present in `profile.allowed_signature_algorithm_uris` /
/// `profile.allowed_digest_algorithm_uris` or not implemented by either built-in `corexml-crypto`
/// or `profile.providers` fails closed with [`XmlSecurityFailureKind::UnsupportedAlgorithm`].
pub fn verify_xml_signature_with_providers(
    xml_bytes: &[u8],
    profile: &XmlExtendedSignatureProfile,
    trust: &dyn XmlTrustPolicy,
) -> Result<ProviderVerifiedXmlSelection, XmlSecurityError> {
    let limits = &profile.base.limits;
    limits.validate()?;
    if xml_bytes.len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }

    let reader_opts = Utf8XmlReaderOptions {
        allow_dtd: false,
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_input_bytes,
        max_attributes_per_element: limits.max_attributes_per_element,
        max_namespace_declarations: limits.max_namespace_bindings,
        ..Utf8XmlReaderOptions::default()
    };
    let doc_opts = XmlDocumentOptions {
        reader_options: reader_opts,
        reject_duplicate_security_ids: true,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(xml_bytes, doc_opts).map_err(XmlSecurityError::from)?;
    let id_map = doc
        .validate_unique_ids(&profile.base.id_attribute_rules, limits.max_ids_in_document)
        .map_err(XmlSecurityError::from)?;

    let mut sig_nodes = Vec::new();
    collect_elements_by_name(doc.root(), DSIG_NS_URI, "Signature", &mut sig_nodes);
    if sig_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_NO_SIGNATURE",
        ));
    }
    if sig_nodes.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_MULTIPLE_SIGNATURES",
        ));
    }
    let sig_elem = *sig_nodes.first().ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_NO_SIGNATURE",
        )
    })?;
    let sig_node_id = sig_elem.node_id();

    let signed_info = find_unique_child(sig_elem, DSIG_NS_URI, "SignedInfo")?;
    let c14n_elem = find_unique_child(signed_info, DSIG_NS_URI, "CanonicalizationMethod")?;
    let c14n_uri = c14n_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_MISSING_C14N_ALG",
        )
    })?;
    let c14n_alg = c14n_algorithm_from_uri(c14n_uri)?;
    if !profile.base.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_DISALLOWED_C14N",
        ));
    }
    let signed_info_prefixes = parse_inclusive_prefixes(c14n_elem);

    let sig_method_elem = find_unique_child(signed_info, DSIG_NS_URI, "SignatureMethod")?;
    let sig_alg_uri = sig_method_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_MISSING_SIG_ALG",
        )
    })?;
    if !profile.is_signature_uri_allowed(sig_alg_uri) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_DISALLOWED_SIG_ALG",
        ));
    }
    let custom_sig_provider = profile.providers.signature_provider(sig_alg_uri);
    let builtin_sig_alg = if custom_sig_provider.is_none() {
        let alg = XmlSignatureAlgorithm::from_uri(sig_alg_uri)?;
        if !profile.base.allowed_signature_algorithms.contains(&alg) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_DISALLOWED_SIG_ALG",
            ));
        }
        Some(alg)
    } else {
        None
    };

    let ref_elems: Vec<XmlElementView<'_>> = signed_info
        .child_elements()
        .filter(|e| e.namespace_uri() == DSIG_NS_URI && e.local_name() == "Reference")
        .collect();
    if ref_elems.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_REFERENCES",
        ));
    }
    if ref_elems.len() > 1 && !profile.base.allow_multiple_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MULTI_REF_DISALLOWED",
        ));
    }
    if ref_elems.len() > limits.max_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_REFERENCES",
        ));
    }

    let mut worst_tier = profile
        .resolve_signature_tier(sig_alg_uri)
        .unwrap_or(XmlAlgorithmSecurityTier::LegacyCompat);
    let mut verified_refs = Vec::with_capacity(ref_elems.len());

    for ref_elem in ref_elems {
        let uri = ref_elem.attribute("URI", "").unwrap_or("");
        let (target_elem, is_whole_doc) = if uri.is_empty() {
            if !profile.base.allow_whole_document_reference {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_WHOLE_DOC_DISALLOWED",
                ));
            }
            (doc.root(), true)
        } else if let Some(id_val) = uri.strip_prefix('#') {
            if !profile.base.allow_same_document_id_reference {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_ID_REF_DISALLOWED",
                ));
            }
            let target_id = id_map.get(id_val).copied().ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                )
            })?;
            let elem = doc.element(target_id).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                )
            })?;
            (elem, false)
        } else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_UNSUPPORTED_REF_URI",
            ));
        };

        let mut exclude_sig = false;
        let mut ref_c14n_alg = XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments;
        let mut ref_prefixes: Vec<String> = Vec::new();
        if let Some(transforms_elem) = ref_elem
            .child_elements()
            .find(|e| e.namespace_uri() == DSIG_NS_URI && e.local_name() == "Transforms")
        {
            let transforms: Vec<XmlElementView<'_>> = transforms_elem
                .child_elements()
                .filter(|e| e.namespace_uri() == DSIG_NS_URI && e.local_name() == "Transform")
                .collect();
            if transforms.len() > limits.max_transforms_per_reference {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_SEC_LIMIT_TRANSFORMS",
                ));
            }
            for tr in transforms {
                let alg_uri = tr.attribute("Algorithm", "").ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_MISSING_TRANSFORM",
                    )
                })?;
                if alg_uri == ENVELOPED_SIGNATURE_URI {
                    if !profile
                        .base
                        .allowed_transforms
                        .contains(&XmlTransformAlgorithm::EnvelopedSignature)
                    {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UnsupportedAlgorithm,
                            "CXML_SEC_DISALLOWED_TRANSFORM",
                        ));
                    }
                    exclude_sig = true;
                } else {
                    let c14n = c14n_algorithm_from_uri(alg_uri)?;
                    ref_c14n_alg = c14n;
                    ref_prefixes = parse_inclusive_prefixes(tr);
                }
            }
        }
        if is_whole_doc {
            exclude_sig = true;
        }

        let digest_method_elem = find_unique_child(ref_elem, DSIG_NS_URI, "DigestMethod")?;
        let digest_alg_uri = digest_method_elem
            .attribute("Algorithm", "")
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MISSING_DIGEST_ALG",
                )
            })?;
        if !profile.is_digest_uri_allowed(digest_alg_uri) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_DISALLOWED_DIGEST",
            ));
        }

        let digest_val_elem = find_unique_child(ref_elem, DSIG_NS_URI, "DigestValue")?;
        let expected_digest = decode_xsd_base64(
            digest_val_elem.inner_text().as_str(),
            limits.max_decoded_base64_bytes,
        )
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_BASE64",
            )
        })?;

        let mut c14n_opts = XmlCanonicalizationOptions::new(ref_c14n_alg);
        if ref_c14n_alg.is_exclusive() && !ref_prefixes.is_empty() {
            c14n_opts = c14n_opts
                .with_inclusive_namespace_prefixes(ref_prefixes.iter().map(String::as_str))
                .map_err(XmlSecurityError::from)?;
        }

        let mut canonical_target = ScrubbedBuf::new();
        if exclude_sig {
            canonicalize_element_excluding_to_sink(
                target_elem,
                Some(sig_node_id),
                &c14n_opts,
                &mut canonical_target,
            )
            .map_err(XmlSecurityError::from)?;
        } else {
            canonical_target =
                canonicalize_element(target_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
        }
        if canonical_target.len() > limits.max_expanded_canonical_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_CANONICAL_BYTES",
            ));
        }

        let actual_digest = if let Some(dp) = profile.providers.digest_provider(digest_alg_uri) {
            if let Some(desc) = profile.providers.descriptor(digest_alg_uri)
                && desc.security_tier() > worst_tier
            {
                worst_tier = desc.security_tier();
            }
            dp.digest_bytes(digest_alg_uri, canonical_target.as_slice())?
        } else {
            let builtin = XmlDigestAlgorithm::from_uri(digest_alg_uri)?;
            if builtin.security_tier() > worst_tier {
                worst_tier = builtin.security_tier();
            }
            builtin.digest_bytes(canonical_target.as_slice())
        };

        verify_slices_are_equal(&actual_digest, expected_digest.as_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DIGEST_MISMATCH",
            )
        })?;

        verified_refs.push(ProviderVerifiedReference {
            uri: uri.to_owned(),
            target_node: target_elem.node_id(),
            digest_algorithm_uri: digest_alg_uri.to_owned(),
            verified_target_xml_utf8: canonical_target,
        });
    }

    let sig_val_elem = find_unique_child(sig_elem, DSIG_NS_URI, "SignatureValue")?;
    let sig_bytes = decode_xsd_base64(
        sig_val_elem.inner_text().as_str(),
        limits.max_decoded_base64_bytes,
    )
    .map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_BASE64",
        )
    })?;

    let mut si_c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    if c14n_alg.is_exclusive() && !signed_info_prefixes.is_empty() {
        si_c14n_opts = si_c14n_opts
            .with_inclusive_namespace_prefixes(signed_info_prefixes.iter().map(String::as_str))
            .map_err(XmlSecurityError::from)?;
    }
    let canonical_signed_info =
        canonicalize_element(signed_info, &si_c14n_opts).map_err(XmlSecurityError::from)?;
    if canonical_signed_info.len() > limits.max_expanded_canonical_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_CANONICAL_BYTES",
        ));
    }

    let key_info = extract_basic_key_info(sig_elem, limits.max_certificates_in_key_info)?;
    let candidates = trust.resolve_verification_keys(&key_info)?;
    if candidates.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_SEC_UNTRUSTED_SIGNER",
        ));
    }

    let constraints = profile.key_constraints();
    let max_attempts = limits.max_candidate_verification_attempts;
    let mut verified_ok = false;
    for candidate in candidates.iter().take(max_attempts) {
        let res = if let Some(sp) = custom_sig_provider {
            sp.verify(
                canonical_signed_info.as_slice(),
                sig_bytes.as_slice(),
                sig_alg_uri,
                candidate,
                &constraints,
            )
        } else if let Some(alg) = builtin_sig_alg {
            candidate.verify_signature(
                alg,
                profile.base.minimum_rsa_key_size_bits,
                canonical_signed_info.as_slice(),
                sig_bytes.as_slice(),
            )
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_DISALLOWED_SIG_ALG",
            ))
        };
        if res.is_ok() {
            verified_ok = true;
            break;
        }
    }

    if !verified_ok {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_SIGNATURE_INVALID",
        ));
    }

    Ok(ProviderVerifiedXmlSelection {
        signature_node: sig_node_id,
        signature_algorithm_uri: sig_alg_uri.to_owned(),
        security_tier: worst_tier,
        c14n_algorithm: c14n_alg,
        references: verified_refs,
        signing_key_info: key_info,
    })
}

fn collect_elements_by_name<'doc>(
    elem: XmlElementView<'doc>,
    ns: &str,
    local: &str,
    out: &mut Vec<XmlElementView<'doc>>,
) {
    if elem.namespace_uri() == ns && elem.local_name() == local {
        out.push(elem);
    }
    for child in elem.child_elements() {
        collect_elements_by_name(child, ns, local, out);
    }
}

fn find_unique_child<'doc>(
    parent: XmlElementView<'doc>,
    ns: &str,
    local: &str,
) -> Result<XmlElementView<'doc>, XmlSecurityError> {
    let mut found = None;
    for child in parent.child_elements() {
        if child.namespace_uri() == ns && child.local_name() == local {
            if found.is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_SEC_DUPLICATE_ELEMENT",
                ));
            }
            found = Some(child);
        }
    }
    found.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_MISSING_ELEMENT",
        )
    })
}

fn parse_inclusive_prefixes(elem: XmlElementView<'_>) -> Vec<String> {
    let mut out = Vec::new();
    for child in elem.child_elements() {
        if child.namespace_uri() == EXC_C14N_NS_URI
            && child.local_name() == "InclusiveNamespaces"
            && let Some(list) = child.attribute("PrefixList", "")
        {
            for tok in list.split_ascii_whitespace() {
                if !tok.is_empty() {
                    out.push(tok.to_owned());
                }
            }
        }
    }
    out
}

fn extract_basic_key_info(
    sig_elem: XmlElementView<'_>,
    max_certs: usize,
) -> Result<XmlKeyInfo, XmlSecurityError> {
    let mut info = XmlKeyInfo::default();
    let Some(ki) = sig_elem
        .child_elements()
        .find(|e| e.namespace_uri() == DSIG_NS_URI && e.local_name() == "KeyInfo")
    else {
        return Ok(info);
    };
    for child in ki.child_elements() {
        if child.namespace_uri() != DSIG_NS_URI {
            continue;
        }
        match child.local_name() {
            "RetrievalMethod" => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_RETRIEVAL_METHOD_PROHIBITED",
                ));
            }
            "KeyName" => {
                let name = child.inner_text();
                let trimmed = name.as_str().trim();
                if !trimmed.is_empty() {
                    info.key_name = Some(trimmed.to_owned());
                }
            }
            "X509Data" => {
                for xchild in child.child_elements() {
                    if xchild.namespace_uri() == DSIG_NS_URI
                        && xchild.local_name() == "X509Certificate"
                    {
                        if info.x509_certificates_der.len() >= max_certs {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::LimitExceeded,
                                "CXML_SEC_LIMIT_CERTS",
                            ));
                        }
                        let raw = decode_xsd_base64(xchild.inner_text().as_str(), 64 * 1024)
                            .map_err(|_| {
                                XmlSecurityError::new(
                                    XmlSecurityFailureKind::InvalidInput,
                                    "CXML_SEC_INVALID_BASE64",
                                )
                            })?;
                        info.x509_certificates_der.push(raw.as_slice().to_vec());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(info)
}
