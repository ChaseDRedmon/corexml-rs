//! SMPTE ST 430-2 RSA-SHA256+ [`XmlTrustPolicy`] adapter and anti-XSW PKL/CPL verification.

use std::sync::Arc;

use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent};
use corexml_crypto::{
    PinnedCertificateTrustPolicy, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlKeyInfo,
    XmlPublicKey, XmlSecurityError, XmlSecurityFailureKind, XmlSignatureAlgorithm,
    XmlSignatureProfile, XmlTrustPolicy, verify_xml_signature,
};

use crate::models::{
    ImfCompositionPlaylist, ImfError, ImfOptions, ImfPackingList, ImfVerifiedDocument,
};
use crate::reader::{ImfPackageReader, map_xml_err};

// corexml-lint: allow(CXML9009) -- SMPTE ST 430-2 fail-closed SHA-1 rejection denylist constant
const RSA_SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const DSA_SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#dsa-sha1";
// corexml-lint: allow(CXML9009) -- SMPTE ST 430-2 fail-closed SHA-1 rejection denylist constant
const HMAC_SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#hmac-sha1";
// corexml-lint: allow(CXML9009) -- SMPTE ST 430-2 fail-closed SHA-1 rejection denylist constant
const SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImfSignatureMode {
    ClassicalRsa,
    PostQuantumOnly,
    TransitionPqStrictClassical,
}

/// SMPTE ST 430-2 trust policy restricting XMLDSig signers strictly to RSA keys (`>= 2048` bits,
/// or `>= 3072` bits under [`Self::strict_classical`]) and SHA-256+ digests, or opt-in
/// post-quantum / PQ-transition profiles.
#[derive(Debug, Clone)]
pub struct SmpteSt4302TrustPolicy {
    inner: Arc<dyn XmlTrustPolicy>,
    minimum_rsa_key_size_bits: usize,
    mode: ImfSignatureMode,
}

impl SmpteSt4302TrustPolicy {
    /// Wraps an existing [`XmlTrustPolicy`], requiring `minimum_rsa_key_size_bits >= 2048`.
    pub fn new(
        inner: Arc<dyn XmlTrustPolicy>,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<Self, ImfError> {
        if minimum_rsa_key_size_bits < 2048 {
            return Err(ImfError::new(
                "IMF_ST4302_RSA_TOO_SMALL",
                "SMPTE ST 430-2 requires RSA keys of at least 2048 bits.",
            ));
        }
        Ok(Self {
            inner,
            minimum_rsa_key_size_bits,
            mode: ImfSignatureMode::ClassicalRsa,
        })
    }

    /// Creates a policy backed by pinned DER-encoded X.509 certificates.
    pub fn from_pinned_certs(
        trusted_certs_der: Vec<Vec<u8>>,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<Self, ImfError> {
        Self::new(
            Arc::new(PinnedCertificateTrustPolicy::new(trusted_certs_der)),
            minimum_rsa_key_size_bits,
        )
    }

    /// Creates a policy backed by explicit trusted [`XmlPublicKey`] entries.
    pub fn from_public_keys(
        keys: Vec<XmlPublicKey>,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<Self, ImfError> {
        Self::new(
            Arc::new(StaticPublicKeyTrustPolicy::new(keys)),
            minimum_rsa_key_size_bits,
        )
    }

    /// Creates a strict classical ST 430-2 policy enforcing RSA `>= 3072` bits.
    pub fn strict_classical(
        inner: Arc<dyn XmlTrustPolicy>,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<Self, ImfError> {
        if minimum_rsa_key_size_bits < 3072 {
            return Err(ImfError::new(
                "IMF_ST4302_RSA_TOO_SMALL",
                "Strict classical ST 430-2 requires RSA keys of at least 3072 bits.",
            ));
        }
        Self::new(inner, minimum_rsa_key_size_bits)
    }

    /// Creates a post-quantum IMF trust policy permitting `ML-DSA-65`/`ML-DSA-87` with
    /// `SHA-384`/`SHA-512` (zero downgrade to classical keys).
    #[must_use]
    pub fn post_quantum(inner: Arc<dyn XmlTrustPolicy>) -> Self {
        Self {
            inner,
            minimum_rsa_key_size_bits: 3072,
            mode: ImfSignatureMode::PostQuantumOnly,
        }
    }

    /// Creates a directional transition IMF trust policy permitting `ML-DSA-65`/`ML-DSA-87` and
    /// strict classical RSA `>= 3072` with `SHA-384`/`SHA-512`.
    #[must_use]
    pub fn transition_pq_strict_classical(inner: Arc<dyn XmlTrustPolicy>) -> Self {
        Self {
            inner,
            minimum_rsa_key_size_bits: 3072,
            mode: ImfSignatureMode::TransitionPqStrictClassical,
        }
    }

    /// Minimum RSA modulus size enforced by this policy.
    #[must_use]
    pub const fn minimum_rsa_key_size_bits(&self) -> usize {
        self.minimum_rsa_key_size_bits
    }

    /// Verifies an enveloped RSA-SHA256+ signed IMF Packing List (`PKL`) and parses ONLY the
    /// verified reference bytes (`VerifiedXmlSelection`).
    pub fn verify_signed_packing_list(
        &self,
        signed_pkl_utf8: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfVerifiedDocument<ImfPackingList>, ImfError> {
        reject_sha1_xmldsig_fail_closed(signed_pkl_utf8, options)?;
        let profile = self.signature_profile();
        let selection =
            verify_xml_signature(signed_pkl_utf8, &profile, self, None, None).map_err(|e| {
                ImfError::new(e.code, "SMPTE ST 430-2 PKL signature verification failed.")
            })?;
        let verified_bytes = selection.primary_target_xml_utf8().ok_or_else(|| {
            ImfError::new(
                "IMF_ST4302_MISSING_VERIFIED_TARGET",
                "Verified PKL signature contained no target reference.",
            )
        })?;
        let mut pkl = ImfPackageReader::read_packing_list(verified_bytes, options)?;
        pkl.has_xml_signature = true;
        Ok(ImfVerifiedDocument {
            document: pkl,
            selection,
        })
    }

    /// Verifies an enveloped RSA-SHA256+ signed IMF Composition Playlist (`CPL`) and parses ONLY
    /// the verified reference bytes (`VerifiedXmlSelection`).
    pub fn verify_signed_composition_playlist(
        &self,
        signed_cpl_utf8: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfVerifiedDocument<ImfCompositionPlaylist>, ImfError> {
        reject_sha1_xmldsig_fail_closed(signed_cpl_utf8, options)?;
        let profile = self.signature_profile();
        let selection =
            verify_xml_signature(signed_cpl_utf8, &profile, self, None, None).map_err(|e| {
                ImfError::new(e.code, "SMPTE ST 430-2 CPL signature verification failed.")
            })?;
        let verified_bytes = selection.primary_target_xml_utf8().ok_or_else(|| {
            ImfError::new(
                "IMF_ST4302_MISSING_VERIFIED_TARGET",
                "Verified CPL signature contained no target reference.",
            )
        })?;
        let mut cpl = ImfPackageReader::read_composition_playlist(verified_bytes, options)?;
        cpl.has_xml_signature = true;
        Ok(ImfVerifiedDocument {
            document: cpl,
            selection,
        })
    }

    /// Returns the effective [`XmlSignatureProfile`] enforced by this policy.
    #[must_use]
    pub fn effective_signature_profile(&self) -> XmlSignatureProfile {
        self.signature_profile()
    }

    fn signature_profile(&self) -> XmlSignatureProfile {
        let mut profile = match self.mode {
            ImfSignatureMode::PostQuantumOnly => {
                let mut p = XmlSignatureProfile::post_quantum_enveloped();
                p.name = "cxml-imf-post-quantum/v1";
                p
            }
            ImfSignatureMode::TransitionPqStrictClassical => {
                let mut p = XmlSignatureProfile::transition_pq_strict_classical_enveloped();
                p.name = "cxml-imf-transition-pq-strict-classical/v1";
                p.allowed_signature_algorithms = vec![
                    XmlSignatureAlgorithm::MlDsa65,
                    XmlSignatureAlgorithm::MlDsa87,
                    XmlSignatureAlgorithm::RsaPssSha384,
                    XmlSignatureAlgorithm::RsaPssSha512,
                    XmlSignatureAlgorithm::RsaSha384,
                    XmlSignatureAlgorithm::RsaSha512,
                ];
                p
            }
            ImfSignatureMode::ClassicalRsa => {
                let mut p = XmlSignatureProfile::strict_classical_enveloped();
                p.name = "cxml-imf-smpte-st430-2/v1";
                p.allowed_signature_algorithms = vec![
                    XmlSignatureAlgorithm::RsaSha256,
                    XmlSignatureAlgorithm::RsaSha384,
                    XmlSignatureAlgorithm::RsaSha512,
                    XmlSignatureAlgorithm::RsaPssSha256,
                    XmlSignatureAlgorithm::RsaPssSha384,
                    XmlSignatureAlgorithm::RsaPssSha512,
                ];
                p.allowed_digest_algorithms = vec![
                    XmlDigestAlgorithm::Sha256,
                    XmlDigestAlgorithm::Sha384,
                    XmlDigestAlgorithm::Sha512,
                ];
                p
            }
        };
        profile.minimum_rsa_key_size_bits = self.minimum_rsa_key_size_bits;
        // corexml-lint: allow(CXML6003) -- SMPTE ST 430-2 mandates enveloped whole-document PKL/CPL signatures
        profile.allow_whole_document_reference = true;
        profile.allow_same_document_id_reference = true;
        profile.allow_detached_reference = false;
        profile.allow_multiple_references = false;
        profile
    }
}

impl XmlTrustPolicy for SmpteSt4302TrustPolicy {
    fn resolve_verification_keys(
        &self,
        key_info: &XmlKeyInfo,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        let candidates = self.inner.resolve_verification_keys(key_info)?;
        let filtered: Vec<XmlPublicKey> = candidates
            .into_iter()
            .filter(|k| match self.mode {
                ImfSignatureMode::ClassicalRsa => matches!(
                    k,
                    XmlPublicKey::Rsa { modulus_bits, .. }
                        if *modulus_bits >= self.minimum_rsa_key_size_bits
                ),
                ImfSignatureMode::PostQuantumOnly => matches!(k, XmlPublicKey::MlDsa { .. }),
                ImfSignatureMode::TransitionPqStrictClassical => {
                    matches!(k, XmlPublicKey::MlDsa { .. } | XmlPublicKey::Rsa { .. })
                        && match k {
                            XmlPublicKey::Rsa { modulus_bits, .. } => {
                                *modulus_bits >= self.minimum_rsa_key_size_bits
                            }
                            _ => true,
                        }
                }
            })
            .collect();
        if filtered.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "IMF_ST4302_ALGORITHM_REJECTED",
            ));
        }
        Ok(filtered)
    }
}

fn reject_sha1_xmldsig_fail_closed(utf8_xml: &[u8], options: &ImfOptions) -> Result<(), ImfError> {
    if utf8_xml.len() > options.max_xml_bytes {
        return Err(ImfError::new(
            "IMF_LIMIT_XML_BYTES",
            "Signed IMF document exceeds max_xml_bytes.",
        ));
    }
    let mut reader = Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            max_depth: options.max_depth.max(128),
            max_document_bytes: options.max_xml_bytes,
            max_attributes_per_element: 128,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(map_xml_err)?;
    while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
        if let XmlEvent::StartElement { attributes, .. } = ev {
            for attr in &attributes {
                if attr.local_name == "Algorithm" {
                    let alg = attr.value.as_str();
                    if alg.eq_ignore_ascii_case(RSA_SHA1_URI)
                        || alg.eq_ignore_ascii_case(DSA_SHA1_URI)
                        || alg.eq_ignore_ascii_case(HMAC_SHA1_URI)
                        || alg.eq_ignore_ascii_case(SHA1_URI)
                    {
                        return Err(ImfError::new(
                            "IMF_ST4302_SHA1_XMLDSIG_REJECTED",
                            "SHA-1 XMLDSig signature and digest algorithms are strictly rejected by SMPTE ST 430-2.",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}
