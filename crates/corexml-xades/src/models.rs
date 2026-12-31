//! Public models, limits, options, and offline provider traits for ETSI EN 319 132-1 XAdES.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlAlgorithmSecurityTier, XmlDigestAlgorithm, XmlSecurityAuditSink, XmlSecurityError,
    XmlSecurityFailureKind, XmlSecurityLimits, XmlSignatureAlgorithm, XmlTrustPolicy,
};

/// Boxed `Send` future alias used by offline async timestamp/revocation provider hooks.
pub type XadesBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// ETSI EN 319 132-1 V1.3.1 XAdES Baseline profile level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XadesLevel {
    /// Basic signature with `SigningTime` and `SigningCertificateV2`.
    BaselineB = 0,
    /// Adds RFC 3161 `SignatureTimeStamp` over canonicalized `<ds:SignatureValue>`.
    BaselineT = 1,
    /// Adds embedded `CertificateValues` and `RevocationValues` (CRL and/or OCSP DER).
    BaselineLT = 2,
    /// Adds `xades141:ArchiveTimeStamp` covering signed data, signature, and validation data.
    BaselineLTA = 3,
}

/// XAdES signature packaging mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XadesPackaging {
    /// Embedded as a direct child of the signed XML root element.
    Enveloped = 0,
    /// Standalone signature referencing caller-supplied detached resource(s).
    Detached = 1,
    /// Wraps the signed XML payload inside `<ds:Object>`.
    Enveloping = 2,
}

/// Bounded resource limits enforced across XAdES signing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesLimits {
    /// Maximum input XML byte length (default 2 MiB, sized for Base64-encoded 1 MiB CRL).
    pub max_input_bytes: usize,
    /// Maximum decoded XML character count (default 2 MiB).
    pub max_decoded_characters: usize,
    /// Maximum element nesting depth (default 64, range `1..=1024`).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum active namespace bindings (default 64, range `1..=1024`).
    pub max_namespace_bindings: usize,
    /// Maximum ID attributes per document (default 256).
    pub max_ids_in_document: usize,
    /// Maximum `<ds:Reference>` elements (default 16).
    pub max_references: usize,
    /// Maximum `<ds:Object>` elements (default 16).
    pub max_objects: usize,
    /// Maximum embedded certificates (default 16).
    pub max_certificate_count: usize,
    /// Maximum DER bytes per certificate (default 64 KiB).
    pub max_certificate_der_bytes: usize,
    /// Maximum embedded CRLs (default 8).
    pub max_crl_count: usize,
    /// Maximum DER bytes per CRL (default 1 MiB).
    pub max_crl_der_bytes: usize,
    /// Maximum embedded OCSP responses (default 8).
    pub max_ocsp_count: usize,
    /// Maximum DER bytes per OCSP response (default 128 KiB).
    pub max_ocsp_der_bytes: usize,
    /// Maximum timestamp tokens per signature (default 8).
    pub max_timestamp_count: usize,
    /// Maximum DER bytes per timestamp token (default 128 KiB).
    pub max_timestamp_der_bytes: usize,
    /// Maximum children under `<xades:UnsignedSignatureProperties>` (default 32, range `1..=256`).
    pub max_unsigned_properties: usize,
    /// Maximum candidate public-key verification attempts (default 16, range `1..=256`).
    pub max_candidate_verification_attempts: usize,
    /// Maximum aggregate decoded Base64 bytes (default 4 MiB).
    pub max_decoded_base64_bytes: usize,
    /// Maximum expanded canonical UTF-8 bytes (default 4 MiB).
    pub max_expanded_canonical_bytes: usize,
    /// Maximum aggregate work units (default 2,000,000).
    pub max_aggregate_work_units: u64,
    /// Optional explicit cap for detached payload byte length (defaults to `max_input_bytes`).
    pub max_detached_payload_bytes: Option<usize>,
}

impl Default for XadesLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 2 * 1024 * 1024,
            max_decoded_characters: 2 * 1024 * 1024,
            max_depth: 64,
            max_attributes_per_element: 64,
            max_namespace_bindings: 64,
            max_ids_in_document: 256,
            max_references: 16,
            max_objects: 16,
            max_certificate_count: 16,
            max_certificate_der_bytes: 64 * 1024,
            max_crl_count: 8,
            max_crl_der_bytes: 1024 * 1024,
            max_ocsp_count: 8,
            max_ocsp_der_bytes: 128 * 1024,
            max_timestamp_count: 8,
            max_timestamp_der_bytes: 128 * 1024,
            max_unsigned_properties: 32,
            max_candidate_verification_attempts: 16,
            max_decoded_base64_bytes: 4 * 1024 * 1024,
            max_expanded_canonical_bytes: 4 * 1024 * 1024,
            max_aggregate_work_units: 2_000_000,
            max_detached_payload_bytes: None,
        }
    }
}

impl XadesLimits {
    /// Validates all limits are positive and within safe hard bounds.
    pub fn validate(&self) -> Result<(), XmlSecurityError> {
        let invalid = || {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_INVALID_LIMIT",
            )
        };
        if self.max_input_bytes == 0
            || self.max_decoded_characters == 0
            || self.max_depth == 0
            || self.max_depth > 1024
            || self.max_attributes_per_element == 0
            || self.max_namespace_bindings == 0
            || self.max_namespace_bindings > 1024
            || self.max_ids_in_document == 0
            || self.max_references == 0
            || self.max_objects == 0
            || self.max_certificate_count == 0
            || self.max_certificate_der_bytes == 0
            || self.max_crl_count == 0
            || self.max_crl_der_bytes == 0
            || self.max_ocsp_count == 0
            || self.max_ocsp_der_bytes == 0
            || self.max_timestamp_count == 0
            || self.max_timestamp_der_bytes == 0
            || self.max_unsigned_properties == 0
            || self.max_unsigned_properties > 256
            || self.max_candidate_verification_attempts == 0
            || self.max_candidate_verification_attempts > 256
            || self.max_decoded_base64_bytes == 0
            || self.max_expanded_canonical_bytes == 0
            || self.max_aggregate_work_units == 0
            || self.max_detached_payload_bytes == Some(0)
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Converts these limits into [`XmlSecurityLimits`] for shared parser/DOM guards.
    #[must_use]
    pub fn to_xml_security_limits(&self) -> XmlSecurityLimits {
        XmlSecurityLimits {
            max_input_bytes: self.max_input_bytes,
            max_decoded_characters: self.max_decoded_characters,
            max_depth: self.max_depth,
            max_attributes_per_element: self.max_attributes_per_element,
            max_namespace_bindings: self.max_namespace_bindings,
            max_ids_in_document: self.max_ids_in_document,
            max_references: self.max_references,
            max_transforms_per_reference: 4,
            max_certificates_in_key_info: self.max_certificate_count.max(4),
            max_decoded_base64_bytes: self.max_decoded_base64_bytes,
            max_encrypted_nodes: 8,
            max_expanded_canonical_bytes: self.max_expanded_canonical_bytes,
            max_aggregate_work_units: self.max_aggregate_work_units,
            max_candidate_verification_attempts: self.max_candidate_verification_attempts,
        }
    }
}

/// Optional `<xades:DataObjectFormat>` metadata emitted inside `SignedDataObjectProperties`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XadesDataObjectFormat {
    /// Human-readable description of the signed data object.
    pub description: Option<String>,
    /// MIME media type (e.g., `application/octet-stream` or `text/xml`).
    pub mime_type: Option<String>,
    /// Optional content encoding identifier.
    pub encoding: Option<String>,
    /// Optional explicit `ObjectReference` URI (defaults to the first target reference URI).
    pub object_reference: Option<String>,
}

/// Kind of content supplied for a detached XAdES `<ds:Reference>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XadesDetachedContentKind {
    /// Raw binary octets digested verbatim without XML canonicalization.
    BinaryOctets,
    /// XML bytes canonicalized before digesting.
    CanonicalizedXml,
}

/// Detached resource supplied for `Detached` signing or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesDetachedResource {
    /// Reference URI (must not start with `#` or `cid:`).
    pub reference_uri: String,
    /// Raw content bytes.
    pub content: Vec<u8>,
    /// Digest preprocessing mode.
    pub content_kind: XadesDetachedContentKind,
}

/// Request sent to an [`XadesTimestampProvider`] (e.g., offline synthetic TSA or RFC 3161 client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesTimestampRequest {
    /// Raw message imprint digest bytes.
    pub message_imprint: Vec<u8>,
    /// Digest algorithm used for `message_imprint`.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Requested UTC Unix timestamp seconds (used by offline/synthetic TSAs).
    pub requested_time_unix: i64,
}

/// Parsed metadata from an RFC 3161 CMS timestamp token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesTimestampInfo {
    /// Digest algorithm from `TSTInfo.messageImprint`.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Raw `TSTInfo.messageImprint.hashedMessage` bytes.
    pub message_imprint: Vec<u8>,
    /// `TSTInfo.genTime` as UTC Unix timestamp seconds.
    pub gen_time_unix: i64,
    /// `TSTInfo.serialNumber` big-endian unsigned bytes.
    pub serial_number: Vec<u8>,
    /// `TSTInfo.policy` OID string.
    pub policy_oid: String,
    /// Embedded TSA X.509 certificate DER bytes.
    pub tsa_certificate_der: Vec<u8>,
    /// Original DER-encoded timestamp token bytes.
    pub token_der: Vec<u8>,
}

/// Validation material embedded for `BaselineLT` (`CertificateValues` + `RevocationValues`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XadesRevocationMaterial {
    /// DER-encoded X.509 certificates (signer/chain/TSA/OCSP responder certs).
    pub certificates_der: Vec<Vec<u8>>,
    /// DER-encoded X.509 CRLs (`CertificateList`).
    pub crls_der: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 OCSP responses (`OCSPResponse`).
    pub ocsp_responses_der: Vec<Vec<u8>>,
}

/// Caller-supplied RFC 3161 timestamp provider (offline-first; no implicit network calls).
pub trait XadesTimestampProvider: fmt::Debug + Send + Sync {
    /// Returns a DER-encoded RFC 3161 timestamp token for `request`.
    fn request_timestamp<'a>(
        &'a self,
        request: &'a XadesTimestampRequest,
    ) -> XadesBoxFuture<'a, Result<Vec<u8>, XmlSecurityError>>;
}

/// Caller-supplied revocation material provider for `BaselineLT` / `BaselineLTA`.
pub trait XadesRevocationProvider: fmt::Debug + Send + Sync {
    /// Supplies certificates, CRLs, and/or OCSP responses for `signer_cert_der`.
    fn get_revocation_material<'a>(
        &'a self,
        signer_cert_der: &'a [u8],
    ) -> XadesBoxFuture<'a, Result<XadesRevocationMaterial, XmlSecurityError>>;
}

/// Options controlling [`crate::sign_xades`] and [`crate::sign_xades_detached`].
pub struct XadesSigningOptions {
    /// Target ETSI baseline level.
    pub level: XadesLevel,
    /// Packaging mode (`Enveloped`, `Enveloping`, or `Detached`).
    pub packaging: XadesPackaging,
    /// Canonicalization algorithm (default `ExclusiveC14n10WithoutComments`).
    pub canonicalization_algorithm: XmlCanonicalizationAlgorithm,
    /// Digest algorithm for references (default `Sha256`).
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Optional explicit timestamp digest algorithm (defaults to `digest_algorithm`).
    pub timestamp_digest_algorithm: Option<XmlDigestAlgorithm>,
    /// Claimed UTC Unix signing time seconds.
    pub signing_time_unix: i64,
    /// Optional explicit `<ds:Signature/@Id>`.
    pub signature_id: Option<String>,
    /// Optional explicit `<ds:SignatureValue/@Id>`.
    pub signature_value_id: Option<String>,
    /// Optional explicit `<xades:SignedProperties/@Id>`.
    pub signed_properties_id: Option<String>,
    /// Optional `<xades:DataObjectFormat>` metadata.
    pub data_object_format: Option<XadesDataObjectFormat>,
    /// Whether to emit the signer's X.509 cert inside `<ds:KeyInfo>` (default `true`).
    pub include_key_info_certificate: bool,
    /// Minimum RSA key size bits (default 2048).
    pub minimum_rsa_key_size_bits: usize,
    /// Resource limits.
    pub limits: XadesLimits,
    /// Timestamp provider (required for `BaselineT`, `BaselineLT`, `BaselineLTA`).
    pub timestamp_provider: Option<Box<dyn XadesTimestampProvider>>,
    /// Revocation material provider (required for `BaselineLT` and `BaselineLTA`).
    pub revocation_provider: Option<Box<dyn XadesRevocationProvider>>,
}

impl fmt::Debug for XadesSigningOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XadesSigningOptions")
            .field("level", &self.level)
            .field("packaging", &self.packaging)
            .field("digest_algorithm", &self.digest_algorithm)
            .field("signing_time_unix", &self.signing_time_unix)
            .field(
                "include_key_info_certificate",
                &self.include_key_info_certificate,
            )
            .finish_non_exhaustive()
    }
}

impl Default for XadesSigningOptions {
    fn default() -> Self {
        Self {
            level: XadesLevel::BaselineB,
            packaging: XadesPackaging::Enveloped,
            canonicalization_algorithm:
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            digest_algorithm: XmlDigestAlgorithm::Sha256,
            timestamp_digest_algorithm: None,
            signing_time_unix: 1_760_000_000,
            signature_id: None,
            signature_value_id: None,
            signed_properties_id: None,
            data_object_format: None,
            include_key_info_certificate: true,
            minimum_rsa_key_size_bits: 2048,
            limits: XadesLimits::default(),
            timestamp_provider: None,
            revocation_provider: None,
        }
    }
}

/// Options controlling [`crate::verify_xades`] and [`crate::verify_xades_detached`].
pub struct XadesVerificationOptions {
    /// Minimum required XAdES baseline level (default `BaselineB`).
    pub minimum_level: XadesLevel,
    /// Optional expected packaging mode check.
    pub expected_packaging: Option<XadesPackaging>,
    /// Allowed canonicalization algorithms.
    pub allowed_c14n_algorithms: Vec<XmlCanonicalizationAlgorithm>,
    /// Allowed digest algorithms (SHA-256/384/512 only).
    pub allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
    /// Allowed signature algorithms.
    pub allowed_signature_algorithms: Vec<XmlSignatureAlgorithm>,
    /// Minimum permitted RSA modulus length in bits (default 2048).
    pub minimum_rsa_key_size_bits: usize,
    /// UTC Unix timestamp seconds used to evaluate cert, TSA, CRL, and OCSP validity windows.
    pub evaluation_time_unix: i64,
    /// Trust policy validating TSA certificates for `B-T` and `B-LTA` timestamps.
    pub tsa_trust_policy: Option<Box<dyn XmlTrustPolicy>>,
    /// Trust policy validating CRL/OCSP issuer/responder certificates for `B-LT` / `B-LTA`.
    pub revocation_trust_policy: Option<Box<dyn XmlTrustPolicy>>,
    /// Enforce signer certificate `[notBefore, notAfter]` validity window at signing/evaluation
    /// time (default `true`).
    pub check_signer_cert_validity: bool,
    /// Strict ETSI EN 319 102-1 revocation-after-signing rule: require covering CRL `thisUpdate`
    /// or OCSP `producedAt` to be at or after the `SignatureTimeStamp` `genTime` (default `false`).
    pub require_revocation_after_signing: bool,
    /// Optional maximum age in seconds for embedded CRL `thisUpdate` or OCSP
    /// `thisUpdate`/`producedAt` relative to `evaluation_time_unix` (default `None`).
    pub max_revocation_age_secs: Option<i64>,
    /// Resource limits.
    pub limits: XadesLimits,
    /// Optional privacy-safe security audit sink receiving XAdES verification outcomes.
    pub audit_sink: Option<Arc<dyn XmlSecurityAuditSink>>,
}

impl fmt::Debug for XadesVerificationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XadesVerificationOptions")
            .field("minimum_level", &self.minimum_level)
            .field("expected_packaging", &self.expected_packaging)
            .field("evaluation_time_unix", &self.evaluation_time_unix)
            .field("has_tsa_trust", &self.tsa_trust_policy.is_some())
            .field("has_rev_trust", &self.revocation_trust_policy.is_some())
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for XadesVerificationOptions {
    fn default() -> Self {
        Self {
            minimum_level: XadesLevel::BaselineB,
            expected_packaging: None,
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha256,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            minimum_rsa_key_size_bits: 2048,
            evaluation_time_unix: 1_760_000_000,
            tsa_trust_policy: None,
            revocation_trust_policy: None,
            check_signer_cert_validity: true,
            require_revocation_after_signing: false,
            max_revocation_age_secs: None,
            limits: XadesLimits::default(),
            audit_sink: None,
        }
    }
}

impl XadesVerificationOptions {
    /// Strict classical ETSI EN 319 132-1 XAdES verification preset (`RSA >= 3072`,
    /// `ECDSA P-384/P-521`, `SHA-384/512`, rejecting `P-256` and `SHA-256`).
    #[must_use]
    pub fn strict_classical_v1() -> Self {
        Self {
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            minimum_rsa_key_size_bits: 3072,
            ..Self::default()
        }
    }

    /// Directional transition XAdES verification preset accepting post-quantum (`ML-DSA-65/87`)
    /// and strict classical (`RSA >= 3072`, `P-384/P-521`, `SHA-384/512`).
    #[must_use]
    pub fn transition_pq_strict_classical_v1() -> Self {
        Self {
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            ..Self::strict_classical_v1()
        }
    }
}

/// Verified XAdES result returned by [`crate::verify_xades`] and [`crate::verify_xades_detached`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesVerificationResult {
    /// Highest verified baseline level satisfied by the signature.
    pub detected_level: XadesLevel,
    /// Detected packaging mode.
    pub packaging: XadesPackaging,
    /// Verified `<ds:Signature/@Id>`.
    pub signature_id: String,
    /// Verified XMLDSig signature algorithm.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Verified canonicalization algorithm.
    pub c14n_algorithm: XmlCanonicalizationAlgorithm,
    /// Security tier of the signature algorithm.
    pub security_tier: XmlAlgorithmSecurityTier,
    /// DER-encoded verified signer X.509 certificate.
    pub signer_certificate_der: Vec<u8>,
    /// Claimed (untrusted unless timestamped) `<xades:SigningTime>` UTC Unix seconds.
    pub claimed_signing_time_unix: Option<i64>,
    /// Validated `SignatureTimeStamp` tokens (`B-T+`).
    pub signature_timestamps: Vec<XadesTimestampInfo>,
    /// Validated `ArchiveTimeStamp` tokens (`B-LTA`).
    pub archive_timestamps: Vec<XadesTimestampInfo>,
    /// Verified embedded certificate count (`B-LT+`).
    pub embedded_certificate_count: usize,
    /// Verified embedded CRL count (`B-LT+`).
    pub embedded_crl_count: usize,
    /// Verified embedded OCSP response count (`B-LT+`).
    pub embedded_ocsp_count: usize,
    /// Verified canonical target bytes (for enveloped/enveloping) in zero-on-drop memory.
    pub verified_target_xml_utf8: ScrubbedBuf,
}

/// Target `<ds:Reference>` discovered during [`crate::inspect_detached_binary_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesDetachedTargetReference {
    /// Reference URI attribute.
    pub uri: String,
    /// Digest algorithm used for this reference.
    pub digest_algorithm: XmlDigestAlgorithm,
}

/// `<xades141:ArchiveTimeStamp>` metadata discovered during pre-inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesArchiveTimestampSpec {
    /// Zero-based child element index inside `<xades:UnsignedSignatureProperties>`.
    pub child_index: usize,
    /// Digest algorithm of the timestamp message imprint.
    pub digest_algorithm: XmlDigestAlgorithm,
}

/// Pre-inspection metadata for single-pass streaming detached binary verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesDetachedBinarySignatureInfo {
    /// Non-`SignedProperties` target references in document order.
    pub target_references: Vec<XadesDetachedTargetReference>,
    /// `ArchiveTimeStamp` specs in document order.
    pub archive_timestamps: Vec<XadesArchiveTimestampSpec>,
}

/// Precomputed raw-octet digest for a single detached binary target reference passed to
/// [`crate::verify_xades_detached_binary_prehashed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XadesDetachedReferenceDigest {
    /// Exact `ds:Reference/@URI`.
    pub uri: String,
    /// Digest algorithm used to compute `digest`.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Raw digest bytes.
    pub digest: Vec<u8>,
}
