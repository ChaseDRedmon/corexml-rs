//! Data models, resource limits, PMode configuration, and replay cache for `corexml-as4`.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use corexml_crypto::{
    XmlEncryptionProfile, XmlSecurityAuditSink, XmlSecurityLimits, XmlSignatureProfile,
};

use crate::constants::APPLICATION_GZIP;
use crate::error::{As4Error, As4FailureKind};

/// OASIS ebMS 3.0 / AS4 Message Exchange Patterns (MEPs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum As4Mep {
    /// One-Way Push (`oneWay` + Push).
    OneWayPush,
    /// One-Way Pull (`oneWay` + Pull).
    OneWayPull,
    /// Two-Way Synchronous Push-and-Push.
    TwoWaySync,
    /// Two-Way Asynchronous Push-and-Push.
    TwoWayAsync,
}

/// Bounded resource limits enforced across AS4 SOAP, MIME, spill storage, and GZip processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As4Limits {
    /// Maximum SOAP XML envelope bytes (default 2 MiB).
    pub max_soap_bytes: usize,
    /// Maximum single attachment payload bytes (default 32 MiB).
    pub max_payload_bytes: usize,
    /// Maximum aggregate wire bytes across all attachments (default 256 MiB).
    pub max_total_payload_bytes: usize,
    /// Maximum decompressed GZip payload bytes (default 32 MiB).
    pub max_decompressed_bytes: usize,
    /// Maximum decompressed-to-compressed ratio (default 100).
    pub max_compression_ratio: usize,
    /// Maximum MIME parts (default 32).
    pub max_parts: usize,
    /// Maximum MIME part header block bytes (default 16 KiB).
    pub max_mime_header_bytes: usize,
    /// Maximum properties per `MessageProperties`/`PartProperties` (default 64).
    pub max_properties: usize,
    /// Maximum XML element nesting depth (default 32, range `1..=1024`).
    pub max_depth: usize,
    /// Maximum XML attributes per element (default 64).
    pub max_attributes: usize,
    /// Maximum candidate public-key verification attempts (default 16, range `1..=256`).
    pub max_candidate_verification_attempts: usize,
    /// Threshold in bytes above which attachments spill to AES-256-GCM encrypted temp files
    /// (default 1 MiB; set `0` to spill every attachment).
    pub in_memory_threshold_bytes: usize,
    /// Optional private staging directory for encrypted spill temp files.
    pub staging_directory: Option<PathBuf>,
}

impl Default for As4Limits {
    fn default() -> Self {
        Self {
            max_soap_bytes: 2 * 1024 * 1024,
            max_payload_bytes: 32 * 1024 * 1024,
            max_total_payload_bytes: 256 * 1024 * 1024,
            max_decompressed_bytes: 32 * 1024 * 1024,
            max_compression_ratio: 100,
            max_parts: 32,
            max_mime_header_bytes: 16 * 1024,
            max_properties: 64,
            max_depth: 32,
            max_attributes: 64,
            max_candidate_verification_attempts: 16,
            in_memory_threshold_bytes: 1024 * 1024,
            staging_directory: None,
        }
    }
}

impl As4Limits {
    /// Validates all quotas are positive and within safe hard bounds.
    pub fn validate(&self) -> Result<(), As4Error> {
        if self.max_soap_bytes == 0
            || self.max_payload_bytes == 0
            || self.max_total_payload_bytes == 0
            || self.max_decompressed_bytes == 0
            || self.max_compression_ratio == 0
            || self.max_parts == 0
            || self.max_mime_header_bytes == 0
            || self.max_properties == 0
            || self.max_depth == 0
            || self.max_depth > 1024
            || self.max_attributes == 0
            || self.max_candidate_verification_attempts == 0
            || self.max_candidate_verification_attempts > 256
        {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_INVALID_LIMIT",
            ));
        }
        Ok(())
    }

    /// Converts these limits to [`XmlSecurityLimits`] for `corexml-crypto`.
    #[must_use]
    pub fn to_xml_security_limits(&self) -> XmlSecurityLimits {
        XmlSecurityLimits {
            max_input_bytes: self.max_soap_bytes,
            max_decoded_characters: self.max_soap_bytes,
            max_depth: self.max_depth,
            max_attributes_per_element: self.max_attributes,
            max_namespace_bindings: 64,
            max_ids_in_document: 256,
            max_references: self.max_parts.saturating_add(4).max(16),
            max_transforms_per_reference: 4,
            max_certificates_in_key_info: 8,
            max_decoded_base64_bytes: self.max_soap_bytes,
            max_encrypted_nodes: self.max_parts.saturating_add(2).max(8),
            max_expanded_canonical_bytes: self.max_soap_bytes.saturating_mul(2),
            max_aggregate_work_units: 1_000_000,
            max_candidate_verification_attempts: self.max_candidate_verification_attempts,
        }
    }
}

/// EU eDelivery AS4 profile version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum As4ProfileVersion {
    /// eDelivery AS4 1.15 (classical).
    EDelivery115,
    /// eDelivery AS4 2.0 (strict classical / post-quantum ready).
    EDelivery20,
}

/// AS4 Processing Mode (`PMode`) policy controlling MEP, signing, encryption, compression,
/// timestamp freshness, receipts, and routing bindings.
#[derive(Debug, Clone)]
pub struct As4PMode {
    /// Unique PMode identifier.
    pub id: String,
    /// Message exchange pattern.
    pub mep: As4Mep,
    /// Profile version.
    pub profile_version: As4ProfileVersion,
    /// Require XMLDSig signature on incoming/outgoing messages.
    pub require_signature: bool,
    /// Require detached XML Encryption 1.1 AEAD encryption for payloads.
    pub require_encryption: bool,
    /// Apply/require AS4 §3.1 GZip compression on payloads.
    pub require_compression: bool,
    /// Require `<wsu:Timestamp>` presence and freshness verification.
    pub require_timestamp: bool,
    /// Require NRR receipt generation/validation.
    pub require_nrr_receipt: bool,
    /// Require NRR receipts to be cryptographically signed.
    pub require_signed_receipt: bool,
    /// Maximum allowed clock skew for `<wsu:Timestamp>` validation in seconds (default 300).
    pub max_timestamp_skew_secs: i64,
    /// Maximum allowed message age (`now - Created`) in seconds (default 300).
    pub max_message_age_secs: i64,
    /// Allowlisted `CompressionType` media types (default `["application/gzip"]`).
    pub allowed_compression_types: Vec<String>,
    /// Optional expected `eb:Service`.
    pub expected_service: Option<String>,
    /// Optional expected `eb:Action`.
    pub expected_action: Option<String>,
    /// Optional expected `eb:From/eb:Role`.
    pub expected_from_role: Option<String>,
    /// Optional expected `eb:To/eb:Role`.
    pub expected_to_role: Option<String>,
    /// Optional expected `eb:From/eb:PartyId`.
    pub expected_from_party_id: Option<String>,
    /// Optional expected `eb:To/eb:PartyId`.
    pub expected_to_party_id: Option<String>,
    /// Optional expected `eb:CollaborationInfo/eb:AgreementRef`.
    pub expected_agreement_ref: Option<String>,
    /// Optional expected `eb:UserMessage/@mpc`.
    pub expected_mpc: Option<String>,
    /// XMLDSig profile governing SOAP envelope signatures.
    pub signature_profile: XmlSignatureProfile,
    /// XML Encryption 1.1 profile governing detached payload AEAD encryption.
    pub encryption_profile: XmlEncryptionProfile,
    /// Resource limits.
    pub limits: As4Limits,
}

impl As4PMode {
    /// Validates that this PMode configuration and its limits are coherent and safe.
    pub fn validate(&self) -> Result<(), As4Error> {
        if self.id.trim().is_empty() {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_EMPTY_PMODE_ID",
            ));
        }
        self.limits.validate()?;
        if self.max_timestamp_skew_secs < 0 || self.max_message_age_secs <= 0 {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_INVALID_TIMESTAMP_WINDOW",
            ));
        }
        if self.require_compression
            && !self
                .allowed_compression_types
                .iter()
                .any(|c| c.eq_ignore_ascii_case(APPLICATION_GZIP))
        {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_UNSUPPORTED_COMPRESSION_TYPE",
            ));
        }
        Ok(())
    }

    /// Returns `true` when `compression_type` is allowlisted by this PMode.
    #[must_use]
    pub fn is_compression_type_allowed(&self, compression_type: &str) -> bool {
        self.allowed_compression_types
            .iter()
            .any(|c| c.eq_ignore_ascii_case(compression_type))
    }

    /// Strict classical eDelivery AS4 1.15 PMode (`RSA >= 3072`, `P-384`/`P-521`, `SHA-384`/`512`,
    /// `AES-256-GCM`, signed NRR receipts, GZip compression).
    #[must_use]
    pub fn edelivery_115_strict_classical(id: impl Into<String>) -> Self {
        Self::build_preset(
            id,
            As4ProfileVersion::EDelivery115,
            XmlSignatureProfile::strict_classical_enveloped(),
            XmlEncryptionProfile::classical_strong_v1(),
        )
    }

    /// Strict classical eDelivery AS4 2.0 PMode (`RSA >= 3072`, `P-384`/`P-521`, `SHA-384`/`512`,
    /// `AES-256-GCM`, signed NRR receipts, GZip compression).
    #[must_use]
    pub fn edelivery_20_strict_classical(id: impl Into<String>) -> Self {
        Self::build_preset(
            id,
            As4ProfileVersion::EDelivery20,
            XmlSignatureProfile::strict_classical_enveloped(),
            XmlEncryptionProfile::classical_strong_v1(),
        )
    }

    /// Post-quantum eDelivery AS4 2.0 PMode (`ML-DSA-65/87`, `ML-KEM-768/1024`, `AES-256-GCM`).
    #[must_use]
    pub fn post_quantum_v1(id: impl Into<String>) -> Self {
        Self::build_preset(
            id,
            As4ProfileVersion::EDelivery20,
            XmlSignatureProfile::post_quantum_enveloped(),
            XmlEncryptionProfile::post_quantum_v1(),
        )
    }

    /// CNSA 2.0 strict eDelivery AS4 2.0 PMode (`ML-DSA-87`, `ML-KEM-1024`, `AES-256-GCM`).
    #[must_use]
    pub fn cnsa20_v1(id: impl Into<String>) -> Self {
        Self::build_preset(
            id,
            As4ProfileVersion::EDelivery20,
            XmlSignatureProfile::cnsa20_enveloped(),
            XmlEncryptionProfile::cnsa20_v1(),
        )
    }

    /// Directional transition eDelivery AS4 2.0 PMode accepting post-quantum (`ML-DSA-65/87`,
    /// `ML-KEM-768/1024`) and strict classical (`RSA >= 3072`, `P-384+`, `SHA-384/512`,
    /// `AES-256-GCM`).
    #[must_use]
    pub fn transition_pq_strict_classical_v1(id: impl Into<String>) -> Self {
        Self::build_preset(
            id,
            As4ProfileVersion::EDelivery20,
            XmlSignatureProfile::transition_pq_strict_classical_enveloped(),
            XmlEncryptionProfile::transition_pq_strict_classical_v1(),
        )
    }

    fn build_preset(
        id: impl Into<String>,
        profile_version: As4ProfileVersion,
        mut signature_profile: XmlSignatureProfile,
        mut encryption_profile: XmlEncryptionProfile,
    ) -> Self {
        signature_profile.allow_multiple_references = true;
        // corexml-lint: allow(CXML6003) -- AS4 ebMS 3.0 signs and encrypts detached MIME attachments
        signature_profile.allow_detached_reference = true;
        // corexml-lint: allow(CXML6003) -- AS4 ebMS 3.0 uses detached CipherReference payloads
        encryption_profile.allow_detached_cipher_reference = true;
        Self {
            id: id.into(),
            mep: As4Mep::OneWayPush,
            profile_version,
            require_signature: true,
            require_encryption: true,
            require_compression: true,
            require_timestamp: true,
            require_nrr_receipt: true,
            require_signed_receipt: true,
            max_timestamp_skew_secs: 300,
            max_message_age_secs: 300,
            allowed_compression_types: vec![APPLICATION_GZIP.to_owned()],
            expected_service: None,
            expected_action: None,
            expected_from_role: None,
            expected_to_role: None,
            expected_from_party_id: None,
            expected_to_party_id: None,
            expected_agreement_ref: None,
            expected_mpc: None,
            signature_profile,
            encryption_profile,
            limits: As4Limits::default(),
        }
    }
}

/// `<eb:PartyId>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3PartyId {
    /// Party identifier value.
    pub value: String,
    /// Optional `type` attribute.
    pub party_type: Option<String>,
}

/// `<eb:From>` or `<eb:To>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Party {
    /// One or more party identifiers.
    pub party_ids: Vec<EbMs3PartyId>,
    /// Role URI.
    pub role: String,
}

/// `<eb:PartyInfo>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3PartyInfo {
    /// Sending party.
    pub from: EbMs3Party,
    /// Receiving party.
    pub to: EbMs3Party,
}

/// `<eb:AgreementRef>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3AgreementRef {
    /// Agreement identifier.
    pub value: String,
    /// Optional `type`.
    pub agreement_type: Option<String>,
    /// Optional `pmode`.
    pub pmode: Option<String>,
}

/// `<eb:Service>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Service {
    /// Service name/URI.
    pub value: String,
    /// Optional `type`.
    pub service_type: Option<String>,
}

/// `<eb:CollaborationInfo>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3CollaborationInfo {
    /// Target service.
    pub service: EbMs3Service,
    /// Target action.
    pub action: String,
    /// Conversation identifier.
    pub conversation_id: String,
    /// Optional agreement reference.
    pub agreement_ref: Option<EbMs3AgreementRef>,
}

/// `<eb:Property>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Property {
    /// Property `name`.
    pub name: String,
    /// Property value text.
    pub value: String,
    /// Optional `type`.
    pub prop_type: Option<String>,
}

/// `<eb:PartInfo>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3PartInfo {
    /// Optional `href` URI (e.g., `cid:part-1`).
    pub href: Option<String>,
    /// Part properties (`MimeType`, `CompressionType`, etc.).
    pub part_properties: Vec<EbMs3Property>,
}

/// `<eb:MessageInfo>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3MessageInfo {
    /// UTC Unix seconds.
    pub timestamp_unix: i64,
    /// Globally unique message ID.
    pub message_id: String,
    /// Optional correlated message ID.
    pub ref_to_message_id: Option<String>,
}

/// `<eb:UserMessage>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3UserMessage {
    /// Message metadata.
    pub message_info: EbMs3MessageInfo,
    /// From/To parties.
    pub party_info: EbMs3PartyInfo,
    /// Collaboration routing info.
    pub collaboration_info: EbMs3CollaborationInfo,
    /// Message-level properties.
    pub message_properties: Vec<EbMs3Property>,
    /// Payload part descriptors.
    pub payload_info: Vec<EbMs3PartInfo>,
    /// Optional MPC URI.
    pub mpc: Option<String>,
}

/// `<eb:PullRequest>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3PullRequest {
    /// Optional MPC URI.
    pub mpc: Option<String>,
}

/// `<eb:Error>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Error {
    /// Error code attribute.
    pub error_code: String,
    /// Severity attribute (`failure` or `warning`).
    pub severity: String,
    /// Optional short description.
    pub short_description: Option<String>,
    /// Optional long description.
    pub description: Option<String>,
    /// Optional correlated message ID.
    pub ref_to_message_in_error: Option<String>,
}

/// Single `<ebbp:MessagePartNRInformation>/<ds:Reference>` entry inside an AS4 NRR receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3NonRepudiationReference {
    /// Exact `ds:Reference/@URI`.
    pub uri: String,
    /// Exact `ds:DigestMethod/@Algorithm`.
    pub digest_method_algorithm: String,
    /// Base64-encoded `ds:DigestValue`.
    pub digest_value_base64: String,
}

/// `<eb:Receipt>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Receipt {
    /// Non-repudiation reference digests.
    pub references: Vec<EbMs3NonRepudiationReference>,
}

/// `<eb:SignalMessage>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3SignalMessage {
    /// Signal metadata.
    pub message_info: EbMs3MessageInfo,
    /// Optional NRR receipt.
    pub receipt: Option<EbMs3Receipt>,
    /// Optional pull request.
    pub pull_request: Option<EbMs3PullRequest>,
    /// Error signal entries.
    pub errors: Vec<EbMs3Error>,
}

/// `<eb:Messaging>` header containing exactly one `UserMessage` or `SignalMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbMs3Messaging {
    /// User message header, if present.
    pub user_message: Option<EbMs3UserMessage>,
    /// Signal message header, if present.
    pub signal_message: Option<EbMs3SignalMessage>,
    /// Optional `wsu:Id`.
    pub wsu_id: Option<String>,
}

/// Replay cache preventing duplicate ebMS 3.0 `MessageId` processing.
pub trait As4ReplayCache: fmt::Debug + Send + Sync {
    /// Records `message_id` until `expires_at_unix`. Fails with [`As4FailureKind::ReplayDetected`]
    /// if already present.
    fn check_and_record(
        &self,
        message_id: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), As4Error>;
}

/// Computes the domain-separated `"as4"` SHA-256 replay key for an ebMS 3.0 `MessageId`.
#[must_use]
pub fn as4_replay_key_sha256(message_id: &str) -> [u8; 32] {
    corexml_crypto::compute_replay_key_sha256("as4", &[message_id])
}

/// Computes the privacy-safe uppercase hex SHA-256 replay key fingerprint for an AS4 `MessageId`.
#[must_use]
pub fn as4_replay_key_hash_hex(message_id: &str) -> String {
    corexml_crypto::compute_replay_key_hash_hex("as4", &[message_id])
}

/// Bounded in-memory [`As4ReplayCache`] delegating to [`corexml_crypto::BoundedXmlReplayCache`]
/// with `"as4"`-scoped SHA-256 keys (never retaining raw message identifiers in heap memory).
#[derive(Debug)]
pub struct InMemoryAs4ReplayCache {
    inner: corexml_crypto::BoundedXmlReplayCache,
}

impl Default for InMemoryAs4ReplayCache {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl InMemoryAs4ReplayCache {
    /// Creates a bounded replay cache holding at most `max_entries`.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: corexml_crypto::BoundedXmlReplayCache::new(max_entries),
        }
    }

    /// Returns a reference to the underlying [`corexml_crypto::BoundedXmlReplayCache`].
    #[must_use]
    pub const fn inner(&self) -> &corexml_crypto::BoundedXmlReplayCache {
        &self.inner
    }

    /// Returns the configured maximum active entry count.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.inner.max_entries()
    }

    /// Returns the current number of tracked message IDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when no message IDs are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl As4ReplayCache for InMemoryAs4ReplayCache {
    fn check_and_record(
        &self,
        message_id: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), As4Error> {
        if message_id.trim().is_empty() {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_EMPTY_MESSAGE_ID",
            ));
        }
        let key = as4_replay_key_sha256(message_id);
        match corexml_crypto::XmlReplayCache::check_and_record(
            &self.inner,
            key,
            expires_at_unix,
            now_unix,
        ) {
            Ok(corexml_crypto::XmlReplayCheckOutcome::Accepted) => Ok(()),
            Ok(corexml_crypto::XmlReplayCheckOutcome::Replayed) => Err(As4Error::new(
                As4FailureKind::ReplayDetected,
                "CXML_AS4_REPLAY_DETECTED",
            )),
            Err(err) => Err(As4Error::from(err)),
        }
    }
}

impl corexml_crypto::XmlReplayCache for InMemoryAs4ReplayCache {
    fn check_and_record(
        &self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<corexml_crypto::XmlReplayCheckOutcome, corexml_crypto::XmlSecurityError> {
        self.inner
            .check_and_record(key_sha256, expires_at_unix, now_unix)
    }
}

/// Fail-closed validation options for [`crate::As4MessageValidator::validate_with_options_async`],
/// defaulting to an active bounded replay cache (`BoundedXmlReplayCache`).
pub struct As4ValidationOptions {
    /// Async replay cache rejecting duplicate ebMS 3.0 `MessageId`s (defaults to a fail-closed
    /// [`corexml_crypto::BoundedXmlReplayCache`]).
    pub replay_cache: Option<Box<dyn corexml_crypto::XmlAsyncReplayCache>>,
    /// Optional privacy-safe security audit sink receiving AS4 validation outcomes.
    pub audit_sink: Option<Arc<dyn XmlSecurityAuditSink>>,
}

impl fmt::Debug for As4ValidationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("As4ValidationOptions")
            .field("has_replay_cache", &self.replay_cache.is_some())
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl Default for As4ValidationOptions {
    fn default() -> Self {
        Self {
            replay_cache: Some(Box::new(corexml_crypto::BoundedXmlReplayCache::default())),
            audit_sink: None,
        }
    }
}
