//! Data models, resource limits, PMode configuration, and replay cache for `corexml-as4`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use corexml_crypto::{XmlEncryptionProfile, XmlSecurityLimits, XmlSignatureProfile};

use crate::error::{As4Error, As4FailureKind};

/// Bounded resource limits enforced across AS4 SOAP, MIME, and GZip processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As4Limits {
    /// Maximum SOAP XML envelope bytes (default 2 MiB).
    pub max_soap_bytes: usize,
    /// Maximum single attachment payload bytes (default 32 MiB).
    pub max_payload_bytes: usize,
    /// Maximum decompressed GZip payload bytes (default 32 MiB).
    pub max_decompressed_bytes: usize,
    /// Maximum decompressed-to-compressed ratio (default 100).
    pub max_compression_ratio: usize,
    /// Maximum MIME parts (default 32).
    pub max_parts: usize,
    /// Maximum properties per `MessageProperties`/`PartProperties` (default 64).
    pub max_properties: usize,
    /// Maximum XML element nesting depth (default 32).
    pub max_depth: usize,
    /// Maximum XML attributes per element (default 64).
    pub max_attributes: usize,
}

impl Default for As4Limits {
    fn default() -> Self {
        Self {
            max_soap_bytes: 2 * 1024 * 1024,
            max_payload_bytes: 32 * 1024 * 1024,
            max_decompressed_bytes: 32 * 1024 * 1024,
            max_compression_ratio: 100,
            max_parts: 32,
            max_properties: 64,
            max_depth: 32,
            max_attributes: 64,
        }
    }
}

impl As4Limits {
    /// Validates all quotas are positive and safe.
    pub fn validate(&self) -> Result<(), As4Error> {
        if self.max_soap_bytes == 0
            || self.max_payload_bytes == 0
            || self.max_decompressed_bytes == 0
            || self.max_compression_ratio == 0
            || self.max_parts == 0
            || self.max_properties == 0
            || self.max_depth == 0
            || self.max_attributes == 0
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
            max_references: self.max_parts.max(8),
            max_transforms_per_reference: 4,
            max_certificates_in_key_info: 8,
            max_decoded_base64_bytes: self.max_soap_bytes,
            max_encrypted_nodes: 8,
            max_expanded_canonical_bytes: self.max_soap_bytes.saturating_mul(2),
            max_aggregate_work_units: 1_000_000,
            max_candidate_verification_attempts: 16,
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

/// AS4 Processing Mode (`PMode`) policy controlling signing, encryption, compression, and routing.
#[derive(Debug, Clone)]
pub struct As4PMode {
    /// Unique PMode identifier.
    pub id: String,
    /// Profile version.
    pub profile_version: As4ProfileVersion,
    /// Require XMLDSig signature on incoming/outgoing messages.
    pub require_signature: bool,
    /// Require detached XML Encryption 1.1 AEAD encryption for payloads.
    pub require_encryption: bool,
    /// Apply/require AS4 §3.1 GZip compression on payloads.
    pub require_compression: bool,
    /// Require NRR receipt generation/validation.
    pub require_nrr_receipt: bool,
    /// Optional expected `eb:Service`.
    pub expected_service: Option<String>,
    /// Optional expected `eb:Action`.
    pub expected_action: Option<String>,
    /// Optional expected `eb:From/eb:Role`.
    pub expected_from_role: Option<String>,
    /// Optional expected `eb:To/eb:Role`.
    pub expected_to_role: Option<String>,
    /// XMLDSig profile governing SOAP envelope signatures.
    pub signature_profile: XmlSignatureProfile,
    /// XML Encryption 1.1 profile governing detached payload AEAD encryption.
    pub encryption_profile: XmlEncryptionProfile,
    /// Resource limits.
    pub limits: As4Limits,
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

/// Bounded in-memory [`As4ReplayCache`].
#[derive(Debug)]
pub struct InMemoryAs4ReplayCache {
    max_entries: usize,
    entries: Mutex<HashMap<String, i64>>,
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
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl As4ReplayCache for InMemoryAs4ReplayCache {
    fn check_and_record(
        &self,
        message_id: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), As4Error> {
        let mut map = self.entries.lock().map_err(|_| {
            As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_REPLAY_LOCK")
        })?;
        map.retain(|_, &mut exp| exp > now_unix);
        if map.contains_key(message_id) {
            return Err(As4Error::new(
                As4FailureKind::ReplayDetected,
                "CXML_AS4_REPLAY_DETECTED",
            ));
        }
        if map.len() >= self.max_entries {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_REPLAY_FULL",
            ));
        }
        map.insert(message_id.to_owned(), expires_at_unix);
        Ok(())
    }
}
