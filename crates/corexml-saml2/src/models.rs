//! OASIS SAML 2.0 protocol, assertion, metadata, verification, and replay-cache models.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_crypto::{
    XmlAlgorithmSecurityTier, XmlSecurityAuditSink, XmlSignatureAlgorithm, XmlSignatureProfile,
};

use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;
use crate::profiles::Saml2SignatureProfiles;

/// `<saml:NameID>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2NameId {
    /// Subject identifier text.
    pub value: String,
    /// Optional `Format` URI.
    pub format: Option<String>,
    /// Optional `NameQualifier`.
    pub name_qualifier: Option<String>,
    /// Optional `SPNameQualifier`.
    pub sp_name_qualifier: Option<String>,
}

/// `<saml:Issuer>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Issuer {
    /// Issuer entity ID or text.
    pub value: String,
    /// Optional `Format` URI.
    pub format: Option<String>,
}

/// `<saml:SubjectConfirmationData>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2SubjectConfirmationData {
    /// Optional `NotBefore` UTC Unix seconds.
    pub not_before_unix: Option<i64>,
    /// Optional `NotOnOrAfter` UTC Unix seconds.
    pub not_on_or_after_unix: Option<i64>,
    /// Optional `Recipient` ACS URL.
    pub recipient: Option<String>,
    /// Optional `InResponseTo` request ID.
    pub in_response_to: Option<String>,
    /// Optional `Address`.
    pub address: Option<String>,
    /// Optional `xsi:type` attribute (e.g., `"saml:KeyInfoConfirmationDataType"` for Holder-of-Key).
    pub xsi_type: Option<String>,
    /// Optional `<ds:KeyInfo>...</ds:KeyInfo>` child XML for Holder-of-Key confirmation.
    pub key_info_xml: Option<String>,
}

impl Saml2SubjectConfirmationData {
    /// Configures this confirmation data as `saml:KeyInfoConfirmationDataType` carrying the
    /// supplied DER-encoded X.509 certificate inside `<ds:KeyInfo><ds:X509Data>`.
    #[must_use]
    pub fn with_holder_of_key_x509_cert_der(mut self, cert_der: &[u8]) -> Self {
        let b64 = BASE64_STD.encode(cert_der);
        self.xsi_type = Some("saml:KeyInfoConfirmationDataType".to_owned());
        self.key_info_xml = Some(format!(
            r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#
        ));
        self
    }
}

/// `<saml:SubjectConfirmation>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2SubjectConfirmation {
    /// Confirmation method URI (e.g., Bearer).
    pub method: String,
    /// Optional confirmation data constraints.
    pub confirmation_data: Option<Saml2SubjectConfirmationData>,
}

/// `<saml:Subject>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Subject {
    /// Optional `NameID`.
    pub name_id: Option<Saml2NameId>,
    /// `SubjectConfirmation` entries.
    pub confirmations: Vec<Saml2SubjectConfirmation>,
}

/// `<saml:AudienceRestriction>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2AudienceRestriction {
    /// Allowed audience URIs.
    pub audiences: Vec<String>,
}

/// `<saml:ProxyRestriction>` element inside `<saml:Conditions>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2ProxyRestriction {
    /// Optional `Count` attribute bounding downstream proxying hops.
    pub count: Option<u32>,
    /// Permitted proxy `<saml:Audience>` URIs.
    pub audiences: Vec<String>,
}

/// `<saml:Conditions>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2Conditions {
    /// Optional `NotBefore` UTC Unix seconds.
    pub not_before_unix: Option<i64>,
    /// Optional `NotOnOrAfter` UTC Unix seconds.
    pub not_on_or_after_unix: Option<i64>,
    /// Optional `AudienceRestriction` entries.
    pub audience_restrictions: Vec<Saml2AudienceRestriction>,
    /// Whether `<saml:OneTimeUse/>` is present.
    pub one_time_use: bool,
    /// Optional `<saml:ProxyRestriction>` constraint.
    pub proxy_restriction: Option<Saml2ProxyRestriction>,
}

/// `<saml:SubjectLocality>` element inside `<saml:AuthnStatement>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2SubjectLocality {
    /// Optional `Address` (IPv4/IPv6).
    pub address: Option<String>,
    /// Optional `DNSName`.
    pub dns_name: Option<String>,
}

/// `<saml:AuthnContext>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2AuthnContext {
    /// Optional `AuthnContextClassRef`.
    pub authn_context_class_ref: Option<String>,
    /// Optional `AuthnContextDeclRef`.
    pub authn_context_decl_ref: Option<String>,
    /// Zero or more `<saml:AuthenticatingAuthority>` URIs.
    pub authenticating_authorities: Vec<String>,
}

/// `<saml:AuthnStatement>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2AuthnStatement {
    /// `AuthnInstant` UTC Unix seconds.
    pub authn_instant_unix: i64,
    /// `AuthnContext`.
    pub authn_context: Saml2AuthnContext,
    /// Optional `SessionIndex`.
    pub session_index: Option<String>,
    /// Optional `SessionNotOnOrAfter` UTC Unix seconds.
    pub session_not_on_or_after_unix: Option<i64>,
    /// Optional `<saml:SubjectLocality>` element.
    pub subject_locality: Option<Saml2SubjectLocality>,
}

/// `<saml:Action>` element inside `<saml:AuthzDecisionStatement>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Action {
    /// Action text value.
    pub value: String,
    /// Required `Namespace` URI attribute.
    pub namespace: String,
}

/// `<saml:AuthzDecisionStatement>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2AuthzDecisionStatement {
    /// Required `Resource` URI attribute.
    pub resource: String,
    /// Required `Decision` value (`"Permit"`, `"Deny"`, or `"Indeterminate"`).
    pub decision: String,
    /// One or more `<saml:Action>` elements.
    pub actions: Vec<Saml2Action>,
    /// Optional raw `<saml:Evidence>` inner XML fragment.
    pub evidence_xml: Option<String>,
}

/// Single `<saml:AttributeValue>` payload, supporting both plain text and structured XML child
/// elements (for example, coded XML vocabularies such as `<PurposeOfUse .../>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Saml2AttributeValue {
    /// Plain escaped character text.
    Text(String),
    /// Well-formed child XML fragment validated on serialization and preserved verbatim on parse.
    XmlFragment(String),
}

/// `<saml:Attribute>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saml2Attribute {
    /// `Name` attribute.
    pub name: String,
    /// Plain-text `AttributeValue` string values (retained for backwards compatibility).
    pub values: Vec<String>,
    /// Structured `AttributeValue` entries (plain text or validated child XML fragments).
    /// When non-empty during serialization, `structured_values` takes precedence over `values`.
    pub structured_values: Vec<Saml2AttributeValue>,
    /// Optional `NameFormat`.
    pub name_format: Option<String>,
    /// Optional `FriendlyName`.
    pub friendly_name: Option<String>,
}

impl Saml2Attribute {
    /// Constructs a plain-text [`Saml2Attribute`].
    #[must_use]
    pub fn new_text(name: impl Into<String>, values: Vec<String>) -> Self {
        let structured_values = values
            .iter()
            .cloned()
            .map(Saml2AttributeValue::Text)
            .collect();
        Self {
            name: name.into(),
            values,
            structured_values,
            name_format: None,
            friendly_name: None,
        }
    }

    /// Constructs a [`Saml2Attribute`] carrying structured XML or mixed [`Saml2AttributeValue`]
    /// entries.
    #[must_use]
    pub fn new_structured(
        name: impl Into<String>,
        structured_values: Vec<Saml2AttributeValue>,
    ) -> Self {
        let values = structured_values
            .iter()
            .filter_map(|v| match v {
                Saml2AttributeValue::Text(t) => Some(t.clone()),
                Saml2AttributeValue::XmlFragment(_) => None,
            })
            .collect();
        Self {
            name: name.into(),
            values,
            structured_values,
            name_format: None,
            friendly_name: None,
        }
    }
}

/// `<saml:AttributeStatement>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2AttributeStatement {
    /// Attributes contained in this statement.
    pub attributes: Vec<Saml2Attribute>,
}

/// `<samlp:StatusCode>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2StatusCode {
    /// Status code URI.
    pub value: String,
    /// Optional nested sub-status code.
    pub sub_code: Option<Box<Saml2StatusCode>>,
}

/// `<samlp:Status>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Status {
    /// Primary status code.
    pub status_code: Saml2StatusCode,
    /// Optional status message.
    pub status_message: Option<String>,
}

/// `<saml:Assertion>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Assertion {
    /// Unique `ID` attribute.
    pub id: String,
    /// `IssueInstant` UTC Unix seconds.
    pub issue_instant_unix: i64,
    /// Issuing entity.
    pub issuer: Saml2Issuer,
    /// Optional subject.
    pub subject: Option<Saml2Subject>,
    /// Optional validity/audience conditions.
    pub conditions: Option<Saml2Conditions>,
    /// Optional raw `<saml:Advice>` inner XML fragment.
    pub advice_xml: Option<String>,
    /// `AuthnStatement` elements.
    pub authn_statements: Vec<Saml2AuthnStatement>,
    /// `AuthzDecisionStatement` elements.
    pub authz_decision_statements: Vec<Saml2AuthzDecisionStatement>,
    /// `AttributeStatement` elements.
    pub attribute_statements: Vec<Saml2AttributeStatement>,
    /// Protocol version (always `"2.0"`).
    pub version: String,
}

/// `<samlp:AuthnRequest>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2AuthnRequest {
    /// Unique `ID`.
    pub id: String,
    /// `IssueInstant` UTC Unix seconds.
    pub issue_instant_unix: i64,
    /// Issuing SP.
    pub issuer: Saml2Issuer,
    /// Optional `Destination`.
    pub destination: Option<String>,
    /// Optional `AssertionConsumerServiceURL`.
    pub assertion_consumer_service_url: Option<String>,
    /// Optional `ProtocolBinding`.
    pub protocol_binding: Option<String>,
    /// Optional `ForceAuthn`.
    pub force_authn: Option<bool>,
    /// Optional `IsPassive`.
    pub is_passive: Option<bool>,
    /// Optional `NameIDPolicy/@Format`.
    pub name_id_policy_format: Option<String>,
    /// Optional `NameIDPolicy/@AllowCreate`.
    pub name_id_policy_allow_create: Option<bool>,
    /// Protocol version (`"2.0"`).
    pub version: String,
}

/// `<samlp:Response>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Response {
    /// Unique `ID`.
    pub id: String,
    /// `IssueInstant` UTC Unix seconds.
    pub issue_instant_unix: i64,
    /// Protocol status.
    pub status: Saml2Status,
    /// Optional issuing IdP.
    pub issuer: Option<Saml2Issuer>,
    /// Optional `Destination`.
    pub destination: Option<String>,
    /// Optional `InResponseTo`.
    pub in_response_to: Option<String>,
    /// Plaintext assertions contained in this response.
    pub assertions: Vec<Saml2Assertion>,
    /// Protocol version (`"2.0"`).
    pub version: String,
}

/// `<samlp:LogoutRequest>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2LogoutRequest {
    /// Unique `ID`.
    pub id: String,
    /// `IssueInstant` UTC Unix seconds.
    pub issue_instant_unix: i64,
    /// Issuing entity.
    pub issuer: Saml2Issuer,
    /// Logged-out subject `NameID`.
    pub name_id: Saml2NameId,
    /// Optional `Destination`.
    pub destination: Option<String>,
    /// Optional `Reason`.
    pub reason: Option<String>,
    /// Optional `NotOnOrAfter` UTC Unix seconds.
    pub not_on_or_after_unix: Option<i64>,
    /// Optional `SessionIndex`.
    pub session_index: Option<String>,
    /// Protocol version (`"2.0"`).
    pub version: String,
}

/// `<samlp:LogoutResponse>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2LogoutResponse {
    /// Unique `ID`.
    pub id: String,
    /// `IssueInstant` UTC Unix seconds.
    pub issue_instant_unix: i64,
    /// Logout status.
    pub status: Saml2Status,
    /// Optional issuing entity.
    pub issuer: Option<Saml2Issuer>,
    /// Optional `Destination`.
    pub destination: Option<String>,
    /// Optional `InResponseTo`.
    pub in_response_to: Option<String>,
    /// Protocol version (`"2.0"`).
    pub version: String,
}

/// Intended use of a metadata `<md:KeyDescriptor>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Saml2KeyUse {
    /// Unspecified (`use` omitted): usable for both signing and encryption.
    Unspecified,
    /// Signing only (`use="signing"`).
    Signing,
    /// Encryption only (`use="encryption"`).
    Encryption,
}

/// Metadata `<md:KeyDescriptor>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2KeyDescriptor {
    /// Key use designation.
    pub key_use: Saml2KeyUse,
    /// DER-encoded X.509 certificates.
    pub certificates_der: Vec<Vec<u8>>,
    /// Optional `<ds:KeyName>`.
    pub key_name: Option<String>,
}

/// Metadata endpoint (`SingleSignOnService` or `SingleLogoutService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Endpoint {
    /// Binding URI.
    pub binding: String,
    /// Endpoint URL.
    pub location: String,
    /// Optional `ResponseLocation` URL.
    pub response_location: Option<String>,
}

/// Metadata indexed endpoint (`AssertionConsumerService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2IndexedEndpoint {
    /// Binding URI.
    pub binding: String,
    /// Endpoint URL.
    pub location: String,
    /// Numeric endpoint index.
    pub index: u32,
    /// Optional `isDefault`.
    pub is_default: Option<bool>,
    /// Optional `ResponseLocation`.
    pub response_location: Option<String>,
}

/// Metadata `<md:IDPSSODescriptor>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2IdpSsoDescriptor {
    /// Supported protocol URIs.
    pub protocol_support_enumeration: Vec<String>,
    /// Key descriptors.
    pub key_descriptors: Vec<Saml2KeyDescriptor>,
    /// `SingleSignOnService` endpoints.
    pub single_sign_on_services: Vec<Saml2Endpoint>,
    /// `SingleLogoutService` endpoints.
    pub single_logout_services: Vec<Saml2Endpoint>,
    /// Supported `NameIDFormat` URIs.
    pub name_id_formats: Vec<String>,
    /// Optional `WantAuthnRequestsSigned`.
    pub want_authn_requests_signed: Option<bool>,
}

/// Metadata `<md:SPSSODescriptor>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2SpSsoDescriptor {
    /// Supported protocol URIs.
    pub protocol_support_enumeration: Vec<String>,
    /// Key descriptors.
    pub key_descriptors: Vec<Saml2KeyDescriptor>,
    /// `AssertionConsumerService` endpoints.
    pub assertion_consumer_services: Vec<Saml2IndexedEndpoint>,
    /// `SingleLogoutService` endpoints.
    pub single_logout_services: Vec<Saml2Endpoint>,
    /// Supported `NameIDFormat` URIs.
    pub name_id_formats: Vec<String>,
    /// Optional `AuthnRequestsSigned`.
    pub authn_requests_signed: Option<bool>,
    /// Optional `WantAssertionsSigned`.
    pub want_assertions_signed: Option<bool>,
}

/// Metadata `<md:EntityDescriptor>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2EntityDescriptor {
    /// Entity ID URI.
    pub entity_id: String,
    /// Optional XML `ID`.
    pub id: Option<String>,
    /// Optional `validUntil` UTC Unix seconds.
    pub valid_until_unix: Option<i64>,
    /// Optional IdP role descriptor.
    pub idp_sso_descriptor: Option<Saml2IdpSsoDescriptor>,
    /// Optional SP role descriptor.
    pub sp_sso_descriptor: Option<Saml2SpSsoDescriptor>,
}

/// Metadata `<md:EntitiesDescriptor>` federation bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2EntitiesDescriptor {
    /// Optional bundle `Name`.
    pub name: Option<String>,
    /// Optional `validUntil` UTC Unix seconds.
    pub valid_until_unix: Option<i64>,
    /// Contained entity descriptors.
    pub entities: Vec<Saml2EntityDescriptor>,
}

/// Materialized trusted entity with signing and encryption certificates cleanly separated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2TrustedEntity {
    /// Entity ID URI.
    pub entity_id: String,
    /// Optional `validUntil` UTC Unix seconds.
    pub valid_until_unix: Option<i64>,
    /// DER-encoded signing certificates (including rollover certs).
    pub signing_certificates_der: Vec<Vec<u8>>,
    /// DER-encoded encryption certificates (including rollover certs).
    pub encryption_certificates_der: Vec<Vec<u8>>,
    /// IdP SSO endpoints.
    pub sso_services: Vec<Saml2Endpoint>,
    /// SP ACS endpoints.
    pub acs_services: Vec<Saml2IndexedEndpoint>,
}

/// Default maximum SAML 2.0 assertion lifetime in seconds (`3600` = 1 hour).
pub const DEFAULT_SAML2_MAX_ASSERTION_LIFETIME_SECS: i64 = 3_600;

/// Verification policy for SAML 2.0 assertions and responses.
pub struct Saml2VerificationOptions {
    /// XMLDSig verification profile (default `Saml2SignatureProfiles::strict_classical_v1()`).
    pub signature_profile: XmlSignatureProfile,
    /// Current evaluation time in UTC Unix seconds.
    pub evaluation_time_unix: i64,
    /// Allowed clock skew in seconds (default `120`).
    pub clock_skew_secs: i64,
    /// Maximum allowed assertion validity window (`NotOnOrAfter - NotBefore`, default `3600`).
    pub max_assertion_lifetime_secs: i64,
    /// Optional expected `Issuer`.
    pub expected_issuer: Option<String>,
    /// Optional expected `Audience`.
    pub expected_audience: Option<String>,
    /// Optional expected `Recipient`.
    pub expected_recipient: Option<String>,
    /// Optional expected `InResponseTo`.
    pub expected_in_response_to: Option<String>,
    /// Require `StatusCode == Success` on responses (default `true`).
    pub require_success_status: bool,
    /// Optional replay cache rejecting previously observed assertion/response IDs.
    pub replay_cache: Option<Box<dyn Saml2ReplayCache>>,
    /// Bounded resource limits.
    pub limits: Saml2Limits,
    /// Optional privacy-safe security audit sink receiving SAML 2.0 verification outcomes.
    pub audit_sink: Option<Arc<dyn XmlSecurityAuditSink>>,
}

impl fmt::Debug for Saml2VerificationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saml2VerificationOptions")
            .field("profile", &self.signature_profile.name)
            .field("evaluation_time_unix", &self.evaluation_time_unix)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .field(
                "max_assertion_lifetime_secs",
                &self.max_assertion_lifetime_secs,
            )
            .field("has_replay_cache", &self.replay_cache.is_some())
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Saml2VerificationOptions {
    /// Configures an explicit replay cache (e.g., a shared distributed cache in multi-node
    /// deployments), replacing the default process-local [`InMemorySaml2ReplayCache`].
    #[must_use]
    pub fn with_replay_cache(mut self, cache: Box<dyn Saml2ReplayCache>) -> Self {
        self.replay_cache = Some(cache);
        self
    }

    /// Explicitly disables replay protection (intended strictly for stateless tests or fuzzing).
    #[must_use]
    pub fn without_replay_cache(mut self) -> Self {
        // corexml-lint: allow(CXML5013) -- explicit stateless/test-only opt-out method
        self.replay_cache = None;
        self
    }
}

impl Default for Saml2VerificationOptions {
    fn default() -> Self {
        Self {
            signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
            evaluation_time_unix: 1_760_000_000,
            clock_skew_secs: 120,
            max_assertion_lifetime_secs: DEFAULT_SAML2_MAX_ASSERTION_LIFETIME_SECS,
            expected_issuer: None,
            expected_audience: None,
            expected_recipient: None,
            expected_in_response_to: None,
            require_success_status: true,
            replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
            limits: Saml2Limits::default(),
            audit_sink: None,
        }
    }
}

/// Verified SAML 2.0 assertion parsed strictly from cryptographically verified XML bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2VerifiedAssertion {
    /// Verified assertion model.
    pub assertion: Saml2Assertion,
    /// Signature algorithm that passed verification.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Security tier of the verified signature.
    pub security_tier: XmlAlgorithmSecurityTier,
}

/// Verified SAML 2.0 response parsed strictly from cryptographically verified XML bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2VerifiedResponse {
    /// Verified response model (containing verified assertions).
    pub response: Saml2Response,
    /// Signature algorithm that passed verification.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Security tier of the verified signature.
    pub security_tier: XmlAlgorithmSecurityTier,
}

/// Replay-prevention cache rejecting duplicate assertion/response IDs within their lifetime.
pub trait Saml2ReplayCache: fmt::Debug + Send + Sync {
    /// Attempts to record `id` until `expires_at_unix`. Returns `Err(SecurityViolation)` on replay.
    fn check_and_record(
        &self,
        id: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), Saml2Error>;
}

/// Computes the domain-separated SHA-256 replay key for a SAML 2.0 `(issuer, id)` pair.
#[must_use]
pub fn saml2_replay_key_sha256(issuer: &str, id: &str) -> [u8; 32] {
    corexml_crypto::compute_replay_key_sha256("saml2", &[issuer, id])
}

/// Computes the privacy-safe uppercase hex SHA-256 replay key fingerprint for a SAML 2.0
/// `(issuer, id)` pair.
#[must_use]
pub fn saml2_replay_key_hash_hex(issuer: &str, id: &str) -> String {
    corexml_crypto::compute_replay_key_hash_hex("saml2", &[issuer, id])
}

/// Thread-safe bounded in-memory [`Saml2ReplayCache`] delegating to
/// [`corexml_crypto::BoundedXmlReplayCache`] (storing SHA-256 digests rather than raw IDs).
#[derive(Debug)]
pub struct InMemorySaml2ReplayCache {
    inner: corexml_crypto::BoundedXmlReplayCache,
}

impl Default for InMemorySaml2ReplayCache {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl InMemorySaml2ReplayCache {
    /// Creates an in-memory replay cache bounded to `max_entries`.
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
}

impl Saml2ReplayCache for InMemorySaml2ReplayCache {
    fn check_and_record(
        &self,
        id: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), Saml2Error> {
        let key = corexml_crypto::compute_replay_key_sha256("saml2", &[id]);
        match corexml_crypto::XmlReplayCache::check_and_record(
            &self.inner,
            key,
            expires_at_unix,
            now_unix,
        ) {
            Ok(corexml_crypto::XmlReplayCheckOutcome::Accepted) => Ok(()),
            Ok(corexml_crypto::XmlReplayCheckOutcome::Replayed) => Err(Saml2Error::new(
                Saml2FailureKind::ReplayDetected,
                "CXML_SAML2_REPLAY_DETECTED",
            )),
            Err(err) => Err(Saml2Error::from(err)),
        }
    }
}

impl corexml_crypto::XmlReplayCache for InMemorySaml2ReplayCache {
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
