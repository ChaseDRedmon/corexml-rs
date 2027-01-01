//! Standalone generic IHE XUA (ITI-40) SAML 2.0 assertion validator (`XuaSamlAssertionValidator`)
//! ported from `CoreXml.CoreWCF.Security.XuaSamlAssertionValidator`.
//!
//! Validates enveloped XMLDSig signatures, exact issuer/audience allowlists, assertion lifetime
//! bounds, atomic replay protection, `Bearer` / `Holder-of-Key` (TLS client cert or SOAP message
//! signature `ds:KeyInfo` constant-time binding) / `Sender-Vouches` (attesting SOAP message
//! signature coverage), generic OASIS XSPA / IHE XUA attribute extraction, and privacy-safe
//! [`SoapSecurityAuditEvent`] telemetry. TEFCA QTF v2.1-specific governance rules belong outside
//! `corexml-soap` in `corehie-ws-security`.

use std::fmt;
use std::time::Instant;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions};
use corexml_crypto::{
    XmlAsyncReplayCache, XmlKeyInfo, XmlKeyInfoMatchMode, XmlKeyInfoMatcher, XmlPublicKey,
    XmlReplayCheckOutcome, XmlSignatureProfile, XmlTrustPolicy, compute_replay_key_sha256,
    verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlIdAttributeRule};
use corexml_saml2::{Saml2Assertion, Saml2Limits, parse_assertion};

use crate::audit::{SoapSecurityAuditEvent, SoapSecurityAuditSink, emit_audit, sha256_hex_upper};
use crate::constants::{
    IHE_HOME_COMMUNITY_ID, SAML2_ASSERTION_NS, XMLDSIG_NS, XSPA_ORGANIZATION, XSPA_ORGANIZATION_ID,
    XSPA_PURPOSE_OF_USE, XSPA_ROLE, XSPA_SUBJECT_ID,
};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};
use crate::ws_security::SoapReplayCache;

const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const CM_HOLDER_OF_KEY: &str = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key";
const CM_SENDER_VOUCHES: &str = "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches";

const MAX_CLOCK_SKEW_SECS: i64 = 3_600;
const MAX_ASSERTION_LIFETIME_SECS: i64 = 86_400;

/// Permitted SAML 2.0 `<saml:SubjectConfirmation/@Method>` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XuaAllowedConfirmations {
    /// Permit `urn:oasis:names:tc:SAML:2.0:cm:bearer` (default `true`).
    pub allow_bearer: bool,
    /// Permit `urn:oasis:names:tc:SAML:2.0:cm:holder-of-key` (default `false`; opt-in).
    pub allow_holder_of_key: bool,
    /// Permit `urn:oasis:names:tc:SAML:2.0:cm:sender-vouches` (default `false`; opt-in).
    pub allow_sender_vouches: bool,
}

impl Default for XuaAllowedConfirmations {
    fn default() -> Self {
        Self {
            allow_bearer: true,
            allow_holder_of_key: false,
            allow_sender_vouches: false,
        }
    }
}

/// Which subject confirmation method was cryptographically satisfied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XuaConfirmedMethod {
    /// SAML 2.0 Bearer confirmation.
    Bearer,
    /// Holder-of-Key matched against the verified mutual-TLS client certificate.
    HolderOfKeyTls,
    /// Holder-of-Key matched against the verified SOAP message signing key/certificate.
    HolderOfKeySoapSignature,
    /// Sender-Vouches attested by the outer verified SOAP message signature covering this assertion.
    SenderVouches,
}

/// Proof-of-possession and attesting-entity evidence supplied to [`XuaSamlAssertionValidator`].
#[derive(Debug, Clone, Default)]
pub struct XuaProofOfPossession<'a> {
    /// Verified DER certificate of the outer SOAP message signer, if present.
    pub soap_message_signer_cert_der: Option<&'a [u8]>,
    /// Verified public key of the outer SOAP message signer, if present.
    pub soap_message_signer_public_key: Option<&'a XmlPublicKey>,
    /// Verified mutual-TLS client DER certificate from the transport connection, if present.
    pub tls_client_cert_der: Option<&'a [u8]>,
    /// Verified 32-byte SHA-256 thumbprint of the mutual-TLS client certificate, if DER is unavailable.
    pub tls_client_cert_sha256: Option<&'a [u8]>,
    /// SAML 2.0 assertion `ID` values directly covered by the outer verified SOAP message signature
    /// (e.g., via `#STR-Transform` or `#ID` reference).
    pub signed_assertion_ids: Vec<String>,
}

/// Configuration for [`XuaSamlAssertionValidator::validate`].
pub struct XuaSamlValidationOptions<'a> {
    /// Exact allowlisted SAML 2.0 issuer URI(s) (MUST be non-empty).
    pub valid_issuers: Vec<String>,
    /// Exact allowlisted SAML 2.0 audience URI(s) (MUST be non-empty; strict ordinal match).
    pub valid_audiences: Vec<String>,
    /// Explicit UTC Unix evaluation timestamp in seconds.
    pub evaluation_time_unix: i64,
    /// Allowed clock skew in seconds (`0..=3600`, default `0`).
    pub clock_skew_secs: i64,
    /// Maximum permitted assertion lifetime (`NotOnOrAfter - NotBefore`, default `3600`, max `86400`).
    pub max_assertion_lifetime_secs: i64,
    /// Permitted SAML 2.0 subject confirmation method(s) (default: Bearer only).
    pub allowed_confirmations: XuaAllowedConfirmations,
    /// Comparison mode for Holder-of-Key `<ds:KeyInfo>` verification (default: `PublicKey`).
    pub hok_match_mode: XmlKeyInfoMatchMode,
    /// Permit satisfying Holder-of-Key via mutual-TLS client certificate (default `true`).
    pub allow_hok_via_tls_client_cert: bool,
    /// Permit satisfying Holder-of-Key via outer SOAP message signing key (default `true`).
    pub allow_hok_via_soap_signature: bool,
    /// Optional separate trust policy applied to the attesting entity's SOAP signing certificate
    /// for `Sender-Vouches` assertions.
    pub sender_vouches_attesting_trust_policy: Option<&'a dyn XmlTrustPolicy>,
    /// Optional expected `SubjectConfirmationData/@Recipient`.
    pub expected_recipient: Option<String>,
    /// Optional expected `SubjectConfirmationData/@InResponseTo`.
    pub expected_in_response_to: Option<String>,
    /// Required generic OASIS XSPA / IHE XUA attribute `Name` URIs that must each have a non-empty value.
    pub required_xspa_attributes: Vec<String>,
    /// XMLDSig verification profile for the SAML 2.0 assertion signature.
    pub signature_profile: XmlSignatureProfile,
    /// Bounded SAML 2.0 parsing limits.
    pub limits: Saml2Limits,
}

impl Default for XuaSamlValidationOptions<'_> {
    fn default() -> Self {
        Self {
            valid_issuers: Vec::new(),
            valid_audiences: Vec::new(),
            evaluation_time_unix: 0,
            clock_skew_secs: 0,
            max_assertion_lifetime_secs: 3_600,
            allowed_confirmations: XuaAllowedConfirmations::default(),
            hok_match_mode: XmlKeyInfoMatchMode::PublicKey,
            allow_hok_via_tls_client_cert: true,
            allow_hok_via_soap_signature: true,
            sender_vouches_attesting_trust_policy: None,
            expected_recipient: None,
            expected_in_response_to: None,
            required_xspa_attributes: Vec::new(),
            signature_profile: XmlSignatureProfile::saml2_tefca_enveloped(),
            limits: Saml2Limits::default(),
        }
    }
}

impl fmt::Debug for XuaSamlValidationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XuaSamlValidationOptions")
            .field("valid_issuers_count", &self.valid_issuers.len())
            .field("valid_audiences_count", &self.valid_audiences.len())
            .field("evaluation_time_unix", &self.evaluation_time_unix)
            .field("allowed_confirmations", &self.allowed_confirmations)
            .finish()
    }
}

/// Structured coded XML attribute value extracted from an XSPA/IHE XUA `<saml:AttributeValue>`
/// child element (for example `<PurposeOfUse code="..." codeSystem="..." codeSystemName="..." displayName="..."/>`
/// or `<Role .../>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodedAttributeValue {
    /// Required `@code` attribute value.
    pub code: String,
    /// Optional `@codeSystem` OID/URI attribute value.
    pub code_system: Option<String>,
    /// Optional `@codeSystemName` attribute value.
    pub code_system_name: Option<String>,
    /// Optional `@displayName` attribute value.
    pub display_name: Option<String>,
    /// Local name of the coded child element (e.g., `"PurposeOfUse"`, `"Role"`, `"CodedValue"`).
    pub element_local_name: String,
    /// Namespace URI of the coded child element, if namespace-qualified.
    pub element_namespace: Option<String>,
}

/// Verified generic IHE XUA SAML 2.0 assertion and extracted XSPA attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedXuaAssertion {
    /// Verified parsed SAML 2.0 assertion model.
    pub assertion: Saml2Assertion,
    /// Which subject confirmation method was satisfied.
    pub confirmation_method: XuaConfirmedMethod,
    /// Canonical verified `<saml:Assertion>` XML bytes in zero-on-drop memory.
    pub verified_assertion_xml: ScrubbedBuf,
    /// Extracted `urn:oasis:names:tc:xspa:1.0:subject:subject-id`, if present.
    pub subject_id: Option<String>,
    /// Extracted `urn:oasis:names:tc:xspa:1.0:subject:organization`, if present.
    pub organization: Option<String>,
    /// Extracted `urn:oasis:names:tc:xspa:1.0:subject:organization-id`, if present.
    pub organization_id: Option<String>,
    /// Extracted `urn:oasis:names:tc:xspa:1.0:subject:purposeofuse` (text or first `<CodedValue/@code>`).
    pub purpose_of_use: Option<String>,
    /// Extracted `urn:oasis:names:tc:xacml:2.0:subject:role` (text or first `<CodedValue/@code>`).
    pub role: Option<String>,
    /// Extracted `urn:ihe:iti:xca:2010:homeCommunityId`, if present.
    pub home_community_id: Option<String>,
    /// All extracted `(attribute_name, values)` pairs (including decoded `<CodedValue/@code>`).
    pub attributes: Vec<(String, Vec<String>)>,
    /// All extracted structured coded attribute values preserving `@code`, `@codeSystem`,
    /// `@codeSystemName`, and `@displayName` across multi-valued attributes.
    pub coded_attributes: Vec<(String, Vec<CodedAttributeValue>)>,
    /// Uppercase hexadecimal SHA-256 thumbprint of the assertion signer certificate, if embedded.
    pub signer_thumbprint_sha256: Option<String>,
}

impl ValidatedXuaAssertion {
    /// Returns all structured [`CodedAttributeValue`] entries extracted for `attribute_name`.
    #[must_use]
    pub fn coded_values(&self, attribute_name: &str) -> Vec<&CodedAttributeValue> {
        self.coded_attributes
            .iter()
            .filter(|(name, _)| name == attribute_name)
            .flat_map(|(_, vals)| vals.iter())
            .collect()
    }

    /// Returns all structured `urn:oasis:names:tc:xspa:1.0:subject:purposeofuse` coded values.
    #[must_use]
    pub fn purposes_of_use(&self) -> Vec<&CodedAttributeValue> {
        self.coded_values(XSPA_PURPOSE_OF_USE)
    }

    /// Returns all structured `urn:oasis:names:tc:xacml:2.0:subject:role` coded values.
    #[must_use]
    pub fn roles(&self) -> Vec<&CodedAttributeValue> {
        self.coded_values(XSPA_ROLE)
    }
}

/// Standalone generic IHE XUA SAML 2.0 assertion validator.
#[derive(Debug, Clone, Copy, Default)]
pub struct XuaSamlAssertionValidator;

impl XuaSamlAssertionValidator {
    /// Verifies a signed `<saml:Assertion>` XML document against `signer_trust_policy`,
    /// proof-of-possession evidence, optional replay cache, and generic IHE XUA / XSPA rules.
    pub fn validate(
        assertion_xml_utf8: &[u8],
        signer_trust_policy: &dyn XmlTrustPolicy,
        proof: &XuaProofOfPossession<'_>,
        replay_cache: Option<&dyn SoapReplayCache>,
        audit_sink: Option<&dyn SoapSecurityAuditSink>,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<ValidatedXuaAssertion, SoapSecurityError> {
        let started = Instant::now();
        let res = Self::validate_inner(
            assertion_xml_utf8,
            signer_trust_policy,
            proof,
            replay_cache,
            options,
        );
        Self::emit_audit_outcome(audit_sink, options.evaluation_time_unix, started, &res);
        res
    }

    /// Asynchronously verifies a signed `<saml:Assertion>` XML document against
    /// `signer_trust_policy`, proof-of-possession evidence, an optional distributed
    /// [`XmlAsyncReplayCache`], and generic IHE XUA / XSPA rules.
    pub async fn validate_async(
        assertion_xml_utf8: &[u8],
        signer_trust_policy: &dyn XmlTrustPolicy,
        proof: &XuaProofOfPossession<'_>,
        async_replay_cache: Option<&dyn XmlAsyncReplayCache>,
        audit_sink: Option<&dyn SoapSecurityAuditSink>,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<ValidatedXuaAssertion, SoapSecurityError> {
        let started = Instant::now();
        let res = async {
            let (validated, replay_expiry) = Self::validate_without_replay(
                assertion_xml_utf8,
                signer_trust_policy,
                proof,
                options,
            )?;
            if let Some(cache) = async_replay_cache {
                let key = compute_replay_key_sha256("xua", &[&validated.assertion.id]);
                let outcome = cache
                    .check_and_record_async(key, replay_expiry, options.evaluation_time_unix)
                    .await?;
                if outcome == XmlReplayCheckOutcome::Replayed {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::ReplayDetected,
                        "CXML_XUA_REPLAY_DETECTED",
                    ));
                }
            }
            Ok(validated)
        }
        .await;
        Self::emit_audit_outcome(audit_sink, options.evaluation_time_unix, started, &res);
        res
    }

    pub(crate) fn emit_audit_outcome(
        audit_sink: Option<&dyn SoapSecurityAuditSink>,
        evaluation_time_unix: i64,
        started: Instant,
        res: &Result<ValidatedXuaAssertion, SoapSecurityError>,
    ) {
        match res {
            Ok(val) => {
                emit_audit(
                    audit_sink,
                    SoapSecurityAuditEvent {
                        component: "xua-saml2",
                        operation: "validate-xua",
                        succeeded: true,
                        stage: "accepted",
                        failure_kind: None,
                        failure_code: None,
                        endpoint_path: None,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: val.signer_thumbprint_sha256.clone(),
                        replay_key_hash_sha256: Some(sha256_hex_upper(val.assertion.id.as_bytes())),
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: evaluation_time_unix,
                    },
                );
            }
            Err(err) => {
                let stage = match err.kind {
                    SoapSecurityFailureKind::ReplayDetected => "replay",
                    SoapSecurityFailureKind::TimestampInvalid => "timestamp",
                    _ => "xua",
                };
                emit_audit(
                    audit_sink,
                    SoapSecurityAuditEvent {
                        component: "xua-saml2",
                        operation: "validate-xua",
                        succeeded: false,
                        stage,
                        failure_kind: Some(err.kind),
                        failure_code: Some(err.code),
                        endpoint_path: None,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: evaluation_time_unix,
                    },
                );
            }
        }
    }

    /// Runs full cryptographic, structural, conditions, proof-of-possession, and required-XSPA
    /// validation without mutating any replay cache, returning the validated assertion alongside
    /// its replay-cache expiry timestamp (`NotOnOrAfter + clock_skew_secs`).
    pub(crate) fn validate_without_replay(
        assertion_xml_utf8: &[u8],
        signer_trust_policy: &dyn XmlTrustPolicy,
        proof: &XuaProofOfPossession<'_>,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<(ValidatedXuaAssertion, i64), SoapSecurityError> {
        let pre = Self::validate_pre_replay(assertion_xml_utf8, signer_trust_policy, options)?;
        let replay_expiry = pre.not_on_or_after.saturating_add(options.clock_skew_secs);
        let validated = Self::validate_post_replay(pre, proof, options)?;
        Ok((validated, replay_expiry))
    }

    fn validate_inner(
        assertion_xml_utf8: &[u8],
        signer_trust_policy: &dyn XmlTrustPolicy,
        proof: &XuaProofOfPossession<'_>,
        replay_cache: Option<&dyn SoapReplayCache>,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<ValidatedXuaAssertion, SoapSecurityError> {
        let (validated, replay_expiry) = Self::validate_without_replay(
            assertion_xml_utf8,
            signer_trust_policy,
            proof,
            options,
        )?;

        // 4. Atomic replay check on Assertion/@ID ONLY after all signature, conditions,
        //    proof-of-possession, and required-attribute checks succeed.
        if let Some(cache) = replay_cache {
            cache.check_and_record(
                &validated.assertion.id,
                replay_expiry,
                options.evaluation_time_unix,
            )?;
        }

        Ok(validated)
    }

    fn validate_pre_replay(
        assertion_xml_utf8: &[u8],
        signer_trust_policy: &dyn XmlTrustPolicy,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<PreReplayXuaState, SoapSecurityError> {
        options.limits.validate()?;
        if options.valid_issuers.is_empty() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_XUA_NO_VALID_ISSUERS",
            ));
        }
        if options.valid_audiences.is_empty() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_XUA_NO_VALID_AUDIENCES",
            ));
        }
        if !(0..=MAX_CLOCK_SKEW_SECS).contains(&options.clock_skew_secs)
            || !(1..=MAX_ASSERTION_LIFETIME_SECS).contains(&options.max_assertion_lifetime_secs)
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_XUA_INVALID_LIFETIME_BOUNDS",
            ));
        }

        // 0. Pre-scan document-wide cross-attribute ID uniqueness (ID, Id, wsu:Id, xml:id)
        //    and max_ids_in_document bounds before signature verification (anti-XSW).
        let pre_reader_opts = Utf8XmlReaderOptions {
            max_depth: options.limits.max_depth,
            max_document_bytes: options.limits.max_xml_bytes,
            max_attributes_per_element: options.limits.max_attributes_per_element,
            max_namespace_declarations: options.limits.max_namespace_bindings,
            ..Utf8XmlReaderOptions::default()
        };
        let pre_doc = XmlDocument::parse(
            assertion_xml_utf8,
            XmlDocumentOptions {
                reader_options: pre_reader_opts,
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|err| map_dom_err(err.kind))?;
        let _ = pre_doc
            .validate_unique_ids(
                XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                options.limits.max_ids_in_document,
            )
            .map_err(|err| match err.kind {
                corexml_core::XmlProcessingFailureKind::DuplicateAttribute => {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_XUA_DUPLICATE_ID",
                    )
                }
                corexml_core::XmlProcessingFailureKind::MaxSizeExceeded => SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_XUA_LIMIT_IDS",
                ),
                _ => map_dom_err(err.kind),
            })?;

        // 1. Verify enveloped XMLDSig signature and parse strictly from verified target bytes (anti-XSW).
        let verified_sig = verify_xml_signature(
            assertion_xml_utf8,
            &options.signature_profile,
            signer_trust_policy,
            None,
            None,
        )?;
        let Some(verified_bytes) = verified_sig.primary_target_xml_utf8() else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_NO_VERIFIED_ASSERTION",
            ));
        };
        let verified_assertion_xml = ScrubbedBuf::from_vec(verified_bytes.to_vec());
        let assertion = parse_assertion(verified_assertion_xml.as_slice(), &options.limits)?;

        // 2. Enforce exact allowlisted Issuer & Audience.
        if !options
            .valid_issuers
            .iter()
            .any(|iss| iss == &assertion.issuer.value)
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_UNTRUSTED_ISSUER",
            ));
        }

        // 3. Enforce Conditions presence, validity window, audience restriction, and max lifetime.
        let Some(ref cond) = assertion.conditions else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_MISSING_CONDITIONS",
            ));
        };
        let (Some(not_before), Some(not_on_or_after)) =
            (cond.not_before_unix, cond.not_on_or_after_unix)
        else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_MISSING_CONDITIONS",
            ));
        };
        if not_on_or_after < not_before
            || not_on_or_after.saturating_sub(not_before) > options.max_assertion_lifetime_secs
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::TimestampInvalid,
                "CXML_XUA_LIFETIME_EXCEEDED",
            ));
        }
        if options.evaluation_time_unix < not_before.saturating_sub(options.clock_skew_secs)
            || options.evaluation_time_unix
                >= not_on_or_after.saturating_add(options.clock_skew_secs)
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::TimestampInvalid,
                "CXML_XUA_TIME_WINDOW_INVALID",
            ));
        }
        if cond.audience_restrictions.is_empty()
            || !cond.audience_restrictions.iter().all(|ar| {
                ar.audiences
                    .iter()
                    .any(|aud| options.valid_audiences.iter().any(|allowed| allowed == aud))
            })
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_AUDIENCE_MISMATCH",
            ));
        }

        Ok(PreReplayXuaState {
            assertion,
            verified_assertion_xml,
            not_on_or_after,
        })
    }

    fn validate_post_replay(
        pre: PreReplayXuaState,
        proof: &XuaProofOfPossession<'_>,
        options: &XuaSamlValidationOptions<'_>,
    ) -> Result<ValidatedXuaAssertion, SoapSecurityError> {
        let PreReplayXuaState {
            assertion,
            verified_assertion_xml,
            ..
        } = pre;

        // 5. Parse verified assertion DOM strictly from verified bytes for HoK KeyInfo & XSPA
        //    <CodedValue code="..."/> extraction.
        let verified_doc = XmlDocument::parse(
            verified_assertion_xml.as_slice(),
            XmlDocumentOptions {
                reader_options: Utf8XmlReaderOptions {
                    max_depth: options.limits.max_depth,
                    max_document_bytes: options.limits.max_xml_bytes,
                    max_attributes_per_element: options.limits.max_attributes_per_element,
                    allow_dtd: false,
                    zero_buffers_on_drop: true,
                    ..Utf8XmlReaderOptions::default()
                },
                max_document_bytes: options.limits.max_xml_bytes,
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|e| map_dom_err(e.kind))?;

        let confirmation_method =
            verify_subject_confirmation(&verified_doc, &assertion, proof, options)?;

        // 6. Extract generic OASIS XSPA / IHE XUA attributes (preserving full coded metadata).
        let (attributes, coded_attributes) = extract_xspa_attributes(&verified_doc);
        for req_attr in &options.required_xspa_attributes {
            let has_non_empty = attributes
                .iter()
                .any(|(name, vals)| name == req_attr && vals.iter().any(|v| !v.trim().is_empty()));
            if !has_non_empty {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_XUA_MISSING_REQUIRED_ATTR",
                ));
            }
        }

        let first_val = |attr_uri: &str| -> Option<String> {
            attributes
                .iter()
                .find(|(n, _)| n == attr_uri)
                .and_then(|(_, vals)| vals.first().cloned())
        };

        let signer_thumbprint_sha256 = extract_assertion_signer_thumbprint(
            &verified_doc,
            &options.signature_profile.limits,
            options.signature_profile.minimum_rsa_key_size_bits,
        );

        Ok(ValidatedXuaAssertion {
            assertion,
            confirmation_method,
            verified_assertion_xml,
            subject_id: first_val(XSPA_SUBJECT_ID),
            organization: first_val(XSPA_ORGANIZATION),
            organization_id: first_val(XSPA_ORGANIZATION_ID),
            purpose_of_use: first_val(XSPA_PURPOSE_OF_USE),
            role: first_val(XSPA_ROLE),
            home_community_id: first_val(IHE_HOME_COMMUNITY_ID),
            attributes,
            coded_attributes,
            signer_thumbprint_sha256,
        })
    }
}

struct PreReplayXuaState {
    assertion: Saml2Assertion,
    verified_assertion_xml: ScrubbedBuf,
    not_on_or_after: i64,
}

fn verify_subject_confirmation(
    verified_doc: &XmlDocument,
    assertion: &Saml2Assertion,
    proof: &XuaProofOfPossession<'_>,
    options: &XuaSamlValidationOptions<'_>,
) -> Result<XuaConfirmedMethod, SoapSecurityError> {
    let root = verified_doc.root();
    let subject_el = root
        .first_child_element("Subject", SAML2_ASSERTION_NS)
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_XUA_MISSING_SUBJECT",
            )
        })?;

    let conf_els: Vec<_> = subject_el
        .child_elements()
        .filter(|e| {
            e.namespace_uri() == SAML2_ASSERTION_NS && e.local_name() == "SubjectConfirmation"
        })
        .collect();
    if conf_els.is_empty() {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_XUA_MISSING_CONFIRMATION",
        ));
    }

    for conf in conf_els {
        let method = conf.attribute("Method", "").unwrap_or("");
        match method {
            CM_BEARER if options.allowed_confirmations.allow_bearer => {
                if let Some(scd) =
                    conf.first_child_element("SubjectConfirmationData", SAML2_ASSERTION_NS)
                {
                    if let Some(ref exp_rec) = options.expected_recipient
                        && scd.attribute("Recipient", "") != Some(exp_rec.as_str())
                    {
                        continue;
                    }
                    if let Some(ref exp_irt) = options.expected_in_response_to
                        && scd.attribute("InResponseTo", "") != Some(exp_irt.as_str())
                    {
                        continue;
                    }
                }
                return Ok(XuaConfirmedMethod::Bearer);
            }
            CM_HOLDER_OF_KEY if options.allowed_confirmations.allow_holder_of_key => {
                let Some(scd) =
                    conf.first_child_element("SubjectConfirmationData", SAML2_ASSERTION_NS)
                else {
                    continue;
                };
                let Some(ki_el) = scd.first_child_element("KeyInfo", XMLDSIG_NS) else {
                    continue;
                };
                let mut b64_budget = options.signature_profile.limits.max_decoded_base64_bytes;
                let parsed_ki = XmlKeyInfoMatcher::parse_key_info_element(
                    ki_el,
                    &options.signature_profile.limits,
                    options.signature_profile.minimum_rsa_key_size_bits,
                    &mut b64_budget,
                )?;

                // 1. Check mutual-TLS client certificate proof-of-possession.
                if options.allow_hok_via_tls_client_cert {
                    if let Some(tls_der) = proof.tls_client_cert_der
                        && XmlKeyInfoMatcher::matches_certificate_der(
                            &parsed_ki,
                            tls_der,
                            options.hok_match_mode,
                        )?
                    {
                        return Ok(XuaConfirmedMethod::HolderOfKeyTls);
                    }
                    if let Some(tls_sha256) = proof.tls_client_cert_sha256
                        && let Some(primary_der) = parsed_ki.raw_certificates_der.first()
                    {
                        let ki_sha = digest(&SHA256, primary_der.as_slice());
                        if verify_slices_are_equal(ki_sha.as_ref(), tls_sha256).is_ok() {
                            return Ok(XuaConfirmedMethod::HolderOfKeyTls);
                        }
                    }
                }

                // 2. Check outer SOAP message signing key/certificate proof-of-possession.
                if options.allow_hok_via_soap_signature {
                    if let Some(soap_der) = proof.soap_message_signer_cert_der
                        && XmlKeyInfoMatcher::matches_certificate_der(
                            &parsed_ki,
                            soap_der,
                            options.hok_match_mode,
                        )?
                    {
                        return Ok(XuaConfirmedMethod::HolderOfKeySoapSignature);
                    }
                    if let Some(soap_pk) = proof.soap_message_signer_public_key
                        && XmlKeyInfoMatcher::matches_public_key(&parsed_ki, soap_pk)?
                    {
                        return Ok(XuaConfirmedMethod::HolderOfKeySoapSignature);
                    }
                }

                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_XUA_HOK_PROOF_FAILED",
                ));
            }
            CM_SENDER_VOUCHES if options.allowed_confirmations.allow_sender_vouches => {
                if !proof
                    .signed_assertion_ids
                    .iter()
                    .any(|id| id == &assertion.id)
                {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_XUA_SV_NOT_ATTESTED",
                    ));
                }
                if let Some(attesting_policy) = options.sender_vouches_attesting_trust_policy {
                    let Some(soap_cert_der) = proof.soap_message_signer_cert_der else {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_XUA_SV_UNTRUSTED_ATTESTER",
                        ));
                    };
                    let ki = XmlKeyInfo::from_certificates(vec![soap_cert_der.to_vec()]);
                    let trusted = attesting_policy.resolve_verification_keys(&ki)?;
                    if trusted.is_empty() {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_XUA_SV_UNTRUSTED_ATTESTER",
                        ));
                    }
                }
                return Ok(XuaConfirmedMethod::SenderVouches);
            }
            _ => {}
        }
    }

    Err(SoapSecurityError::new(
        SoapSecurityFailureKind::SecurityViolation,
        "CXML_XUA_CONFIRMATION_REJECTED",
    ))
}

#[allow(clippy::type_complexity)]
fn extract_xspa_attributes(
    doc: &XmlDocument,
) -> (
    Vec<(String, Vec<String>)>,
    Vec<(String, Vec<CodedAttributeValue>)>,
) {
    let mut flat_out: Vec<(String, Vec<String>)> = Vec::new();
    let mut coded_out: Vec<(String, Vec<CodedAttributeValue>)> = Vec::new();

    for stmt in doc.root().child_elements() {
        if stmt.namespace_uri() != SAML2_ASSERTION_NS || stmt.local_name() != "AttributeStatement" {
            continue;
        }
        for attr in stmt.child_elements() {
            if attr.namespace_uri() != SAML2_ASSERTION_NS || attr.local_name() != "Attribute" {
                continue;
            }
            let Some(name) = attr.attribute("Name", "") else {
                continue;
            };
            let mut vals = Vec::new();
            let mut coded_vals = Vec::new();
            for av in attr.child_elements() {
                if av.namespace_uri() != SAML2_ASSERTION_NS || av.local_name() != "AttributeValue" {
                    continue;
                }
                let mut found_coded_in_av = false;
                for coded_el in av.child_elements() {
                    if let Some(code) = coded_el.attribute("code", "") {
                        let code_trimmed = code.trim();
                        if !code_trimmed.is_empty() {
                            found_coded_in_av = true;
                            vals.push(code_trimmed.to_owned());
                            let non_empty_attr = |attr_name: &str| -> Option<String> {
                                coded_el
                                    .attribute(attr_name, "")
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                            };
                            let ns = coded_el.namespace_uri();
                            coded_vals.push(CodedAttributeValue {
                                code: code_trimmed.to_owned(),
                                code_system: non_empty_attr("codeSystem"),
                                code_system_name: non_empty_attr("codeSystemName"),
                                display_name: non_empty_attr("displayName"),
                                element_local_name: coded_el.local_name().to_owned(),
                                element_namespace: (!ns.is_empty()).then(|| ns.to_owned()),
                            });
                        }
                    }
                }
                if found_coded_in_av {
                    continue;
                }
                let text = av.inner_text();
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    vals.push(trimmed.to_owned());
                }
            }
            if let Some((_, existing)) = flat_out.iter_mut().find(|(n, _)| n == name) {
                existing.extend(vals);
            } else {
                flat_out.push((name.to_owned(), vals));
            }
            if !coded_vals.is_empty() {
                if let Some((_, existing)) = coded_out.iter_mut().find(|(n, _)| n == name) {
                    existing.extend(coded_vals);
                } else {
                    coded_out.push((name.to_owned(), coded_vals));
                }
            }
        }
    }
    (flat_out, coded_out)
}

fn extract_assertion_signer_thumbprint(
    verified_doc: &XmlDocument,
    limits: &corexml_crypto::XmlSecurityLimits,
    min_rsa_bits: usize,
) -> Option<String> {
    let sig_el = verified_doc
        .root()
        .first_child_element("Signature", XMLDSIG_NS)?;
    let ki_el = sig_el.first_child_element("KeyInfo", XMLDSIG_NS)?;
    let mut b64_budget = limits.max_decoded_base64_bytes;
    let parsed =
        XmlKeyInfoMatcher::parse_key_info_element(ki_el, limits, min_rsa_bits, &mut b64_budget)
            .ok()?;
    parsed
        .raw_certificates_der
        .first()
        .map(|der| sha256_hex_upper(der.as_slice()))
}
