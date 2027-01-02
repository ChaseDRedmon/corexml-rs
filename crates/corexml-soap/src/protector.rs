//! Multi-reference WS-Security 1.1.1 SOAP protector & validator (`WsSecuritySoapProtector`)
//! supporting Body + Timestamp + WS-Addressing header coverage, OASIS `STR-Transform`
//! (`#STR-Transform`), WS-I BSP 1.1 checks, `Sign-then-Encrypt` / `Decrypt-then-Verify`,
//! canonical dispatch envelope reconstruction (`strip_verified_security_header`), and
//! privacy-safe [`SoapSecurityAuditEvent`] emission.

use std::collections::HashMap;
use std::fmt;
use std::time::Instant;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalization_algorithm_uri,
    canonicalize_element,
};
use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlProcessingFailureKind, decode_strict_base64_budgeted, parse_xsd_datetime,
};
use corexml_crypto::{
    AsyncXmlDigestSigner, XmlAsyncReplayCache, XmlDecryptionKeyResolver, XmlDecryptionOptions,
    XmlDigestAlgorithm, XmlDigestSigner, XmlEncryptionMode, XmlEncryptionOptions,
    XmlEncryptionRecipient, XmlKeyInfoMatcher, XmlReplayCheckOutcome, XmlSignatureAlgorithm,
    XmlSigningInput, XmlTrustPolicy, c14n_algorithm_from_uri, compute_replay_key_sha256,
    decrypt_xml_document, encrypt_xml_element_by_id,
};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};

use crate::audit::{SoapSecurityAuditEvent, SoapSecurityAuditSink, emit_audit, sha256_hex_upper};
use crate::constants::{
    BASE64_ENCODING_TYPE, SAML2_ASSERTION_NS, SAML2_ID_VALUE_TYPE, SOAP11_NS, SOAP12_NS,
    STR_TRANSFORM_URI, WSA_NS, WSSE_NS, WSU_NS, X509_V3_TOKEN_TYPE, XMLDSIG_NS, XMLENC_NS,
};
use crate::envelope::{SoapEnvelopeLimits, SoapVersion, WsAddressingHeaders, parse_soap_envelope};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};
use crate::pipeline::{
    SOAP_1_2_ROLE_NEXT, SOAP_1_2_ROLE_NONE, SOAP_1_2_ROLE_ULTIMATE_RECEIVER, strip_xml_decl_str,
};
use crate::ws_security::{
    AuthenticatedWsSecurityContext, SoapReplayCache, WsSecuritySoapProfile, format_rfc3339_utc,
};
use crate::xua::{
    ValidatedXuaAssertion, XuaProofOfPossession, XuaSamlAssertionValidator,
    XuaSamlValidationOptions,
};

const PLACEHOLDER_SIG: &str = "COREXML_SOAP_SIG_PLACEHOLDER";
const SOAP_1_1_ACTOR_NEXT: &str = "http://schemas.xmlsoap.org/soap/actor/next";

/// Owned, zero-on-drop result of [`WsSecuritySoapProtector::validate`] or
/// [`WsSecuritySoapProtector::validate_async`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSoapEnvelope {
    /// Authenticated WS-Security context (SOAP version, addressing, timestamps, verified envelope).
    pub context: AuthenticatedWsSecurityContext,
    /// Exact canonical verified `<s:Body>` UTF-8 bytes from the verified XMLDSig selection
    /// (or canonicalized `<s:Body>` in XUA-only mode).
    pub verified_body_xml: ScrubbedBuf,
    /// Exact canonical verified WS-Addressing header element UTF-8 bytes.
    pub verified_header_elements_xml: Vec<ScrubbedBuf>,
    /// All `<ds:Reference/@URI>` values verified by the signature (including `#...` and `cid:...`).
    pub verified_reference_uris: Vec<String>,
    /// SAML 2.0 assertion IDs directly bound via verified `#STR-Transform` or `#ID` references.
    pub signed_saml_assertion_ids: Vec<String>,
    /// Verified outer SOAP XMLDSig signature algorithm (`None` in XUA-only mode without an outer
    /// message signature).
    pub signature_algorithm: Option<XmlSignatureAlgorithm>,
    /// Uppercase hexadecimal SHA-256 thumbprint of the verified signer X.509 certificate, if any.
    pub signer_thumbprint_sha256: Option<String>,
    /// Verified signer leaf DER certificate bytes, if embedded in `<ds:KeyInfo>` or BST.
    pub signer_certificate_der: Option<Vec<u8>>,
    /// Verified embedded XUA SAML 2.0 assertion, when XUA validation was configured.
    pub validated_xua: Option<ValidatedXuaAssertion>,
    /// Canonical verified `<wsse:Security>` element bytes (used when retaining security header).
    canonical_security_header_xml: Option<ScrubbedBuf>,
}

impl ValidatedSoapEnvelope {
    /// Reconstructs a clean canonical UTF-8 SOAP envelope ready for downstream service dispatch.
    ///
    /// Contains strictly the SOAP namespace declaration, canonical verified WS-Addressing headers,
    /// optionally the canonicalized `<wsse:Security>` header when `strip_verified_security_header`
    /// is `false`, and the canonical verified `<s:Body>` — eliminating untrusted headers and
    /// ancestor namespace smuggling.
    pub fn create_dispatch_envelope_utf8(
        &self,
        strip_verified_security_header: bool,
    ) -> Result<ScrubbedBuf, SoapSecurityError> {
        let env_open: &[u8] = match self.context.soap_version {
            SoapVersion::Soap11 => {
                br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">"#
            }
            SoapVersion::Soap12 => {
                br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">"#
            }
        };
        let include_sec =
            !strip_verified_security_header && self.canonical_security_header_xml.is_some();
        let has_headers = !self.verified_header_elements_xml.is_empty() || include_sec;

        let mut cap = env_open
            .len()
            .saturating_add(self.verified_body_xml.len())
            .saturating_add(64);
        for h in &self.verified_header_elements_xml {
            cap = cap.saturating_add(h.len());
        }
        if include_sec && let Some(ref sec) = self.canonical_security_header_xml {
            cap = cap.saturating_add(sec.len());
        }

        let mut out = ScrubbedBuf::with_capacity(cap);
        out.extend_from_slice(env_open);
        if has_headers {
            out.extend_from_slice(b"<s:Header>");
            for h in &self.verified_header_elements_xml {
                out.extend_from_slice(h.as_slice());
            }
            if include_sec && let Some(ref sec) = self.canonical_security_header_xml {
                out.extend_from_slice(sec.as_slice());
            }
            out.extend_from_slice(b"</s:Header>");
        }
        out.extend_from_slice(self.verified_body_xml.as_slice());
        out.extend_from_slice(b"</s:Envelope>");
        Ok(out)
    }
}

/// Outbound configuration for [`WsSecuritySoapProtector::protect`].
pub struct WsSecurityProtectRequest<'a> {
    /// Target SOAP version.
    pub version: SoapVersion,
    /// Outbound WS-Addressing 1.0 headers.
    pub addressing: &'a WsAddressingHeaders,
    /// `<wsu:Created>` timestamp (UTC Unix seconds).
    pub created_unix: i64,
    /// `<wsu:Expires>` timestamp (UTC Unix seconds).
    pub expires_unix: i64,
    /// When `true` (recommended), signs present `a:Action`, `a:To`, `a:MessageID`, and
    /// `a:RelatesTo` headers individually alongside `<wsu:Timestamp>` and `<s:Body>`.
    pub sign_wsa_headers: bool,
    /// When `true`, emits a `<wsse:BinarySecurityToken>` (X.509v3) + `<wsse:SecurityTokenReference>`
    /// and covers the STR with an OASIS `#STR-Transform` reference inside `<ds:Signature>`.
    pub sign_str_token_reference: bool,
    /// Optional pre-signed `<saml:Assertion>` XML embedded inside `<wsse:Security>`.
    pub embedded_saml_assertion_xml: Option<&'a str>,
    /// Optional SAML 2.0 assertion `ID` to bind via `<wsse:SecurityTokenReference>` +
    /// `#STR-Transform` (`#SAMLID` `KeyIdentifier`) for Sender-Vouches attestation.
    pub sign_embedded_saml_assertion_id: Option<&'a str>,
    /// Outbound XMLDSig signer.
    pub signer: &'a dyn XmlDigestSigner,
    /// Digest algorithm for XMLDSig references.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Optional recipient for `Sign-then-Encrypt` over `<s:Body>` content.
    pub encrypt_recipient: Option<&'a XmlEncryptionRecipient>,
    /// Optional XML Encryption 1.1 options.
    pub encrypt_options: Option<&'a XmlEncryptionOptions>,
    /// Envelope resource limits.
    pub limits: SoapEnvelopeLimits,
}

impl fmt::Debug for WsSecurityProtectRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSecurityProtectRequest")
            .field("version", &self.version)
            .field("sign_wsa_headers", &self.sign_wsa_headers)
            .field("sign_str_token_reference", &self.sign_str_token_reference)
            .field("has_saml", &self.embedded_saml_assertion_xml.is_some())
            .field("has_encrypt", &self.encrypt_recipient.is_some())
            .finish()
    }
}

/// Async outbound configuration for [`WsSecuritySoapProtector::protect_async`].
pub struct WsSecurityAsyncProtectRequest<'a> {
    /// Target SOAP version.
    pub version: SoapVersion,
    /// Outbound WS-Addressing 1.0 headers.
    pub addressing: &'a WsAddressingHeaders,
    /// `<wsu:Created>` timestamp (UTC Unix seconds).
    pub created_unix: i64,
    /// `<wsu:Expires>` timestamp (UTC Unix seconds).
    pub expires_unix: i64,
    /// When `true` (recommended), signs present `a:Action`, `a:To`, `a:MessageID`, and
    /// `a:RelatesTo` headers individually alongside `<wsu:Timestamp>` and `<s:Body>`.
    pub sign_wsa_headers: bool,
    /// When `true`, emits a `<wsse:BinarySecurityToken>` (X.509v3) + `<wsse:SecurityTokenReference>`
    /// and covers the STR with an OASIS `#STR-Transform` reference inside `<ds:Signature>`.
    pub sign_str_token_reference: bool,
    /// Optional pre-signed `<saml:Assertion>` XML embedded inside `<wsse:Security>`.
    pub embedded_saml_assertion_xml: Option<&'a str>,
    /// Optional SAML 2.0 assertion `ID` to bind via `<wsse:SecurityTokenReference>` +
    /// `#STR-Transform` (`#SAMLID` `KeyIdentifier`) for Sender-Vouches attestation.
    pub sign_embedded_saml_assertion_id: Option<&'a str>,
    /// Outbound async XMLDSig signer (e.g., KMS/HSM signer).
    pub signer: &'a dyn AsyncXmlDigestSigner,
    /// Digest algorithm for XMLDSig references.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Optional recipient for `Sign-then-Encrypt` over `<s:Body>` content.
    pub encrypt_recipient: Option<&'a XmlEncryptionRecipient>,
    /// Optional XML Encryption 1.1 options.
    pub encrypt_options: Option<&'a XmlEncryptionOptions>,
    /// Envelope resource limits.
    pub limits: SoapEnvelopeLimits,
}

impl fmt::Debug for WsSecurityAsyncProtectRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSecurityAsyncProtectRequest")
            .field("version", &self.version)
            .field("sign_wsa_headers", &self.sign_wsa_headers)
            .field("sign_str_token_reference", &self.sign_str_token_reference)
            .field("has_saml", &self.embedded_saml_assertion_xml.is_some())
            .field("has_encrypt", &self.encrypt_recipient.is_some())
            .finish()
    }
}

/// Inbound validation options for [`WsSecuritySoapProtector::validate`] and
/// [`WsSecuritySoapProtector::validate_async`].
pub struct WsSecurityValidateRequest<'a> {
    /// Security profile controlling SOAP version, BSP 1.1, encryption, and crypto minimums.
    pub profile: &'a WsSecuritySoapProfile,
    /// Trust policy verifying the SOAP XMLDSig signer.
    pub signer_trust_policy: &'a dyn XmlTrustPolicy,
    /// Optional decryption key resolver (`Decrypt-then-Verify`).
    pub decryption_resolver: Option<&'a dyn XmlDecryptionKeyResolver>,
    /// Optional SHA-256 replay cache.
    pub replay_cache: Option<&'a dyn SoapReplayCache>,
    /// Optional privacy-safe audit telemetry sink.
    pub audit_sink: Option<&'a dyn SoapSecurityAuditSink>,
    /// Require `<a:Action>` header to be covered by the verified signature (default `true`).
    pub require_wsa_action_signed: bool,
    /// Require `<a:To>` header to be covered by the verified signature when present.
    pub require_wsa_to_signed: bool,
    /// Require `<a:MessageID>` header to be covered by the verified signature when present.
    pub require_wsa_message_id_signed: bool,
    /// Optional SOAP 1.2 `s:role` (or SOAP 1.1 `s:actor`) URI selecting which `<wsse:Security>`
    /// header block this node processes. When `None` (default), matches the ultimate receiver
    /// (no role attribute, `.../role/ultimateReceiver`, or `.../role/next`), allowing sibling
    /// `<wsse:Security>` headers targeted at distinct roles.
    pub target_security_role: Option<String>,
    /// Require an outer SOAP message `<ds:Signature>` direct child of `<wsse:Security>`
    /// (default `true`). Set `false` for transport-secured XUA-only profiles (e.g., mTLS +
    /// signed `<saml:Assertion>`); note that any outer `<ds:Signature>` that IS present is
    /// still cryptographically verified, and XUA validation MUST be configured when `false`.
    pub require_message_signature: bool,
    /// Require a `<wsu:Timestamp>` child in `<wsse:Security>` (default `true`). When `false`
    /// (typically paired with `require_message_signature: false`), a present timestamp is still
    /// validated against clock skew.
    pub require_timestamp: bool,
    /// Optional trust policy verifying an embedded `<saml:Assertion>` inside `<wsse:Security>`.
    pub xua_trust_policy: Option<&'a dyn XmlTrustPolicy>,
    /// Optional proof-of-possession evidence (e.g., mTLS client cert) merged with outer SOAP
    /// signature evidence when validating an embedded XUA SAML 2.0 assertion.
    pub xua_proof: Option<&'a XuaProofOfPossession<'a>>,
    /// Optional XUA SAML 2.0 validation options (required whenever `xua_trust_policy` is set).
    pub xua_options: Option<&'a XuaSamlValidationOptions<'a>>,
    /// Current UTC Unix timestamp in seconds.
    pub now_unix: i64,
}

impl<'a> WsSecurityValidateRequest<'a> {
    /// Creates a fail-closed [`WsSecurityValidateRequest`] with a required synchronous
    /// [`SoapReplayCache`] bound up front (recommended for all synchronous `validate` callers).
    #[must_use]
    pub fn with_replay_cache(
        profile: &'a WsSecuritySoapProfile,
        signer_trust_policy: &'a dyn XmlTrustPolicy,
        replay_cache: &'a dyn SoapReplayCache,
        now_unix: i64,
    ) -> Self {
        let mut req = Self::new(profile, signer_trust_policy, now_unix);
        req.replay_cache = Some(replay_cache);
        req
    }

    /// Creates a [`WsSecurityValidateRequest`] with strict default settings (outer message
    /// signature, timestamp, and `wsa:Action` signing required; ultimate-receiver role).
    ///
    /// Prefer [`Self::with_replay_cache`] for synchronous `validate(...)` calls; use `new(...)`
    /// when passing an [`corexml_crypto::XmlAsyncReplayCache`] to `validate_async(...)`.
    #[must_use]
    pub fn new(
        profile: &'a WsSecuritySoapProfile,
        signer_trust_policy: &'a dyn XmlTrustPolicy,
        now_unix: i64,
    ) -> Self {
        Self {
            profile,
            signer_trust_policy,
            decryption_resolver: None,
            // corexml-lint: allow(CXML5013) -- callers supply a sync `replay_cache` or pass an `XmlAsyncReplayCache` to `validate_async`
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: true,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            target_security_role: None,
            require_message_signature: true,
            require_timestamp: true,
            xua_trust_policy: None,
            xua_proof: None,
            xua_options: None,
            now_unix,
        }
    }
}

impl fmt::Debug for WsSecurityValidateRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSecurityValidateRequest")
            .field("allow_soap11", &self.profile.allow_soap11)
            .field("bsp11", &self.profile.bsp11_compliance)
            .field("require_wsa_action_signed", &self.require_wsa_action_signed)
            .field("require_message_signature", &self.require_message_signature)
            .field("require_timestamp", &self.require_timestamp)
            .field("target_security_role", &self.target_security_role)
            .field("has_xua", &self.xua_trust_policy.is_some())
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

/// Additional `cid:` reference emitted during attachment-aware multi-reference signing.
pub(crate) struct ExtraCidReference<'a> {
    pub(crate) uri: &'a str,
    pub(crate) transform_uri: Option<&'a str>,
    pub(crate) digest_b64: String,
}

/// Verification callback context for `cid:` references inside [`WsSecuritySoapProtector`].
pub(crate) struct CidVerifyExpectation<'a> {
    pub(crate) required_transform_uri: Option<&'a str>,
    pub(crate) expected_digests: &'a HashMap<String, Vec<u8>>,
}

/// Bounded multi-reference WS-Security 1.1.1 SOAP message protector and validator.
#[derive(Debug, Clone, Copy, Default)]
pub struct WsSecuritySoapProtector;

impl WsSecuritySoapProtector {
    /// Protects an outbound SOAP envelope using multi-reference XMLDSig (Body + Timestamp +
    /// WSA headers + optional `#STR-Transform` references) and optional `Sign-then-Encrypt`
    /// over `<s:Body>` content.
    pub fn protect(
        body_inner_xml: &str,
        req: &WsSecurityProtectRequest<'_>,
    ) -> Result<ScrubbedBuf, SoapSecurityError> {
        Self::protect_with_extra_cids(body_inner_xml, req, &[])
    }

    /// Asynchronously protects an outbound SOAP envelope using multi-reference XMLDSig with an
    /// [`AsyncXmlDigestSigner`] (e.g., HSM/KMS) and optional `Sign-then-Encrypt` over `<s:Body>`.
    pub async fn protect_async(
        body_inner_xml: &str,
        req: &WsSecurityAsyncProtectRequest<'_>,
    ) -> Result<ScrubbedBuf, SoapSecurityError> {
        let cert_chain = effective_x509_chain(
            req.signer.x509_certificate_chain_der(),
            req.signer.x509_certificate_der(),
        );
        let prepared = prepare_multiref_protect(
            body_inner_xml,
            req.version,
            req.addressing,
            req.created_unix,
            req.expires_unix,
            req.sign_wsa_headers,
            req.sign_str_token_reference,
            req.embedded_saml_assertion_xml,
            req.sign_embedded_saml_assertion_id,
            req.signer.algorithm(),
            &cert_chain,
            req.digest_algorithm,
            &req.limits,
            &[],
        )?;
        let si_digest = prepared
            .sig_alg
            .digest_algorithm()
            .digest_bytes(prepared.canonical_si.as_slice());
        let sig_bytes = req
            .signer
            .sign_signed_info_async(XmlSigningInput {
                algorithm: prepared.sig_alg,
                canonical_signed_info: prepared.canonical_si.as_slice(),
                digest: si_digest.as_slice(),
            })
            .await?;
        let signed = finalize_placeholder(&prepared.spliced, sig_bytes.as_slice())?;
        maybe_encrypt_body(signed, req.encrypt_recipient, req.encrypt_options)
    }

    pub(crate) fn protect_with_extra_cids(
        body_inner_xml: &str,
        req: &WsSecurityProtectRequest<'_>,
        extra_cids: &[ExtraCidReference<'_>],
    ) -> Result<ScrubbedBuf, SoapSecurityError> {
        let cert_chain = effective_x509_chain(
            req.signer.x509_certificate_chain_der(),
            req.signer.x509_certificate_der(),
        );
        let prepared = prepare_multiref_protect(
            body_inner_xml,
            req.version,
            req.addressing,
            req.created_unix,
            req.expires_unix,
            req.sign_wsa_headers,
            req.sign_str_token_reference,
            req.embedded_saml_assertion_xml,
            req.sign_embedded_saml_assertion_id,
            req.signer.algorithm(),
            &cert_chain,
            req.digest_algorithm,
            &req.limits,
            extra_cids,
        )?;
        let si_digest = prepared
            .sig_alg
            .digest_algorithm()
            .digest_bytes(prepared.canonical_si.as_slice());
        let sig_bytes = req.signer.sign_signed_info(XmlSigningInput {
            algorithm: prepared.sig_alg,
            canonical_signed_info: prepared.canonical_si.as_slice(),
            digest: si_digest.as_slice(),
        })?;
        let signed = finalize_placeholder(&prepared.spliced, sig_bytes.as_slice())?;
        maybe_encrypt_body(signed, req.encrypt_recipient, req.encrypt_options)
    }

    /// Validates an inbound multi-reference SOAP envelope (`Decrypt-then-Verify`, BSP 1.1 checks,
    /// `#STR-Transform` resolution, strict Body/Timestamp/WSA part coverage, role-scoped
    /// `<wsse:Security>` filtering, optional XUA-only mode, replay protection, and privacy-safe
    /// audit telemetry).
    pub fn validate(
        utf8_xml: &[u8],
        req: &WsSecurityValidateRequest<'_>,
    ) -> Result<ValidatedSoapEnvelope, SoapSecurityError> {
        Self::validate_with_cids(utf8_xml, req, None)
    }

    /// Asynchronously validates an inbound SOAP envelope using an optional distributed
    /// [`XmlAsyncReplayCache`] for both SOAP `MessageID` and embedded XUA SAML 2.0 assertion
    /// replay protection.
    pub async fn validate_async(
        utf8_xml: &[u8],
        req: &WsSecurityValidateRequest<'_>,
        async_replay_cache: Option<&dyn XmlAsyncReplayCache>,
    ) -> Result<ValidatedSoapEnvelope, SoapSecurityError> {
        let started = Instant::now();
        let res = async {
            let mut state = Self::validate_core(utf8_xml, req, None)?;
            let skew = req.profile.max_clock_skew_seconds;

            // Validate embedded XUA SAML 2.0 assertion BEFORE recording any SOAP MessageID
            // replay key, so an invalid/untrusted XUA assertion cannot burn the SOAP replay slot.
            let pending_xua = if let (Some(xua_trust), Some(xua_opts)) =
                (req.xua_trust_policy, req.xua_options)
            {
                let Some(ref saml_bytes) = state.embedded_saml_xml else {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_WSSEC_MISSING_XUA_ASSERTION",
                    ));
                };
                let xua_started = Instant::now();
                let proof = merge_xua_proof(req.xua_proof, &state.envelope);
                let validated_res = XuaSamlAssertionValidator::validate_without_replay(
                    saml_bytes.as_slice(),
                    xua_trust,
                    &proof,
                    xua_opts,
                );
                match validated_res {
                    Ok((xua, xua_replay_expiry)) => {
                        Some((xua, xua_replay_expiry, xua_opts, xua_started))
                    }
                    Err(err) => {
                        let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> =
                            Err(err.clone());
                        XuaSamlAssertionValidator::emit_audit_outcome(
                            req.audit_sink,
                            xua_opts.evaluation_time_unix,
                            xua_started,
                            &audit_res,
                        );
                        return Err(err);
                    }
                }
            } else {
                None
            };

            // Both outer SOAP and embedded XUA cryptographic/structural/PoP checks succeeded.
            // Commit SOAP MessageID replay key first so a replayed SOAP envelope never burns
            // a fresh XUA assertion ID.
            if let Some(ref mid) = state.envelope.context.message_id {
                let replay_expiry = if state.envelope.context.expires_unix > 0 {
                    state.envelope.context.expires_unix.saturating_add(skew)
                } else {
                    req.now_unix.saturating_add(300).saturating_add(skew)
                };
                if let Some(cache) = async_replay_cache {
                    let key = compute_replay_key_sha256("soap", &[mid]);
                    let outcome = cache
                        .check_and_record_async(key, replay_expiry, req.now_unix)
                        .await?;
                    if outcome == XmlReplayCheckOutcome::Replayed {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::ReplayDetected,
                            "CXML_SOAP_REPLAY_DETECTED",
                        ));
                    }
                } else if let Some(sync_cache) = req.replay_cache {
                    sync_cache.check_and_record(mid, replay_expiry, req.now_unix)?;
                }
            }

            if let Some((xua, xua_replay_expiry, xua_opts, xua_started)) = pending_xua {
                let xua_replay_res: Result<(), SoapSecurityError> =
                    if let Some(cache) = async_replay_cache {
                        let key = compute_replay_key_sha256("xua", &[&xua.assertion.id]);
                        match cache
                            .check_and_record_async(
                                key,
                                xua_replay_expiry,
                                xua_opts.evaluation_time_unix,
                            )
                            .await
                        {
                            Ok(XmlReplayCheckOutcome::Replayed) => Err(SoapSecurityError::new(
                                SoapSecurityFailureKind::ReplayDetected,
                                "CXML_XUA_REPLAY_DETECTED",
                            )),
                            Ok(XmlReplayCheckOutcome::Accepted) => Ok(()),
                            Err(e) => Err(e.into()),
                        }
                    } else if let Some(sync_cache) = req.replay_cache {
                        sync_cache.check_and_record(
                            &xua.assertion.id,
                            xua_replay_expiry,
                            xua_opts.evaluation_time_unix,
                        )
                    } else {
                        Ok(())
                    };

                if let Err(err) = xua_replay_res {
                    let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> =
                        Err(err.clone());
                    XuaSamlAssertionValidator::emit_audit_outcome(
                        req.audit_sink,
                        xua_opts.evaluation_time_unix,
                        xua_started,
                        &audit_res,
                    );
                    return Err(err);
                }

                let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> = Ok(xua.clone());
                XuaSamlAssertionValidator::emit_audit_outcome(
                    req.audit_sink,
                    xua_opts.evaluation_time_unix,
                    xua_started,
                    &audit_res,
                );
                state.envelope.context.verified_xua_assertion_id = Some(xua.assertion.id.clone());
                state.envelope.validated_xua = Some(xua);
            }

            Ok(state.envelope)
        }
        .await;
        Self::emit_validate_audit(req, started, &res);
        res
    }

    pub(crate) fn validate_with_cids(
        utf8_xml: &[u8],
        req: &WsSecurityValidateRequest<'_>,
        cid_expectation: Option<&CidVerifyExpectation<'_>>,
    ) -> Result<ValidatedSoapEnvelope, SoapSecurityError> {
        let started = Instant::now();
        let res = Self::validate_inner(utf8_xml, req, cid_expectation);
        Self::emit_validate_audit(req, started, &res);
        res
    }

    fn emit_validate_audit(
        req: &WsSecurityValidateRequest<'_>,
        started: Instant,
        res: &Result<ValidatedSoapEnvelope, SoapSecurityError>,
    ) {
        match res {
            Ok(val) => {
                let replay_hash = val
                    .context
                    .message_id
                    .as_deref()
                    .map(|m| sha256_hex_upper(m.as_bytes()));
                emit_audit(
                    req.audit_sink,
                    SoapSecurityAuditEvent {
                        component: "ws-security",
                        operation: "validate",
                        succeeded: true,
                        stage: "accepted",
                        failure_kind: None,
                        failure_code: None,
                        endpoint_path: None,
                        algorithm_uri: val.signature_algorithm.map(|a| a.uri()),
                        security_tier: val.signature_algorithm.map(|a| a.security_tier()),
                        signer_thumbprint_sha256: val.signer_thumbprint_sha256.clone(),
                        replay_key_hash_sha256: replay_hash,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: req.now_unix,
                    },
                );
            }
            Err(err) => {
                let stage = match err.kind {
                    SoapSecurityFailureKind::ReplayDetected => "replay",
                    SoapSecurityFailureKind::TimestampInvalid
                    | SoapSecurityFailureKind::Bsp11Violation => "timestamp",
                    _ => "validate",
                };
                emit_audit(
                    req.audit_sink,
                    SoapSecurityAuditEvent {
                        component: "ws-security",
                        operation: "validate",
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
                        timestamp_unix: req.now_unix,
                    },
                );
            }
        }
    }

    fn validate_inner(
        utf8_xml: &[u8],
        req: &WsSecurityValidateRequest<'_>,
        cid_expectation: Option<&CidVerifyExpectation<'_>>,
    ) -> Result<ValidatedSoapEnvelope, SoapSecurityError> {
        let mut state = Self::validate_core(utf8_xml, req, cid_expectation)?;
        let skew = req.profile.max_clock_skew_seconds;

        // Validate embedded XUA SAML 2.0 assertion BEFORE recording SOAP MessageID replay key.
        let pending_xua =
            if let (Some(xua_trust), Some(xua_opts)) = (req.xua_trust_policy, req.xua_options) {
                let Some(ref saml_bytes) = state.embedded_saml_xml else {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_WSSEC_MISSING_XUA_ASSERTION",
                    ));
                };
                let xua_started = Instant::now();
                let proof = merge_xua_proof(req.xua_proof, &state.envelope);
                match XuaSamlAssertionValidator::validate_without_replay(
                    saml_bytes.as_slice(),
                    xua_trust,
                    &proof,
                    xua_opts,
                ) {
                    Ok((xua, xua_replay_expiry)) => {
                        Some((xua, xua_replay_expiry, xua_opts, xua_started))
                    }
                    Err(err) => {
                        let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> =
                            Err(err.clone());
                        XuaSamlAssertionValidator::emit_audit_outcome(
                            req.audit_sink,
                            xua_opts.evaluation_time_unix,
                            xua_started,
                            &audit_res,
                        );
                        return Err(err);
                    }
                }
            } else {
                None
            };

        // Replay protection over verified MessageID (only after both SOAP + XUA pass).
        if let Some(cache) = req.replay_cache
            && let Some(ref mid) = state.envelope.context.message_id
        {
            let replay_expiry = if state.envelope.context.expires_unix > 0 {
                state.envelope.context.expires_unix.saturating_add(skew)
            } else {
                req.now_unix.saturating_add(300).saturating_add(skew)
            };
            cache.check_and_record(mid, replay_expiry, req.now_unix)?;
        }

        // Commit XUA Assertion/@ID replay key only after SOAP MessageID replay check succeeds.
        if let Some((xua, xua_replay_expiry, xua_opts, xua_started)) = pending_xua {
            if let Some(cache) = req.replay_cache
                && let Err(err) = cache.check_and_record(
                    &xua.assertion.id,
                    xua_replay_expiry,
                    xua_opts.evaluation_time_unix,
                )
            {
                let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> = Err(err.clone());
                XuaSamlAssertionValidator::emit_audit_outcome(
                    req.audit_sink,
                    xua_opts.evaluation_time_unix,
                    xua_started,
                    &audit_res,
                );
                return Err(err);
            }
            let audit_res: Result<ValidatedXuaAssertion, SoapSecurityError> = Ok(xua.clone());
            XuaSamlAssertionValidator::emit_audit_outcome(
                req.audit_sink,
                xua_opts.evaluation_time_unix,
                xua_started,
                &audit_res,
            );
            state.envelope.context.verified_xua_assertion_id = Some(xua.assertion.id.clone());
            state.envelope.validated_xua = Some(xua);
        }

        Ok(state.envelope)
    }

    fn validate_core(
        utf8_xml: &[u8],
        req: &WsSecurityValidateRequest<'_>,
        cid_expectation: Option<&CidVerifyExpectation<'_>>,
    ) -> Result<CoreValidateResult, SoapSecurityError> {
        req.profile.limits.validate()?;
        if utf8_xml.len() > req.profile.limits.max_envelope_bytes {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_SOAP_LIMIT_BYTES",
            ));
        }

        // Preliminary bounded parse: check SOAP version and whether <s:Body> holds EncryptedData.
        let pre = parse_dom_bounded(utf8_xml, &req.profile.limits)?;
        let soap_ns = pre.root().namespace_uri();
        if soap_ns == SOAP11_NS && !req.profile.allow_soap11 {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::Soap11Unsupported,
                "CXML_WSSEC_SOAP11_UNSUPPORTED",
            ));
        }
        let body_el = find_single_body(&pre, soap_ns)?;
        let has_body_enc = body_el
            .descendants(false)
            .any(|el| el.namespace_uri() == XMLENC_NS && el.local_name() == "EncryptedData");
        if req.profile.require_encryption && !has_body_enc {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_ENCRYPTION_REQUIRED",
            ));
        }

        let decrypted_buf = if has_body_enc {
            let Some(resolver) = req.decryption_resolver else {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_WSSEC_MISSING_DECRYPTOR",
                ));
            };
            let dec_opts = XmlDecryptionOptions {
                profile: req.profile.encryption_profile.clone(),
                ..XmlDecryptionOptions::default()
            };
            let dec = decrypt_xml_document(utf8_xml, resolver, &dec_opts)?;
            let mut b = ScrubbedBuf::with_capacity(dec.as_bytes().len());
            b.extend_from_slice(dec.as_bytes());
            Some(b)
        } else {
            None
        };

        let candidate = decrypted_buf
            .as_ref()
            .map(ScrubbedBuf::as_slice)
            .unwrap_or(utf8_xml);

        // Enforce SOAP envelope structure, mustUnderstand, and BSP 1.1 header rules.
        let parsed = parse_soap_envelope(
            candidate,
            req.profile.allow_soap11,
            req.profile.bsp11_compliance,
            &[(WSSE_NS, "Security")],
            &req.profile.limits,
        )?;

        let doc = parse_dom_bounded(candidate, &req.profile.limits)?;
        let soap_ns_str = match parsed.version {
            SoapVersion::Soap11 => SOAP11_NS,
            SoapVersion::Soap12 => SOAP12_NS,
        };
        let sec_elem =
            find_security_header_for_role(&doc, soap_ns_str, req.target_security_role.as_deref())?;
        let body_elem = find_single_body(&doc, soap_ns_str)?;

        // Extract optional unique embedded `<saml:Assertion>` from `<wsse:Security>` when XUA
        // validation is configured (rejecting duplicate assertions fail-closed).
        let embedded_saml_xml = if req.xua_trust_policy.is_some() || req.xua_options.is_some() {
            if req.xua_trust_policy.is_none() || req.xua_options.is_none() {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::InvalidMessage,
                    "CXML_WSSEC_INCOMPLETE_XUA_CONFIG",
                ));
            }
            let saml_nodes: Vec<XmlElementView<'_>> = sec_elem
                .child_elements()
                .filter(|e| {
                    e.namespace_uri() == SAML2_ASSERTION_NS && e.local_name() == "Assertion"
                })
                .collect();
            if saml_nodes.len() > 1 {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_WSSEC_MULTIPLE_XUA_ASSERTIONS",
                ));
            }
            saml_nodes.first().map(|el| {
                let raw = el.raw_utf8_slice();
                let mut b = ScrubbedBuf::with_capacity(raw.len());
                b.extend_from_slice(raw);
                b
            })
        } else {
            None
        };

        // Enforce WS-I BSP 1.1 rules on BinarySecurityToken and Timestamp ordering.
        if req.profile.bsp11_compliance {
            enforce_bsp11_security_header_rules(sec_elem)?;
        }

        // Enforce global unique security IDs (anti-XSW).
        let limits = &req.profile.signature_profile.limits;
        limits.validate()?;
        let id_map = doc
            .validate_unique_ids(
                XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                limits.max_ids_in_document,
            )
            .map_err(|_| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_DUPLICATE_ID",
                )
            })?;

        // Locate direct-child `<ds:Signature>` inside `<wsse:Security>`.
        let sig_nodes: Vec<XmlElementView<'_>> = sec_elem
            .child_elements()
            .filter(|e| e.namespace_uri() == XMLDSIG_NS && e.local_name() == "Signature")
            .collect();
        if sig_nodes.len() > 1 {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_SIGNATURE_MISSING_OR_AMBIGUOUS",
            ));
        }

        // XUA-only / transport-secured path: permitted ONLY when `require_message_signature == false`
        // AND no outer `<ds:Signature>` is present AND XUA validation is explicitly configured.
        if sig_nodes.is_empty() {
            if req.require_message_signature {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_WSSEC_SIGNATURE_MISSING_OR_AMBIGUOUS",
                ));
            }
            if req.xua_trust_policy.is_none() || req.xua_options.is_none() {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_WSSEC_XUA_REQUIRED_WHEN_UNSIGNED",
                ));
            }
            let ts_nodes: Vec<XmlElementView<'_>> = sec_elem
                .child_elements()
                .filter(|e| e.namespace_uri() == WSU_NS && e.local_name() == "Timestamp")
                .collect();
            if ts_nodes.len() > 1 && req.profile.bsp11_compliance {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::Bsp11Violation,
                    "CXML_BSP11_MULTIPLE_TIMESTAMPS",
                ));
            }
            let (created_unix, expires_unix) = if let Some(&ts_el) = ts_nodes.first() {
                parse_and_validate_timestamp(ts_el, req.profile, req.now_unix)?
            } else if req.require_timestamp {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::TimestampInvalid,
                    "CXML_WSSEC_MISSING_TIMESTAMP",
                ));
            } else {
                (0, 0)
            };

            let verified_body_xml = canonicalize_element(
                body_elem,
                &XmlCanonicalizationOptions::new(
                    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                )
                .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes),
            )
            .map_err(|e| map_dom_err(e.kind))?;

            let canonical_security = canonicalize_element(
                sec_elem,
                &XmlCanonicalizationOptions::new(
                    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                )
                .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes),
            )
            .ok();

            let mut env_buf = ScrubbedBuf::with_capacity(candidate.len());
            env_buf.extend_from_slice(candidate);

            return Ok(CoreValidateResult {
                envelope: ValidatedSoapEnvelope {
                    context: AuthenticatedWsSecurityContext {
                        soap_version: parsed.version,
                        message_id: parsed.addressing.message_id.clone(),
                        addressing: parsed.addressing,
                        created_unix,
                        expires_unix,
                        verified_envelope_xml: env_buf,
                        soap_body_is_protected: false,
                        verified_xua_assertion_id: None,
                    },
                    verified_body_xml,
                    verified_header_elements_xml: Vec::new(),
                    verified_reference_uris: Vec::new(),
                    signed_saml_assertion_ids: Vec::new(),
                    signature_algorithm: None,
                    signer_thumbprint_sha256: None,
                    signer_certificate_der: None,
                    validated_xua: None,
                    canonical_security_header_xml: canonical_security,
                },
                embedded_saml_xml,
            });
        }

        let Some(&sig_elem) = sig_nodes.first() else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_SIGNATURE_MISSING_OR_AMBIGUOUS",
            ));
        };

        let signed_info = sig_elem
            .first_child_element("SignedInfo", XMLDSIG_NS)
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_SIGNED_INFO",
                )
            })?;
        let sig_val_elem = sig_elem
            .first_child_element("SignatureValue", XMLDSIG_NS)
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_SIG_VALUE",
                )
            })?;

        let c14n_uri = signed_info
            .first_child_element("CanonicalizationMethod", XMLDSIG_NS)
            .and_then(|e| e.attribute("Algorithm", ""))
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_MISSING_C14N_ALG",
                )
            })?;
        let c14n_alg = c14n_algorithm_from_uri(c14n_uri)?;
        if !req
            .profile
            .signature_profile
            .allowed_c14n_algorithms
            .contains(&c14n_alg)
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_C14N_NOT_ALLOWED",
            ));
        }

        let sig_alg_uri = signed_info
            .first_child_element("SignatureMethod", XMLDSIG_NS)
            .and_then(|e| e.attribute("Algorithm", ""))
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_MISSING_SIG_ALG",
                )
            })?;
        let sig_alg = XmlSignatureAlgorithm::from_uri(sig_alg_uri)?;
        if !req
            .profile
            .signature_profile
            .allowed_signature_algorithms
            .contains(&sig_alg)
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_SIG_ALG_NOT_ALLOWED",
            ));
        }

        let mut b64_budget = limits.max_decoded_base64_bytes;

        // Parse KeyInfo (resolving <wsse:SecurityTokenReference> against `doc` while permanently
        // rejecting ds:RetrievalMethod and key conflicts).
        let key_info = if let Some(ki_el) = sig_elem.first_child_element("KeyInfo", XMLDSIG_NS) {
            let parsed_ki = XmlKeyInfoMatcher::parse_key_info_element_in_document(
                Some(&doc),
                ki_el,
                limits,
                req.profile.signature_profile.minimum_rsa_key_size_bits,
                &mut b64_budget,
            )?;
            parsed_ki.to_xml_key_info()
        } else {
            corexml_crypto::XmlKeyInfo::default()
        };

        let sig_bytes = decode_b64_budgeted(sig_val_elem.inner_text().as_str(), &mut b64_budget)?;
        let canonical_si = canonicalize_element(
            signed_info,
            &XmlCanonicalizationOptions::new(c14n_alg)
                .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes),
        )
        .map_err(|e| map_dom_err(e.kind))?;

        let trusted_keys = req
            .signer_trust_policy
            .resolve_verification_keys(&key_info)?;
        let mut sig_ok = false;
        for (idx, key) in trusted_keys.iter().enumerate() {
            if idx >= limits.max_candidate_verification_attempts {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_SEC_LIMIT_VERIFY_ATTEMPTS",
                ));
            }
            if key
                .verify_signature(
                    sig_alg,
                    req.profile.signature_profile.minimum_rsa_key_size_bits,
                    canonical_si.as_slice(),
                    sig_bytes.as_slice(),
                )
                .is_ok()
            {
                sig_ok = true;
                break;
            }
        }
        if !sig_ok {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_SEC_SIG_VERIFY_FAILED",
            ));
        }

        // Verify every <ds:Reference> inside <ds:SignedInfo>.
        let ref_elems: Vec<XmlElementView<'_>> = signed_info
            .child_elements()
            .filter(|e| e.namespace_uri() == XMLDSIG_NS && e.local_name() == "Reference")
            .collect();
        if ref_elems.is_empty() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_SEC_MISSING_REFERENCE",
            ));
        }
        if ref_elems.len() > limits.max_references {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_REFERENCES",
            ));
        }

        let mut verified_nodes: HashMap<NodeId, ScrubbedBuf> = HashMap::new();
        let mut verified_reference_uris: Vec<String> = Vec::with_capacity(ref_elems.len());
        let mut signed_saml_assertion_ids: Vec<String> = Vec::new();

        for ref_el in ref_elems {
            let uri = ref_el.attribute("URI", "").ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_MISSING_REF_URI",
                )
            })?;
            let dm_uri = ref_el
                .first_child_element("DigestMethod", XMLDSIG_NS)
                .and_then(|e| e.attribute("Algorithm", ""))
                .ok_or_else(|| {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_SEC_MISSING_DIGEST_ALG",
                    )
                })?;
            let digest_alg = XmlDigestAlgorithm::from_uri(dm_uri)?;
            if !req
                .profile
                .signature_profile
                .allowed_digest_algorithms
                .contains(&digest_alg)
            {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_DIGEST_NOT_ALLOWED",
                ));
            }
            let dv_text = ref_el
                .first_child_element("DigestValue", XMLDSIG_NS)
                .ok_or_else(|| {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_SEC_DIGEST_VALUE",
                    )
                })?
                .inner_text();
            let expected_digest = decode_b64_budgeted(dv_text.as_str(), &mut b64_budget)?;

            let mut tx_uris: Vec<(String, XmlElementView<'_>)> = Vec::new();
            if let Some(ts) = ref_el.first_child_element("Transforms", XMLDSIG_NS) {
                for tx in ts.child_elements() {
                    if tx.namespace_uri() == XMLDSIG_NS && tx.local_name() == "Transform" {
                        if tx_uris.len() >= limits.max_transforms_per_reference {
                            return Err(SoapSecurityError::new(
                                SoapSecurityFailureKind::LimitExceeded,
                                "CXML_SEC_LIMIT_TRANSFORMS",
                            ));
                        }
                        let alg = tx.attribute("Algorithm", "").ok_or_else(|| {
                            SoapSecurityError::new(
                                SoapSecurityFailureKind::SecurityViolation,
                                "CXML_SEC_MISSING_TRANSFORM_ALG",
                            )
                        })?;
                        tx_uris.push((alg.to_owned(), tx));
                    }
                }
            }

            if let Some(frag) = uri.strip_prefix('#') {
                let target_id = id_map.get(frag).copied().ok_or_else(|| {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_SEC_TARGET_NOT_FOUND",
                    )
                })?;
                let target_el = doc.element(target_id).ok_or_else(|| {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_SEC_TARGET_NOT_FOUND",
                    )
                })?;

                let is_str_transform = tx_uris.iter().any(|(u, _)| u == STR_TRANSFORM_URI);
                let (resolved_el, ref_c14n) = if is_str_transform {
                    if tx_uris.len() != 1 {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_WSSEC_STR_TRANSFORM_INVALID",
                        ));
                    }
                    let Some((_, str_tx_el)) = tx_uris.first() else {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_WSSEC_STR_TRANSFORM_INVALID",
                        ));
                    };
                    let str_c14n = parse_str_transform_c14n(*str_tx_el, req.profile)?;
                    let deref_el = resolve_str_target(&doc, target_el, &id_map)?;
                    (deref_el, str_c14n)
                } else {
                    let mut chosen_c14n =
                        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments;
                    for (u, _) in &tx_uris {
                        let c = c14n_algorithm_from_uri(u)?;
                        if !req
                            .profile
                            .signature_profile
                            .allowed_c14n_algorithms
                            .contains(&c)
                        {
                            return Err(SoapSecurityError::new(
                                SoapSecurityFailureKind::UnsupportedAlgorithm,
                                "CXML_SEC_C14N_NOT_ALLOWED",
                            ));
                        }
                        chosen_c14n = c;
                    }
                    (target_el, chosen_c14n)
                };

                let canon = canonicalize_element(
                    resolved_el,
                    &XmlCanonicalizationOptions::new(ref_c14n)
                        .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes),
                )
                .map_err(|e| map_dom_err(e.kind))?;
                let actual = digest_alg.digest_bytes(canon.as_slice());
                verify_slices_are_equal(actual.as_slice(), expected_digest.as_slice()).map_err(
                    |_| {
                        SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_SEC_DIGEST_MISMATCH",
                        )
                    },
                )?;
                if resolved_el.namespace_uri() == SAML2_ASSERTION_NS
                    && resolved_el.local_name() == "Assertion"
                    && let Some(aid) = resolved_el.attribute("ID", "")
                {
                    signed_saml_assertion_ids.push(aid.to_owned());
                }
                verified_nodes.insert(resolved_el.node_id(), canon);
                verified_reference_uris.push(uri.to_owned());
            } else if uri
                .as_bytes()
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"cid:"))
            {
                let Some(cid_exp) = cid_expectation else {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_SEC_CID_REF_DISALLOWED",
                    ));
                };
                match cid_exp.required_transform_uri {
                    Some(req_tx) => {
                        if tx_uris.len() != 1
                            || tx_uris.first().map(|(u, _)| u.as_str()) != Some(req_tx)
                        {
                            return Err(SoapSecurityError::new(
                                SoapSecurityFailureKind::SecurityViolation,
                                "CXML_ATT_TRANSFORM_MISMATCH",
                            ));
                        }
                    }
                    None => {
                        if !tx_uris.is_empty() {
                            return Err(SoapSecurityError::new(
                                SoapSecurityFailureKind::SecurityViolation,
                                "CXML_ATT_TRANSFORM_MISMATCH",
                            ));
                        }
                    }
                }
                let norm_cid = uri
                    .get(4..)
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>');
                let Some(expected_actual) = cid_exp.expected_digests.get(norm_cid) else {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_MISSING_PART",
                    ));
                };
                verify_slices_are_equal(expected_actual.as_slice(), expected_digest.as_slice())
                    .map_err(|_| {
                        SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_SEC_DIGEST_MISMATCH",
                        )
                    })?;
                verified_reference_uris.push(uri.to_owned());
            } else {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_EXTERNAL_URI_FORBIDDEN",
                ));
            }
        }

        // Strict part coverage enforcement: Body and Timestamp MUST be verified!
        let verified_body_xml = verified_nodes
            .get(&body_elem.node_id())
            .cloned()
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_WSSEC_BODY_NOT_SIGNED",
                )
            })?;

        let ts_nodes: Vec<XmlElementView<'_>> = sec_elem
            .child_elements()
            .filter(|e| e.namespace_uri() == WSU_NS && e.local_name() == "Timestamp")
            .collect();
        if ts_nodes.is_empty() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::TimestampInvalid,
                "CXML_WSSEC_MISSING_TIMESTAMP",
            ));
        }
        if ts_nodes.len() > 1 && req.profile.bsp11_compliance {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::Bsp11Violation,
                "CXML_BSP11_MULTIPLE_TIMESTAMPS",
            ));
        }
        let Some(&ts_el) = ts_nodes.first() else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::TimestampInvalid,
                "CXML_WSSEC_MISSING_TIMESTAMP",
            ));
        };
        if !verified_nodes.contains_key(&ts_el.node_id()) {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_TIMESTAMP_NOT_SIGNED",
            ));
        }

        let (created_unix, expires_unix) =
            parse_and_validate_timestamp(ts_el, req.profile, req.now_unix)?;

        // Check required WS-Addressing header signature coverage & collect verified headers.
        let mut verified_header_elements_xml = Vec::new();
        if let Some(hdr_el) = doc
            .root()
            .child_elements()
            .find(|e| e.namespace_uri() == soap_ns_str && e.local_name() == "Header")
        {
            for h in hdr_el.child_elements() {
                if h.namespace_uri() == WSA_NS {
                    let is_signed = verified_nodes.contains_key(&h.node_id());
                    if h.local_name() == "Action" && req.require_wsa_action_signed && !is_signed {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_WSSEC_HEADER_NOT_SIGNED",
                        ));
                    }
                    if h.local_name() == "To" && req.require_wsa_to_signed && !is_signed {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_WSSEC_HEADER_NOT_SIGNED",
                        ));
                    }
                    if h.local_name() == "MessageID"
                        && req.require_wsa_message_id_signed
                        && !is_signed
                    {
                        return Err(SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_WSSEC_HEADER_NOT_SIGNED",
                        ));
                    }
                    if let Some(canon_hdr) = verified_nodes.get(&h.node_id()) {
                        verified_header_elements_xml.push(canon_hdr.clone());
                    }
                }
            }
        }
        if req.require_wsa_action_signed && parsed.addressing.action.is_none() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_HEADER_NOT_SIGNED",
            ));
        }

        let canonical_security = canonicalize_element(
            sec_elem,
            &XmlCanonicalizationOptions::new(
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            )
            .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes),
        )
        .ok();

        let signer_cert_der = key_info.x509_certificates_der.first().cloned();
        let signer_thumbprint_sha256 = signer_cert_der.as_deref().map(sha256_hex_upper);

        let mut env_buf = ScrubbedBuf::with_capacity(candidate.len());
        env_buf.extend_from_slice(candidate);

        Ok(CoreValidateResult {
            envelope: ValidatedSoapEnvelope {
                context: AuthenticatedWsSecurityContext {
                    soap_version: parsed.version,
                    message_id: parsed.addressing.message_id.clone(),
                    addressing: parsed.addressing,
                    created_unix,
                    expires_unix,
                    verified_envelope_xml: env_buf,
                    soap_body_is_protected: true,
                    verified_xua_assertion_id: None,
                },
                verified_body_xml,
                verified_header_elements_xml,
                verified_reference_uris,
                signed_saml_assertion_ids,
                signature_algorithm: Some(sig_alg),
                signer_thumbprint_sha256,
                signer_certificate_der: signer_cert_der,
                validated_xua: None,
                canonical_security_header_xml: canonical_security,
            },
            embedded_saml_xml,
        })
    }
}

struct PreparedMultirefProtect {
    spliced: ScrubbedBuf,
    sig_alg: XmlSignatureAlgorithm,
    canonical_si: ScrubbedBuf,
}

struct CoreValidateResult {
    envelope: ValidatedSoapEnvelope,
    embedded_saml_xml: Option<ScrubbedBuf>,
}

fn effective_x509_chain<'a>(chain: &'a [Vec<u8>], single: Option<&'a [u8]>) -> Vec<&'a [u8]> {
    if !chain.is_empty() {
        chain.iter().map(Vec::as_slice).collect()
    } else {
        single.into_iter().collect()
    }
}

fn merge_xua_proof<'a>(
    base: Option<&'a XuaProofOfPossession<'a>>,
    env: &'a ValidatedSoapEnvelope,
) -> XuaProofOfPossession<'a> {
    let mut merged = base.cloned().unwrap_or_default();
    if merged.soap_message_signer_cert_der.is_none() {
        merged.soap_message_signer_cert_der = env.signer_certificate_der.as_deref();
    }
    for id in &env.signed_saml_assertion_ids {
        if !merged.signed_assertion_ids.iter().any(|e| e == id) {
            merged.signed_assertion_ids.push(id.clone());
        }
    }
    merged
}

fn maybe_encrypt_body(
    signed: ScrubbedBuf,
    encrypt_recipient: Option<&XmlEncryptionRecipient>,
    encrypt_options: Option<&XmlEncryptionOptions>,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    if let Some(recipient) = encrypt_recipient {
        let enc_opts = encrypt_options.cloned().unwrap_or_default();
        let encrypted = encrypt_xml_element_by_id(
            signed.as_slice(),
            "_body-1",
            XmlEncryptionMode::Content,
            recipient,
            &enc_opts,
        )?;
        Ok(encrypted)
    } else {
        Ok(signed)
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_multiref_protect(
    body_inner_xml: &str,
    version: SoapVersion,
    addressing: &WsAddressingHeaders,
    created_unix: i64,
    expires_unix: i64,
    sign_wsa_headers: bool,
    sign_str_token_reference: bool,
    embedded_saml_assertion_xml: Option<&str>,
    sign_embedded_saml_assertion_id: Option<&str>,
    sig_alg: XmlSignatureAlgorithm,
    x509_cert_chain_der: &[&[u8]],
    digest_algorithm: XmlDigestAlgorithm,
    limits: &SoapEnvelopeLimits,
    extra_cids: &[ExtraCidReference<'_>],
) -> Result<PreparedMultirefProtect, SoapSecurityError> {
    limits.validate()?;
    if expires_unix < created_unix {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_TIMESTAMP_INVALID",
        ));
    }

    let soap_ns = match version {
        SoapVersion::Soap11 => SOAP11_NS,
        SoapVersion::Soap12 => SOAP12_NS,
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: limits.max_depth,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    let map_w = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_WRITE_ERROR",
        )
    };

    w.write_start_element("s:Envelope").map_err(map_w)?;
    w.write_attribute("xmlns:s", soap_ns).map_err(map_w)?;
    w.write_attribute("xmlns:a", WSA_NS).map_err(map_w)?;
    w.write_attribute("xmlns:wsse", WSSE_NS).map_err(map_w)?;
    w.write_attribute("xmlns:wsu", WSU_NS).map_err(map_w)?;
    w.write_start_element("s:Header").map_err(map_w)?;

    let mut signed_ids: Vec<&str> = Vec::new();
    if let Some(ref action) = addressing.action {
        w.write_start_element("a:Action").map_err(map_w)?;
        w.write_attribute(
            "s:mustUnderstand",
            match version {
                SoapVersion::Soap11 => "1",
                SoapVersion::Soap12 => "true",
            },
        )
        .map_err(map_w)?;
        w.write_attribute("wsu:Id", "_wsa-action-1")
            .map_err(map_w)?;
        w.write_text(action).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        if sign_wsa_headers {
            signed_ids.push("_wsa-action-1");
        }
    }
    if let Some(ref to) = addressing.to {
        w.write_start_element("a:To").map_err(map_w)?;
        w.write_attribute("wsu:Id", "_wsa-to-1").map_err(map_w)?;
        w.write_text(to).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        if sign_wsa_headers {
            signed_ids.push("_wsa-to-1");
        }
    }
    if let Some(ref mid) = addressing.message_id {
        w.write_start_element("a:MessageID").map_err(map_w)?;
        w.write_attribute("wsu:Id", "_wsa-mid-1").map_err(map_w)?;
        w.write_text(mid).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        if sign_wsa_headers {
            signed_ids.push("_wsa-mid-1");
        }
    }
    if let Some(ref rel) = addressing.relates_to {
        w.write_start_element("a:RelatesTo").map_err(map_w)?;
        w.write_attribute("wsu:Id", "_wsa-relates-1")
            .map_err(map_w)?;
        w.write_text(rel).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        if sign_wsa_headers {
            signed_ids.push("_wsa-relates-1");
        }
    }

    // <wsse:Security>
    w.write_start_element("wsse:Security").map_err(map_w)?;
    w.write_attribute("s:mustUnderstand", "1").map_err(map_w)?;
    w.write_start_element("wsu:Timestamp").map_err(map_w)?;
    w.write_attribute("wsu:Id", "_ts-1").map_err(map_w)?;
    w.write_start_element("wsu:Created").map_err(map_w)?;
    w.write_text(&format_rfc3339_utc(created_unix))
        .map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    w.write_start_element("wsu:Expires").map_err(map_w)?;
    w.write_text(&format_rfc3339_utc(expires_unix))
        .map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    w.write_end_element().map_err(map_w)?; // wsu:Timestamp
    signed_ids.push("_ts-1");

    let mut str_ref_ids: Vec<&str> = Vec::new();
    if sign_str_token_reference {
        let Some(&cert_der) = x509_cert_chain_der.first() else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_BST_REQUIRES_CERT",
            ));
        };
        w.write_start_element("wsse:BinarySecurityToken")
            .map_err(map_w)?;
        w.write_attribute("wsu:Id", "_bst-1").map_err(map_w)?;
        w.write_attribute("ValueType", X509_V3_TOKEN_TYPE)
            .map_err(map_w)?;
        w.write_attribute("EncodingType", BASE64_ENCODING_TYPE)
            .map_err(map_w)?;
        w.write_text(&BASE64_STD.encode(cert_der)).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;

        w.write_start_element("wsse:SecurityTokenReference")
            .map_err(map_w)?;
        w.write_attribute("wsu:Id", "_str-bst-1").map_err(map_w)?;
        w.write_start_element("wsse:Reference").map_err(map_w)?;
        w.write_attribute("URI", "#_bst-1").map_err(map_w)?;
        w.write_attribute("ValueType", X509_V3_TOKEN_TYPE)
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        str_ref_ids.push("_str-bst-1");
    }

    if let Some(saml_xml) = embedded_saml_assertion_xml {
        // corexml-lint: allow(CXML8020) -- embeds pre-signed `<saml:Assertion>` XML verbatim inside `<wsse:Security>`
        w.write_raw_xml(strip_xml_decl_str(saml_xml))
            .map_err(map_w)?;
    }

    if let Some(saml_id) = sign_embedded_saml_assertion_id {
        w.write_start_element("wsse:SecurityTokenReference")
            .map_err(map_w)?;
        w.write_attribute("wsu:Id", "_str-saml-1").map_err(map_w)?;
        w.write_start_element("wsse:KeyIdentifier").map_err(map_w)?;
        w.write_attribute("ValueType", SAML2_ID_VALUE_TYPE)
            .map_err(map_w)?;
        w.write_text(saml_id).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        str_ref_ids.push("_str-saml-1");
    }

    w.write_end_element().map_err(map_w)?; // wsse:Security
    w.write_end_element().map_err(map_w)?; // s:Header

    w.write_start_element("s:Body").map_err(map_w)?;
    w.write_attribute("wsu:Id", "_body-1").map_err(map_w)?;
    // corexml-lint: allow(CXML8020) -- splices caller-supplied SOAP body XML fragment into `<s:Body>`
    w.write_raw_xml(strip_xml_decl_str(body_inner_xml))
        .map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    w.write_end_element().map_err(map_w)?; // s:Envelope
    signed_ids.push("_body-1");

    let unsigned_env = w.finish().map_err(map_w)?;
    let doc = parse_dom_bounded(unsigned_env.as_slice(), limits)?;
    let id_map = doc
        .validate_unique_ids(XmlIdAttributeRule::ALL_SECURITY_ID_RULES, 256)
        .map_err(|e| map_dom_err(e.kind))?;

    let c14n_alg = XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments;
    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);

    // Compute digests for all #ID targets.
    let mut std_refs: Vec<(String, String)> = Vec::with_capacity(signed_ids.len());
    for id in &signed_ids {
        let node_id = id_map.get(*id).copied().ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_SIGN_TARGET_MISSING",
            )
        })?;
        let elem = doc.element(node_id).ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_SIGN_TARGET_MISSING",
            )
        })?;
        let canon = canonicalize_element(elem, &c14n_opts).map_err(|e| map_dom_err(e.kind))?;
        let digest_b64 = BASE64_STD.encode(digest_algorithm.digest_bytes(canon.as_slice()));
        std_refs.push((format!("#{id}"), digest_b64));
    }

    // Compute digests for #STR-Transform targets by dereferencing each STR to its token.
    let mut str_refs: Vec<(String, String)> = Vec::with_capacity(str_ref_ids.len());
    for str_id in &str_ref_ids {
        let str_node_id = id_map.get(*str_id).copied().ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        let str_elem = doc.element(str_node_id).ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        let token_elem = resolve_str_target(&doc, str_elem, &id_map)?;
        let canon =
            canonicalize_element(token_elem, &c14n_opts).map_err(|e| map_dom_err(e.kind))?;
        let digest_b64 = BASE64_STD.encode(digest_algorithm.digest_bytes(canon.as_slice()));
        str_refs.push((format!("#{str_id}"), digest_b64));
    }

    let bst_str_ref_uri = sign_str_token_reference.then_some("#_bst-1");
    let sig_xml = build_multiref_signature_xml(
        sig_alg,
        c14n_alg,
        digest_algorithm,
        &std_refs,
        &str_refs,
        extra_cids,
        bst_str_ref_uri,
        x509_cert_chain_der,
    )?;

    // Splice <ds:Signature> into </wsse:Security>.
    let sec_elem = find_security_header_for_role(&doc, soap_ns, None)?;
    let spliced = splice_before_end_tag(unsigned_env.as_slice(), sec_elem, sig_xml.as_slice())?;

    // Reparse to canonicalize <ds:SignedInfo> with exact in-scope namespaces.
    let reparsed = parse_dom_bounded(spliced.as_slice(), limits)?;
    let si_elem = find_placeholder_signed_info(&reparsed, soap_ns)?;
    let canonical_si =
        canonicalize_element(si_elem, &c14n_opts).map_err(|e| map_dom_err(e.kind))?;
    Ok(PreparedMultirefProtect {
        spliced,
        sig_alg,
        canonical_si,
    })
}

/// Strips `<wsse:Security>` from a verified SOAP envelope UTF-8 buffer.
pub(crate) fn strip_security_header_from_envelope(
    verified_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    let doc = parse_dom_bounded(verified_xml, limits)?;
    let soap_ns = doc.root().namespace_uri();
    let Ok(sec_el) = find_security_header(&doc, soap_ns) else {
        let mut out = ScrubbedBuf::with_capacity(verified_xml.len());
        out.extend_from_slice(verified_xml);
        return Ok(out);
    };
    let start = sec_el.raw_utf8_start_offset();
    let end = start.saturating_add(sec_el.raw_utf8_length());
    let mut out = ScrubbedBuf::with_capacity(verified_xml.len());
    if let Some(head) = verified_xml.get(..start) {
        out.extend_from_slice(head);
    }
    if let Some(tail) = verified_xml.get(end..) {
        out.extend_from_slice(tail);
    }
    Ok(out)
}

fn parse_dom_bounded(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<XmlDocument, SoapSecurityError> {
    XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_envelope_bytes,
                max_attributes_per_element: limits.max_attributes,
                max_namespace_declarations: 64,
                max_name_length: 1024,
                allow_dtd: false,
                zero_buffers_on_drop: true,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_envelope_bytes,
            max_rows: 65_536,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(|e| map_dom_err(e.kind))
}

fn find_security_header<'d>(
    doc: &'d XmlDocument,
    soap_ns: &str,
) -> Result<XmlElementView<'d>, SoapSecurityError> {
    find_security_header_for_role(doc, soap_ns, None)
}

fn find_security_header_for_role<'d>(
    doc: &'d XmlDocument,
    soap_ns: &str,
    target_role: Option<&str>,
) -> Result<XmlElementView<'d>, SoapSecurityError> {
    let hdr = doc
        .root()
        .child_elements()
        .find(|e| e.namespace_uri() == soap_ns && e.local_name() == "Header")
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_MISSING_HEADER",
            )
        })?;
    let role_attr_name = if soap_ns == SOAP11_NS {
        "actor"
    } else {
        "role"
    };
    let mut secs = hdr
        .child_elements()
        .filter(|e| e.namespace_uri() == WSSE_NS && e.local_name() == "Security")
        .filter(|e| {
            let role = e
                .attribute(role_attr_name, soap_ns)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match target_role {
                Some(wanted) => role == Some(wanted),
                None => match role {
                    None => true,
                    Some(SOAP_1_2_ROLE_NONE) => false,
                    Some(SOAP_1_2_ROLE_ULTIMATE_RECEIVER)
                    | Some(SOAP_1_2_ROLE_NEXT)
                    | Some(SOAP_1_1_ACTOR_NEXT) => true,
                    Some(_) => false,
                },
            }
        });
    let Some(first) = secs.next() else {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_WSSEC_MISSING_SECURITY_HEADER",
        ));
    };
    if secs.next().is_some() {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_WSSEC_DUPLICATE_SECURITY_HEADER",
        ));
    }
    Ok(first)
}

fn find_single_body<'d>(
    doc: &'d XmlDocument,
    soap_ns: &str,
) -> Result<XmlElementView<'d>, SoapSecurityError> {
    let mut bodies = doc
        .root()
        .child_elements()
        .filter(|e| e.namespace_uri() == soap_ns && e.local_name() == "Body");
    let Some(first) = bodies.next() else {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_MISSING_BODY",
        ));
    };
    if bodies.next().is_some() {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_MULTIPLE_BODIES",
        ));
    }
    Ok(first)
}

fn enforce_bsp11_security_header_rules(
    sec_el: XmlElementView<'_>,
) -> Result<(), SoapSecurityError> {
    for child in sec_el.child_elements() {
        if child.namespace_uri() == WSSE_NS && child.local_name() == "BinarySecurityToken" {
            let vt = child.attribute("ValueType", "");
            let enc = child.attribute("EncodingType", "");
            if vt.is_none_or(str::is_empty) || enc != Some(BASE64_ENCODING_TYPE) {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::Bsp11Violation,
                    "CXML_BSP11_BST_ATTRS",
                ));
            }
        }
    }
    Ok(())
}

fn parse_and_validate_timestamp(
    ts_el: XmlElementView<'_>,
    profile: &WsSecuritySoapProfile,
    now_unix: i64,
) -> Result<(i64, i64), SoapSecurityError> {
    let mut created: Option<i64> = None;
    let mut expires: Option<i64> = None;
    let mut saw_expires_before_created = false;

    for child in ts_el.child_elements() {
        if child.namespace_uri() == WSU_NS && child.local_name() == "Created" {
            if created.is_some() && profile.bsp11_compliance {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::Bsp11Violation,
                    "CXML_BSP11_DUPLICATE_TIMESTAMP_CHILD",
                ));
            }
            if expires.is_some() {
                saw_expires_before_created = true;
            }
            created = Some(parse_wsu_ts(
                child.inner_text().trim(),
                profile.bsp11_compliance,
            )?);
        } else if child.namespace_uri() == WSU_NS && child.local_name() == "Expires" {
            if expires.is_some() && profile.bsp11_compliance {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::Bsp11Violation,
                    "CXML_BSP11_DUPLICATE_TIMESTAMP_CHILD",
                ));
            }
            expires = Some(parse_wsu_ts(
                child.inner_text().trim(),
                profile.bsp11_compliance,
            )?);
        }
    }
    if saw_expires_before_created && profile.bsp11_compliance {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::Bsp11Violation,
            "CXML_BSP11_TIMESTAMP_ORDER",
        ));
    }
    let (Some(c), Some(e)) = (created, expires) else {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_INCOMPLETE_TIMESTAMP",
        ));
    };
    let skew = profile.max_clock_skew_seconds;
    if c > now_unix.saturating_add(skew) || e < now_unix.saturating_sub(skew) || e < c {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_TIMESTAMP_INVALID",
        ));
    }
    Ok((c, e))
}

fn parse_wsu_ts(s: &str, bsp11: bool) -> Result<i64, SoapSecurityError> {
    if bsp11 && !s.ends_with('Z') {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::Bsp11Violation,
            "CXML_BSP11_NON_UTC_TIMESTAMP",
        ));
    }
    let dt = parse_xsd_datetime(s).map_err(|_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_BAD_TIMESTAMP",
        )
    })?;
    let y = i64::from(dt.year);
    let m = u32::from(dt.month);
    let d = u32::from(dt.day);
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(dt.hour) * 3_600)
        .saturating_add(i64::from(dt.minute) * 60)
        .saturating_add(i64::from(dt.second));
    let offset = dt.offset_minutes.unwrap_or(0);
    Ok(secs.saturating_sub(i64::from(offset) * 60))
}

fn parse_str_transform_c14n(
    tx_el: XmlElementView<'_>,
    profile: &WsSecuritySoapProfile,
) -> Result<XmlCanonicalizationAlgorithm, SoapSecurityError> {
    let params = tx_el
        .first_child_element("TransformationParameters", WSSE_NS)
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
    let c14n_uri = params
        .first_child_element("CanonicalizationMethod", XMLDSIG_NS)
        .and_then(|e| e.attribute("Algorithm", ""))
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
    let alg = c14n_algorithm_from_uri(c14n_uri)?;
    if !profile
        .signature_profile
        .allowed_c14n_algorithms
        .contains(&alg)
    {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_C14N_NOT_ALLOWED",
        ));
    }
    Ok(alg)
}

fn resolve_str_target<'d>(
    doc: &'d XmlDocument,
    str_el: XmlElementView<'d>,
    id_map: &HashMap<String, NodeId>,
) -> Result<XmlElementView<'d>, SoapSecurityError> {
    if str_el.namespace_uri() != WSSE_NS || str_el.local_name() != "SecurityTokenReference" {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_WSSEC_STR_TRANSFORM_INVALID",
        ));
    }
    // 1. <wsse:Reference URI="#..."/>
    if let Some(ref_el) = str_el.first_child_element("Reference", WSSE_NS) {
        let uri = ref_el.attribute("URI", "").ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        let Some(frag) = uri.strip_prefix('#') else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            ));
        };
        let target_id = id_map.get(frag).copied().ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        return doc.element(target_id).ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        });
    }
    // 2. <wsse:KeyIdentifier ValueType="...#SAMLID">_assertion_id</wsse:KeyIdentifier>
    if let Some(ki_el) = str_el.first_child_element("KeyIdentifier", WSSE_NS)
        && ki_el.attribute("ValueType", "") == Some(SAML2_ID_VALUE_TYPE)
    {
        let wanted = ki_el.inner_text().trim().to_owned();
        if wanted.is_empty() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            ));
        }
        let target_id = id_map.get(&wanted).copied().ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        let target = doc.element(target_id).ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_STR_TRANSFORM_INVALID",
            )
        })?;
        if target.namespace_uri() == SAML2_ASSERTION_NS && target.local_name() == "Assertion" {
            return Ok(target);
        }
    }
    // 3. <wsse:Embedded><token.../></wsse:Embedded>
    if let Some(emb) = str_el.first_child_element("Embedded", WSSE_NS)
        && let Some(first_child) = emb.child_elements().next()
    {
        return Ok(first_child);
    }

    Err(SoapSecurityError::new(
        SoapSecurityFailureKind::SecurityViolation,
        "CXML_WSSEC_STR_TRANSFORM_INVALID",
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_multiref_signature_xml(
    sig_alg: XmlSignatureAlgorithm,
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: XmlDigestAlgorithm,
    std_refs: &[(String, String)],
    str_refs: &[(String, String)],
    extra_cids: &[ExtraCidReference<'_>],
    bst_str_ref_uri: Option<&str>,
    x509_cert_chain_der: &[&[u8]],
) -> Result<ScrubbedBuf, SoapSecurityError> {
    let map_w = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_WRITE_ERROR",
        )
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element_ns(Some("ds"), "Signature", Some(XMLDSIG_NS))
        .map_err(map_w)?;
    w.write_start_element("ds:SignedInfo").map_err(map_w)?;
    w.write_start_element("ds:CanonicalizationMethod")
        .map_err(map_w)?;
    w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
        .map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    w.write_start_element("ds:SignatureMethod").map_err(map_w)?;
    w.write_attribute("Algorithm", sig_alg.uri())
        .map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;

    for (uri, digest_b64) in std_refs {
        w.write_start_element("ds:Reference").map_err(map_w)?;
        w.write_attribute("URI", uri).map_err(map_w)?;
        w.write_start_element("ds:Transforms").map_err(map_w)?;
        w.write_start_element("ds:Transform").map_err(map_w)?;
        w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("ds:DigestMethod").map_err(map_w)?;
        w.write_attribute("Algorithm", digest_alg.uri())
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("ds:DigestValue").map_err(map_w)?;
        w.write_text(digest_b64).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    }

    for (uri, digest_b64) in str_refs {
        w.write_start_element("ds:Reference").map_err(map_w)?;
        w.write_attribute("URI", uri).map_err(map_w)?;
        w.write_start_element("ds:Transforms").map_err(map_w)?;
        w.write_start_element("ds:Transform").map_err(map_w)?;
        w.write_attribute("Algorithm", STR_TRANSFORM_URI)
            .map_err(map_w)?;
        w.write_start_element("wsse:TransformationParameters")
            .map_err(map_w)?;
        w.write_namespace_decl(Some("wsse"), WSSE_NS)
            .map_err(map_w)?;
        w.write_start_element("ds:CanonicalizationMethod")
            .map_err(map_w)?;
        w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("ds:DigestMethod").map_err(map_w)?;
        w.write_attribute("Algorithm", digest_alg.uri())
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("ds:DigestValue").map_err(map_w)?;
        w.write_text(digest_b64).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    }

    for cid_ref in extra_cids {
        w.write_start_element("ds:Reference").map_err(map_w)?;
        w.write_attribute("URI", cid_ref.uri).map_err(map_w)?;
        if let Some(tx_uri) = cid_ref.transform_uri {
            w.write_start_element("ds:Transforms").map_err(map_w)?;
            w.write_start_element("ds:Transform").map_err(map_w)?;
            w.write_attribute("Algorithm", tx_uri).map_err(map_w)?;
            w.write_end_element().map_err(map_w)?;
            w.write_end_element().map_err(map_w)?;
        }
        w.write_start_element("ds:DigestMethod").map_err(map_w)?;
        w.write_attribute("Algorithm", digest_alg.uri())
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("ds:DigestValue").map_err(map_w)?;
        w.write_text(&cid_ref.digest_b64).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    }

    w.write_end_element().map_err(map_w)?; // SignedInfo
    w.write_start_element("ds:SignatureValue").map_err(map_w)?;
    w.write_text(PLACEHOLDER_SIG).map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    if let Some(bst_uri) = bst_str_ref_uri {
        w.write_start_element("ds:KeyInfo").map_err(map_w)?;
        w.write_start_element_ns(Some("wsse"), "SecurityTokenReference", Some(WSSE_NS))
            .map_err(map_w)?;
        w.write_start_element("wsse:Reference").map_err(map_w)?;
        w.write_attribute("URI", bst_uri).map_err(map_w)?;
        w.write_attribute("ValueType", X509_V3_TOKEN_TYPE)
            .map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    } else if !x509_cert_chain_der.is_empty() {
        w.write_start_element("ds:KeyInfo").map_err(map_w)?;
        w.write_start_element("ds:X509Data").map_err(map_w)?;
        for cert_der in x509_cert_chain_der {
            w.write_start_element("ds:X509Certificate").map_err(map_w)?;
            w.write_text(&BASE64_STD.encode(cert_der)).map_err(map_w)?;
            w.write_end_element().map_err(map_w)?;
        }
        w.write_end_element().map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    }
    w.write_end_element().map_err(map_w)?; // Signature
    w.finish().map_err(map_w)
}

pub(crate) fn splice_before_end_tag(
    raw_utf8: &[u8],
    elem: XmlElementView<'_>,
    child_xml: &[u8],
) -> Result<ScrubbedBuf, SoapSecurityError> {
    let elem_start = elem.raw_utf8_start_offset();
    let elem_end = elem_start.saturating_add(elem.raw_utf8_length());
    let slice = raw_utf8.get(elem_start..elem_end).ok_or_else(|| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_SPLICE_FAILED",
        )
    })?;
    let close_lt_rel = slice.iter().rposition(|&b| b == b'<').ok_or_else(|| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_SPLICE_FAILED",
        )
    })?;
    let insert_at = elem_start.saturating_add(close_lt_rel);
    let mut out = ScrubbedBuf::with_capacity(raw_utf8.len().saturating_add(child_xml.len()));
    if let Some(head) = raw_utf8.get(..insert_at) {
        out.extend_from_slice(head);
    }
    out.extend_from_slice(child_xml);
    if let Some(tail) = raw_utf8.get(insert_at..) {
        out.extend_from_slice(tail);
    }
    Ok(out)
}

fn find_placeholder_signed_info<'d>(
    doc: &'d XmlDocument,
    soap_ns: &str,
) -> Result<XmlElementView<'d>, SoapSecurityError> {
    let sec = find_security_header(doc, soap_ns)?;
    let sig = sec
        .child_elements()
        .find(|e| {
            e.namespace_uri() == XMLDSIG_NS
                && e.local_name() == "Signature"
                && e.first_child_element("SignatureValue", XMLDSIG_NS)
                    .is_some_and(|v| v.inner_text().as_str() == PLACEHOLDER_SIG)
        })
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_SEC_SIGNED_INFO",
            )
        })?;
    sig.first_child_element("SignedInfo", XMLDSIG_NS)
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_SEC_SIGNED_INFO",
            )
        })
}

fn finalize_placeholder(
    prepared: &ScrubbedBuf,
    signature_bytes: &[u8],
) -> Result<ScrubbedBuf, SoapSecurityError> {
    let text = std::str::from_utf8(prepared.as_slice()).map_err(|_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_INVALID_UTF8",
        )
    })?;
    let b64 = BASE64_STD.encode(signature_bytes);
    let (head, tail) = text.split_once(PLACEHOLDER_SIG).ok_or_else(|| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SOAP_SPLICE_FAILED",
        )
    })?;
    let mut out = ScrubbedBuf::with_capacity(
        head.len()
            .saturating_add(b64.len())
            .saturating_add(tail.len()),
    );
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(b64.as_bytes());
    out.extend_from_slice(tail.as_bytes());
    Ok(out)
}

fn decode_b64_budgeted(
    encoded: &str,
    budget: &mut usize,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    decode_strict_base64_budgeted(encoded, budget, true).map_err(|err| match err.kind {
        XmlProcessingFailureKind::MaxSizeExceeded => SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_BASE64",
        ),
        _ => SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_SEC_INVALID_BASE64",
        ),
    })
}
