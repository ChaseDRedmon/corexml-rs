//! WS-Security 1.1.1 message protector and validator supporting SOAP 1.2 (and opt-in SOAP 1.1
//! with WS-I Basic Security Profile 1.1 checks), Sign-then-Encrypt / Decrypt-then-Verify,
//! SHA-256 hashed replay caches, and optional XUA SAML 2.0 assertion validation.

use std::fmt;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, parse_xsd_datetime};
use corexml_crypto::{
    XmlDecryptionKeyResolver, XmlDecryptionOptions, XmlDigestAlgorithm, XmlDigestSigner,
    XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient,
    XmlSignatureProfile, XmlTrustPolicy, decrypt_xml_document, encrypt_xml_element_by_id,
    sign_multi_reference_enveloped_xml, verify_element_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_saml2::{Saml2VerificationOptions, verify_signed_assertion};

use crate::constants::{SAML2_ASSERTION_NS, WSSE_NS, WSU_NS, XMLENC_NS};
use crate::envelope::{
    SoapEnvelopeLimits, SoapVersion, WsAddressingHeaders, parse_soap_envelope, write_soap_envelope,
};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};

/// Security profile controlling allowed SOAP versions, BSP 1.1 checks, and crypto floors.
#[derive(Debug, Clone)]
pub struct WsSecuritySoapProfile {
    /// Allow SOAP 1.1 envelopes (default `false` — SOAP 1.2 only).
    pub allow_soap11: bool,
    /// Enforce OASIS WS-I BSP 1.1 rules (`mustUnderstand` `"1"`/`"0"`, single UTC timestamp).
    pub bsp11_compliance: bool,
    /// Require `<s:Body>` / message encryption on inbound envelopes.
    pub require_encryption: bool,
    /// Maximum allowed clock skew in seconds (default 300).
    pub max_clock_skew_seconds: i64,
    /// XMLDSig verification profile.
    pub signature_profile: XmlSignatureProfile,
    /// XML Encryption 1.1 verification profile.
    pub encryption_profile: XmlEncryptionProfile,
    /// Envelope resource limits.
    pub limits: SoapEnvelopeLimits,
}

impl WsSecuritySoapProfile {
    /// Strict SOAP 1.2 SignedOnly profile (`RSA >= 3072` / `P-384+`).
    #[must_use]
    pub fn soap12_signed_v1() -> Self {
        let mut signature_profile = XmlSignatureProfile::strict_classical_enveloped();
        signature_profile.allow_multiple_references = true;
        Self {
            allow_soap11: false,
            bsp11_compliance: false,
            require_encryption: false,
            max_clock_skew_seconds: 300,
            signature_profile,
            encryption_profile: XmlEncryptionProfile::classical_strong_v1(),
            limits: SoapEnvelopeLimits::default(),
        }
    }

    /// Strict SOAP 1.2 Sign-then-Encrypt / Decrypt-then-Verify profile.
    #[must_use]
    pub fn soap12_sign_then_encrypt_v1() -> Self {
        Self {
            require_encryption: true,
            ..Self::soap12_signed_v1()
        }
    }

    /// Opt-in SOAP 1.1 + OASIS WS-I Basic Security Profile 1.1 signed profile.
    #[must_use]
    pub fn soap11_bsp11_signed_v1() -> Self {
        Self {
            allow_soap11: true,
            bsp11_compliance: true,
            ..Self::soap12_signed_v1()
        }
    }

    /// Strict SOAP 1.2 post-quantum profile (`ML-DSA-65/87`, `ML-KEM-768/1024`, `AES-256-GCM`).
    #[must_use]
    pub fn soap12_post_quantum_v1() -> Self {
        let mut signature_profile = XmlSignatureProfile::post_quantum_enveloped();
        signature_profile.allow_multiple_references = true;
        Self {
            allow_soap11: false,
            bsp11_compliance: false,
            require_encryption: true,
            max_clock_skew_seconds: 300,
            signature_profile,
            encryption_profile: XmlEncryptionProfile::post_quantum_v1(),
            limits: SoapEnvelopeLimits::default(),
        }
    }

    /// Strict SOAP 1.2 CNSA 2.0 profile (`ML-DSA-87`, `ML-KEM-1024`, `AES-256-GCM`).
    #[must_use]
    pub fn soap12_cnsa20_v1() -> Self {
        let mut signature_profile = XmlSignatureProfile::cnsa20_enveloped();
        signature_profile.allow_multiple_references = true;
        Self {
            allow_soap11: false,
            bsp11_compliance: false,
            require_encryption: true,
            max_clock_skew_seconds: 300,
            signature_profile,
            encryption_profile: XmlEncryptionProfile::cnsa20_v1(),
            limits: SoapEnvelopeLimits::default(),
        }
    }

    /// Directional SOAP 1.2 transition profile accepting post-quantum (`ML-DSA-65/87`,
    /// `ML-KEM-768/1024`) and strict classical (`RSA >= 3072`, `P-384+`, `SHA-384/512`,
    /// `AES-256-GCM`).
    #[must_use]
    pub fn soap12_transition_pq_strict_classical_v1() -> Self {
        let mut signature_profile = XmlSignatureProfile::transition_pq_strict_classical_enveloped();
        signature_profile.allow_multiple_references = true;
        Self {
            allow_soap11: false,
            bsp11_compliance: false,
            require_encryption: false,
            max_clock_skew_seconds: 300,
            signature_profile,
            encryption_profile: XmlEncryptionProfile::transition_pq_strict_classical_v1(),
            limits: SoapEnvelopeLimits::default(),
        }
    }
}

/// Optional XUA SAML 2.0 subject confirmation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XuaConfirmationMode {
    /// Bearer assertion confirmation.
    Bearer,
    /// Holder-of-Key bound to a TLS client certificate SHA-256 thumbprint.
    HolderOfKeyTlsThumbprint {
        /// SHA-256 digest of the peer's mTLS client certificate.
        tls_cert_sha256: Vec<u8>,
    },
    /// Sender-Vouches attesting entity mode.
    SenderVouches,
}

/// Replay cache keyed by SHA-256 hashes of SOAP `MessageID`s.
pub trait SoapReplayCache: fmt::Debug + Send + Sync {
    /// Checks and records `message_id` until `expires_unix`. Fails with `ReplayDetected` if seen.
    fn check_and_record(
        &self,
        message_id: &str,
        expires_unix: i64,
        now_unix: i64,
    ) -> Result<(), SoapSecurityError>;
}

/// Bounded in-memory [`SoapReplayCache`] delegating to [`corexml_crypto::BoundedXmlReplayCache`]
/// so only SHA-256 digests are retained in heap memory.
#[derive(Debug)]
pub struct InMemorySoapReplayCache {
    inner: corexml_crypto::BoundedXmlReplayCache,
}

impl Default for InMemorySoapReplayCache {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl InMemorySoapReplayCache {
    /// Creates a bounded replay cache holding at most `max_entries` hashed entries.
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

impl SoapReplayCache for InMemorySoapReplayCache {
    fn check_and_record(
        &self,
        message_id: &str,
        expires_unix: i64,
        now_unix: i64,
    ) -> Result<(), SoapSecurityError> {
        let key = corexml_crypto::compute_replay_key_sha256("soap", &[message_id]);
        match corexml_crypto::XmlReplayCache::check_and_record(
            &self.inner,
            key,
            expires_unix,
            now_unix,
        ) {
            Ok(corexml_crypto::XmlReplayCheckOutcome::Accepted) => Ok(()),
            Ok(corexml_crypto::XmlReplayCheckOutcome::Replayed) => Err(SoapSecurityError::new(
                SoapSecurityFailureKind::ReplayDetected,
                "CXML_SOAP_REPLAY_DETECTED",
            )),
            Err(err) => Err(SoapSecurityError::from(err)),
        }
    }
}

impl corexml_crypto::XmlReplayCache for InMemorySoapReplayCache {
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

/// Options for [`protect_soap_envelope`].
pub struct SoapProtectOptions<'a> {
    /// Target SOAP envelope version.
    pub version: SoapVersion,
    /// Outbound WS-Addressing 1.0 headers.
    pub addressing: &'a WsAddressingHeaders,
    /// Creation timestamp (UTC Unix seconds).
    pub created_unix: i64,
    /// Expiration timestamp (UTC Unix seconds).
    pub expires_unix: i64,
    /// Optional pre-signed `<saml:Assertion>` XML inserted into `<wsse:Security>`.
    pub embedded_saml_assertion_xml: Option<&'a str>,
    /// Signing key.
    pub signer: &'a dyn XmlDigestSigner,
    /// Digest algorithm for XMLDSig.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Optional encryption recipient (`Sign-then-Encrypt` over `<s:Body>` content).
    pub encrypt_recipient: Option<&'a XmlEncryptionRecipient>,
    /// Optional XML Encryption 1.1 options.
    pub encrypt_options: Option<&'a XmlEncryptionOptions>,
    /// Envelope limits.
    pub limits: SoapEnvelopeLimits,
}

impl fmt::Debug for SoapProtectOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoapProtectOptions")
            .field("version", &self.version)
            .field("created_unix", &self.created_unix)
            .field("expires_unix", &self.expires_unix)
            .field("has_saml", &self.embedded_saml_assertion_xml.is_some())
            .field("has_encrypt", &self.encrypt_recipient.is_some())
            .finish()
    }
}

/// Options for [`validate_soap_envelope`].
pub struct SoapValidationOptions<'a> {
    /// Security profile governing versions, BSP 1.1, and crypto minimums.
    pub profile: &'a WsSecuritySoapProfile,
    /// Trust policy verifying the SOAP XMLDSig signer.
    pub signer_trust_policy: &'a dyn XmlTrustPolicy,
    /// Optional decryption key resolver (`Decrypt-then-Verify`).
    pub decryption_resolver: Option<&'a dyn XmlDecryptionKeyResolver>,
    /// Optional SHA-256 replay cache.
    pub replay_cache: Option<&'a dyn SoapReplayCache>,
    /// Optional XUA SAML 2.0 assertion signer trust policy.
    pub xua_trust_policy: Option<&'a dyn XmlTrustPolicy>,
    /// Optional XUA verification options.
    pub xua_options: Option<&'a Saml2VerificationOptions>,
    /// Current UTC Unix seconds.
    pub now_unix: i64,
}

impl fmt::Debug for SoapValidationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoapValidationOptions")
            .field("allow_soap11", &self.profile.allow_soap11)
            .field("bsp11", &self.profile.bsp11_compliance)
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

/// Verified security context attached by [`validate_soap_envelope`] and [`crate::WsSecurityLayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedWsSecurityContext {
    /// Verified SOAP version.
    pub soap_version: SoapVersion,
    /// Verified WS-Addressing 1.0 headers.
    pub addressing: WsAddressingHeaders,
    /// Verified `<wsu:Created>` timestamp (UTC Unix seconds).
    pub created_unix: i64,
    /// Verified `<wsu:Expires>` timestamp (UTC Unix seconds).
    pub expires_unix: i64,
    /// Verified message identifier used for replay detection.
    pub message_id: Option<String>,
    /// Canonical verified (and decrypted if encrypted) envelope UTF-8 bytes.
    pub verified_envelope_xml: ScrubbedBuf,
    /// Always `true` when the SOAP message signature covered the envelope/body.
    pub soap_body_is_protected: bool,
    /// Verified embedded XUA SAML 2.0 assertion `ID`, if validated.
    pub verified_xua_assertion_id: Option<String>,
}

/// Protects an outbound SOAP envelope with `<wsse:Security>` `<wsu:Timestamp>`, optional embedded
/// SAML 2.0 assertion, WS-Security XMLDSig 1.1 signature placed inside `<wsse:Security>` covering
/// both `<wsu:Timestamp>` (`#ts-1`) and `<s:Body>` (`#body-1`), and optional `<s:Body>` AEAD
/// encryption.
pub fn protect_soap_envelope(
    body_inner_xml: &str,
    opts: &SoapProtectOptions<'_>,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    opts.limits.validate()?;
    let created_str = format_rfc3339_utc(opts.created_unix);
    let expires_str = format_rfc3339_utc(opts.expires_unix);
    let saml_frag = opts
        .embedded_saml_assertion_xml
        .map(crate::pipeline::strip_xml_decl_str)
        .unwrap_or("");
    let sec_hdr = format!(
        r#"<wsse:Security xmlns:wsse="{WSSE_NS}" xmlns:wsu="{WSU_NS}" s:mustUnderstand="1"><wsu:Timestamp wsu:Id="ts-1"><wsu:Created>{created_str}</wsu:Created><wsu:Expires>{expires_str}</wsu:Expires></wsu:Timestamp>{saml_frag}</wsse:Security>"#
    );
    let env = write_soap_envelope(
        opts.version,
        opts.addressing,
        Some(&sec_hdr),
        Some("body-1"),
        body_inner_xml,
        &opts.limits,
    )?;
    let doc = parse_dom_bounded(env.as_slice(), &opts.limits)?;
    let soap_ns = opts.version.namespace_uri();
    let sec_node_id = doc
        .root()
        .first_child_element("Header", soap_ns)
        .and_then(|hdr| hdr.first_child_element("Security", WSSE_NS))
        .map(|sec| sec.node_id())
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSSEC_MISSING_SECURITY_HEADER",
            )
        })?;
    let signed = sign_multi_reference_enveloped_xml(
        env.as_slice(),
        sec_node_id,
        &["ts-1", "body-1"],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        opts.digest_algorithm,
        opts.signer,
    )?;
    if let Some(recipient) = opts.encrypt_recipient {
        let enc_opts = opts.encrypt_options.cloned().unwrap_or_default();
        let encrypted = encrypt_xml_element_by_id(
            signed.as_slice(),
            "body-1",
            XmlEncryptionMode::Content,
            recipient,
            &enc_opts,
        )?;
        Ok(encrypted)
    } else {
        Ok(signed)
    }
}

/// Validates an inbound SOAP envelope (`Decrypt-then-Verify` when encrypted), strictly parsing
/// headers, timestamps, replay state, and optional XUA SAML 2.0 assertion from verified bytes.
pub fn validate_soap_envelope(
    utf8_xml: &[u8],
    opts: &SoapValidationOptions<'_>,
) -> Result<AuthenticatedWsSecurityContext, SoapSecurityError> {
    opts.profile.limits.validate()?;
    if utf8_xml.len() > opts.profile.limits.max_envelope_bytes {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_SOAP_LIMIT_BYTES",
        ));
    }

    // Preliminary bounded parse to enforce SOAP 1.1 opt-in and detect encryption early.
    let pre = parse_dom_bounded(utf8_xml, &opts.profile.limits)?;
    let has_encrypted = pre
        .root()
        .descendants(true)
        .any(|el| el.namespace_uri() == XMLENC_NS && el.local_name() == "EncryptedData");
    if pre.root().namespace_uri() == crate::constants::SOAP11_NS && !opts.profile.allow_soap11 {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::Soap11Unsupported,
            "CXML_WSSEC_SOAP11_UNSUPPORTED",
        ));
    }
    if opts.profile.require_encryption && !has_encrypted {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_WSSEC_ENCRYPTION_REQUIRED",
        ));
    }

    let decrypted_buf: Option<ScrubbedBuf> = if has_encrypted {
        let Some(resolver) = opts.decryption_resolver else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_MISSING_DECRYPTOR",
            ));
        };
        let dec_opts = XmlDecryptionOptions {
            profile: opts.profile.encryption_profile.clone(),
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

    // Verify the direct-child `<ds:Signature>` inside `<wsse:Security>`, permitting an
    // embedded signed `<saml:Assertion>` inside `<wsse:Security>` without triggering
    // `CXML_SEC_MULTIPLE_SIGNATURES`.
    let verified = verify_element_signature(
        candidate,
        "Security",
        WSSE_NS,
        &opts.profile.signature_profile,
        opts.signer_trust_policy,
        None,
        None,
    )?;

    let doc = parse_dom_bounded(candidate, &opts.profile.limits)?;
    let soap_ns = doc.root().namespace_uri();
    let body_node_id = doc
        .root()
        .first_child_element("Body", soap_ns)
        .map(|b| b.node_id())
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_SOAP_MISSING_BODY",
            )
        })?;
    let body_covered = verified.references.iter().any(|r| {
        r.target_node == Some(body_node_id) || r.target_node == Some(doc.root().node_id())
    });
    if !body_covered {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::SecurityViolation,
            "CXML_WSSEC_BODY_NOT_SIGNED",
        ));
    }

    let sec_elem = doc
        .root()
        .first_child_element("Header", soap_ns)
        .and_then(|h| h.first_child_element("Security", WSSE_NS))
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_MISSING_SECURITY_HEADER",
            )
        })?;
    let ts_nodes: Vec<_> = sec_elem
        .child_elements()
        .filter(|e| e.namespace_uri() == WSU_NS && e.local_name() == "Timestamp")
        .collect();
    if ts_nodes.is_empty() {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_MISSING_TIMESTAMP",
        ));
    }
    if ts_nodes.len() > 1 && opts.profile.bsp11_compliance {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::Bsp11Violation,
            "CXML_BSP11_MULTIPLE_TIMESTAMPS",
        ));
    }
    let Some(&ts_elem) = ts_nodes.first() else {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_MISSING_TIMESTAMP",
        ));
    };
    let ts_ref = verified
        .references
        .iter()
        .find(|r| {
            r.target_node == Some(ts_elem.node_id()) || r.target_node == Some(doc.root().node_id())
        })
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_TIMESTAMP_NOT_SIGNED",
            )
        })?;

    let mut verified_buf = ScrubbedBuf::with_capacity(candidate.len());
    verified_buf.extend_from_slice(candidate);

    let parsed = parse_soap_envelope(
        verified_buf.as_slice(),
        opts.profile.allow_soap11,
        opts.profile.bsp11_compliance,
        &[(WSSE_NS, "Security")],
        &opts.profile.limits,
    )?;

    // Parse timestamps strictly from verified canonical `<wsu:Timestamp>` bytes (anti-XSW).
    let (created_unix, expires_unix) = extract_timestamp_from_verified_bytes(
        ts_ref.verified_target_xml_utf8.as_slice(),
        opts.profile,
    )?;
    let saml_raw_opt = sec_elem
        .child_elements()
        .find(|e| e.namespace_uri() == SAML2_ASSERTION_NS && e.local_name() == "Assertion")
        .map(|el| {
            let raw = el.raw_utf8_slice();
            let mut b = ScrubbedBuf::with_capacity(raw.len());
            b.extend_from_slice(raw);
            b
        });

    let skew = opts.profile.max_clock_skew_seconds;
    if created_unix > opts.now_unix.saturating_add(skew)
        || expires_unix < opts.now_unix.saturating_sub(skew)
        || expires_unix < created_unix
    {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_TIMESTAMP_INVALID",
        ));
    }

    if let Some(cache) = opts.replay_cache
        && let Some(ref mid) = parsed.addressing.message_id
    {
        cache.check_and_record(mid, expires_unix.saturating_add(skew), opts.now_unix)?;
    }

    let verified_xua_assertion_id = if let Some(xua_trust) = opts.xua_trust_policy {
        let Some(saml_bytes) = saml_raw_opt else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_MISSING_XUA_ASSERTION",
            ));
        };
        let default_xua = Saml2VerificationOptions {
            evaluation_time_unix: opts.now_unix,
            ..Saml2VerificationOptions::default()
        };
        let xua_opts = opts.xua_options.unwrap_or(&default_xua);
        let verified_xua = verify_signed_assertion(saml_bytes.as_slice(), xua_trust, xua_opts)?;
        Some(verified_xua.assertion.id)
    } else {
        None
    };

    Ok(AuthenticatedWsSecurityContext {
        soap_version: parsed.version,
        message_id: parsed.addressing.message_id.clone(),
        addressing: parsed.addressing,
        created_unix,
        expires_unix,
        verified_envelope_xml: verified_buf,
        soap_body_is_protected: true,
        verified_xua_assertion_id,
    })
}

fn parse_dom_bounded(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<XmlDocument, SoapSecurityError> {
    let reader_options = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_envelope_bytes,
        max_attributes_per_element: limits.max_attributes,
        max_namespace_declarations: 64,
        max_name_length: 1024,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };
    XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            reader_options,
            max_document_bytes: limits.max_envelope_bytes,
            max_rows: 65_536,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(|e| map_dom_err(e.kind))
}

fn extract_timestamp_from_verified_bytes(
    verified_xml: &[u8],
    profile: &WsSecuritySoapProfile,
) -> Result<(i64, i64), SoapSecurityError> {
    let doc = parse_dom_bounded(verified_xml, &profile.limits)?;
    let root = doc.root();
    let ts_elem = if root.namespace_uri() == WSU_NS && root.local_name() == "Timestamp" {
        root
    } else {
        let soap_ns = root.namespace_uri();
        root.first_child_element("Header", soap_ns)
            .and_then(|h| h.first_child_element("Security", WSSE_NS))
            .and_then(|s| s.first_child_element("Timestamp", WSU_NS))
            .ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::TimestampInvalid,
                    "CXML_WSSEC_MISSING_TIMESTAMP",
                )
            })?
    };

    let mut created = None;
    let mut expires = None;
    for tc in ts_elem.child_elements() {
        if tc.namespace_uri() == WSU_NS && tc.local_name() == "Created" {
            let txt = tc.inner_text();
            created = Some(parse_wsu_timestamp(txt.trim(), profile.bsp11_compliance)?);
        } else if tc.namespace_uri() == WSU_NS && tc.local_name() == "Expires" {
            let txt = tc.inner_text();
            expires = Some(parse_wsu_timestamp(txt.trim(), profile.bsp11_compliance)?);
        }
    }
    let (Some(c), Some(e)) = (created, expires) else {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::TimestampInvalid,
            "CXML_WSSEC_INCOMPLETE_TIMESTAMP",
        ));
    };
    Ok((c, e))
}

fn parse_wsu_timestamp(s: &str, bsp11: bool) -> Result<i64, SoapSecurityError> {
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
    let days = days_from_civil(i64::from(dt.year), u32::from(dt.month), u32::from(dt.day));
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(dt.hour) * 3_600)
        .saturating_add(i64::from(dt.minute) * 60)
        .saturating_add(i64::from(dt.second));
    let offset = dt.offset_minutes.unwrap_or(0);
    Ok(secs.saturating_sub(i64::from(offset) * 60))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(crate) fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}
