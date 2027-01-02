//! Wire-level OASIS WS-Security SwA Profile 1.1.1 (`#Attachment-Content-Signature-Transform`,
//! `#Attachment-Complete-Signature-Transform`, `xenc:CipherReference` `cid:` AEAD encryption)
//! and W3C MTOM/XOP binary-optimized attachment protection (`SoapAttachmentProcessor`),
//! ported from `CoreXml.CoreWCF.Security.SoapAttachmentProcessor`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8TokenReader, Utf8XmlReaderOptions, XmlProcessingFailureKind,
    XmlToken, unescape_attr_into,
};
use corexml_crypto::{
    XmlDecryptionKeyResolver, XmlDecryptionOptions, XmlDigestAlgorithm, XmlDigestSigner,
    XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient, XmlSignatureProfile,
    XmlTrustPolicy, decrypt_detached_binary, encrypt_detached_binary_with_type,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_http::{
    MimeMultipartPart, MimeTransferEncoding, MtomLimits, MultipartRelatedPackage,
    parse_multipart_related_package, write_multipart_related_package,
};

use crate::audit::{SoapSecurityAuditEvent, SoapSecurityAuditSink, emit_audit, sha256_hex_upper};
use crate::constants::{
    SOAP11_NS, SOAP12_NS, SWA_ATTACHMENT_COMPLETE_TRANSFORM_URI, SWA_ATTACHMENT_COMPLETE_TYPE_URI,
    SWA_ATTACHMENT_CONTENT_ONLY_TYPE_URI, SWA_ATTACHMENT_CONTENT_TRANSFORM_URI, WSSE_NS, XMLENC_NS,
    XOP_NS,
};
use crate::envelope::{SoapEnvelopeLimits, SoapVersion, WsAddressingHeaders};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};
use crate::protector::{
    CidVerifyExpectation, ExtraCidReference, ValidatedSoapEnvelope, WsSecurityProtectRequest,
    WsSecuritySoapProtector, WsSecurityValidateRequest, splice_before_end_tag,
};
use crate::ws_security::{SoapReplayCache, WsSecuritySoapProfile};

/// Default MIME headers canonicalized and protected under [`SoapAttachmentSecurityModel::SwaComplete`].
pub const DEFAULT_PROTECTED_MIME_HEADERS: &[&str] = &[
    "Content-Description",
    "Content-Disposition",
    "Content-ID",
    "Content-Type",
];

/// SOAP attachment security model distinguishing OASIS SwA 1.1.1 vs. W3C MTOM/XOP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SoapAttachmentSecurityModel {
    /// OASIS WS-Security SwA Profile 1.1.1 Attachment-Content-Only:
    /// signs decoded attachment content octets via `cid:` (`#Attachment-Content-Signature-Transform`)
    /// and encrypts content octets directly (`#Attachment-Content-Only`) when encrypted.
    SwaContentOnly,
    /// OASIS WS-Security SwA Profile 1.1.1 Attachment-Complete:
    /// signs canonicalized protected MIME headers + decoded content octets via `cid:`
    /// (`#Attachment-Complete-Signature-Transform`) and encrypts protected headers + content
    /// together (`#Attachment-Complete`) when encrypted.
    SwaComplete,
    /// W3C MTOM/XOP binary-optimized mode (e.g., IHE ITI-43 / ITI-80):
    /// signs `<s:Body>` containing `<xop:Include href="cid:..."/>` and hashes each attachment's
    /// raw binary octets directly via `cid:` (zero transforms, zero Base64 expansion).
    MtomXopBinaryOptimized,
}

/// Strict resource limits for multipart SOAP attachment processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapAttachmentLimits {
    /// Maximum MIME parts including the root SOAP XML part (default `16`).
    pub max_parts: usize,
    /// Maximum header bytes per MIME part (default `8 KiB`).
    pub max_header_bytes_per_part: usize,
    /// Maximum MIME headers per part (default `32`).
    pub max_headers_per_part: usize,
    /// Maximum decoded bytes per attachment part (default `16 MiB`).
    pub max_decoded_bytes_per_part: usize,
    /// Maximum aggregate decoded bytes across all parts in one message (default `32 MiB`).
    pub max_aggregate_decoded_bytes: usize,
    /// Limits applied to the root SOAP XML envelope.
    pub envelope_limits: SoapEnvelopeLimits,
}

impl Default for SoapAttachmentLimits {
    fn default() -> Self {
        Self {
            max_parts: 16,
            max_header_bytes_per_part: 8 * 1024,
            max_headers_per_part: 32,
            max_decoded_bytes_per_part: 16 * 1024 * 1024,
            max_aggregate_decoded_bytes: 32 * 1024 * 1024,
            envelope_limits: SoapEnvelopeLimits::default(),
        }
    }
}

impl SoapAttachmentLimits {
    /// Validates all attachment bounds fail-closed.
    pub fn validate(&self) -> Result<(), SoapSecurityError> {
        self.envelope_limits.validate()?;
        if !(2..=1024).contains(&self.max_parts)
            || !(256..=1024 * 1024).contains(&self.max_header_bytes_per_part)
            || !(2..=256).contains(&self.max_headers_per_part)
            || self.max_decoded_bytes_per_part == 0
            || self.max_aggregate_decoded_bytes < self.max_decoded_bytes_per_part
        {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_ATT_INVALID_LIMITS",
            ));
        }
        Ok(())
    }

    fn to_mtom_limits(&self) -> MtomLimits {
        MtomLimits {
            max_root_xml_bytes: self.envelope_limits.max_envelope_bytes,
            max_part_bytes: self.max_decoded_bytes_per_part,
            max_total_bytes: self
                .max_aggregate_decoded_bytes
                .saturating_add(self.envelope_limits.max_envelope_bytes)
                .saturating_add(
                    self.max_parts
                        .saturating_mul(self.max_header_bytes_per_part),
                ),
            max_parts: self.max_parts,
            max_header_bytes: self.max_header_bytes_per_part,
            max_cid_resolution_depth: 4,
        }
    }
}

/// Immutable SOAP attachment security profile governing SwA vs. MTOM/XOP model, protected MIME
/// headers, signature/encryption floors, and anti-smuggling requirements.
#[derive(Debug, Clone)]
pub struct SoapAttachmentSecurityProfile {
    /// Stable profile identifier.
    pub name: &'static str,
    /// Attachment security model (`SwaContentOnly`, `SwaComplete`, or `MtomXopBinaryOptimized`).
    pub model: SoapAttachmentSecurityModel,
    /// Require every attachment MIME part to be wire-encrypted via `xenc:CipherReference` (`cid:`).
    pub require_attachment_encryption: bool,
    /// Encrypt `<s:Body>` content in addition to attachments.
    pub encrypt_soap_body: bool,
    /// Reject any MIME attachment part not covered by a verified `cid:` `<ds:Reference>` (default `true`).
    pub require_all_attachments_signed: bool,
    /// Protected MIME header names canonicalized under `SwaComplete`.
    pub protected_mime_headers: Vec<String>,
    /// Underlying WS-Security SOAP profile.
    pub soap_profile: WsSecuritySoapProfile,
    /// XML Encryption 1.1 profile for detached `cid:` attachment parts.
    pub attachment_encryption_profile: XmlEncryptionProfile,
    /// Attachment framing and size limits.
    pub limits: SoapAttachmentLimits,
}

impl SoapAttachmentSecurityProfile {
    fn strict_classical_profile(
        name: &'static str,
        model: SoapAttachmentSecurityModel,
        require_attachment_encryption: bool,
    ) -> Self {
        let mut sig_prof = XmlSignatureProfile::strict_classical_enveloped();
        // corexml-lint: allow(CXML6003) -- SwA/MTOM profiles explicitly bind message-local `cid:` attachment references
        sig_prof.allow_detached_reference = true;
        sig_prof.allow_multiple_references = true;
        sig_prof.allow_whole_document_reference = false;
        let mut soap_prof = WsSecuritySoapProfile::soap12_signed_v1();
        soap_prof.signature_profile = sig_prof;
        soap_prof.require_encryption = false;

        let mut enc_prof = XmlEncryptionProfile::classical_strong_v1();
        // corexml-lint: allow(CXML6003) -- SwA/MTOM wire encryption binds message-local `xenc:CipherReference URI="cid:..."`
        enc_prof.allow_detached_cipher_reference = true;

        Self {
            name,
            model,
            require_attachment_encryption,
            encrypt_soap_body: false,
            require_all_attachments_signed: true,
            protected_mime_headers: DEFAULT_PROTECTED_MIME_HEADERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            soap_profile: soap_prof,
            attachment_encryption_profile: enc_prof,
            limits: SoapAttachmentLimits::default(),
        }
    }

    fn interop_profile(
        name: &'static str,
        model: SoapAttachmentSecurityModel,
        require_attachment_encryption: bool,
    ) -> Self {
        let mut sig_prof = XmlSignatureProfile::enveloping_and_detached();
        sig_prof.allow_whole_document_reference = false;
        let mut soap_prof = WsSecuritySoapProfile::soap12_signed_v1();
        soap_prof.signature_profile = sig_prof;
        soap_prof.require_encryption = false;

        let mut enc_prof = XmlEncryptionProfile::detached_aes256_gcm_ecdh_es_hkdf_v1();
        enc_prof
            .allowed_key_management_algorithms
            .push(corexml_crypto::XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256);
        enc_prof
            .allowed_key_management_algorithms
            .push(corexml_crypto::XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384);
        enc_prof
            .allowed_key_management_algorithms
            .push(corexml_crypto::XmlKeyManagementAlgorithm::RsaOaepSha512Mgf1Sha512);

        Self {
            name,
            model,
            require_attachment_encryption,
            encrypt_soap_body: false,
            require_all_attachments_signed: true,
            protected_mime_headers: DEFAULT_PROTECTED_MIME_HEADERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            soap_profile: soap_prof,
            attachment_encryption_profile: enc_prof,
            limits: SoapAttachmentLimits::default(),
        }
    }

    /// Strict classical SwA 1.1.1 content-only signed profile (`RSA >= 3072` / `P-384+`).
    #[must_use]
    pub fn swa_content_only_signed_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-swa111-content-only-signed-strict-classical/v1",
            SoapAttachmentSecurityModel::SwaContentOnly,
            false,
        )
    }

    /// Strict classical SwA 1.1.1 content-only sign-then-encrypt profile (`AES-256-GCM` + `cid:`).
    #[must_use]
    pub fn swa_content_only_sign_then_encrypt_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-swa111-content-only-sign-then-encrypt-strict-classical/v1",
            SoapAttachmentSecurityModel::SwaContentOnly,
            true,
        )
    }

    /// Strict classical SwA 1.1.1 complete (protected MIME headers + content) signed profile.
    #[must_use]
    pub fn swa_complete_signed_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-swa111-complete-signed-strict-classical/v1",
            SoapAttachmentSecurityModel::SwaComplete,
            false,
        )
    }

    /// Strict classical SwA 1.1.1 complete (protected MIME headers + content) sign-then-encrypt profile.
    #[must_use]
    pub fn swa_complete_sign_then_encrypt_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-swa111-complete-sign-then-encrypt-strict-classical/v1",
            SoapAttachmentSecurityModel::SwaComplete,
            true,
        )
    }

    /// Strict classical W3C MTOM/XOP binary-optimized signed profile.
    #[must_use]
    pub fn mtom_xop_binary_signed_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-mtom-xop-binary-signed-strict-classical/v1",
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized,
            false,
        )
    }

    /// Strict classical W3C MTOM/XOP binary-optimized sign-then-encrypt profile.
    #[must_use]
    pub fn mtom_xop_binary_sign_then_encrypt_strict_classical_v1() -> Self {
        Self::strict_classical_profile(
            "cxml-mtom-xop-binary-sign-then-encrypt-strict-classical/v1",
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized,
            true,
        )
    }

    /// Interop SwA 1.1.1 content-only signed profile (`RSA >= 2048` / `P-256+`).
    #[must_use]
    pub fn swa_content_only_signed_v1() -> Self {
        Self::interop_profile(
            "cxml-swa111-content-only-signed/v1",
            SoapAttachmentSecurityModel::SwaContentOnly,
            false,
        )
    }

    /// Interop W3C MTOM/XOP binary-optimized signed profile (`RSA >= 2048` / `P-256+`).
    #[must_use]
    pub fn mtom_xop_binary_signed_v1() -> Self {
        Self::interop_profile(
            "cxml-mtom-xop-binary-signed/v1",
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized,
            false,
        )
    }

    /// Enables encrypting `<s:Body>` content alongside attachments.
    #[must_use]
    pub const fn with_encrypt_soap_body(mut self, encrypt: bool) -> Self {
        self.encrypt_soap_body = encrypt;
        self
    }
}

/// Outbound attachment input supplied to [`SoapAttachmentProcessor::protect_multipart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapAttachmentInput {
    /// Content-ID (normalized without angle brackets or `cid:`).
    pub content_id: String,
    /// Attachment `Content-Type` (e.g., `"application/pdf"`).
    pub content_type: String,
    /// Optional additional MIME headers (e.g., `Content-Disposition`, `Content-Description`).
    pub headers: Vec<(String, String)>,
    /// Wire `Content-Transfer-Encoding` (default: `Binary`).
    pub transfer_encoding: MimeTransferEncoding,
    /// Raw attachment payload bytes in zero-on-drop memory.
    pub payload: ScrubbedBuf,
}

/// Protected wire-ready `multipart/related` SOAP message emitted by
/// [`SoapAttachmentProcessor::protect_multipart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedMultipartSoap {
    /// Complete HTTP `Content-Type` header (`multipart/related; ...`).
    pub content_type_header: String,
    /// Wire `multipart/related` body bytes in zero-on-drop memory.
    pub body: ScrubbedBuf,
}

/// Verified and decrypted attachment returned inside [`ValidatedMultipartSoap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAttachment {
    /// Normalized Content-ID.
    pub content_id: String,
    /// Verified/restored attachment `Content-Type`.
    pub content_type: String,
    /// Verified/restored MIME headers.
    pub headers: Vec<(String, String)>,
    /// Verified plaintext payload bytes in zero-on-drop memory.
    pub payload: ScrubbedBuf,
    /// `true` if this part was wire-encrypted via `xenc:CipherReference` and decrypted.
    pub was_encrypted: bool,
}

/// Verified result returned by [`SoapAttachmentProcessor::validate_multipart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMultipartSoap {
    /// Verified root SOAP envelope.
    pub envelope: ValidatedSoapEnvelope,
    /// All verified (and decrypted if encrypted) attachment parts in wire order.
    pub attachments: Vec<ValidatedAttachment>,
}

/// Options for [`SoapAttachmentProcessor::protect_multipart`].
pub struct AttachmentProtectOptions<'a> {
    /// Outbound SOAP version (default SOAP 1.2).
    pub version: SoapVersion,
    /// Outbound WS-Addressing 1.0 headers.
    pub addressing: &'a WsAddressingHeaders,
    /// `<wsu:Created>` UTC Unix seconds.
    pub created_unix: i64,
    /// `<wsu:Expires>` UTC Unix seconds.
    pub expires_unix: i64,
    /// MIME boundary token (default generated if `None`).
    pub boundary: Option<&'a str>,
    /// Root SOAP part Content-ID (default `"root.soap@corexml.local"`).
    pub start_cid: Option<&'a str>,
    /// Outbound XMLDSig signer.
    pub signer: &'a dyn XmlDigestSigner,
    /// Digest algorithm for SOAP and attachment references.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Encryption recipient (required when `profile.require_attachment_encryption` or
    /// `profile.encrypt_soap_body` is `true`).
    pub encrypt_recipient: Option<&'a XmlEncryptionRecipient>,
    /// Optional XML Encryption 1.1 options for detached attachments & body.
    pub encrypt_options: Option<&'a XmlEncryptionOptions>,
}

impl fmt::Debug for AttachmentProtectOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentProtectOptions")
            .field("version", &self.version)
            .field("has_encrypt_recipient", &self.encrypt_recipient.is_some())
            .finish()
    }
}

/// Options for [`SoapAttachmentProcessor::validate_multipart`].
pub struct AttachmentValidateOptions<'a> {
    /// Trust policy verifying the SOAP XMLDSig signer.
    pub signer_trust_policy: &'a dyn XmlTrustPolicy,
    /// Decryption key resolver (required when attachments or body are encrypted).
    pub decryption_resolver: Option<&'a dyn XmlDecryptionKeyResolver>,
    /// Optional SHA-256 replay cache.
    pub replay_cache: Option<&'a dyn SoapReplayCache>,
    /// Optional privacy-safe audit telemetry sink.
    pub audit_sink: Option<&'a dyn SoapSecurityAuditSink>,
    /// Current UTC Unix timestamp in seconds.
    pub now_unix: i64,
}

impl fmt::Debug for AttachmentValidateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentValidateOptions")
            .field(
                "has_decryption_resolver",
                &self.decryption_resolver.is_some(),
            )
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

/// Wire-level OASIS SwA 1.1.1 & W3C MTOM/XOP attachment protector and validator.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoapAttachmentProcessor;

impl SoapAttachmentProcessor {
    /// Protects a SOAP envelope and its binary attachments into a wire-ready `multipart/related`
    /// message with multi-reference XMLDSig (`cid:` + SwA/MTOM transforms) and optional AEAD
    /// wire encryption (`xenc:CipherReference URI="cid:..."`).
    pub fn protect_multipart(
        body_inner_xml: &str,
        attachments: &[SoapAttachmentInput],
        profile: &SoapAttachmentSecurityProfile,
        opts: &AttachmentProtectOptions<'_>,
    ) -> Result<ProtectedMultipartSoap, SoapSecurityError> {
        profile.limits.validate()?;
        if attachments.len().saturating_add(1) > profile.limits.max_parts {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_ATT_LIMIT_PARTS",
            ));
        }

        let start_cid = normalize_cid(opts.start_cid.unwrap_or("root.soap@corexml.local"))?;
        let boundary = opts
            .boundary
            .unwrap_or("uuid:corexml-swa-mtom-boundary-1")
            .to_owned();

        let mut seen_cids: HashSet<String> = HashSet::new();
        seen_cids.insert(start_cid.clone());
        let mut total_decoded: usize = 0;

        for att in attachments {
            let cid = normalize_cid(&att.content_id)?;
            if !seen_cids.insert(cid) {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::InvalidMessage,
                    "CXML_ATT_DUPLICATE_CID",
                ));
            }
            if att.payload.len() > profile.limits.max_decoded_bytes_per_part {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_ATT_LIMIT_PART_BYTES",
                ));
            }
            total_decoded = total_decoded.saturating_add(att.payload.len());
            if total_decoded > profile.limits.max_aggregate_decoded_bytes {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_ATT_LIMIT_AGGREGATE_BYTES",
                ));
            }
        }

        // In MtomXopBinaryOptimized, ensure every <xop:Include href="cid:..."/> binds to a part.
        if profile.model == SoapAttachmentSecurityModel::MtomXopBinaryOptimized {
            for xop_cid in extract_xop_include_cids_from_fragment(
                body_inner_xml,
                &profile.limits.envelope_limits,
            )? {
                if !attachments
                    .iter()
                    .any(|a| normalize_cid(&a.content_id).ok().as_deref() == Some(xop_cid.as_str()))
                {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::InvalidMessage,
                        "CXML_ATT_UNBOUND_XOP_INCLUDE",
                    ));
                }
            }
        }

        let tx_uri = match profile.model {
            SoapAttachmentSecurityModel::SwaContentOnly => {
                Some(SWA_ATTACHMENT_CONTENT_TRANSFORM_URI)
            }
            SoapAttachmentSecurityModel::SwaComplete => Some(SWA_ATTACHMENT_COMPLETE_TRANSFORM_URI),
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized => None,
        };

        // Compute per-attachment signing digests.
        let mut owned_cid_uris: Vec<(String, String)> = Vec::with_capacity(attachments.len());
        let mut effective_headers_list: Vec<Vec<(String, String)>> =
            Vec::with_capacity(attachments.len());

        for att in attachments {
            let cid = normalize_cid(&att.content_id)?;
            let eff_headers = effective_attachment_headers(att, &cid);
            let digest_bytes = compute_attachment_digest(
                profile.model,
                &eff_headers,
                &profile.protected_mime_headers,
                att.payload.as_slice(),
                opts.digest_algorithm,
            );
            owned_cid_uris.push((format!("cid:{cid}"), BASE64_STD.encode(&digest_bytes)));
            effective_headers_list.push(eff_headers);
        }

        let extra_cids: Vec<ExtraCidReference<'_>> = owned_cid_uris
            .iter()
            .map(|(uri, dig)| ExtraCidReference {
                uri: uri.as_str(),
                transform_uri: tx_uri,
                digest_b64: dig.clone(),
            })
            .collect();

        // Sign SOAP envelope + all attachment cid: references (encrypt body only if requested).
        let protect_req = WsSecurityProtectRequest {
            version: opts.version,
            addressing: opts.addressing,
            created_unix: opts.created_unix,
            expires_unix: opts.expires_unix,
            sign_wsa_headers: true,
            sign_str_token_reference: false,
            embedded_saml_assertion_xml: None,
            sign_embedded_saml_assertion_id: None,
            signer: opts.signer,
            digest_algorithm: opts.digest_algorithm,
            encrypt_recipient: if profile.encrypt_soap_body {
                opts.encrypt_recipient
            } else {
                None
            },
            encrypt_options: opts.encrypt_options,
            limits: profile.limits.envelope_limits.clone(),
        };
        let mut soap_xml = WsSecuritySoapProtector::protect_with_extra_cids(
            body_inner_xml,
            &protect_req,
            &extra_cids,
        )?;

        // Optionally wire-encrypt every attachment MIME part using xenc:CipherReference cid:.
        let mut wire_parts: Vec<MimeMultipartPart> = Vec::with_capacity(attachments.len());
        if profile.require_attachment_encryption {
            let Some(recipient) = opts.encrypt_recipient else {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_ATT_MISSING_ENCRYPT_RECIPIENT",
                ));
            };
            let mut enc_opts = opts.encrypt_options.cloned().unwrap_or_default();
            enc_opts.profile = profile.attachment_encryption_profile.clone();

            let swa_type_uri = match profile.model {
                SoapAttachmentSecurityModel::SwaComplete => SWA_ATTACHMENT_COMPLETE_TYPE_URI,
                SoapAttachmentSecurityModel::SwaContentOnly
                | SoapAttachmentSecurityModel::MtomXopBinaryOptimized => {
                    SWA_ATTACHMENT_CONTENT_ONLY_TYPE_URI
                }
            };

            let mut encrypted_data_blocks = ScrubbedBuf::new();
            for (att, eff_headers) in attachments.iter().zip(effective_headers_list.iter()) {
                let cid = normalize_cid(&att.content_id)?;
                let plaintext = if profile.model == SoapAttachmentSecurityModel::SwaComplete {
                    build_swa_complete_bytes(
                        eff_headers,
                        &profile.protected_mime_headers,
                        att.payload.as_slice(),
                    )
                } else {
                    let mut p = ScrubbedBuf::with_capacity(att.payload.len());
                    p.extend_from_slice(att.payload.as_slice());
                    p
                };

                let enc_res = encrypt_detached_binary_with_type(
                    plaintext.as_slice(),
                    &format!("cid:{cid}"),
                    Some(swa_type_uri),
                    recipient,
                    &enc_opts,
                )?;
                encrypted_data_blocks.extend_from_slice(enc_res.encrypted_data_xml_utf8());

                wire_parts.push(MimeMultipartPart {
                    content_id: cid.clone(),
                    content_type: "application/octet-stream".to_owned(),
                    transfer_encoding: att.transfer_encoding,
                    headers: vec![
                        (
                            "Content-Type".to_owned(),
                            "application/octet-stream".to_owned(),
                        ),
                        ("Content-ID".to_owned(), format!("<{cid}>")),
                    ],
                    body: ScrubbedBuf::from_vec(enc_res.cipher_payload().to_vec()),
                });
            }

            // Splice all attachment <xenc:EncryptedData> descriptors inside </wsse:Security>.
            if !encrypted_data_blocks.is_empty() {
                let soap_ns = match opts.version {
                    SoapVersion::Soap11 => SOAP11_NS,
                    SoapVersion::Soap12 => SOAP12_NS,
                };
                let doc = parse_dom_bounded(soap_xml.as_slice(), &profile.limits.envelope_limits)?;
                let sec_el = find_security_header_el(&doc, soap_ns)?;
                soap_xml = splice_before_end_tag(
                    soap_xml.as_slice(),
                    sec_el,
                    encrypted_data_blocks.as_slice(),
                )?;
            }
        } else {
            for (att, eff_headers) in attachments.iter().zip(effective_headers_list) {
                let cid = normalize_cid(&att.content_id)?;
                wire_parts.push(MimeMultipartPart {
                    content_id: cid,
                    content_type: att.content_type.clone(),
                    transfer_encoding: att.transfer_encoding,
                    headers: eff_headers,
                    body: att.payload.clone(),
                });
            }
        }

        let root_part_ct = match profile.model {
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized => "application/xop+xml".to_owned(),
            SoapAttachmentSecurityModel::SwaContentOnly
            | SoapAttachmentSecurityModel::SwaComplete => match opts.version {
                SoapVersion::Soap11 => "text/xml".to_owned(),
                SoapVersion::Soap12 => "application/soap+xml".to_owned(),
            },
        };
        let pkg = MultipartRelatedPackage {
            boundary,
            root_part_content_type: root_part_ct,
            start_cid,
            start_info: match opts.version {
                SoapVersion::Soap11 => "text/xml".to_owned(),
                SoapVersion::Soap12 => "application/soap+xml".to_owned(),
            },
            root_xml: soap_xml,
            parts: wire_parts,
        };
        let (ct_hdr, body) =
            write_multipart_related_package(&pkg, &profile.limits.to_mtom_limits())?;
        Ok(ProtectedMultipartSoap {
            content_type_header: ct_hdr,
            body,
        })
    }

    /// Validates an inbound `multipart/related` SOAP message (`Decrypt-then-Verify` over
    /// `xenc:CipherReference` `cid:` parts and `<s:Body>`, multi-reference XMLDSig verification
    /// with SwA/MTOM transform enforcement, anti-smuggling checks, and audit telemetry).
    pub fn validate_multipart(
        content_type: &str,
        raw_body: &[u8],
        profile: &SoapAttachmentSecurityProfile,
        opts: &AttachmentValidateOptions<'_>,
    ) -> Result<ValidatedMultipartSoap, SoapSecurityError> {
        let started = Instant::now();
        let res = Self::validate_multipart_inner(content_type, raw_body, profile, opts);
        match &res {
            Ok(val) => {
                let replay_hash = val
                    .envelope
                    .context
                    .message_id
                    .as_deref()
                    .map(|m| sha256_hex_upper(m.as_bytes()));
                emit_audit(
                    opts.audit_sink,
                    SoapSecurityAuditEvent {
                        component: "swa-mtom",
                        operation: "validate-attachments",
                        succeeded: true,
                        stage: "accepted",
                        failure_kind: None,
                        failure_code: None,
                        endpoint_path: None,
                        algorithm_uri: val.envelope.signature_algorithm.map(|a| a.uri()),
                        security_tier: val.envelope.signature_algorithm.map(|a| a.security_tier()),
                        signer_thumbprint_sha256: val.envelope.signer_thumbprint_sha256.clone(),
                        replay_key_hash_sha256: replay_hash,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: opts.now_unix,
                    },
                );
            }
            Err(err) => {
                emit_audit(
                    opts.audit_sink,
                    SoapSecurityAuditEvent {
                        component: "swa-mtom",
                        operation: "validate-attachments",
                        succeeded: false,
                        stage: "attachments",
                        failure_kind: Some(err.kind),
                        failure_code: Some(err.code),
                        endpoint_path: None,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: opts.now_unix,
                    },
                );
            }
        }
        res
    }

    fn validate_multipart_inner(
        content_type: &str,
        raw_body: &[u8],
        profile: &SoapAttachmentSecurityProfile,
        opts: &AttachmentValidateOptions<'_>,
    ) -> Result<ValidatedMultipartSoap, SoapSecurityError> {
        profile.limits.validate()?;
        let pkg = parse_multipart_related_package(
            content_type,
            raw_body,
            &profile.limits.to_mtom_limits(),
            profile.limits.max_headers_per_part,
        )?;

        let mut agg_decoded: usize = 0;
        for part in &pkg.parts {
            let _ = normalize_cid(&part.content_id)?;
            if part.body.len() > profile.limits.max_decoded_bytes_per_part {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_ATT_LIMIT_PART_BYTES",
                ));
            }
            agg_decoded = agg_decoded.saturating_add(part.body.len());
            if agg_decoded > profile.limits.max_aggregate_decoded_bytes {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_ATT_LIMIT_AGGREGATE_BYTES",
                ));
            }
        }

        // Inspect <wsse:Security>/<xenc:EncryptedData> descriptors for cid: attachment encryption.
        let root_doc = parse_dom_bounded(pkg.root_xml.as_slice(), &profile.limits.envelope_limits)?;
        let soap_ns = root_doc.root().namespace_uri();
        let sec_el = find_security_header_el(&root_doc, soap_ns)?;

        struct EncDesc {
            cid: String,
            xml_bytes: Vec<u8>,
            start: usize,
            end: usize,
        }
        let mut enc_descs: Vec<EncDesc> = Vec::new();
        let mut seen_enc_cids: HashSet<String> = HashSet::new();
        let expected_swa_type = match profile.model {
            SoapAttachmentSecurityModel::SwaComplete => SWA_ATTACHMENT_COMPLETE_TYPE_URI,
            SoapAttachmentSecurityModel::SwaContentOnly
            | SoapAttachmentSecurityModel::MtomXopBinaryOptimized => {
                SWA_ATTACHMENT_CONTENT_ONLY_TYPE_URI
            }
        };

        for child in sec_el.child_elements() {
            if child.namespace_uri() == XMLENC_NS && child.local_name() == "EncryptedData" {
                let cipher_ref = child
                    .first_child_element("CipherData", XMLENC_NS)
                    .and_then(|cd| cd.first_child_element("CipherReference", XMLENC_NS))
                    .and_then(|cr| cr.attribute("URI", ""))
                    .ok_or_else(|| {
                        SoapSecurityError::new(
                            SoapSecurityFailureKind::SecurityViolation,
                            "CXML_ATT_INVALID_CIPHER_REF",
                        )
                    })?;
                if !cipher_ref
                    .as_bytes()
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"cid:"))
                {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_EXTERNAL_CIPHER_REF",
                    ));
                }
                if let Some(t) = child.attribute("Type", "")
                    && t != expected_swa_type
                {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_TYPE_MISMATCH",
                    ));
                }
                let cid = normalize_cid(cipher_ref)?;
                if !seen_enc_cids.insert(cid.clone()) {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_DUPLICATE_CIPHER_REF",
                    ));
                }
                let start = child.raw_utf8_start_offset();
                let end = start.saturating_add(child.raw_utf8_length());
                enc_descs.push(EncDesc {
                    cid,
                    xml_bytes: child.raw_utf8_slice().to_vec(),
                    start,
                    end,
                });
            }
        }

        if profile.require_attachment_encryption && enc_descs.len() < pkg.parts.len() {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_ATT_UNENCRYPTED_PART",
            ));
        }

        // Verify every EncryptedData descriptor matches an actual MIME attachment part.
        for desc in &enc_descs {
            if !pkg.parts.iter().any(|p| p.content_id == desc.cid) {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_ATT_MISSING_PART",
                ));
            }
        }

        // Decrypt all encrypted MIME parts (Decrypt-then-Verify).
        let mut decrypted_parts: Vec<ValidatedAttachment> = Vec::with_capacity(pkg.parts.len());
        let mut desc_map: HashMap<&str, &EncDesc> = HashMap::new();
        for d in &enc_descs {
            desc_map.insert(d.cid.as_str(), d);
        }

        for part in &pkg.parts {
            if let Some(desc) = desc_map.get(part.content_id.as_str()) {
                let Some(resolver) = opts.decryption_resolver else {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_WSSEC_MISSING_DECRYPTOR",
                    ));
                };
                let dec_opts = XmlDecryptionOptions {
                    profile: profile.attachment_encryption_profile.clone(),
                    ..XmlDecryptionOptions::default()
                };
                let dec = decrypt_detached_binary(
                    part.body.as_slice(),
                    &desc.xml_bytes,
                    resolver,
                    &dec_opts,
                )?;
                if profile.model == SoapAttachmentSecurityModel::SwaComplete {
                    let (restored_ct, restored_headers, payload) = restore_swa_complete_plaintext(
                        dec.plaintext(),
                        &part.headers,
                        profile.limits.max_header_bytes_per_part,
                        profile.limits.max_headers_per_part,
                    )?;
                    decrypted_parts.push(ValidatedAttachment {
                        content_id: part.content_id.clone(),
                        content_type: restored_ct,
                        headers: restored_headers,
                        payload,
                        was_encrypted: true,
                    });
                } else {
                    let mut p = ScrubbedBuf::with_capacity(dec.plaintext().len());
                    p.extend_from_slice(dec.plaintext());
                    decrypted_parts.push(ValidatedAttachment {
                        content_id: part.content_id.clone(),
                        content_type: part.content_type.clone(),
                        headers: part.headers.clone(),
                        payload: p,
                        was_encrypted: true,
                    });
                }
            } else {
                if profile.require_attachment_encryption {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_UNENCRYPTED_PART",
                    ));
                }
                decrypted_parts.push(ValidatedAttachment {
                    content_id: part.content_id.clone(),
                    content_type: part.content_type.clone(),
                    headers: part.headers.clone(),
                    payload: part.body.clone(),
                    was_encrypted: false,
                });
            }
        }

        // Remove attachment <xenc:EncryptedData> descriptors from the working root XML before
        // running body decryption & signature verification so body decryptor sees only body ENC.
        let working_soap_xml = if enc_descs.is_empty() {
            pkg.root_xml.clone()
        } else {
            let mut ranges: Vec<(usize, usize)> =
                enc_descs.iter().map(|d| (d.start, d.end)).collect();
            ranges.sort_by_key(|&(s, _)| s);
            let mut cleaned = ScrubbedBuf::with_capacity(pkg.root_xml.len());
            let mut cursor = 0usize;
            for (s, e) in ranges {
                if let Some(chunk) = pkg.root_xml.as_slice().get(cursor..s) {
                    cleaned.extend_from_slice(chunk);
                }
                cursor = e;
            }
            if let Some(tail) = pkg.root_xml.as_slice().get(cursor..) {
                cleaned.extend_from_slice(tail);
            }
            cleaned
        };

        // Determine the digest algorithm declared on the first cid: reference (or default SHA-384)
        // so we can precompute expected per-CID digests for verification.
        let cid_digest_alg = detect_cid_digest_algorithm(
            working_soap_xml.as_slice(),
            &profile.limits.envelope_limits,
        )?;
        let mut expected_digests: HashMap<String, Vec<u8>> =
            HashMap::with_capacity(decrypted_parts.len());
        for att in &decrypted_parts {
            let d = compute_attachment_digest(
                profile.model,
                &att.headers,
                &profile.protected_mime_headers,
                att.payload.as_slice(),
                cid_digest_alg,
            );
            expected_digests.insert(att.content_id.clone(), d);
        }

        let required_tx_uri = match profile.model {
            SoapAttachmentSecurityModel::SwaContentOnly => {
                Some(SWA_ATTACHMENT_CONTENT_TRANSFORM_URI)
            }
            SoapAttachmentSecurityModel::SwaComplete => Some(SWA_ATTACHMENT_COMPLETE_TRANSFORM_URI),
            SoapAttachmentSecurityModel::MtomXopBinaryOptimized => None,
        };
        let mut soap_profile = profile.soap_profile.clone();
        soap_profile.require_encryption = profile.encrypt_soap_body;

        let validate_req = WsSecurityValidateRequest {
            profile: &soap_profile,
            signer_trust_policy: opts.signer_trust_policy,
            decryption_resolver: opts.decryption_resolver,
            replay_cache: opts.replay_cache,
            audit_sink: None, // Audited at the attachment processor level
            require_wsa_action_signed: true,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            target_security_role: None,
            require_message_signature: true,
            require_timestamp: true,
            xua_trust_policy: None,
            xua_proof: None,
            xua_options: None,
            now_unix: opts.now_unix,
        };
        let cid_exp = CidVerifyExpectation {
            required_transform_uri: required_tx_uri,
            expected_digests: &expected_digests,
        };
        let verified_env = WsSecuritySoapProtector::validate_with_cids(
            working_soap_xml.as_slice(),
            &validate_req,
            Some(&cid_exp),
        )?;

        // Anti-smuggling guard: every MIME attachment part MUST have been signed.
        if profile.require_all_attachments_signed {
            let signed_cids: HashSet<String> = verified_env
                .verified_reference_uris
                .iter()
                .filter_map(|u| {
                    u.strip_prefix("cid:")
                        .or_else(|| u.strip_prefix("CID:"))
                        .and_then(|rest| normalize_cid(rest).ok())
                })
                .collect();
            for att in &decrypted_parts {
                if !signed_cids.contains(&att.content_id) {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_UNSIGNED_PART",
                    ));
                }
            }
        }

        // In MtomXopBinaryOptimized, every <xop:Include href="cid:..."/> in the VERIFIED <s:Body>
        // MUST bind to a verified attachment part.
        if profile.model == SoapAttachmentSecurityModel::MtomXopBinaryOptimized {
            let body_doc = parse_dom_bounded(
                verified_env.verified_body_xml.as_slice(),
                &profile.limits.envelope_limits,
            )?;
            for xop_cid in extract_xop_include_cids(body_doc.root())? {
                if !decrypted_parts.iter().any(|a| a.content_id == xop_cid) {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_UNBOUND_XOP_INCLUDE",
                    ));
                }
            }
        }

        Ok(ValidatedMultipartSoap {
            envelope: verified_env,
            attachments: decrypted_parts,
        })
    }
}

fn normalize_cid(raw: &str) -> Result<String, SoapSecurityError> {
    let s = raw.trim();
    let s = s
        .strip_prefix("cid:")
        .or_else(|| s.strip_prefix("CID:"))
        .unwrap_or(s);
    let s = s.strip_prefix('<').unwrap_or(s);
    let s = s.strip_suffix('>').unwrap_or(s);
    if s.is_empty()
        || s.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || s.contains("..")
        || s.contains('#')
    {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_ATT_INVALID_CONTENT_ID",
        ));
    }
    Ok(s.to_owned())
}

fn effective_attachment_headers(
    att: &SoapAttachmentInput,
    normalized_cid: &str,
) -> Vec<(String, String)> {
    let mut out = att.headers.clone();
    if !out
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        out.push(("Content-Type".to_owned(), att.content_type.clone()));
    }
    if !out
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-id"))
    {
        out.push(("Content-ID".to_owned(), format!("<{normalized_cid}>")));
    }
    out
}

/// Canonicalizes protected MIME headers per OASIS WS-Security SwA 1.1.1 §5.3.2 (sorted by ASCII
/// lowercase header name, `Name: value\r\n` + trailing `\r\n`).
fn build_canonical_protected_headers_utf8(
    headers: &[(String, String)],
    protected_names: &[String],
) -> Vec<u8> {
    let mut matched: Vec<(String, String, String)> = Vec::new();
    for (k, v) in headers {
        if let Some(canon_name) = protected_names
            .iter()
            .find(|p| p.eq_ignore_ascii_case(k.trim()))
        {
            let folded_val = v.split_whitespace().collect::<Vec<_>>().join(" ");
            matched.push((
                canon_name.to_ascii_lowercase(),
                canon_name.clone(),
                folded_val,
            ));
        }
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let mut out = Vec::new();
    for (_, name, val) in matched {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn build_swa_complete_bytes(
    headers: &[(String, String)],
    protected_names: &[String],
    payload: &[u8],
) -> ScrubbedBuf {
    let hdr_block = build_canonical_protected_headers_utf8(headers, protected_names);
    let mut out = ScrubbedBuf::with_capacity(hdr_block.len().saturating_add(payload.len()));
    out.extend_from_slice(&hdr_block);
    out.extend_from_slice(payload);
    out
}

fn compute_attachment_digest(
    model: SoapAttachmentSecurityModel,
    headers: &[(String, String)],
    protected_names: &[String],
    payload: &[u8],
    digest_alg: XmlDigestAlgorithm,
) -> Vec<u8> {
    if model == SoapAttachmentSecurityModel::SwaComplete {
        let complete = build_swa_complete_bytes(headers, protected_names, payload);
        digest_alg.digest_bytes(complete.as_slice())
    } else {
        digest_alg.digest_bytes(payload)
    }
}

#[allow(clippy::type_complexity)]
fn restore_swa_complete_plaintext(
    plaintext: &[u8],
    wire_headers: &[(String, String)],
    max_header_bytes: usize,
    max_headers: usize,
) -> Result<(String, Vec<(String, String)>, ScrubbedBuf), SoapSecurityError> {
    let mut restored_headers = wire_headers.to_vec();
    let content_offset = if plaintext.starts_with(b"\r\n") {
        2
    } else {
        let Some(split_pos) = plaintext.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        if split_pos > max_header_bytes {
            return Err(SoapSecurityError::new(
                SoapSecurityFailureKind::LimitExceeded,
                "CXML_ATT_LIMIT_HEADERS",
            ));
        }
        let block =
            std::str::from_utf8(plaintext.get(..split_pos).unwrap_or(&[])).map_err(|_| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_DECRYPTION_FAILED",
                )
            })?;
        let mut count = 0usize;
        for line in block.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            count = count.saturating_add(1);
            if count > max_headers {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::LimitExceeded,
                    "CXML_ATT_LIMIT_HEADERS",
                ));
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_DECRYPTION_FAILED",
                ));
            };
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.is_empty() {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_SEC_DECRYPTION_FAILED",
                ));
            }
            if let Some((_, existing_val)) = restored_headers
                .iter_mut()
                .find(|(ek, _)| ek.eq_ignore_ascii_case(k_trim))
            {
                *existing_val = v_trim.to_owned();
            } else {
                restored_headers.push((k_trim.to_owned(), v_trim.to_owned()));
            }
        }
        split_pos.saturating_add(4)
    };
    let ct = restored_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let content = plaintext.get(content_offset..).unwrap_or(&[]);
    let mut payload = ScrubbedBuf::with_capacity(content.len());
    payload.extend_from_slice(content);
    Ok((ct, restored_headers, payload))
}

fn extract_xop_include_cids_from_fragment(
    body_inner_xml: &str,
    limits: &SoapEnvelopeLimits,
) -> Result<Vec<String>, SoapSecurityError> {
    let map_xml_err = |e: corexml_core::XmlProcessingError| match e.kind {
        XmlProcessingFailureKind::DtdProhibited => {
            SoapSecurityError::new(SoapSecurityFailureKind::DtdProhibited, "CXML_SOAP_DTD")
        }
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            SoapSecurityError::new(SoapSecurityFailureKind::LimitExceeded, "CXML_SOAP_LIMIT")
        }
        _ => SoapSecurityError::new(SoapSecurityFailureKind::InvalidMessage, "CXML_SOAP_XML"),
    };
    let opts = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_envelope_bytes,
        max_attributes_per_element: limits.max_attributes,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8TokenReader::for_fragment(body_inner_xml, opts).map_err(map_xml_err)?;
    let mut out = Vec::new();
    let mut href_scratch = ScrubbedString::new();
    while let Some(tok) = reader.read_token().map_err(map_xml_err)? {
        if let XmlToken::StartElement {
            prefix, local_name, ..
        } = tok
        {
            let mut href_raw: Option<(&str, bool)> = None;
            while let Some(st) = reader.next_start_tag_token().map_err(map_xml_err)? {
                if let XmlToken::Attribute {
                    prefix: None,
                    local_name: "href",
                    raw_value,
                    is_escaped,
                    ..
                } = st
                {
                    href_raw = Some((raw_value, is_escaped));
                }
            }
            if local_name == "Include" && reader.lookup_namespace(prefix) == Some(XOP_NS) {
                let (raw_val, is_escaped) = href_raw.ok_or_else(|| {
                    SoapSecurityError::new(
                        SoapSecurityFailureKind::InvalidMessage,
                        "CXML_ATT_INVALID_XOP_HREF",
                    )
                })?;
                let href = if is_escaped {
                    href_scratch.scrub_clear();
                    unescape_attr_into(raw_val, opts.version, &mut href_scratch)
                        .map_err(map_xml_err)?;
                    href_scratch.as_str()
                } else {
                    raw_val
                };
                if !href
                    .as_bytes()
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"cid:"))
                {
                    return Err(SoapSecurityError::new(
                        SoapSecurityFailureKind::SecurityViolation,
                        "CXML_ATT_INVALID_XOP_HREF",
                    ));
                }
                out.push(normalize_cid(href)?);
            }
        }
    }
    Ok(out)
}

fn extract_xop_include_cids(
    root: corexml_dom::XmlElementView<'_>,
) -> Result<Vec<String>, SoapSecurityError> {
    let mut out = Vec::new();
    for el in root.descendants(true) {
        if el.namespace_uri() == XOP_NS && el.local_name() == "Include" {
            let href = el.attribute("href", "").ok_or_else(|| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::InvalidMessage,
                    "CXML_ATT_INVALID_XOP_HREF",
                )
            })?;
            if !href
                .as_bytes()
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"cid:"))
            {
                return Err(SoapSecurityError::new(
                    SoapSecurityFailureKind::SecurityViolation,
                    "CXML_ATT_INVALID_XOP_HREF",
                ));
            }
            out.push(normalize_cid(href)?);
        }
    }
    Ok(out)
}

fn detect_cid_digest_algorithm(
    soap_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<XmlDigestAlgorithm, SoapSecurityError> {
    let doc = parse_dom_bounded(soap_xml, limits)?;
    for el in doc.root().descendants(true) {
        if el.namespace_uri() == crate::constants::XMLDSIG_NS
            && el.local_name() == "Reference"
            && el.attribute("URI", "").is_some_and(|u| {
                u.as_bytes()
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"cid:"))
            })
            && let Some(dm) = el
                .first_child_element("DigestMethod", crate::constants::XMLDSIG_NS)
                .and_then(|m| m.attribute("Algorithm", ""))
        {
            return Ok(XmlDigestAlgorithm::from_uri(dm)?);
        }
    }
    Ok(XmlDigestAlgorithm::Sha384)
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

fn find_security_header_el<'d>(
    doc: &'d XmlDocument,
    soap_ns: &str,
) -> Result<corexml_dom::XmlElementView<'d>, SoapSecurityError> {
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
    hdr.child_elements()
        .find(|e| e.namespace_uri() == WSSE_NS && e.local_name() == "Security")
        .ok_or_else(|| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::SecurityViolation,
                "CXML_WSSEC_MISSING_SECURITY_HEADER",
            )
        })
}
