//! End-to-end eDelivery AS4 (1.15 & 2.0) `UserMessage` protector and validator combining
//! bomb-safe GZip compression, spill-backed encrypted payload storage, detached XML Encryption
//! 1.1 AEAD, WS-Security multi-reference XMLDSig 1.1, `wsu:Timestamp` freshness,
//! `multipart/related` framing, PMode enforcement, and replay detection.

use std::collections::{HashMap, HashSet};
use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_element,
    canonicalize_element_to_sink,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    DigestSink, XmlDecryptionKeyResolver, XmlDecryptionOptions, XmlDigestAlgorithm,
    XmlDigestSigner, XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient,
    XmlKeyInfo, XmlSecurityFailureKind, XmlSecurityTelemetry, XmlSignatureAlgorithm,
    XmlSignatureProfile, XmlSigningInput, XmlTrustPolicy, c14n_algorithm_from_uri,
    decrypt_detached_binary, encrypt_detached_binary, encrypt_detached_binary_with_type,
    sha256_hex_upper, sign_enveloped_xml, verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};

use crate::constants::{
    APPLICATION_GZIP, COMPRESSION_TYPE_PROP, EBBP_SIGNALS20_NS, EBMS3_NS, MIME_TYPE_PROP,
    SOAP12_NS, SWA11_ATTACHMENT_CONTENT_ONLY, WSSE_NS, WSU_NS, XMLDSIG_NS, XMLENC_NS,
};
use crate::error::{As4Error, As4FailureKind};
use crate::gzip::{gzip_compress, gzip_decompress, gzip_decompress_stream};
use crate::header::{
    format_utc, parse_ebms3_messaging_xml, parse_ebms3_soap_envelope, parse_utc,
    write_ebms3_soap_envelope,
};
use crate::mime::{As4MimePackage, As4MimePart, normalize_cid};
use crate::models::{
    As4Limits, As4Mep, As4PMode, As4ProfileVersion, As4ReplayCache, EbMs3Messaging,
    EbMs3NonRepudiationReference, EbMs3PartInfo, EbMs3Property, EbMs3UserMessage,
};
use crate::storage::{As4PayloadBuffer, As4VerifiedAttachment};

const EXC_C14N_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Predefined eDelivery AS4 security profile presets.
#[derive(Debug, Clone, Copy)]
pub struct As4SecurityProfile;

impl As4SecurityProfile {
    /// EU eDelivery AS4 1.15 classical profile (`RSA >= 3072` / `ECDSA P-384+`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_115_classical(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            mep: As4Mep::OneWayPush,
            profile_version: As4ProfileVersion::EDelivery115,
            require_signature: true,
            require_encryption: false,
            require_compression: true,
            require_timestamp: false,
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
            signature_profile: XmlSignatureProfile::strict_classical_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1(),
            limits: As4Limits::default(),
        }
    }

    /// EU eDelivery AS4 1.15 strict WS-Security profile with mandatory `wsu:Timestamp`,
    /// multi-reference signature (`#messaging`, `#body`, `#timestamp`, `cid:`), and RSA-OAEP
    /// detached AEAD encryption.
    #[must_use]
    pub fn edelivery_115_strict_ws_security(id: &str) -> As4PMode {
        As4PMode {
            require_encryption: true,
            require_timestamp: true,
            signature_profile: XmlSignatureProfile::soap_multi_reference(),
            ..Self::edelivery_115_classical(id)
        }
    }

    /// EU eDelivery AS4 2.0 strict classical profile (`RSA >= 3072` / `P-384+`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_20_strict_classical(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            mep: As4Mep::OneWayPush,
            profile_version: As4ProfileVersion::EDelivery20,
            require_signature: true,
            require_encryption: true,
            require_compression: true,
            require_timestamp: false,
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
            signature_profile: XmlSignatureProfile::strict_classical_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_aes256_gcm_ecdh_es_hkdf_v1(),
            limits: As4Limits::default(),
        }
    }

    /// EU eDelivery AS4 2.0 strict WS-Security profile with mandatory `wsu:Timestamp`,
    /// multi-reference signature (`#messaging`, `#body`, `#timestamp`, `cid:`), and ECDH-ES + HKDF
    /// detached AEAD encryption.
    #[must_use]
    pub fn edelivery_20_strict_ws_security(id: &str) -> As4PMode {
        As4PMode {
            require_timestamp: true,
            signature_profile: XmlSignatureProfile::soap_multi_reference(),
            ..Self::edelivery_20_strict_classical(id)
        }
    }

    /// EU eDelivery AS4 2.0 post-quantum profile (`ML-DSA-65/87`, `ML-KEM-768/1024`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_20_post_quantum(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            mep: As4Mep::OneWayPush,
            profile_version: As4ProfileVersion::EDelivery20,
            require_signature: true,
            require_encryption: true,
            require_compression: true,
            require_timestamp: false,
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
            signature_profile: XmlSignatureProfile::post_quantum_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_post_quantum_v1(),
            limits: As4Limits::default(),
        }
    }
}

/// Outbound payload attachment passed to [`protect_user_message`] or [`As4MessageProtector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As4OutboundAttachment {
    /// Content-ID (without angle brackets or `cid:`).
    pub content_id: String,
    /// Original logical MIME type.
    pub content_type: String,
    /// Plaintext payload bytes.
    pub payload: Vec<u8>,
}

/// Verified and decoded attachment returned by [`validate_user_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAs4Attachment {
    /// Normalized Content-ID.
    pub content_id: String,
    /// Logical MIME type.
    pub content_type: String,
    /// Authenticated, decompressed plaintext bytes in zero-on-drop memory.
    pub payload: ScrubbedBuf,
}

/// Verified AS4 `UserMessage` result returned by [`validate_user_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAs4UserMessage {
    /// Parsed `UserMessage` header (strictly from verified XML bytes).
    pub user_message: EbMs3UserMessage,
    /// Decoded attachments.
    pub attachments: Vec<ValidatedAs4Attachment>,
}

/// Full verified AS4 message result returned by [`As4MessageValidator::validate`], with
/// spill-backed encrypted attachment storage and verified NRR references ready for receipt
/// generation.
#[derive(Debug)]
pub struct ValidatedAs4Message {
    /// Verified `<eb:Messaging>` parsed strictly from verified canonical XML bytes.
    pub messaging: EbMs3Messaging,
    /// Spill-backed verified attachments (dropped & unlinked on drop).
    pub attachments: Vec<As4VerifiedAttachment>,
    /// Verified WS-Security `<ds:Reference>` entries suitable for NRR receipt generation.
    pub verified_nrr_references: Vec<EbMs3NonRepudiationReference>,
    /// Verified canonical `<env:Body>` bytes in zero-on-drop memory.
    pub verified_body_utf8: ScrubbedBuf,
    /// Whether the inbound SOAP envelope carried a verified WS-Security signature.
    pub was_signed: bool,
    /// Whether any attachment was decrypted from detached XML Encryption 1.1 AEAD.
    pub was_encrypted: bool,
}

/// Full WS-Security multi-reference eDelivery AS4 (1.15 & 2.0) message protector.
///
/// Signs `#messaging`, `#body`, optional `#timestamp`, and every `cid:` attachment (over
/// uncompressed plaintext per OASIS AS4 §3.1), compresses via strict RFC 1952 GZip, and
/// encrypts detached SwA attachments via XML Encryption 1.1 AEAD inside `<wsse:Security>`.
#[derive(Debug, Clone, Copy)]
pub struct As4MessageProtector;

impl As4MessageProtector {
    /// Protects `user_msg` and `attachments` according to `pmode`, returning a
    /// `multipart/related` [`As4MimePackage`].
    #[allow(clippy::too_many_arguments)]
    pub fn protect_user_message(
        user_msg: &EbMs3UserMessage,
        attachments: &[As4OutboundAttachment],
        pmode: &As4PMode,
        signer_opt: Option<&dyn XmlDigestSigner>,
        recipient_opt: Option<&XmlEncryptionRecipient>,
        enc_options_opt: Option<&XmlEncryptionOptions>,
        digest_alg: XmlDigestAlgorithm,
        boundary: &str,
        timestamp_created_unix: Option<i64>,
    ) -> Result<As4MimePackage, As4Error> {
        pmode.validate()?;
        if pmode.require_signature && signer_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_MISSING_SIGNER",
            ));
        }
        if pmode.require_encryption && !attachments.is_empty() && recipient_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_MISSING_RECIPIENT",
            ));
        }
        if attachments.len().saturating_add(1) > pmode.limits.max_parts {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PARTS",
            ));
        }

        let mut updated = user_msg.clone();
        let mut seen_cids = HashSet::with_capacity(attachments.len());
        let mut total_wire_bytes = 0usize;
        let mut fresh_part_info = Vec::with_capacity(attachments.len());
        let mut mime_parts = Vec::with_capacity(attachments.len());
        let mut enc_descriptors = Vec::new();
        let mut attachment_refs: Vec<(String, String)> = Vec::with_capacity(attachments.len());

        for att in attachments {
            let cid = normalize_cid(&att.content_id).to_owned();
            if cid.is_empty() {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_INVALID_CID",
                ));
            }
            if !seen_cids.insert(cid.clone()) {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_DUPLICATE_CID",
                ));
            }
            if att.payload.len() > pmode.limits.max_decompressed_bytes {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                ));
            }

            // AS4 §3.1: Digest is computed over the UNCOMPRESSED plaintext attachment octets.
            let plain_digest = digest_alg.digest_bytes(&att.payload);
            attachment_refs.push((format!("cid:{cid}"), BASE64_STD.encode(&plain_digest)));

            let mut props = vec![EbMs3Property {
                name: MIME_TYPE_PROP.to_owned(),
                value: att.content_type.clone(),
                prop_type: None,
            }];
            let mut wire_data = if pmode.require_compression {
                props.push(EbMs3Property {
                    name: COMPRESSION_TYPE_PROP.to_owned(),
                    value: APPLICATION_GZIP.to_owned(),
                    prop_type: None,
                });
                gzip_compress(&att.payload, &pmode.limits)?
            } else {
                att.payload.clone()
            };

            let wire_ct = if pmode.require_encryption {
                let Some(rec) = recipient_opt else {
                    return Err(As4Error::new(
                        As4FailureKind::PModeMismatch,
                        "CXML_AS4_MISSING_RECIPIENT",
                    ));
                };
                let enc_opts = enc_options_opt
                    .cloned()
                    .unwrap_or_else(|| XmlEncryptionOptions {
                        profile: pmode.encryption_profile.clone(),
                        ..XmlEncryptionOptions::default()
                    });
                let det = encrypt_detached_binary_with_type(
                    &wire_data,
                    &format!("cid:{cid}"),
                    Some(SWA11_ATTACHMENT_CONTENT_ONLY),
                    rec,
                    &enc_opts,
                )?;
                let xml_str = std::str::from_utf8(det.encrypted_data_xml_utf8()).map_err(|_| {
                    As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8")
                })?;
                enc_descriptors.push(xml_str.to_owned());
                wire_data = det.cipher_payload().to_vec();
                "application/octet-stream".to_owned()
            } else if pmode.require_compression {
                APPLICATION_GZIP.to_owned()
            } else {
                att.content_type.clone()
            };

            if wire_data.len() > pmode.limits.max_payload_bytes {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                ));
            }
            total_wire_bytes = total_wire_bytes
                .checked_add(wire_data.len())
                .ok_or_else(|| {
                    As4Error::new(As4FailureKind::LimitExceeded, "CXML_AS4_LIMIT_TOTAL_BYTES")
                })?;
            if total_wire_bytes > pmode.limits.max_total_payload_bytes {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_TOTAL_BYTES",
                ));
            }

            fresh_part_info.push(EbMs3PartInfo {
                href: Some(format!("cid:{cid}")),
                part_properties: props,
            });
            let mut body = ScrubbedBuf::with_capacity(wire_data.len());
            body.extend_from_slice(&wire_data);
            mime_parts.push(As4MimePart {
                content_id: cid,
                content_type: wire_ct,
                body,
            });
        }

        updated.payload_info = fresh_part_info;
        let msg_wsu_id = "eb-msg-1";
        let body_wsu_id = "soap-body-1";
        let ts_created = if pmode.require_timestamp {
            Some(timestamp_created_unix.unwrap_or(user_msg.message_info.timestamp_unix))
        } else {
            timestamp_created_unix
        };
        let ts_wsu_id = ts_created.map(|_| "wsu-ts-1");

        let messaging = EbMs3Messaging {
            user_message: Some(updated),
            signal_message: None,
            wsu_id: Some(msg_wsu_id.to_owned()),
        };

        let base_soap = build_wssec_soap_envelope(
            &messaging,
            body_wsu_id,
            ts_created,
            ts_wsu_id,
            pmode.max_message_age_secs,
            &enc_descriptors,
            &pmode.limits,
        )?;

        let final_soap = if let Some(signer) = signer_opt {
            sign_wssec_as4_envelope(
                base_soap.as_slice(),
                msg_wsu_id,
                body_wsu_id,
                ts_wsu_id,
                &attachment_refs,
                signer,
                digest_alg,
                &pmode.limits,
            )?
        } else {
            base_soap
        };

        let mut all_parts = Vec::with_capacity(mime_parts.len().saturating_add(1));
        all_parts.push(As4MimePart {
            content_id: "soap-envelope".to_owned(),
            content_type: "application/soap+xml; charset=utf-8".to_owned(),
            body: final_soap,
        });
        all_parts.extend(mime_parts);
        Ok(As4MimePackage {
            boundary: boundary.to_owned(),
            parts: all_parts,
        })
    }
}

/// Full WS-Security multi-reference eDelivery AS4 (1.15 & 2.0) message validator with
/// spill-backed encrypted attachment storage, strict PMode binding checks, `wsu:Timestamp`
/// validation, 1-to-1 MIME reconciliation, anti-XSW canonical re-parsing, and post-signature
/// replay detection.
#[derive(Debug, Clone, Copy)]
pub struct As4MessageValidator;

pub(crate) struct VerifiedWsSecAs4Meta {
    pub sig_alg: XmlSignatureAlgorithm,
    pub signer_thumbprint_sha256: Option<String>,
}

pub(crate) fn map_as4_failure_kind(kind: As4FailureKind) -> XmlSecurityFailureKind {
    match kind {
        As4FailureKind::ReplayDetected | As4FailureKind::SecurityViolation => {
            XmlSecurityFailureKind::AuthenticationFailed
        }
        As4FailureKind::UnsupportedAlgorithm => XmlSecurityFailureKind::UnsupportedAlgorithm,
        As4FailureKind::LimitExceeded | As4FailureKind::DecompressionBomb => {
            XmlSecurityFailureKind::LimitExceeded
        }
        As4FailureKind::PModeMismatch | As4FailureKind::ReceiptMismatch => {
            XmlSecurityFailureKind::ProfileMismatch
        }
        As4FailureKind::InvalidInput | As4FailureKind::DtdProhibited => {
            XmlSecurityFailureKind::InvalidInput
        }
    }
}

impl As4MessageValidator {
    /// Validates an inbound AS4 `multipart/related` package against `pmode`.
    pub fn validate(
        package: &As4MimePackage,
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        dec_resolver_opt: Option<&dyn XmlDecryptionKeyResolver>,
        replay_cache_opt: Option<&dyn As4ReplayCache>,
        now_unix: i64,
    ) -> Result<ValidatedAs4Message, As4Error> {
        let started = XmlSecurityTelemetry::start_timer(false);
        let res: Result<_, As4Error> = (|| {
            let (validated, sig_meta) = Self::validate_without_replay(
                package,
                pmode,
                trust_policy_opt,
                dec_resolver_opt,
                now_unix,
            )?;
            // STEP 4: Replay check strictly AFTER signature verification succeeds!
            let mut replay_hash = None;
            if let Some(cache) = replay_cache_opt {
                let msg_info = validated
                    .messaging
                    .user_message
                    .as_ref()
                    .map(|u| &u.message_info)
                    .or_else(|| {
                        validated
                            .messaging
                            .signal_message
                            .as_ref()
                            .map(|s| &s.message_info)
                    });
                if let Some(mi) = msg_info {
                    cache.check_and_record(
                        &mi.message_id,
                        mi.timestamp_unix
                            .saturating_add(pmode.max_message_age_secs)
                            .saturating_add(pmode.max_timestamp_skew_secs),
                        now_unix,
                    )?;
                    replay_hash = Some(crate::models::as4_replay_key_hash_hex(&mi.message_id));
                }
            }
            Ok((validated, sig_meta, replay_hash))
        })();
        match res {
            Ok((validated, sig_meta, replay_hash)) => {
                XmlSecurityTelemetry::record_success(
                    "as4",
                    "validate",
                    Some(pmode.signature_profile.name),
                    sig_meta.as_ref().map(|m| m.sig_alg.uri()),
                    sig_meta.as_ref().map(|m| m.sig_alg.security_tier()),
                    sig_meta.and_then(|m| m.signer_thumbprint_sha256),
                    replay_hash,
                    started,
                    None,
                    Some(now_unix),
                );
                Ok(validated)
            }
            Err(err) => {
                let stage = if err.kind == As4FailureKind::ReplayDetected {
                    "replay"
                } else {
                    "validate"
                };
                XmlSecurityTelemetry::record_failure(
                    "as4",
                    "validate",
                    stage,
                    map_as4_failure_kind(err.kind),
                    err.code,
                    Some(pmode.signature_profile.name),
                    started,
                    None,
                    Some(now_unix),
                );
                Err(err)
            }
        }
    }

    fn validate_without_replay(
        package: &As4MimePackage,
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        dec_resolver_opt: Option<&dyn XmlDecryptionKeyResolver>,
        now_unix: i64,
    ) -> Result<(ValidatedAs4Message, Option<VerifiedWsSecAs4Meta>), As4Error> {
        pmode.validate()?;
        if package.parts.is_empty() || package.parts.len() > pmode.limits.max_parts {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PARTS",
            ));
        }
        let soap_part = package
            .parts
            .first()
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_SOAP"))?;
        if soap_part.body.len() > pmode.limits.max_soap_bytes {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_SOAP_BYTES",
            ));
        }

        // Index attachment parts and reject duplicate CIDs and oversized aggregate payload.
        let mut raw_attachments: HashMap<String, &As4MimePart> =
            HashMap::with_capacity(package.parts.len().saturating_sub(1));
        let mut total_att_bytes = 0usize;
        for part in package.parts.iter().skip(1) {
            let cid = normalize_cid(&part.content_id).to_owned();
            if cid.is_empty() {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_INVALID_CID",
                ));
            }
            if part.body.len() > pmode.limits.max_payload_bytes {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                ));
            }
            total_att_bytes = total_att_bytes
                .checked_add(part.body.len())
                .ok_or_else(|| {
                    As4Error::new(As4FailureKind::LimitExceeded, "CXML_AS4_LIMIT_TOTAL_BYTES")
                })?;
            if total_att_bytes > pmode.limits.max_total_payload_bytes {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_TOTAL_BYTES",
                ));
            }
            if raw_attachments.insert(cid, part).is_some() {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_DUPLICATE_CID",
                ));
            }
        }

        let doc = parse_soap_dom(soap_part.body.as_slice(), &pmode.limits)?;
        let id_map = doc
            .validate_unique_ids(XmlIdAttributeRule::ALL_SECURITY_ID_RULES, 256)
            .map_err(|_| {
                As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_DUPLICATE_ID")
            })?;
        let _ = id_map;

        let root = doc.root();
        if root.namespace_uri() != SOAP12_NS || root.local_name() != "Envelope" {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_EXPECTED_SOAP12",
            ));
        }
        let header = root
            .first_child_element("Header", SOAP12_NS)
            .ok_or_else(|| {
                As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_HEADER")
            })?;
        let body_el = root
            .first_child_element("Body", SOAP12_NS)
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_BODY"))?;
        let msg_el = single_direct_child(header, EBMS3_NS, "Messaging")?;
        let sec_el_opt = optional_single_direct_child(header, WSSE_NS, "Security")?;

        let sig_el_opt = match sec_el_opt {
            Some(sec) => optional_single_direct_child(sec, XMLDSIG_NS, "Signature")?,
            None => None,
        };
        let ts_el_opt = match sec_el_opt {
            Some(sec) => optional_single_direct_child(sec, WSU_NS, "Timestamp")?,
            None => None,
        };

        if pmode.require_signature && sig_el_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_MISSING_SIGNATURE",
            ));
        }
        if pmode.require_timestamp && ts_el_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_MISSING_TIMESTAMP",
            ));
        }

        if let Some(ts_el) = ts_el_opt {
            validate_wsu_timestamp_elem(ts_el, now_unix, pmode)?;
        }

        // Preliminary parse of eb:Messaging to reconcile attachments & PMode before decryption;
        // if signed, we strictly re-parse from verified canonical #messaging bytes below!
        let prelim_messaging = parse_ebms3_soap_envelope(soap_part.body.as_slice(), &pmode.limits)?;
        validate_pmode_bindings(&prelim_messaging, pmode)?;

        // Collect detached <xenc:EncryptedData> descriptors inside <wsse:Security> (or Body).
        let enc_by_cid = extract_encrypted_descriptors_by_cid(sec_el_opt, body_el, &pmode.limits)?;

        // Reconcile eb:PayloadInfo cid: references with MIME attachments (exact 1-to-1).
        let mut expected_parts: Vec<(String, String, bool)> = Vec::new();
        let mut expected_cids: HashSet<String> = HashSet::new();
        if let Some(ref um) = prelim_messaging.user_message {
            for pi in &um.payload_info {
                let Some(ref href) = pi.href else {
                    continue;
                };
                if !href
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case("cid:"))
                {
                    continue;
                }
                let cid = normalize_cid(href).to_owned();
                if cid.is_empty() {
                    return Err(As4Error::new(
                        As4FailureKind::InvalidInput,
                        "CXML_AS4_INVALID_CID",
                    ));
                }
                if !expected_cids.insert(cid.clone()) {
                    return Err(As4Error::new(
                        As4FailureKind::InvalidInput,
                        "CXML_AS4_DUPLICATE_CID",
                    ));
                }
                let raw_part = raw_attachments.get(&cid).ok_or_else(|| {
                    As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_PART")
                })?;

                let mime_prop = pi
                    .part_properties
                    .iter()
                    .find(|p| p.name == MIME_TYPE_PROP)
                    .map(|p| p.value.as_str());
                let comp_prop = pi
                    .part_properties
                    .iter()
                    .find(|p| p.name == COMPRESSION_TYPE_PROP)
                    .map(|p| p.value.as_str());

                let mut is_compressed = false;
                if let Some(ct) = comp_prop {
                    if !pmode.is_compression_type_allowed(ct)
                        || !ct.eq_ignore_ascii_case(APPLICATION_GZIP)
                    {
                        return Err(As4Error::new(
                            As4FailureKind::UnsupportedAlgorithm,
                            "CXML_AS4_UNSUPPORTED_COMPRESSION_TYPE",
                        ));
                    }
                    if mime_prop.is_none_or(|m| m.trim().is_empty()) {
                        return Err(As4Error::new(
                            As4FailureKind::InvalidInput,
                            "CXML_AS4_MISSING_MIME_TYPE_FOR_COMPRESSED",
                        ));
                    }
                    is_compressed = true;
                }
                if pmode.require_compression && !is_compressed {
                    return Err(As4Error::new(
                        As4FailureKind::PModeMismatch,
                        "CXML_AS4_COMPRESSION_REQUIRED",
                    ));
                }
                let logical_ct = mime_prop
                    .map(str::to_owned)
                    .unwrap_or_else(|| raw_part.content_type.clone());
                expected_parts.push((cid, logical_ct, is_compressed));
            }
        } else if prelim_messaging.signal_message.is_some() && !raw_attachments.is_empty() {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_UNREFERENCED_ATTACHMENT",
            ));
        }

        // Reject any extra/unreferenced MIME attachment part.
        for received_cid in raw_attachments.keys() {
            if !expected_cids.contains(received_cid) {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_UNREFERENCED_ATTACHMENT",
                ));
            }
        }
        // Reject any <xenc:EncryptedData> pointing to an unknown CID.
        for enc_cid in enc_by_cid.keys() {
            if !expected_cids.contains(enc_cid) {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_UNKNOWN_ENC_CID",
                ));
            }
        }
        if pmode.require_encryption && !expected_parts.is_empty() {
            for (cid, _, _) in &expected_parts {
                if !enc_by_cid.contains_key(cid) {
                    return Err(As4Error::new(
                        As4FailureKind::PModeMismatch,
                        "CXML_AS4_ENCRYPTION_REQUIRED",
                    ));
                }
            }
        }

        // STEP 1 & 2 (AS4 §3.1): Decrypt -> streaming bomb-safe GZip decompress into
        // spill-backed encrypted payload storage (dropped & unlinked on any error!).
        let mut staged_attachments = Vec::with_capacity(expected_parts.len());
        let mut any_encrypted = false;
        for (cid, logical_ct, is_compressed) in &expected_parts {
            let raw_part = raw_attachments.get(cid).ok_or_else(|| {
                As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_PART")
            })?;
            let (plain_or_gz, was_encrypted) = if let Some(enc_desc) = enc_by_cid.get(cid) {
                any_encrypted = true;
                let Some(resolver) = dec_resolver_opt else {
                    return Err(As4Error::new(
                        As4FailureKind::SecurityViolation,
                        "CXML_AS4_MISSING_DECRYPTOR",
                    ));
                };
                let dec_opts = XmlDecryptionOptions {
                    profile: pmode.encryption_profile.clone(),
                    limits: pmode.limits.to_xml_security_limits(),
                    admission_gate: None,
                    audit_sink: None,
                };
                let dec = decrypt_detached_binary(
                    raw_part.body.as_slice(),
                    enc_desc.as_bytes(),
                    resolver,
                    &dec_opts,
                )?;
                let mut buf = ScrubbedBuf::with_capacity(dec.plaintext().len());
                buf.extend_from_slice(dec.plaintext());
                (buf, true)
            } else {
                (raw_part.body.clone(), false)
            };

            let mut storage = if *is_compressed {
                let mut spill = As4PayloadBuffer::with_limit_error(
                    pmode.limits.in_memory_threshold_bytes,
                    pmode.limits.max_decompressed_bytes,
                    As4FailureKind::DecompressionBomb,
                    "CXML_AS4_GZIP_BOMB_SIZE",
                    pmode.limits.staging_directory.clone(),
                );
                // Enforce exact slice ratio & decompression directly into spill buffer!
                let compressed = plain_or_gz.as_slice();
                if compressed.len() < 18 {
                    return Err(As4Error::new(
                        As4FailureKind::InvalidInput,
                        "CXML_AS4_GZIP_TOO_SHORT",
                    ));
                }
                let mut cursor = io::Cursor::new(compressed);
                let out_len = gzip_decompress_stream(&mut cursor, &mut spill, &pmode.limits)?;
                if out_len
                    > compressed
                        .len()
                        .saturating_mul(pmode.limits.max_compression_ratio)
                {
                    return Err(As4Error::new(
                        As4FailureKind::DecompressionBomb,
                        "CXML_AS4_GZIP_BOMB_RATIO",
                    ));
                }
                spill
            } else {
                let mut spill = As4PayloadBuffer::new(
                    pmode.limits.in_memory_threshold_bytes,
                    pmode.limits.max_payload_bytes,
                    pmode.limits.staging_directory.clone(),
                );
                spill.write_all_checked(plain_or_gz.as_slice())?;
                spill
            };
            storage.finish()?;
            staged_attachments.push(As4VerifiedAttachment::new(
                cid.clone(),
                logical_ct.clone(),
                *is_compressed,
                was_encrypted,
                storage,
            ));
        }

        // STEP 3 (AS4 §3.1): Verify WS-Security multi-reference signature over
        // #messaging, #body, optional #timestamp, AND every uncompressed cid: attachment!
        let (final_messaging, verified_body_utf8, verified_nrr_refs, was_signed, sig_meta) =
            if let Some(sig_el) = sig_el_opt {
                let Some(trust) = trust_policy_opt else {
                    return Err(As4Error::new(
                        As4FailureKind::SecurityViolation,
                        "CXML_AS4_MISSING_TRUST_POLICY",
                    ));
                };
                let (
                    verified_msg_bytes,
                    verified_body_bytes,
                    verified_ts_opt,
                    verified_refs,
                    sig_meta,
                ) = verify_wssec_as4_signature(
                    sig_el,
                    msg_el,
                    body_el,
                    ts_el_opt,
                    &staged_attachments,
                    pmode,
                    trust,
                )?;
                // Re-validate Timestamp strictly from verified canonical #timestamp bytes!
                if let Some(ts_bytes) = verified_ts_opt {
                    let ts_doc = parse_soap_dom(ts_bytes.as_slice(), &pmode.limits)?;
                    validate_wsu_timestamp_elem(ts_doc.root(), now_unix, pmode)?;
                }
                // Re-parse eb:Messaging strictly from verified canonical #messaging bytes (anti-XSW)!
                let verified_msg =
                    parse_ebms3_messaging_xml(verified_msg_bytes.as_slice(), &pmode.limits)?;
                validate_pmode_bindings(&verified_msg, pmode)?;
                (
                    verified_msg,
                    verified_body_bytes,
                    verified_refs,
                    true,
                    Some(sig_meta),
                )
            } else {
                let body_opts = exc_c14n_opts(pmode.limits.max_soap_bytes.saturating_mul(2));
                let body_bytes =
                    canonicalize_element(body_el, &body_opts).map_err(As4Error::from)?;
                (prelim_messaging, body_bytes, Vec::new(), false, None)
            };

        Ok((
            ValidatedAs4Message {
                messaging: final_messaging,
                attachments: staged_attachments,
                verified_nrr_references: verified_nrr_refs,
                verified_body_utf8,
                was_signed,
                was_encrypted: any_encrypted,
            },
            sig_meta,
        ))
    }

    /// Async counterpart of [`Self::validate`] using [`crate::As4ValidationOptions`] (which
    /// defaults to a fail-closed [`corexml_crypto::BoundedXmlReplayCache`]) and `"as4"`-scoped
    /// SHA-256 replay keys.
    pub async fn validate_with_options_async(
        package: &As4MimePackage,
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        dec_resolver_opt: Option<&dyn XmlDecryptionKeyResolver>,
        options: &crate::models::As4ValidationOptions,
        now_unix: i64,
    ) -> Result<ValidatedAs4Message, As4Error> {
        let sink = options.audit_sink.as_deref();
        let started = XmlSecurityTelemetry::start_timer(sink.is_some());
        let res: Result<_, As4Error> = async {
            let (validated, sig_meta) = Self::validate_without_replay(
                package,
                pmode,
                trust_policy_opt,
                dec_resolver_opt,
                now_unix,
            )?;
            let mut replay_hash = None;
            if let Some(ref cache) = options.replay_cache {
                let msg_info = validated
                    .messaging
                    .user_message
                    .as_ref()
                    .map(|u| &u.message_info)
                    .or_else(|| {
                        validated
                            .messaging
                            .signal_message
                            .as_ref()
                            .map(|s| &s.message_info)
                    });
                if let Some(mi) = msg_info {
                    if mi.message_id.trim().is_empty() {
                        return Err(As4Error::new(
                            As4FailureKind::InvalidInput,
                            "CXML_AS4_EMPTY_MESSAGE_ID",
                        ));
                    }
                    let key = crate::models::as4_replay_key_sha256(&mi.message_id);
                    let expiry = mi
                        .timestamp_unix
                        .saturating_add(pmode.max_message_age_secs)
                        .saturating_add(pmode.max_timestamp_skew_secs);
                    match cache
                        .check_and_record_async(key, expiry, now_unix)
                        .await
                        .map_err(As4Error::from)?
                    {
                        corexml_crypto::XmlReplayCheckOutcome::Accepted => {
                            replay_hash =
                                Some(crate::models::as4_replay_key_hash_hex(&mi.message_id));
                        }
                        corexml_crypto::XmlReplayCheckOutcome::Replayed => {
                            return Err(As4Error::new(
                                As4FailureKind::ReplayDetected,
                                "CXML_AS4_REPLAY_DETECTED",
                            ));
                        }
                    }
                }
            }
            Ok((validated, sig_meta, replay_hash))
        }
        .await;
        match res {
            Ok((validated, sig_meta, replay_hash)) => {
                XmlSecurityTelemetry::record_success(
                    "as4",
                    "validate",
                    Some(pmode.signature_profile.name),
                    sig_meta.as_ref().map(|m| m.sig_alg.uri()),
                    sig_meta.as_ref().map(|m| m.sig_alg.security_tier()),
                    sig_meta.and_then(|m| m.signer_thumbprint_sha256),
                    replay_hash,
                    started,
                    sink,
                    Some(now_unix),
                );
                Ok(validated)
            }
            Err(err) => {
                let stage = if err.kind == As4FailureKind::ReplayDetected {
                    "replay"
                } else {
                    "validate"
                };
                XmlSecurityTelemetry::record_failure(
                    "as4",
                    "validate",
                    stage,
                    map_as4_failure_kind(err.kind),
                    err.code,
                    Some(pmode.signature_profile.name),
                    started,
                    sink,
                    Some(now_unix),
                );
                Err(err)
            }
        }
    }
}

/// Protects an ebMS 3.0 `UserMessage` and its attachments according to `pmode`, returning a
/// `multipart/related` [`As4MimePackage`].
#[allow(clippy::too_many_arguments)]
pub fn protect_user_message(
    user_msg: &EbMs3UserMessage,
    attachments: &[As4OutboundAttachment],
    pmode: &As4PMode,
    signer: &dyn XmlDigestSigner,
    recipient_opt: Option<&XmlEncryptionRecipient>,
    enc_options_opt: Option<&XmlEncryptionOptions>,
    digest_alg: XmlDigestAlgorithm,
    boundary: &str,
) -> Result<As4MimePackage, As4Error> {
    pmode.limits.validate()?;
    if pmode.require_encryption && recipient_opt.is_none() {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_MISSING_RECIPIENT",
        ));
    }
    let mut updated = user_msg.clone();
    let mut fresh_part_info = Vec::with_capacity(attachments.len());
    let mut mime_parts = Vec::with_capacity(attachments.len().saturating_add(1));
    let mut enc_descriptors = Vec::new();

    for att in attachments {
        let cid = normalize_cid(&att.content_id).to_owned();
        let mut props = vec![EbMs3Property {
            name: MIME_TYPE_PROP.to_owned(),
            value: att.content_type.clone(),
            prop_type: None,
        }];
        let mut data = if pmode.require_compression {
            props.push(EbMs3Property {
                name: COMPRESSION_TYPE_PROP.to_owned(),
                value: APPLICATION_GZIP.to_owned(),
                prop_type: None,
            });
            gzip_compress(&att.payload, &pmode.limits)?
        } else {
            att.payload.clone()
        };
        let wire_ct = if pmode.require_encryption {
            let Some(rec) = recipient_opt else {
                return Err(As4Error::new(
                    As4FailureKind::PModeMismatch,
                    "CXML_AS4_MISSING_RECIPIENT",
                ));
            };
            let enc_opts = enc_options_opt
                .cloned()
                .unwrap_or_else(|| XmlEncryptionOptions {
                    profile: pmode.encryption_profile.clone(),
                    ..XmlEncryptionOptions::default()
                });
            let det = encrypt_detached_binary(&data, &format!("cid:{cid}"), rec, &enc_opts)?;
            let xml_str = std::str::from_utf8(det.encrypted_data_xml_utf8()).map_err(|_| {
                As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8")
            })?;
            enc_descriptors.push(xml_str.to_owned());
            data = det.cipher_payload().to_vec();
            "application/octet-stream".to_owned()
        } else if pmode.require_compression {
            APPLICATION_GZIP.to_owned()
        } else {
            att.content_type.clone()
        };
        fresh_part_info.push(EbMs3PartInfo {
            href: Some(format!("cid:{cid}")),
            part_properties: props,
        });
        let mut body = ScrubbedBuf::with_capacity(data.len());
        body.extend_from_slice(&data);
        mime_parts.push(As4MimePart {
            content_id: cid,
            content_type: wire_ct,
            body,
        });
    }
    updated.payload_info = fresh_part_info;
    let body_xml = if enc_descriptors.is_empty() {
        None
    } else {
        Some(enc_descriptors.join(""))
    };

    let messaging = EbMs3Messaging {
        user_message: Some(updated),
        signal_message: None,
        wsu_id: None,
    };
    let soap = write_ebms3_soap_envelope(&messaging, body_xml.as_deref(), &pmode.limits)?;
    let final_soap = if pmode.require_signature {
        sign_enveloped_xml(
            soap.as_slice(),
            None,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &[],
            digest_alg,
            signer,
        )?
    } else {
        soap
    };

    let mut all_parts = Vec::with_capacity(mime_parts.len().saturating_add(1));
    all_parts.push(As4MimePart {
        content_id: "soap-envelope".to_owned(),
        content_type: "application/soap+xml; charset=utf-8".to_owned(),
        body: final_soap,
    });
    all_parts.extend(mime_parts);
    Ok(As4MimePackage {
        boundary: boundary.to_owned(),
        parts: all_parts,
    })
}

/// Validates an inbound AS4 `multipart/related` package against `pmode`:
/// verifies XMLDSig strictly from `VerifiedXmlSelection`, checks PMode routing policy,
/// checks replay cache, decrypts detached AEAD attachments, and bomb-safe GZip-decompresses.
pub fn validate_user_message(
    package: &As4MimePackage,
    pmode: &As4PMode,
    trust_policy: &dyn XmlTrustPolicy,
    dec_resolver_opt: Option<&dyn XmlDecryptionKeyResolver>,
    replay_cache_opt: Option<&dyn As4ReplayCache>,
    now_unix: i64,
) -> Result<ValidatedAs4UserMessage, As4Error> {
    pmode.limits.validate()?;
    let soap_part = package
        .parts
        .first()
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_SOAP"))?;
    let verified_bytes = if pmode.require_signature {
        let mut prof = pmode.signature_profile.clone();
        prof.limits = pmode.limits.to_xml_security_limits();
        let verified =
            verify_xml_signature(soap_part.body.as_slice(), &prof, trust_policy, None, None)?;
        let raw = verified.primary_target_xml_utf8().ok_or_else(|| {
            As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_MISSING_VERIFIED_TARGET",
            )
        })?;
        let mut buf = ScrubbedBuf::with_capacity(raw.len());
        buf.extend_from_slice(raw);
        buf
    } else {
        soap_part.body.clone()
    };

    let messaging = parse_ebms3_soap_envelope(verified_bytes.as_slice(), &pmode.limits)?;
    validate_pmode_bindings(&messaging, pmode)?;
    let um = messaging.user_message.ok_or_else(|| {
        As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_EXPECTED_USER_MESSAGE",
        )
    })?;
    if let Some(cache) = replay_cache_opt {
        cache.check_and_record(
            &um.message_info.message_id,
            um.message_info.timestamp_unix.saturating_add(300),
            now_unix,
        )?;
    }

    // Reconcile MIME attachment parts (reject duplicate CIDs & unreferenced parts).
    let mut expected_cids = HashSet::new();
    for pi in &um.payload_info {
        if let Some(ref href) = pi.href {
            let cid = normalize_cid(href).to_owned();
            if !expected_cids.insert(cid) {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_DUPLICATE_CID",
                ));
            }
        }
    }
    let mut seen_wire_cids = HashSet::new();
    for part in package.parts.iter().skip(1) {
        let cid = normalize_cid(&part.content_id).to_owned();
        if !seen_wire_cids.insert(cid.clone()) {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_DUPLICATE_CID",
            ));
        }
        if !expected_cids.contains(&cid) {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_UNREFERENCED_ATTACHMENT",
            ));
        }
    }

    // Extract detached <xenc:EncryptedData> descriptors from SOAP Body if present.
    let enc_xmls = extract_body_encrypted_data(&verified_bytes, &pmode.limits)?;
    if pmode.require_encryption && enc_xmls.len() < um.payload_info.len() {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_ENCRYPTION_REQUIRED",
        ));
    }

    let mut validated_atts = Vec::with_capacity(um.payload_info.len());
    for (idx, pi) in um.payload_info.iter().enumerate() {
        let Some(ref href) = pi.href else {
            continue;
        };
        let part = package
            .find_by_cid(href)
            .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_PART"))?;
        let is_compressed = pi.part_properties.iter().any(|p| {
            p.name == COMPRESSION_TYPE_PROP && p.value.eq_ignore_ascii_case(APPLICATION_GZIP)
        });
        if pmode.require_compression && !is_compressed {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_COMPRESSION_REQUIRED",
            ));
        }
        let mime_type = pi
            .part_properties
            .iter()
            .find(|p| p.name == MIME_TYPE_PROP)
            .map(|p| p.value.clone())
            .unwrap_or_else(|| part.content_type.clone());

        let plain_or_gz = if let Some(enc_desc) = enc_xmls.get(idx) {
            let Some(resolver) = dec_resolver_opt else {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_MISSING_DECRYPTOR",
                ));
            };
            let dec_opts = XmlDecryptionOptions {
                profile: pmode.encryption_profile.clone(),
                limits: pmode.limits.to_xml_security_limits(),
                admission_gate: None,
                audit_sink: None,
            };
            let dec = decrypt_detached_binary(
                part.body.as_slice(),
                enc_desc.as_bytes(),
                resolver,
                &dec_opts,
            )?;
            let mut buf = ScrubbedBuf::with_capacity(dec.plaintext().len());
            buf.extend_from_slice(dec.plaintext());
            buf
        } else {
            part.body.clone()
        };

        let final_payload = if is_compressed {
            gzip_decompress(plain_or_gz.as_slice(), &pmode.limits)?
        } else {
            plain_or_gz
        };
        validated_atts.push(ValidatedAs4Attachment {
            content_id: normalize_cid(href).to_owned(),
            content_type: mime_type,
            payload: final_payload,
        });
    }

    Ok(ValidatedAs4UserMessage {
        user_message: um,
        attachments: validated_atts,
    })
}

pub(crate) fn validate_pmode_bindings(
    messaging: &EbMs3Messaging,
    pmode: &As4PMode,
) -> Result<(), As4Error> {
    let Some(ref um) = messaging.user_message else {
        return Ok(());
    };
    if let Some(ref exp) = pmode.expected_service
        && um.collaboration_info.service.value != *exp
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_SERVICE_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_action
        && um.collaboration_info.action != *exp
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_ACTION_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_from_role
        && um.party_info.from.role != *exp
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_ROLE_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_to_role
        && um.party_info.to.role != *exp
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_ROLE_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_from_party_id
        && !um.party_info.from.party_ids.iter().any(|p| p.value == *exp)
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_FROM_PARTY_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_to_party_id
        && !um.party_info.to.party_ids.iter().any(|p| p.value == *exp)
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_TO_PARTY_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_agreement_ref
        && um
            .collaboration_info
            .agreement_ref
            .as_ref()
            .map(|a| a.value.as_str())
            != Some(exp.as_str())
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_AGREEMENT_REF_MISMATCH",
        ));
    }
    if let Some(ref exp) = pmode.expected_mpc
        && um.mpc.as_deref() != Some(exp.as_str())
    {
        return Err(As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_MPC_MISMATCH",
        ));
    }
    Ok(())
}

pub(crate) fn build_wssec_soap_envelope(
    messaging: &EbMs3Messaging,
    body_wsu_id: &str,
    ts_created_unix: Option<i64>,
    ts_wsu_id: Option<&str>,
    ts_ttl_secs: i64,
    enc_descriptors: &[String],
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    let base_envelope = write_ebms3_soap_envelope(messaging, None, limits)?;
    let base_doc = parse_soap_dom(base_envelope.as_slice(), limits)?;
    let base_header = base_doc
        .root()
        .first_child_element("Header", SOAP12_NS)
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_HEADER"))?;
    let base_msg = single_direct_child(base_header, EBMS3_NS, "Messaging")?;
    let msg_raw = std::str::from_utf8(base_msg.raw_utf8_slice())
        .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8"))?;

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("env:Envelope")?;
    w.write_attribute("xmlns:env", SOAP12_NS)?;
    w.write_attribute("xmlns:eb", EBMS3_NS)?;
    w.write_attribute("xmlns:ebbp", EBBP_SIGNALS20_NS)?;
    w.write_attribute("xmlns:ds", XMLDSIG_NS)?;
    w.write_attribute("xmlns:wsse", WSSE_NS)?;
    w.write_attribute("xmlns:wsu", WSU_NS)?;
    w.write_start_element("env:Header")?;
    // corexml-lint: allow(CXML8020) -- splices writer-produced eb:Messaging element into SOAP header
    w.write_raw_xml(msg_raw)?;

    w.write_start_element("wsse:Security")?;
    w.write_attribute("env:mustUnderstand", "true")?;
    if let (Some(created), Some(ts_id)) = (ts_created_unix, ts_wsu_id) {
        let expires = created.saturating_add(ts_ttl_secs.max(1));
        w.write_start_element("wsu:Timestamp")?;
        w.write_attribute("wsu:Id", ts_id)?;
        w.write_start_element("wsu:Created")?;
        w.write_text(&format_utc(created))?;
        w.write_end_element()?;
        w.write_start_element("wsu:Expires")?;
        w.write_text(&format_utc(expires))?;
        w.write_end_element()?;
        w.write_end_element()?;
    }
    for enc_xml in enc_descriptors {
        // corexml-lint: allow(CXML8020) -- splices serializer-produced xenc:EncryptedData into wsse:Security
        w.write_raw_xml(enc_xml)?;
    }
    w.write_end_element()?; // wsse:Security
    w.write_end_element()?; // env:Header

    w.write_start_element("env:Body")?;
    w.write_attribute("wsu:Id", body_wsu_id)?;
    w.write_end_element()?;
    w.write_end_element()?;

    let out = w.finish().map_err(As4Error::from)?;
    if out.len() > limits.max_soap_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_SOAP_BYTES",
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_wssec_as4_envelope(
    soap_utf8: &[u8],
    msg_wsu_id: &str,
    body_wsu_id: &str,
    ts_wsu_id: Option<&str>,
    attachment_refs: &[(String, String)],
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    let doc = parse_soap_dom(soap_utf8, limits)?;
    let root = doc.root();
    let header = root
        .first_child_element("Header", SOAP12_NS)
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_HEADER"))?;
    let msg_el = single_direct_child(header, EBMS3_NS, "Messaging")?;
    let body_el = root
        .first_child_element("Body", SOAP12_NS)
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_BODY"))?;
    let sec_el = single_direct_child(header, WSSE_NS, "Security")?;

    let c14n_opts = exc_c14n_opts(limits.max_soap_bytes.saturating_mul(2));
    let mut xml_refs: Vec<(String, String, &'static str)> = Vec::new();

    let msg_dig = digest_element_c14n(msg_el, digest_alg, &c14n_opts)?;
    xml_refs.push((
        format!("#{msg_wsu_id}"),
        BASE64_STD.encode(&msg_dig),
        EXC_C14N_URI,
    ));

    let body_dig = digest_element_c14n(body_el, digest_alg, &c14n_opts)?;
    xml_refs.push((
        format!("#{body_wsu_id}"),
        BASE64_STD.encode(&body_dig),
        EXC_C14N_URI,
    ));

    if let Some(ts_id) = ts_wsu_id {
        let ts_el = single_direct_child(sec_el, WSU_NS, "Timestamp")?;
        let ts_dig = digest_element_c14n(ts_el, digest_alg, &c14n_opts)?;
        xml_refs.push((
            format!("#{ts_id}"),
            BASE64_STD.encode(&ts_dig),
            EXC_C14N_URI,
        ));
    }

    for (cid_uri, b64_dig) in attachment_refs {
        xml_refs.push((
            cid_uri.clone(),
            b64_dig.clone(),
            SWA11_ATTACHMENT_CONTENT_ONLY,
        ));
    }

    use std::fmt::Write as _;
    let sig_alg = signer.algorithm();
    let mut si_xml = String::with_capacity(512);
    let _ = write!(
        si_xml,
        r#"<ds:SignedInfo xmlns:ds="{XMLDSIG_NS}"><ds:CanonicalizationMethod Algorithm="{EXC_C14N_URI}"/><ds:SignatureMethod Algorithm="{}"/>"#,
        sig_alg.uri()
    );
    for (uri, b64_dig, transform_uri) in &xml_refs {
        let _ = write!(
            si_xml,
            r#"<ds:Reference URI="{uri}"><ds:Transforms><ds:Transform Algorithm="{transform_uri}"/></ds:Transforms><ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{b64_dig}</ds:DigestValue></ds:Reference>"#,
            digest_alg.uri()
        );
    }
    si_xml.push_str("</ds:SignedInfo>");

    let si_doc = parse_soap_dom(si_xml.as_bytes(), limits)?;
    let canonical_si = canonicalize_element(si_doc.root(), &c14n_opts).map_err(As4Error::from)?;
    let si_dig = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: &si_dig,
    })?;
    let sig_b64 = BASE64_STD.encode(&sig_bytes);

    let key_info_xml = if let Some(cert_der) = signer.x509_certificate_der() {
        format!(
            r#"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#,
            BASE64_STD.encode(cert_der)
        )
    } else {
        String::new()
    };

    let sig_elem_xml = format!(
        r#"<ds:Signature xmlns:ds="{XMLDSIG_NS}">{si_xml}<ds:SignatureValue>{sig_b64}</ds:SignatureValue>{key_info_xml}</ds:Signature>"#
    );

    splice_into_wsse_security(soap_utf8, &sig_elem_xml, limits)
}

#[allow(clippy::type_complexity)]
pub(crate) fn verify_wssec_as4_signature(
    sig_el: XmlElementView<'_>,
    msg_el: XmlElementView<'_>,
    body_el: XmlElementView<'_>,
    ts_el_opt: Option<XmlElementView<'_>>,
    attachments: &[As4VerifiedAttachment],
    pmode: &As4PMode,
    trust_policy: &dyn XmlTrustPolicy,
) -> Result<
    (
        ScrubbedBuf,
        ScrubbedBuf,
        Option<ScrubbedBuf>,
        Vec<EbMs3NonRepudiationReference>,
        VerifiedWsSecAs4Meta,
    ),
    As4Error,
> {
    let profile = &pmode.signature_profile;
    let max_c14n = pmode.limits.max_soap_bytes.saturating_mul(2);

    let msg_id = msg_el.attribute("Id", WSU_NS).ok_or_else(|| {
        As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_MISSING_MESSAGING_WSU_ID",
        )
    })?;
    let body_id = body_el.attribute("Id", WSU_NS).ok_or_else(|| {
        As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_MISSING_BODY_WSU_ID",
        )
    })?;
    let ts_id_opt = match ts_el_opt {
        Some(ts) => Some(ts.attribute("Id", WSU_NS).ok_or_else(|| {
            As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_MISSING_TIMESTAMP_WSU_ID",
            )
        })?),
        None => None,
    };

    let si_el = single_direct_child(sig_el, XMLDSIG_NS, "SignedInfo")?;
    let sv_el = single_direct_child(sig_el, XMLDSIG_NS, "SignatureValue")?;
    let c14n_el = single_direct_child(si_el, XMLDSIG_NS, "CanonicalizationMethod")?;
    let c14n_uri = c14n_el.attribute("Algorithm", "").unwrap_or("");
    let c14n_alg = c14n_algorithm_from_uri(c14n_uri)?;
    if !profile.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(As4Error::new(
            As4FailureKind::UnsupportedAlgorithm,
            "CXML_AS4_UNSUPPORTED_C14N",
        ));
    }

    let sig_method_el = single_direct_child(si_el, XMLDSIG_NS, "SignatureMethod")?;
    let sig_alg =
        XmlSignatureAlgorithm::from_uri(sig_method_el.attribute("Algorithm", "").unwrap_or(""))?;
    if !profile.allowed_signature_algorithms.contains(&sig_alg) {
        return Err(As4Error::new(
            As4FailureKind::UnsupportedAlgorithm,
            "CXML_AS4_UNSUPPORTED_SIG_ALG",
        ));
    }

    // Extract optional KeyInfo certificates (reject RetrievalMethod).
    let mut key_info = XmlKeyInfo::default();
    if let Some(ki) = optional_single_direct_child(sig_el, XMLDSIG_NS, "KeyInfo")? {
        for ch in ki.child_elements() {
            if ch.namespace_uri() == XMLDSIG_NS && ch.local_name() == "RetrievalMethod" {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_RETRIEVAL_METHOD_FORBIDDEN",
                ));
            }
            if ch.namespace_uri() == XMLDSIG_NS && ch.local_name() == "X509Data" {
                for x in ch.child_elements() {
                    if x.namespace_uri() == XMLDSIG_NS && x.local_name() == "X509Certificate" {
                        let der = decode_b64_compact(x.inner_text().as_str())?;
                        key_info.x509_certificates_der.push(der);
                    }
                }
            }
        }
    }

    // Canonicalize SignedInfo and verify SignatureValue against trust policy.
    let si_opts = c14n_opts_for(c14n_alg, max_c14n);
    let canonical_si = canonicalize_element(si_el, &si_opts).map_err(As4Error::from)?;
    let sig_bytes = decode_b64_compact(sv_el.inner_text().as_str())?;
    // Fail-fast IEEE P1363 fixed-width ECDSA signature length enforcement (rejects DER or
    // truncated/padded ECDSA signatures before candidate key iteration).
    let expected_ecdsa_p1363_len = match sig_alg {
        XmlSignatureAlgorithm::EcdsaP256Sha256 => Some(64usize),
        XmlSignatureAlgorithm::EcdsaP384Sha384 => Some(96usize),
        XmlSignatureAlgorithm::EcdsaP521Sha512 => Some(132usize),
        _ => None,
    };
    if let Some(expected_len) = expected_ecdsa_p1363_len
        && sig_bytes.len() != expected_len
    {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_SIGNATURE_INVALID",
        ));
    }
    let candidates = trust_policy.resolve_verification_keys(&key_info)?;
    if candidates.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_UNTRUSTED_SIGNER",
        ));
    }
    let mut sig_ok = false;
    for (idx, key) in candidates.iter().enumerate() {
        if idx >= pmode.limits.max_candidate_verification_attempts {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_CANDIDATE_KEY_LIMIT",
            ));
        }
        if key
            .verify_signature(
                sig_alg,
                profile.minimum_rsa_key_size_bits,
                canonical_si.as_slice(),
                &sig_bytes,
            )
            .is_ok()
        {
            sig_ok = true;
            break;
        }
    }
    if !sig_ok {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_SIGNATURE_INVALID",
        ));
    }

    // Verify exact reference set: #messaging, #body, optional #timestamp, and all cid: attachments.
    let expected_msg_uri = format!("#{msg_id}");
    let expected_body_uri = format!("#{body_id}");
    let expected_ts_uri = ts_id_opt.map(|id| format!("#{id}"));
    let mut expected_att_map: HashMap<String, &As4VerifiedAttachment> =
        HashMap::with_capacity(attachments.len());
    for att in attachments {
        expected_att_map.insert(format!("cid:{}", att.content_id), att);
    }

    let expected_ref_count = 2usize
        .saturating_add(usize::from(expected_ts_uri.is_some()))
        .saturating_add(expected_att_map.len());

    let mut seen_uris = HashSet::with_capacity(expected_ref_count);
    let mut verified_msg_bytes: Option<ScrubbedBuf> = None;
    let mut verified_body_bytes: Option<ScrubbedBuf> = None;
    let mut verified_ts_bytes: Option<ScrubbedBuf> = None;
    let mut verified_refs = Vec::with_capacity(expected_ref_count);

    for r in si_el.child_elements() {
        if r.namespace_uri() != XMLDSIG_NS || r.local_name() != "Reference" {
            continue;
        }
        let uri = r.attribute("URI", "").unwrap_or("").to_owned();
        if !seen_uris.insert(uri.clone()) {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_DUPLICATE_REFERENCE",
            ));
        }

        let dm = single_direct_child(r, XMLDSIG_NS, "DigestMethod")?;
        let dig_uri = dm.attribute("Algorithm", "").unwrap_or("");
        let dig_alg = XmlDigestAlgorithm::from_uri(dig_uri)?;
        if !profile.allowed_digest_algorithms.contains(&dig_alg) {
            return Err(As4Error::new(
                As4FailureKind::UnsupportedAlgorithm,
                "CXML_AS4_UNSUPPORTED_DIGEST_ALG",
            ));
        }
        let dv = single_direct_child(r, XMLDSIG_NS, "DigestValue")?;
        let dv_text = dv.inner_text().as_str().trim().to_owned();
        let expected_dig = decode_b64_compact(&dv_text)?;

        let transform_uris = collect_transform_uris(r)?;
        if uri == expected_msg_uri {
            let ref_c14n = resolve_xml_ref_c14n(&transform_uris, c14n_alg, profile)?;
            let canonical = canonicalize_element(msg_el, &c14n_opts_for(ref_c14n, max_c14n))
                .map_err(As4Error::from)?;
            let actual = dig_alg.digest_bytes(canonical.as_slice());
            if !ct_eq_bytes(&actual, &expected_dig) {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_DIGEST_MISMATCH",
                ));
            }
            verified_msg_bytes = Some(canonical);
        } else if uri == expected_body_uri {
            let ref_c14n = resolve_xml_ref_c14n(&transform_uris, c14n_alg, profile)?;
            let canonical = canonicalize_element(body_el, &c14n_opts_for(ref_c14n, max_c14n))
                .map_err(As4Error::from)?;
            let actual = dig_alg.digest_bytes(canonical.as_slice());
            if !ct_eq_bytes(&actual, &expected_dig) {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_DIGEST_MISMATCH",
                ));
            }
            verified_body_bytes = Some(canonical);
        } else if expected_ts_uri.as_deref() == Some(uri.as_str()) {
            let Some(ts_el) = ts_el_opt else {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_UNEXPECTED_REFERENCE",
                ));
            };
            let ref_c14n = resolve_xml_ref_c14n(&transform_uris, c14n_alg, profile)?;
            let canonical = canonicalize_element(ts_el, &c14n_opts_for(ref_c14n, max_c14n))
                .map_err(As4Error::from)?;
            let actual = dig_alg.digest_bytes(canonical.as_slice());
            if !ct_eq_bytes(&actual, &expected_dig) {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_DIGEST_MISMATCH",
                ));
            }
            verified_ts_bytes = Some(canonical);
        } else if let Some(att) = expected_att_map.get(&uri) {
            if transform_uris.len() != 1
                || transform_uris.first().map(String::as_str) != Some(SWA11_ATTACHMENT_CONTENT_ONLY)
            {
                return Err(As4Error::new(
                    As4FailureKind::UnsupportedAlgorithm,
                    "CXML_AS4_UNSUPPORTED_TRANSFORM",
                ));
            }
            let actual = digest_attachment_stream(att, dig_alg)?;
            if !ct_eq_bytes(&actual, &expected_dig) {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_ATTACHMENT_DIGEST_MISMATCH",
                ));
            }
        } else {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_UNEXPECTED_REFERENCE",
            ));
        }

        verified_refs.push(EbMs3NonRepudiationReference {
            uri,
            digest_method_algorithm: dig_uri.to_owned(),
            digest_value_base64: dv_text,
        });
    }

    if seen_uris.len() != expected_ref_count {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_REFERENCE_COUNT_MISMATCH",
        ));
    }
    let (Some(v_msg), Some(v_body)) = (verified_msg_bytes, verified_body_bytes) else {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_MISSING_REQUIRED_REFERENCE",
        ));
    };

    let signer_thumbprint_sha256 = key_info
        .x509_certificates_der
        .first()
        .map(|der| sha256_hex_upper(der));

    Ok((
        v_msg,
        v_body,
        verified_ts_bytes,
        verified_refs,
        VerifiedWsSecAs4Meta {
            sig_alg,
            signer_thumbprint_sha256,
        },
    ))
}

pub(crate) fn validate_wsu_timestamp_elem(
    ts_el: XmlElementView<'_>,
    now_unix: i64,
    pmode: &As4PMode,
) -> Result<(), As4Error> {
    let created_el = single_direct_child(ts_el, WSU_NS, "Created")?;
    let created = parse_utc(created_el.inner_text().as_str().trim())?;
    let skew = pmode.max_timestamp_skew_secs.max(0);

    if created > now_unix.saturating_add(skew) {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_TIMESTAMP_FUTURE",
        ));
    }
    if now_unix.saturating_sub(created) > pmode.max_message_age_secs.saturating_add(skew) {
        return Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_TIMESTAMP_TOO_OLD",
        ));
    }
    if let Some(exp_el) = optional_single_direct_child(ts_el, WSU_NS, "Expires")? {
        let expires = parse_utc(exp_el.inner_text().as_str().trim())?;
        if expires < created {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_TIMESTAMP_INVALID_WINDOW",
            ));
        }
        if now_unix.saturating_sub(skew) > expires {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_TIMESTAMP_EXPIRED",
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_soap_dom(xml: &[u8], limits: &As4Limits) -> Result<XmlDocument, As4Error> {
    XmlDocument::parse(
        xml,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_soap_bytes,
                max_attributes_per_element: limits.max_attributes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_soap_bytes,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(As4Error::from)
}

pub(crate) fn single_direct_child<'a>(
    parent: XmlElementView<'a>,
    ns: &str,
    local: &str,
) -> Result<XmlElementView<'a>, As4Error> {
    optional_single_direct_child(parent, ns, local)?
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_ELEMENT"))
}

pub(crate) fn optional_single_direct_child<'a>(
    parent: XmlElementView<'a>,
    ns: &str,
    local: &str,
) -> Result<Option<XmlElementView<'a>>, As4Error> {
    let mut found = None;
    for ch in parent.child_elements() {
        if ch.namespace_uri() == ns && ch.local_name() == local {
            if found.is_some() {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_DUPLICATE_ELEMENT",
                ));
            }
            found = Some(ch);
        }
    }
    Ok(found)
}

fn extract_encrypted_descriptors_by_cid(
    sec_el_opt: Option<XmlElementView<'_>>,
    body_el: XmlElementView<'_>,
    limits: &As4Limits,
) -> Result<HashMap<String, String>, As4Error> {
    let mut out = HashMap::new();
    let parents: [Option<XmlElementView<'_>>; 2] = [sec_el_opt, Some(body_el)];
    for parent in parents.into_iter().flatten() {
        for ch in parent.child_elements() {
            if ch.namespace_uri() != XMLENC_NS || ch.local_name() != "EncryptedData" {
                continue;
            }
            if out.len() >= limits.max_parts {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PARTS",
                ));
            }
            if let Some(ty) = ch.attribute("Type", "")
                && ty != SWA11_ATTACHMENT_CONTENT_ONLY
            {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_INVALID_CIPHER_TYPE",
                ));
            }
            let cd = single_direct_child(ch, XMLENC_NS, "CipherData")?;
            let cr = single_direct_child(cd, XMLENC_NS, "CipherReference")?;
            let uri = cr.attribute("URI", "").ok_or_else(|| {
                As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_CIPHER_REF")
            })?;
            if !uri.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("cid:")) {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_INVALID_CIPHER_REF",
                ));
            }
            let cid = normalize_cid(uri).to_owned();
            let raw = std::str::from_utf8(ch.raw_utf8_slice()).map_err(|_| {
                As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8")
            })?;
            if out.insert(cid, raw.to_owned()).is_some() {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_DUPLICATE_CID",
                ));
            }
        }
    }
    Ok(out)
}

fn digest_element_c14n(
    el: XmlElementView<'_>,
    dig_alg: XmlDigestAlgorithm,
    opts: &XmlCanonicalizationOptions,
) -> Result<Vec<u8>, As4Error> {
    let mut sink = DigestSink::new(dig_alg);
    canonicalize_element_to_sink(el, opts, &mut sink).map_err(As4Error::from)?;
    Ok(sink.finish().as_ref().to_vec())
}

fn digest_attachment_stream(
    att: &As4VerifiedAttachment,
    dig_alg: XmlDigestAlgorithm,
) -> Result<Vec<u8>, As4Error> {
    let mut ctx = aws_lc_rs::digest::Context::new(dig_alg.aws_lc_algorithm());
    let mut rdr = att.open_reader()?;
    let mut chunk = [0u8; 4096];
    loop {
        let n = rdr
            .read(&mut chunk)
            .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO"))?;
        if n == 0 {
            break;
        }
        if let Some(sl) = chunk.get(..n) {
            ctx.update(sl);
        }
    }
    Ok(ctx.finish().as_ref().to_vec())
}

fn collect_transform_uris(ref_el: XmlElementView<'_>) -> Result<Vec<String>, As4Error> {
    let mut out = Vec::new();
    if let Some(txs) = optional_single_direct_child(ref_el, XMLDSIG_NS, "Transforms")? {
        for tx in txs.child_elements() {
            if tx.namespace_uri() == XMLDSIG_NS && tx.local_name() == "Transform" {
                let alg = tx.attribute("Algorithm", "").unwrap_or("").to_owned();
                out.push(alg);
            }
        }
    }
    Ok(out)
}

fn resolve_xml_ref_c14n(
    transform_uris: &[String],
    default_c14n: XmlCanonicalizationAlgorithm,
    profile: &XmlSignatureProfile,
) -> Result<XmlCanonicalizationAlgorithm, As4Error> {
    if transform_uris.is_empty() {
        return Ok(default_c14n);
    }
    if transform_uris.len() != 1 {
        return Err(As4Error::new(
            As4FailureKind::UnsupportedAlgorithm,
            "CXML_AS4_UNSUPPORTED_TRANSFORM",
        ));
    }
    let uri = transform_uris.first().map(String::as_str).unwrap_or("");
    let alg = c14n_algorithm_from_uri(uri)?;
    if !profile.allowed_c14n_algorithms.contains(&alg) {
        return Err(As4Error::new(
            As4FailureKind::UnsupportedAlgorithm,
            "CXML_AS4_UNSUPPORTED_C14N",
        ));
    }
    Ok(alg)
}

fn splice_into_wsse_security(
    soap_utf8: &[u8],
    sig_xml: &str,
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    let soap_str = std::str::from_utf8(soap_utf8)
        .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8"))?;
    let close_tag = "</wsse:Security>";
    let (head, mid, tail) = if let Some(pos) = soap_str.find(close_tag) {
        (
            soap_str.get(..pos).unwrap_or(""),
            sig_xml,
            soap_str.get(pos..).unwrap_or(""),
        )
    } else if let Some(start) = soap_str.find("<wsse:Security")
        && let Some(rel_end) = soap_str.get(start..).and_then(|s| s.find("/>"))
    {
        let self_close_pos = start.saturating_add(rel_end);
        let head = soap_str.get(..self_close_pos).unwrap_or("");
        let rest = soap_str
            .get(self_close_pos.saturating_add(2)..)
            .unwrap_or("");
        let total = head
            .len()
            .saturating_add(1)
            .saturating_add(sig_xml.len())
            .saturating_add(close_tag.len())
            .saturating_add(rest.len());
        if total > limits.max_soap_bytes {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_SOAP_BYTES",
            ));
        }
        let mut out = ScrubbedBuf::with_capacity(total);
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(b">");
        out.extend_from_slice(sig_xml.as_bytes());
        out.extend_from_slice(close_tag.as_bytes());
        out.extend_from_slice(rest.as_bytes());
        return Ok(out);
    } else {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_MISSING_SECURITY_HEADER",
        ));
    };
    let total = head
        .len()
        .saturating_add(mid.len())
        .saturating_add(tail.len());
    if total > limits.max_soap_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_SOAP_BYTES",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(total);
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(mid.as_bytes());
    out.extend_from_slice(tail.as_bytes());
    Ok(out)
}

fn exc_c14n_opts(max_bytes: usize) -> XmlCanonicalizationOptions {
    c14n_opts_for(
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        max_bytes,
    )
}

fn c14n_opts_for(
    algorithm: XmlCanonicalizationAlgorithm,
    max_bytes: usize,
) -> XmlCanonicalizationOptions {
    let mut opts = XmlCanonicalizationOptions::default();
    opts.algorithm = algorithm;
    opts.max_expanded_canonical_bytes = max_bytes;
    opts
}

pub(crate) fn decode_b64_compact(input: &str) -> Result<Vec<u8>, As4Error> {
    const MAX_AS4_CRYPTO_B64_BYTES: usize = 256 * 1024;
    let mut budget = MAX_AS4_CRYPTO_B64_BYTES;
    let decoded =
        corexml_core::decode_strict_base64_budgeted(input, &mut budget, true).map_err(|err| {
            match err.kind {
                corexml_core::XmlProcessingFailureKind::MaxSizeExceeded => {
                    As4Error::new(As4FailureKind::LimitExceeded, "CXML_AS4_LIMIT_BASE64")
                }
                _ => As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_BASE64"),
            }
        })?;
    Ok(decoded.as_slice().to_vec())
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    corexml_crypto::constant_time_eq(a, b)
}

fn extract_body_encrypted_data(
    soap_xml: &[u8],
    limits: &As4Limits,
) -> Result<Vec<String>, As4Error> {
    let xml_str = std::str::from_utf8(soap_xml)
        .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_UTF8"))?;
    let mut results = Vec::new();
    let mut rest = xml_str;
    while let Some(pos) = rest.find("<xenc:EncryptedData") {
        let sub = rest.get(pos..).unwrap_or("");
        let end_tag = "</xenc:EncryptedData>";
        let Some(end_rel) = sub.find(end_tag) else {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_INVALID_ENC_DATA",
            ));
        };
        let end = end_rel.saturating_add(end_tag.len());
        if let Some(frag) = sub.get(..end) {
            results.push(frag.to_owned());
        }
        if results.len() > limits.max_parts {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PARTS",
            ));
        }
        rest = sub.get(end..).unwrap_or("");
    }
    Ok(results)
}
