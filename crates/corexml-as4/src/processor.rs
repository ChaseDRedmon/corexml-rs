//! End-to-end eDelivery AS4 (1.15 & 2.0) `UserMessage` protector and validator combining
//! bomb-safe GZip compression, detached XML Encryption 1.1 AEAD, enveloped XMLDSig 1.1,
//! `multipart/related` framing, PMode enforcement, and replay detection.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlDecryptionKeyResolver, XmlDecryptionOptions, XmlDigestAlgorithm, XmlDigestSigner,
    XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient, XmlSignatureProfile,
    XmlTrustPolicy, decrypt_detached_binary, encrypt_detached_binary, sign_enveloped_xml,
    verify_xml_signature,
};

use crate::constants::{APPLICATION_GZIP, COMPRESSION_TYPE_PROP, MIME_TYPE_PROP};
use crate::error::{As4Error, As4FailureKind};
use crate::gzip::{gzip_compress, gzip_decompress};
use crate::header::{parse_ebms3_soap_envelope, write_ebms3_soap_envelope};
use crate::mime::{As4MimePackage, As4MimePart, normalize_cid};
use crate::models::{
    As4Limits, As4PMode, As4ProfileVersion, As4ReplayCache, EbMs3Messaging, EbMs3PartInfo,
    EbMs3Property, EbMs3UserMessage,
};

/// Predefined eDelivery AS4 security profile presets.
#[derive(Debug, Clone, Copy)]
pub struct As4SecurityProfile;

impl As4SecurityProfile {
    /// EU eDelivery AS4 1.15 classical profile (`RSA >= 2048` / `ECDSA`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_115_classical(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            profile_version: As4ProfileVersion::EDelivery115,
            require_signature: true,
            require_encryption: false,
            require_compression: true,
            require_nrr_receipt: true,
            expected_service: None,
            expected_action: None,
            expected_from_role: None,
            expected_to_role: None,
            signature_profile: XmlSignatureProfile::strict_classical_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1(),
            limits: As4Limits::default(),
        }
    }

    /// EU eDelivery AS4 2.0 strict classical profile (`RSA >= 3072` / `P-384+`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_20_strict_classical(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            profile_version: As4ProfileVersion::EDelivery20,
            require_signature: true,
            require_encryption: true,
            require_compression: true,
            require_nrr_receipt: true,
            expected_service: None,
            expected_action: None,
            expected_from_role: None,
            expected_to_role: None,
            signature_profile: XmlSignatureProfile::strict_classical_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_aes256_gcm_ecdh_es_hkdf_v1(),
            limits: As4Limits::default(),
        }
    }

    /// EU eDelivery AS4 2.0 post-quantum profile (`ML-DSA-65/87`, `ML-KEM-768/1024`, `AES-256-GCM`).
    #[must_use]
    pub fn edelivery_20_post_quantum(id: &str) -> As4PMode {
        As4PMode {
            id: id.to_owned(),
            profile_version: As4ProfileVersion::EDelivery20,
            require_signature: true,
            require_encryption: true,
            require_compression: true,
            require_nrr_receipt: true,
            expected_service: None,
            expected_action: None,
            expected_from_role: None,
            expected_to_role: None,
            signature_profile: XmlSignatureProfile::post_quantum_enveloped(),
            encryption_profile: XmlEncryptionProfile::detached_post_quantum_v1(),
            limits: As4Limits::default(),
        }
    }
}

/// Outbound payload attachment passed to [`protect_user_message`].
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

/// Verified AS4 `UserMessage` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAs4UserMessage {
    /// Parsed `UserMessage` header (strictly from verified XML bytes).
    pub user_message: EbMs3UserMessage,
    /// Decoded attachments.
    pub attachments: Vec<ValidatedAs4Attachment>,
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
        verified
            .primary_target_xml_utf8()
            .ok_or_else(|| {
                As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_MISSING_VERIFIED_TARGET",
                )
            })?
            .to_vec()
    } else {
        soap_part.body.as_slice().to_vec()
    };

    let messaging = parse_ebms3_soap_envelope(&verified_bytes, &pmode.limits)?;
    let um = messaging.user_message.ok_or_else(|| {
        As4Error::new(
            As4FailureKind::PModeMismatch,
            "CXML_AS4_EXPECTED_USER_MESSAGE",
        )
    })?;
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
    if let Some(cache) = replay_cache_opt {
        cache.check_and_record(
            &um.message_info.message_id,
            um.message_info.timestamp_unix.saturating_add(300),
            now_unix,
        )?;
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
