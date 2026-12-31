//! AS4 Non-Repudiation Receipt (NRR) builder, WS-Security multi-reference receipt signer,
//! and strict constant-time validator ported from `As4ReceiptBuilder.cs` &
//! `As4ReceiptSignatureHelper.cs`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlDigestAlgorithm, XmlDigestSigner, XmlSecurityAuditSink, XmlSecurityTelemetry,
    XmlSignatureProfile, XmlTrustPolicy, sign_enveloped_xml, verify_xml_signature,
};

use crate::constants::{EBMS3_NS, SOAP12_NS, WSSE_NS, WSU_NS, XMLDSIG_NS};
use crate::error::{As4Error, As4FailureKind};
use crate::header::{
    parse_ebms3_messaging_xml, parse_ebms3_soap_envelope, write_ebms3_soap_envelope,
};
use crate::models::{
    As4Limits, As4PMode, EbMs3MessageInfo, EbMs3Messaging, EbMs3NonRepudiationReference,
    EbMs3Receipt, EbMs3SignalMessage,
};
use crate::processor::{
    VerifiedWsSecAs4Meta, build_wssec_soap_envelope, ct_eq_bytes, decode_b64_compact,
    map_as4_failure_kind, optional_single_direct_child, parse_soap_dom, sign_wssec_as4_envelope,
    single_direct_child, validate_wsu_timestamp_elem, verify_wssec_as4_signature,
};

/// Verified NRR receipt outcome returned by [`As4ReceiptSignatureHelper::verify_nrr_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAs4Receipt {
    /// Verified `<eb:SignalMessage>` parsed strictly from verified canonical `#messaging` bytes.
    pub signal_message: EbMs3SignalMessage,
    /// Verified `<ds:Reference>` entries from the receipt's own WS-Security signature.
    pub receipt_signature_references: Vec<EbMs3NonRepudiationReference>,
    /// Whether the receipt carried a verified WS-Security signature.
    pub was_signed: bool,
}

/// WS-Security multi-reference NRR receipt builder & verifier handling spec-mandated
/// `<eb:Receipt>/<ebbp:NonRepudiationInformation>/<ebbp:MessagePartNRInformation>/<ds:Reference>`
/// elements sitting outside `<ds:SignedInfo>`.
#[derive(Debug, Clone, Copy)]
pub struct As4ReceiptSignatureHelper;

impl As4ReceiptSignatureHelper {
    /// Builds and (optionally) WS-Security multi-reference signs an AS4 NRR receipt SOAP 1.2
    /// envelope covering `#messaging`, `#body`, and optional `#timestamp`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign_nrr_receipt(
        orig_message_id: &str,
        receipt_message_id: &str,
        timestamp_unix: i64,
        references: &[EbMs3NonRepudiationReference],
        pmode: &As4PMode,
        signer_opt: Option<&dyn XmlDigestSigner>,
        digest_alg: XmlDigestAlgorithm,
    ) -> Result<ScrubbedBuf, As4Error> {
        pmode.validate()?;
        if references.is_empty() {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_EMPTY_NRR_REFS",
            ));
        }
        if pmode.require_signed_receipt && signer_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::PModeMismatch,
                "CXML_AS4_MISSING_SIGNER",
            ));
        }

        let msg_wsu_id = "eb-rcpt-msg-1";
        let body_wsu_id = "soap-rcpt-body-1";
        let ts_wsu_id = if pmode.require_timestamp {
            Some("wsu-rcpt-ts-1")
        } else {
            None
        };
        let ts_created = if pmode.require_timestamp {
            Some(timestamp_unix)
        } else {
            None
        };

        let messaging = EbMs3Messaging {
            user_message: None,
            signal_message: Some(EbMs3SignalMessage {
                message_info: EbMs3MessageInfo {
                    timestamp_unix,
                    message_id: receipt_message_id.to_owned(),
                    ref_to_message_id: Some(orig_message_id.to_owned()),
                },
                receipt: Some(EbMs3Receipt {
                    references: references.to_vec(),
                }),
                pull_request: None,
                errors: Vec::new(),
            }),
            wsu_id: Some(msg_wsu_id.to_owned()),
        };

        let soap = build_wssec_soap_envelope(
            &messaging,
            body_wsu_id,
            ts_created,
            ts_wsu_id,
            pmode.max_message_age_secs,
            &[],
            &pmode.limits,
        )?;

        if let Some(signer) = signer_opt {
            sign_wssec_as4_envelope(
                soap.as_slice(),
                msg_wsu_id,
                body_wsu_id,
                ts_wsu_id,
                &[],
                signer,
                digest_alg,
                &pmode.limits,
            )
        } else {
            Ok(soap)
        }
    }

    /// Verifies a WS-Security signed (or policy-permitted unsigned) AS4 NRR receipt SOAP 1.2
    /// envelope, strictly validating `#messaging`, `#body`, and `#timestamp` references,
    /// `wsu:Timestamp` freshness, `RefToMessageId`, and constant-time equality of every
    /// expected original message reference (`URI`, `DigestMethod`, and `DigestValue`).
    pub fn verify_nrr_receipt(
        receipt_soap_xml: &[u8],
        expected_orig_message_id: &str,
        expected_references: &[EbMs3NonRepudiationReference],
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        now_unix: i64,
    ) -> Result<ValidatedAs4Receipt, As4Error> {
        Self::verify_nrr_receipt_with_audit(
            receipt_soap_xml,
            expected_orig_message_id,
            expected_references,
            pmode,
            trust_policy_opt,
            now_unix,
            None,
        )
    }

    /// Verifies an AS4 NRR receipt SOAP 1.2 envelope and emits privacy-safe structured telemetry
    /// to `audit_sink` (and `tracing` when enabled).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_nrr_receipt_with_audit(
        receipt_soap_xml: &[u8],
        expected_orig_message_id: &str,
        expected_references: &[EbMs3NonRepudiationReference],
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        now_unix: i64,
        audit_sink: Option<&dyn XmlSecurityAuditSink>,
    ) -> Result<ValidatedAs4Receipt, As4Error> {
        let started = XmlSecurityTelemetry::start_timer(audit_sink.is_some());
        let res = Self::verify_nrr_receipt_inner(
            receipt_soap_xml,
            expected_orig_message_id,
            expected_references,
            pmode,
            trust_policy_opt,
            now_unix,
        );
        match res {
            Ok((validated, sig_meta)) => {
                XmlSecurityTelemetry::record_success(
                    "as4",
                    "verify-receipt",
                    Some(pmode.signature_profile.name),
                    sig_meta.as_ref().map(|m| m.sig_alg.uri()),
                    sig_meta.as_ref().map(|m| m.sig_alg.security_tier()),
                    sig_meta.and_then(|m| m.signer_thumbprint_sha256),
                    None,
                    started,
                    audit_sink,
                    Some(now_unix),
                );
                Ok(validated)
            }
            Err(err) => {
                XmlSecurityTelemetry::record_failure(
                    "as4",
                    "verify-receipt",
                    "verify",
                    map_as4_failure_kind(err.kind),
                    err.code,
                    Some(pmode.signature_profile.name),
                    started,
                    audit_sink,
                    Some(now_unix),
                );
                Err(err)
            }
        }
    }

    fn verify_nrr_receipt_inner(
        receipt_soap_xml: &[u8],
        expected_orig_message_id: &str,
        expected_references: &[EbMs3NonRepudiationReference],
        pmode: &As4PMode,
        trust_policy_opt: Option<&dyn XmlTrustPolicy>,
        now_unix: i64,
    ) -> Result<(ValidatedAs4Receipt, Option<VerifiedWsSecAs4Meta>), As4Error> {
        pmode.validate()?;
        if expected_references.is_empty() {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_EMPTY_NRR_REFS",
            ));
        }

        let doc = parse_soap_dom(receipt_soap_xml, &pmode.limits)?;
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

        if pmode.require_signed_receipt && sig_el_opt.is_none() {
            return Err(As4Error::new(
                As4FailureKind::SecurityViolation,
                "CXML_AS4_MISSING_RECEIPT_SIGNATURE",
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

        let (messaging, sig_refs, was_signed, sig_meta) = if let Some(sig_el) = sig_el_opt {
            let Some(trust) = trust_policy_opt else {
                return Err(As4Error::new(
                    As4FailureKind::SecurityViolation,
                    "CXML_AS4_MISSING_TRUST_POLICY",
                ));
            };
            let (v_msg_bytes, _v_body_bytes, v_ts_opt, verified_refs, sig_meta) =
                verify_wssec_as4_signature(sig_el, msg_el, body_el, ts_el_opt, &[], pmode, trust)?;
            if let Some(ts_bytes) = v_ts_opt {
                let ts_doc = parse_soap_dom(ts_bytes.as_slice(), &pmode.limits)?;
                validate_wsu_timestamp_elem(ts_doc.root(), now_unix, pmode)?;
            }
            let verified_msg = parse_ebms3_messaging_xml(v_msg_bytes.as_slice(), &pmode.limits)?;
            (verified_msg, verified_refs, true, Some(sig_meta))
        } else {
            let parsed = parse_ebms3_soap_envelope(receipt_soap_xml, &pmode.limits)?;
            (parsed, Vec::new(), false, None)
        };

        let sm = messaging.signal_message.ok_or_else(|| {
            As4Error::new(
                As4FailureKind::ReceiptMismatch,
                "CXML_AS4_EXPECTED_SIGNAL_MESSAGE",
            )
        })?;
        if sm.message_info.ref_to_message_id.as_deref() != Some(expected_orig_message_id) {
            return Err(As4Error::new(
                As4FailureKind::ReceiptMismatch,
                "CXML_AS4_NRR_REF_MISMATCH",
            ));
        }
        let receipt = sm.receipt.as_ref().ok_or_else(|| {
            As4Error::new(As4FailureKind::ReceiptMismatch, "CXML_AS4_MISSING_RECEIPT")
        })?;

        for exp in expected_references {
            let Some(got) = receipt.references.iter().find(|r| r.uri == exp.uri) else {
                return Err(As4Error::new(
                    As4FailureKind::ReceiptMismatch,
                    "CXML_AS4_NRR_DIGEST_MISSING",
                ));
            };
            if got.digest_method_algorithm != exp.digest_method_algorithm {
                return Err(As4Error::new(
                    As4FailureKind::ReceiptMismatch,
                    "CXML_AS4_NRR_ALG_MISMATCH",
                ));
            }
            let exp_raw = decode_b64_compact(&exp.digest_value_base64)?;
            let got_raw = decode_b64_compact(&got.digest_value_base64)?;
            if !ct_eq_bytes(&exp_raw, &got_raw) {
                return Err(As4Error::new(
                    As4FailureKind::ReceiptMismatch,
                    "CXML_AS4_NRR_DIGEST_MISMATCH",
                ));
            }
        }

        Ok((
            ValidatedAs4Receipt {
                signal_message: sm,
                receipt_signature_references: sig_refs,
                was_signed,
            },
            sig_meta,
        ))
    }
}

/// Builds (and optionally signs) an ebMS 3.0 NRR `SignalMessage` receipt SOAP 1.2 envelope.
pub fn build_nrr_receipt_from_verified(
    orig_message_id: &str,
    receipt_message_id: &str,
    timestamp_unix: i64,
    references: &[EbMs3NonRepudiationReference],
    signer_opt: Option<&dyn XmlDigestSigner>,
    digest_alg: XmlDigestAlgorithm,
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    if references.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EMPTY_NRR_REFS",
        ));
    }
    let messaging = EbMs3Messaging {
        user_message: None,
        signal_message: Some(EbMs3SignalMessage {
            message_info: EbMs3MessageInfo {
                timestamp_unix,
                message_id: receipt_message_id.to_owned(),
                ref_to_message_id: Some(orig_message_id.to_owned()),
            },
            receipt: Some(EbMs3Receipt {
                references: references.to_vec(),
            }),
            pull_request: None,
            errors: Vec::new(),
        }),
        wsu_id: None,
    };
    let soap = write_ebms3_soap_envelope(&messaging, None, limits)?;
    if let Some(signer) = signer_opt {
        sign_enveloped_xml(
            soap.as_slice(),
            None,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &[],
            digest_alg,
            signer,
        )
        .map_err(As4Error::from)
    } else {
        Ok(soap)
    }
}

/// Validates an ebMS 3.0 NRR receipt SOAP 1.2 envelope (verifying XMLDSig strictly from
/// `VerifiedXmlSelection` when `trust_policy` is supplied, matching `RefToMessageId`, and
/// verifying constant-time equality of every expected reference digest).
pub fn validate_nrr_receipt(
    receipt_soap_xml: &[u8],
    expected_ref_to_msg_id: &str,
    expected_digests: &[(String, String)],
    trust_policy: Option<&dyn XmlTrustPolicy>,
    sig_profile: &XmlSignatureProfile,
    limits: &As4Limits,
) -> Result<EbMs3SignalMessage, As4Error> {
    limits.validate()?;
    let verified_bytes = if let Some(trust) = trust_policy {
        let mut prof = sig_profile.clone();
        prof.limits = limits.to_xml_security_limits();
        let verified = verify_xml_signature(receipt_soap_xml, &prof, trust, None, None)?;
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
        receipt_soap_xml.to_vec()
    };
    let messaging = parse_ebms3_soap_envelope(&verified_bytes, limits)?;
    let sm = messaging.signal_message.ok_or_else(|| {
        As4Error::new(
            As4FailureKind::ReceiptMismatch,
            "CXML_AS4_EXPECTED_SIGNAL_MESSAGE",
        )
    })?;
    if sm.message_info.ref_to_message_id.as_deref() != Some(expected_ref_to_msg_id) {
        return Err(As4Error::new(
            As4FailureKind::ReceiptMismatch,
            "CXML_AS4_NRR_REF_MISMATCH",
        ));
    }
    let receipt = sm.receipt.as_ref().ok_or_else(|| {
        As4Error::new(As4FailureKind::ReceiptMismatch, "CXML_AS4_MISSING_RECEIPT")
    })?;
    for (exp_uri, exp_b64) in expected_digests {
        let found = receipt.references.iter().find(|r| r.uri == *exp_uri);
        let Some(nr) = found else {
            return Err(As4Error::new(
                As4FailureKind::ReceiptMismatch,
                "CXML_AS4_NRR_DIGEST_MISSING",
            ));
        };
        let exp_raw = BASE64_STD
            .decode(exp_b64.as_bytes())
            .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_BASE64"))?;
        let got_raw = BASE64_STD
            .decode(nr.digest_value_base64.as_bytes())
            .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_BASE64"))?;
        if !ct_eq_bytes(&exp_raw, &got_raw) {
            return Err(As4Error::new(
                As4FailureKind::ReceiptMismatch,
                "CXML_AS4_NRR_DIGEST_MISMATCH",
            ));
        }
    }
    Ok(sm)
}
