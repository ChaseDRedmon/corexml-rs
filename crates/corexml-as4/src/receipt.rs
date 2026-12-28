//! AS4 Non-Repudiation Receipt (NRR) builder and strict constant-time validator.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlDigestAlgorithm, XmlDigestSigner, XmlSignatureProfile, XmlTrustPolicy, sign_enveloped_xml,
    verify_xml_signature,
};

use crate::error::{As4Error, As4FailureKind};
use crate::header::{parse_ebms3_soap_envelope, write_ebms3_soap_envelope};
use crate::models::{
    As4Limits, EbMs3MessageInfo, EbMs3Messaging, EbMs3NonRepudiationReference, EbMs3Receipt,
    EbMs3SignalMessage,
};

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
        if !ct_eq(&exp_raw, &got_raw) {
            return Err(As4Error::new(
                As4FailureKind::ReceiptMismatch,
                "CXML_AS4_NRR_DIGEST_MISMATCH",
            ));
        }
    }
    Ok(sm)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}
