//! M28 (#50 & #52) tests for `corexml-as4`:
//! - Privacy-safe `XmlSecurityAuditEvent` capture across `As4MessageValidator::validate_with_options_async`
//!   (accepted + replay rejection) and `As4ReceiptSignatureHelper::verify_nrr_receipt_with_audit`.
//! - Strict IEEE P1363 ECDSA signature length and NIST curve matching on AS4 NRR receipts
//!   (P-384/P-521 acceptance; truncated, oversized, DER-encoded, and curve-mismatched rejection).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_as4::{
    As4FailureKind, As4MessageProtector, As4MessageValidator, As4OutboundAttachment,
    As4ReceiptSignatureHelper, As4SecurityProfile, As4ValidationOptions, DEFAULT_ROLE,
    EbMs3CollaborationInfo, EbMs3MessageInfo, EbMs3NonRepudiationReference, EbMs3Party,
    EbMs3PartyId, EbMs3PartyInfo, EbMs3Service, EbMs3UserMessage, TEST_ACTION, TEST_SERVICE,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, CollectingXmlSecurityAuditSink, StaticPublicKeyTrustPolicy,
    XmlDigestAlgorithm, XmlSignatureAlgorithm,
};

const NOW: i64 = 1_760_000_000;
const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sync replay future unexpectedly pending"),
    }
}

fn sample_user_message(msg_id: &str) -> EbMs3UserMessage {
    EbMs3UserMessage {
        message_info: EbMs3MessageInfo {
            timestamp_unix: NOW,
            message_id: msg_id.to_owned(),
            ref_to_message_id: None,
        },
        party_info: EbMs3PartyInfo {
            from: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:sender".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
            to: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:receiver".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
        },
        collaboration_info: EbMs3CollaborationInfo {
            service: EbMs3Service {
                value: TEST_SERVICE.to_owned(),
                service_type: None,
            },
            action: TEST_ACTION.to_owned(),
            conversation_id: "conv-m28".to_owned(),
            agreement_ref: None,
        },
        message_properties: Vec::new(),
        payload_info: Vec::new(),
        mpc: None,
    }
}

fn replace_signature_value(xml: &[u8], new_sig_bytes: &[u8]) -> Vec<u8> {
    let s = std::str::from_utf8(xml).unwrap();
    let start_tag = "<ds:SignatureValue>";
    let end_tag = "</ds:SignatureValue>";
    let start = s.find(start_tag).unwrap() + start_tag.len();
    let end = s.find(end_tag).unwrap();
    let encoded = BASE64_STD.encode(new_sig_bytes);
    format!(
        "{}{}{}",
        s.get(..start).unwrap(),
        encoded,
        s.get(end..).unwrap()
    )
    .into_bytes()
}

#[test]
fn as4_validator_and_receipt_emit_privacy_safe_audit_events() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let pmode = As4SecurityProfile::edelivery_115_classical("pmode-m28-audit");

    let raw_msg_id = "msg-m28-secret-77@example.org";
    let um = sample_user_message(raw_msg_id);
    let att = As4OutboundAttachment {
        content_id: "att-m28@example.org".to_owned(),
        content_type: "application/xml".to_owned(),
        payload: format!("<Record>{SENTINEL}</Record>").into_bytes(),
    };
    let pkg = As4MessageProtector::protect_user_message(
        &um,
        std::slice::from_ref(&att),
        &pmode,
        Some(&signer),
        None,
        None,
        XmlDigestAlgorithm::Sha384,
        "m28-bound",
        Some(NOW),
    )
    .unwrap();

    let sink = Arc::new(CollectingXmlSecurityAuditSink::default());
    let opts = As4ValidationOptions {
        audit_sink: Some(Arc::clone(&sink) as _),
        ..As4ValidationOptions::default()
    };

    let validated = block_on_ready(As4MessageValidator::validate_with_options_async(
        &pkg,
        &pmode,
        Some(&trust),
        None,
        &opts,
        NOW,
    ))
    .unwrap();
    let replay_err = block_on_ready(As4MessageValidator::validate_with_options_async(
        &pkg,
        &pmode,
        Some(&trust),
        None,
        &opts,
        NOW,
    ))
    .unwrap_err();
    assert_eq!(replay_err.kind, As4FailureKind::ReplayDetected);

    // Build and verify NRR receipt with audit sink.
    let receipt = As4ReceiptSignatureHelper::build_and_sign_nrr_receipt(
        raw_msg_id,
        "rcpt-m28-77@example.org",
        NOW,
        &validated.verified_nrr_references,
        &pmode,
        Some(&signer),
        XmlDigestAlgorithm::Sha384,
    )
    .unwrap();
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt_with_audit(
            receipt.as_slice(),
            raw_msg_id,
            &validated.verified_nrr_references,
            &pmode,
            Some(&trust),
            NOW,
            Some(sink.as_ref()),
        )
        .is_ok()
    );

    let tampered_receipt = replace_signature_value(receipt.as_slice(), &[0x42u8; 96]);
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt_with_audit(
            &tampered_receipt,
            raw_msg_id,
            &validated.verified_nrr_references,
            &pmode,
            Some(&trust),
            NOW,
            Some(sink.as_ref()),
        )
        .is_err()
    );

    let events = sink.snapshot();
    assert_eq!(events.len(), 4);
    let dumped = format!("{events:?}");
    assert!(!dumped.contains(SENTINEL));
    assert!(!dumped.contains(raw_msg_id));

    let ev0 = events.first().unwrap();
    assert_eq!(ev0.component, "as4");
    assert_eq!(ev0.operation, "validate");
    assert!(ev0.succeeded);
    assert_eq!(
        ev0.replay_key_hash_sha256.as_deref().map(str::len),
        Some(64)
    );

    let ev1 = events.get(1).unwrap();
    assert_eq!(ev1.component, "as4");
    assert!(!ev1.succeeded);
    assert_eq!(ev1.stage, "replay");
    assert_eq!(ev1.failure_code, Some("CXML_AS4_REPLAY_DETECTED"));

    let ev2 = events.get(2).unwrap();
    assert_eq!(ev2.component, "as4");
    assert_eq!(ev2.operation, "verify-receipt");
    assert!(ev2.succeeded);

    let ev3 = events.get(3).unwrap();
    assert_eq!(ev3.component, "as4");
    assert_eq!(ev3.operation, "verify-receipt");
    assert!(!ev3.succeeded);
}

#[test]
fn as4_nrr_receipt_enforces_ecdsa_p1363_lengths_and_nist_curve_matching() {
    let pmode = As4SecurityProfile::edelivery_115_classical("pmode-m28-ecdsa");
    let refs = vec![EbMs3NonRepudiationReference {
        uri: "#eb-msg-1".to_owned(),
        digest_method_algorithm: XmlDigestAlgorithm::Sha384.uri().to_owned(),
        digest_value_base64: BASE64_STD.encode([0xABu8; 48]),
    }];

    // 1. P-384 and P-521 receipts verify cleanly.
    let p384_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let p384_trust = StaticPublicKeyTrustPolicy::new(vec![p384_signer.public_key()]);
    let p384_rcpt = As4ReceiptSignatureHelper::build_and_sign_nrr_receipt(
        "orig-p384@example.org",
        "rcpt-p384@example.org",
        NOW,
        &refs,
        &pmode,
        Some(&p384_signer),
        XmlDigestAlgorithm::Sha384,
    )
    .unwrap();
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            p384_rcpt.as_slice(),
            "orig-p384@example.org",
            &refs,
            &pmode,
            Some(&p384_trust),
            NOW,
        )
        .is_ok()
    );

    let p521_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP521Sha512, None).unwrap();
    let p521_trust = StaticPublicKeyTrustPolicy::new(vec![p521_signer.public_key()]);
    let p521_rcpt = As4ReceiptSignatureHelper::build_and_sign_nrr_receipt(
        "orig-p521@example.org",
        "rcpt-p521@example.org",
        NOW,
        &refs,
        &pmode,
        Some(&p521_signer),
        XmlDigestAlgorithm::Sha512,
    )
    .unwrap();
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            p521_rcpt.as_slice(),
            "orig-p521@example.org",
            &refs,
            &pmode,
            Some(&p521_trust),
            NOW,
        )
        .is_ok()
    );

    // 2. Truncated (95B), oversized (97B), and ASN.1 DER-shaped ECDSA signatures fail closed.
    for bad_sig in [
        vec![0x11u8; 95],
        vec![0x11u8; 97],
        // Synthetic ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } (102 bytes != 96)
        {
            let mut der = vec![0x30, 100, 0x02, 48];
            der.extend_from_slice(&[0x22u8; 48]);
            der.extend_from_slice(&[0x02, 48]);
            der.extend_from_slice(&[0x33u8; 48]);
            der
        },
    ] {
        let mutated = replace_signature_value(p384_rcpt.as_slice(), &bad_sig);
        let err = As4ReceiptSignatureHelper::verify_nrr_receipt(
            &mutated,
            "orig-p384@example.org",
            &refs,
            &pmode,
            Some(&p384_trust),
            NOW,
        )
        .unwrap_err();
        assert_eq!(err.code, "CXML_AS4_SIGNATURE_INVALID");
    }

    // 3. Curve mismatch: P-256 key verifying P-384 receipt, and P-384 key verifying P-521 receipt.
    let p256_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let p256_trust = StaticPublicKeyTrustPolicy::new(vec![p256_signer.public_key()]);
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            p384_rcpt.as_slice(),
            "orig-p384@example.org",
            &refs,
            &pmode,
            Some(&p256_trust),
            NOW,
        )
        .is_err()
    );
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            p521_rcpt.as_slice(),
            "orig-p521@example.org",
            &refs,
            &pmode,
            Some(&p384_trust),
            NOW,
        )
        .is_err()
    );
}
