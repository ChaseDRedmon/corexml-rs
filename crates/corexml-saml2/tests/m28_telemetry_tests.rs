//! M28 (#50) telemetry regression tests for `corexml-saml2`:
//! Verifies `Saml2VerificationOptions.audit_sink` captures privacy-safe `XmlSecurityAuditEvent`
//! records across `verify_signed_assertion`, `verify_signed_response`, `ReplayDetected`, and
//! `decrypt_and_verify_assertion` without leaking raw assertion IDs, subjects, or PHI sentinels.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_crypto::{
    AwsLcEcdsaSigner, CollectingXmlSecurityAuditSink, StaticDecryptionKeyResolver,
    StaticPublicKeyTrustPolicy, XmlDecryptionOptions, XmlDigestAlgorithm, XmlEncryptionOptions,
    XmlEncryptionRecipient, XmlSignatureAlgorithm,
};
use corexml_saml2::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, InMemorySaml2ReplayCache,
    NAME_ID_FORMAT_EMAIL_ADDRESS, STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER,
    Saml2Assertion, Saml2AudienceRestriction, Saml2AuthnContext, Saml2AuthnStatement,
    Saml2Conditions, Saml2FailureKind, Saml2Issuer, Saml2Limits, Saml2NameId, Saml2Response,
    Saml2SignatureProfiles, Saml2Status, Saml2StatusCode, Saml2Subject, Saml2SubjectConfirmation,
    Saml2SubjectConfirmationData, Saml2VerificationOptions, decrypt_and_verify_assertion,
    encrypt_assertion, sign_assertion, sign_response, verify_signed_assertion,
    verify_signed_response, wrap_encrypted_assertion_in_response,
};

const NOW: i64 = 1_760_000_000;
const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

fn make_assertion(id: &str) -> Saml2Assertion {
    Saml2Assertion {
        id: id.to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: format!("{SENTINEL}@example.org"),
                format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                confirmation_data: Some(Saml2SubjectConfirmationData {
                    not_before_unix: Some(NOW - 30),
                    not_on_or_after_unix: Some(NOW + 300),
                    recipient: Some("https://sp.example.org/acs".to_owned()),
                    in_response_to: Some("_req-m28".to_owned()),
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 30),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["https://sp.example.org".to_owned()],
            }],
            ..Saml2Conditions::default()
        }),
        advice_xml: None,
        authn_statements: vec![Saml2AuthnStatement {
            authn_instant_unix: NOW,
            authn_context: Saml2AuthnContext {
                authn_context_class_ref: Some(
                    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT.to_owned(),
                ),
                authn_context_decl_ref: None,
                authenticating_authorities: Vec::new(),
            },
            session_index: Some("_sess-m28".to_owned()),
            session_not_on_or_after_unix: None,
            subject_locality: None,
        }],
        authz_decision_statements: Vec::new(),
        attribute_statements: Vec::new(),
    }
}

#[test]
fn saml2_emits_unified_audit_events_for_assertion_response_replay_and_encrypted_assertion() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let limits = Saml2Limits::default();
    let sink = Arc::new(CollectingXmlSecurityAuditSink::default());

    let raw_assertion_id = "_assert_m28_secret_id_42";
    let assertion = make_assertion(raw_assertion_id);
    let signed_assertion =
        sign_assertion(&assertion, &signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();

    let opts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_issuer: Some("https://idp.example.org".to_owned()),
        expected_audience: Some("https://sp.example.org".to_owned()),
        expected_recipient: Some("https://sp.example.org/acs".to_owned()),
        expected_in_response_to: Some("_req-m28".to_owned()),
        replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
        audit_sink: Some(Arc::clone(&sink) as _),
        ..Saml2VerificationOptions::default()
    };

    // 1. First verify_signed_assertion -> accepted with 64-char SHA-256 replay hash.
    assert!(verify_signed_assertion(signed_assertion.as_slice(), &trust, &opts).is_ok());

    // 2. Second submission -> ReplayDetected with stage == "replay".
    let rep_err = verify_signed_assertion(signed_assertion.as_slice(), &trust, &opts).unwrap_err();
    assert_eq!(rep_err.kind, Saml2FailureKind::ReplayDetected);

    // 3. verify_signed_response -> accepted.
    let resp = Saml2Response {
        id: "_resp_m28_99".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        destination: Some("https://sp.example.org/acs".to_owned()),
        in_response_to: Some("_req-m28".to_owned()),
        issuer: Some(Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        }),
        status: Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: None,
        },
        assertions: vec![make_assertion("_assert_m28_in_resp_1")],
    };
    let signed_resp = sign_response(&resp, &signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();
    assert!(verify_signed_response(signed_resp.as_slice(), &trust, &opts).is_ok());

    // 4. decrypt_and_verify_assertion (success + decryption failure stage).
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let recipient = XmlEncryptionRecipient::from_rsa_public_key(
        &rsa_priv.public_key(),
        Some("sp-enc".to_owned()),
        None,
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_rsa("sp-enc", Arc::clone(&rsa_priv));
    let signed_enc_src = sign_assertion(
        &make_assertion("_assert_m28_enc_77"),
        &signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let enc_assertion = encrypt_assertion(
        signed_enc_src.as_slice(),
        &recipient,
        &XmlEncryptionOptions::default(),
        &limits,
    )
    .unwrap();
    let wrapped = wrap_encrypted_assertion_in_response(
        "_resp_m28_enc_77",
        NOW,
        &Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        &Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: None,
        },
        enc_assertion.as_slice(),
        Some("https://sp.example.org/acs"),
        Some("_req-m28"),
        &limits,
    )
    .unwrap();
    assert!(
        decrypt_and_verify_assertion(
            wrapped.as_slice(),
            &resolver,
            &trust,
            &XmlDecryptionOptions::default(),
            &opts,
        )
        .is_ok()
    );

    // Corrupt decrypt attempt (not a Response) -> stage == "decrypt".
    assert!(
        decrypt_and_verify_assertion(
            b"<NotAResponse/>",
            &resolver,
            &trust,
            &XmlDecryptionOptions::default(),
            &opts,
        )
        .is_err()
    );

    let events = sink.snapshot();
    assert_eq!(events.len(), 5);
    let dumped = format!("{events:?}");
    assert!(!dumped.contains(SENTINEL));
    assert!(!dumped.contains(raw_assertion_id));

    let ev0 = events.first().unwrap();
    assert_eq!(ev0.component, "saml2");
    assert_eq!(ev0.operation, "verify-assertion");
    assert!(ev0.succeeded);
    assert_eq!(
        ev0.replay_key_hash_sha256.as_deref().map(str::len),
        Some(64)
    );

    let ev1 = events.get(1).unwrap();
    assert_eq!(ev1.component, "saml2");
    assert!(!ev1.succeeded);
    assert_eq!(ev1.stage, "replay");
    assert_eq!(ev1.failure_code, Some("CXML_SAML2_REPLAY_DETECTED"));

    let ev2 = events.get(2).unwrap();
    assert_eq!(ev2.component, "saml2");
    assert_eq!(ev2.operation, "verify-response");
    assert!(ev2.succeeded);

    let ev3 = events.get(3).unwrap();
    assert_eq!(ev3.component, "saml2");
    assert_eq!(ev3.operation, "decrypt-assertion");
    assert!(ev3.succeeded);

    let ev4 = events.get(4).unwrap();
    assert_eq!(ev4.component, "saml2");
    assert_eq!(ev4.operation, "decrypt-assertion");
    assert!(!ev4.succeeded);
    assert_eq!(ev4.stage, "decrypt");
}
