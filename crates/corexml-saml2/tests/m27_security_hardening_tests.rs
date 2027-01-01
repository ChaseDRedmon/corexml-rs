//! M27 (#45 & #46) tests: cross-attribute ID uniqueness (`ID`/`Id`/`wsu:Id`/`xml:id`),
//! ECDSA-SHA256 XSW 1–8 regression suite, `Saml2FailureKind::ReplayDetected`,
//! `max_assertion_lifetime_secs` enforcement & replay expiry clamping, and async verification.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use corexml_crypto::{
    AwsLcEcdsaSigner, BoundedXmlReplayCache, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm,
    XmlSignatureAlgorithm,
};
use corexml_saml2::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, InMemorySaml2ReplayCache,
    NAME_ID_FORMAT_EMAIL_ADDRESS, STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER,
    Saml2Assertion, Saml2AudienceRestriction, Saml2AuthnContext, Saml2AuthnStatement,
    Saml2Conditions, Saml2FailureKind, Saml2Issuer, Saml2Limits, Saml2NameId, Saml2Response,
    Saml2SignatureProfiles, Saml2Status, Saml2StatusCode, Saml2Subject, Saml2SubjectConfirmation,
    Saml2SubjectConfirmationData, Saml2VerificationOptions, inspect_wire_safety, sign_assertion,
    sign_response, verify_signed_assertion, verify_signed_assertion_async,
    verify_signed_assertion_strict, verify_signed_response_async,
};

const NOW: i64 = 1_760_000_000;

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sync replay future unexpectedly pending"),
    }
}

fn make_assertion(id: &str, nb: Option<i64>, noa: Option<i64>) -> Saml2Assertion {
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
                value: "alice@example.org".to_owned(),
                format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                confirmation_data: Some(Saml2SubjectConfirmationData {
                    not_before_unix: nb,
                    not_on_or_after_unix: noa,
                    recipient: Some("https://sp.example.org/acs".to_owned()),
                    in_response_to: Some("_req1".to_owned()),
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: nb,
            not_on_or_after_unix: noa,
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
            session_index: Some("_sess1".to_owned()),
            session_not_on_or_after_unix: None,
            subject_locality: None,
        }],
        authz_decision_statements: Vec::new(),
        attribute_statements: Vec::new(),
    }
}

#[test]
fn scanner_rejects_cross_attribute_id_collisions_and_invalid_ncnames() {
    let limits = Saml2Limits::default();

    // 1. ID vs Id collision
    let id_vs_id = br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_dup1"><saml:Assertion Id="_dup1"/></samlp:Response>"#;
    assert_eq!(
        inspect_wire_safety(id_vs_id, &limits).unwrap_err().code,
        "CXML_SAML2_DUPLICATE_ID"
    );

    // 2. ID vs wsu:Id collision
    let id_vs_wsu = br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" ID="_dup2"><Wrapper wsu:Id="_dup2"/></samlp:Response>"#;
    assert_eq!(
        inspect_wire_safety(id_vs_wsu, &limits).unwrap_err().code,
        "CXML_SAML2_DUPLICATE_ID"
    );

    // 3. ID vs xml:id collision (including W3C xml:id whitespace trimming)
    let id_vs_xmlid = br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_dup3"><Wrapper xml:id=" _dup3 "/></samlp:Response>"#;
    assert_eq!(
        inspect_wire_safety(id_vs_xmlid, &limits).unwrap_err().code,
        "CXML_SAML2_DUPLICATE_ID"
    );

    // 4. Invalid NCName on wsu:Id rejected
    let bad_ncname = br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" ID="_ok" wsu:Id="123-bad"/>"#;
    assert_eq!(
        inspect_wire_safety(bad_ncname, &limits).unwrap_err().kind,
        Saml2FailureKind::InvalidInput
    );

    // 5. Distinct wsu:Id is allowed and root_id remains strictly bound to unqualified ID
    let ok = br#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="_other" ID="_root"><Child wsu:Id="_child"/></samlp:Response>"#;
    let insp = inspect_wire_safety(ok, &limits).unwrap();
    assert_eq!(insp.root_id.as_deref(), Some("_root"));
}

#[test]
fn ecdsa_sha256_xsw_1_through_8_vectors_all_fail_closed() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let mut profile = Saml2SignatureProfiles::strict_classical_v1();
    profile
        .allowed_signature_algorithms
        .push(XmlSignatureAlgorithm::EcdsaP256Sha256);
    profile
        .allowed_digest_algorithms
        .push(XmlDigestAlgorithm::Sha256);

    let assertion = make_assertion("_a1", Some(NOW - 60), Some(NOW + 300));
    let signed_assertion = sign_assertion(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha256,
        &Saml2Limits::default(),
    )
    .unwrap();
    let signed_str = std::str::from_utf8(signed_assertion.as_slice()).unwrap();

    let forged_unsigned = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="2025-10-08T00:00:00Z"><saml:Issuer>https://idp.example.org</saml:Issuer><saml:Subject><saml:NameID>admin@example.org</saml:NameID></saml:Subject></saml:Assertion>"#;

    let opts = Saml2VerificationOptions {
        signature_profile: profile,
        evaluation_time_unix: NOW,
        expected_issuer: Some("https://idp.example.org".to_owned()),
        expected_audience: Some("https://sp.example.org".to_owned()),
        ..Saml2VerificationOptions::default()
    };

    // Baseline valid assertion passes strict verification.
    let ok = verify_signed_assertion_strict(signed_assertion.as_slice(), &trust, &opts).unwrap();
    assert_eq!(ok.assertion.id, "_a1");

    // XSW-1..8 topologies:
    let vectors = [
        // XSW-1: cloned unsigned Response wrapper around signed assertion + extra unsigned assertion
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" IssueInstant="2025-10-08T00:00:00Z">{forged_unsigned}{signed_str}</samlp:Response>"#
        ),
        // XSW-2: signed assertion first, forged assertion appended
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r2" Version="2.0" IssueInstant="2025-10-08T00:00:00Z">{signed_str}{forged_unsigned}</samlp:Response>"#
        ),
        // XSW-3: signed assertion buried inside <samlp:Extensions>, forged assertion direct child
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r3" Version="2.0" IssueInstant="2025-10-08T00:00:00Z"><samlp:Extensions>{signed_str}</samlp:Extensions>{forged_unsigned}</samlp:Response>"#
        ),
        // XSW-4: cross-attribute duplicate wsu:Id matching signed assertion ID
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" ID="_r4"><Evil wsu:Id="_a1"/>{signed_str}</samlp:Response>"#
        ),
        // XSW-5: cross-attribute duplicate Id matching signed assertion ID
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r5"><Evil Id="_a1"/>{signed_str}</samlp:Response>"#
        ),
        // XSW-6: cross-attribute duplicate xml:id matching signed assertion ID
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r6"><Evil xml:id="_a1"/>{signed_str}</samlp:Response>"#
        ),
        // XSW-7: signed assertion wrapped in <saml:Advice> inside forged assertion
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil7" Version="2.0" IssueInstant="2025-10-08T00:00:00Z"><saml:Issuer>https://idp.example.org</saml:Issuer><saml:Advice>{signed_str}</saml:Advice></saml:Assertion>"#
        ),
        // XSW-8: forged assertion nested inside <ds:Object> sibling wrapper
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r8">{forged_unsigned}<ds:Object>{signed_str}</ds:Object></samlp:Response>"#
        ),
    ];

    for (idx, payload) in vectors.iter().enumerate() {
        let res = verify_signed_assertion_strict(payload.as_bytes(), &trust, &opts);
        assert!(
            res.is_err(),
            "XSW-{} vector unexpectedly accepted!",
            idx + 1
        );
    }
}

#[test]
fn saml2_lifetime_limits_replay_detected_and_async_verify() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);

    // 1. Excessive lifetime (> max_assertion_lifetime_secs) rejected
    let long_lived = make_assertion("_long", Some(NOW - 60), Some(NOW + 7200));
    let long_xml = sign_assertion(
        &long_lived,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    let opts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        max_assertion_lifetime_secs: 3600,
        replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
        ..Saml2VerificationOptions::default()
    };
    assert_eq!(
        verify_signed_assertion(long_xml.as_slice(), &trust, &opts)
            .unwrap_err()
            .code,
        "CXML_SAML2_LIFETIME_EXCEEDED"
    );

    // 2. Absent NotBefore with NotOnOrAfter <= IssueInstant rejected
    let non_pos = make_assertion("_nonpos", None, Some(NOW));
    let non_pos_xml = sign_assertion(
        &non_pos,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    let opts_skew = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        clock_skew_secs: 120,
        max_assertion_lifetime_secs: 3600,
        ..Saml2VerificationOptions::default()
    };
    assert_eq!(
        verify_signed_assertion(non_pos_xml.as_slice(), &trust, &opts_skew)
            .unwrap_err()
            .code,
        "CXML_SAML2_LIFETIME_EXCEEDED"
    );

    // 3. Sync ReplayDetected variant + async verify with unified BoundedXmlReplayCache
    let valid = make_assertion("_ok_async", Some(NOW - 60), Some(NOW + 300));
    let valid_xml = sign_assertion(
        &valid,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    assert!(verify_signed_assertion(valid_xml.as_slice(), &trust, &opts).is_ok());
    assert_eq!(
        verify_signed_assertion(valid_xml.as_slice(), &trust, &opts)
            .unwrap_err()
            .kind,
        Saml2FailureKind::ReplayDetected
    );

    let async_cache = BoundedXmlReplayCache::new(16);
    let async_opts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    assert!(
        block_on_ready(verify_signed_assertion_async(
            valid_xml.as_slice(),
            &trust,
            &async_opts,
            Some(&async_cache)
        ))
        .is_ok()
    );
    assert_eq!(
        block_on_ready(verify_signed_assertion_async(
            valid_xml.as_slice(),
            &trust,
            &async_opts,
            Some(&async_cache)
        ))
        .unwrap_err()
        .kind,
        Saml2FailureKind::ReplayDetected
    );

    // 4. Async Response verify records response + assertion replay keys
    let resp = Saml2Response {
        id: "_resp_async".to_owned(),
        version: "2.0".to_owned(),
        in_response_to: Some("_req1".to_owned()),
        destination: Some("https://sp.example.org/acs".to_owned()),
        issue_instant_unix: NOW,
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
        assertions: vec![make_assertion(
            "_a_in_resp",
            Some(NOW - 60),
            Some(NOW + 300),
        )],
    };
    let resp_xml = sign_response(
        &resp,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    assert!(
        block_on_ready(verify_signed_response_async(
            resp_xml.as_slice(),
            &trust,
            &async_opts,
            Some(&async_cache)
        ))
        .is_ok()
    );
    assert_eq!(
        block_on_ready(verify_signed_response_async(
            resp_xml.as_slice(),
            &trust,
            &async_opts,
            Some(&async_cache)
        ))
        .unwrap_err()
        .kind,
        Saml2FailureKind::ReplayDetected
    );
}

#[test]
fn default_saml2_verification_options_reject_replays_fail_closed_unless_opted_out() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let assertion = make_assertion("_default_replay_1", Some(NOW - 60), Some(NOW + 300));
    let signed = sign_assertion(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();

    // Default options include a bounded process-local replay cache automatically.
    let default_opts = Saml2VerificationOptions {
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    assert!(default_opts.replay_cache.is_some());
    assert!(verify_signed_assertion(signed.as_slice(), &trust, &default_opts).is_ok());
    assert_eq!(
        verify_signed_assertion(signed.as_slice(), &trust, &default_opts)
            .unwrap_err()
            .kind,
        Saml2FailureKind::ReplayDetected
    );

    // Explicit `.without_replay_cache()` opt-out permits stateless repeat verification in tests.
    let stateless = Saml2VerificationOptions {
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    }
    .without_replay_cache();
    assert!(stateless.replay_cache.is_none());
    assert!(verify_signed_assertion(signed.as_slice(), &trust, &stateless).is_ok());
    assert!(verify_signed_assertion(signed.as_slice(), &trust, &stateless).is_ok());
}
