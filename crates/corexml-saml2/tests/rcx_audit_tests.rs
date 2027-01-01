//! Targeted positive & negative regression tests for RCX-02 (SAML 2.0 XSD signature placement
//! and child ordering) and RCX-03 (structured `<AttributeValue>`, HoK `<ds:KeyInfo>`,
//! `<Advice>`, `<SubjectLocality>`, `<AuthenticatingAuthority>`, `<OneTimeUse>`,
//! `<ProxyRestriction>`, `<AuthzDecisionStatement>`, `sign_assertion_xml`, `sign_assertion_async`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlSignatureAlgorithm, XmlSigningInput,
};
use corexml_saml2::{
    Saml2Action, Saml2Assertion, Saml2Attribute, Saml2AttributeStatement, Saml2AttributeValue,
    Saml2AudienceRestriction, Saml2AuthnContext, Saml2AuthnStatement, Saml2AuthzDecisionStatement,
    Saml2Conditions, Saml2FailureKind, Saml2Issuer, Saml2Limits, Saml2NameId,
    Saml2ProxyRestriction, Saml2Subject, Saml2SubjectConfirmation, Saml2SubjectConfirmationData,
    Saml2SubjectLocality, Saml2VerificationOptions, parse_assertion, sign_assertion,
    sign_assertion_async, sign_assertion_xml, verify_signed_assertion,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const NOW: i64 = 1_760_000_000;

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn make_self_signed_cert_der(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
    }
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        der_len(body.len(), &mut out);
        out.extend_from_slice(body);
        out
    }
    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        der_tlv(0x30, &b)
    }
    fn der_oid(s: &str) -> Vec<u8> {
        ObjectIdentifier::new_unwrap(s).to_der().unwrap()
    }
    fn raw_rs_to_der(raw: &[u8]) -> Vec<u8> {
        let half = raw.len() / 2;
        let enc = |b: &[u8]| {
            let start = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
            let mut v = b[start..].to_vec();
            if v[0] & 0x80 != 0 {
                v.insert(0, 0x00);
            }
            der_tlv(0x02, &v)
        };
        der_seq(&[enc(&raw[..half]), enc(&raw[half..])])
    }
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]);
    let cn = der_seq(&[der_tlv(
        0x31,
        &der_seq(&[der_oid("2.5.4.3"), der_tlv(0x0c, b"hok.example")]),
    )]);
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        cn.clone(),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]),
        cn,
        signer.public_key().to_spki_der().unwrap(),
    ]);
    let alg = XmlDigestSigner::algorithm(signer);
    let dig = alg.digest_algorithm().digest_bytes(&tbs);
    let sig = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: alg,
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    let mut bs = vec![0x00];
    bs.extend_from_slice(&raw_rs_to_der(&sig));
    der_seq(&[tbs, sig_alg, der_tlv(0x03, &bs)])
}

#[test]
fn rcx02_rcx03_saml2_xsd_signature_placement_structured_attrs_hok_and_async() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);

    let valid_cert_der = make_self_signed_cert_der(&signer);
    let scd =
        Saml2SubjectConfirmationData::default().with_holder_of_key_x509_cert_der(&valid_cert_der);

    let assertion = Saml2Assertion {
        id: "_rcx_asrt_1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW - 5,
        issuer: Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: "dr.alice@hospital.example".to_owned(),
                format: None,
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".to_owned(),
                confirmation_data: Some(scd),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 30),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["https://sp.example.org/xca".to_owned()],
            }],
            one_time_use: true,
            proxy_restriction: Some(Saml2ProxyRestriction {
                count: Some(2),
                audiences: vec!["https://proxy.example.org".to_owned()],
            }),
        }),
        advice_xml: Some(r#"<saml:AssertionIDRef xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">_prev_1</saml:AssertionIDRef>"#.to_owned()),
        authn_statements: vec![Saml2AuthnStatement {
            authn_instant_unix: NOW - 5,
            session_index: Some("sess-1".to_owned()),
            session_not_on_or_after_unix: None,
            subject_locality: Some(Saml2SubjectLocality {
                address: Some("192.0.2.10".to_owned()),
                dns_name: Some("gateway.example.org".to_owned()),
            }),
            authn_context: Saml2AuthnContext {
                authn_context_class_ref: Some(
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient".to_owned(),
                ),
                authn_context_decl_ref: None,
                authenticating_authorities: vec!["https://auth.example.org".to_owned()],
            },
        }],
        authz_decision_statements: vec![Saml2AuthzDecisionStatement {
            resource: "urn:example:resource:patient-chart".to_owned(),
            decision: "Permit".to_owned(),
            actions: vec![Saml2Action {
                namespace: "urn:oasis:names:tc:SAML:1.0:action:rwedc".to_owned(),
                value: "Read".to_owned(),
            }],
            evidence_xml: None,
        }],
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![
                Saml2Attribute::new_structured(
                    "urn:oasis:names:tc:xspa:1.0:subject:purposeofuse",
                    vec![
                        Saml2AttributeValue::XmlFragment(
                            r#"<PurposeOfUse xmlns="urn:hl7-org:v3" code="TREAT" codeSystem="2.16.840.1.113883.3.18.7.1" displayName="Treatment"/>"#.to_owned(),
                        ),
                        Saml2AttributeValue::XmlFragment(
                            r#"<PurposeOfUse xmlns="urn:hl7-org:v3" code="T-GOVDTRM-SSD" codeSystem="2.16.840.1.113883.3.7204.1" displayName="Gov Determination"/>"#.to_owned(),
                        ),
                    ],
                ),
                Saml2Attribute::new_text(
                    "urn:oasis:names:tc:xspa:1.0:subject:subject-id",
                    vec!["Dr. Alice".to_owned()],
                ),
            ],
        }],
    };

    let signed = sign_assertion(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    let xml = std::str::from_utf8(signed.as_slice()).unwrap();

    // RCX-02: <ds:Signature> MUST appear immediately after </saml:Issuer> and before <saml:Subject>
    let pos_issuer_end = xml.find("</saml:Issuer>").unwrap();
    let pos_sig = xml.find("<ds:Signature").unwrap();
    let pos_subject = xml.find("<saml:Subject").unwrap();
    assert!(
        pos_issuer_end < pos_sig && pos_sig < pos_subject,
        "SAML 2.0 XSD order violated: issuer_end={pos_issuer_end}, sig={pos_sig}, subject={pos_subject}"
    );
    assert!(xml.contains("KeyInfoConfirmationDataType"));
    assert!(xml.contains("<ds:KeyInfo"));
    assert!(xml.contains("code=\"TREAT\""));
    assert!(xml.contains("code=\"T-GOVDTRM-SSD\""));

    // Verify & round-trip parse all new fields
    let verified = verify_signed_assertion(
        signed.as_slice(),
        &trust,
        &Saml2VerificationOptions {
            evaluation_time_unix: NOW,
            ..Saml2VerificationOptions::default()
        },
    )
    .unwrap();
    let parsed = &verified.assertion;
    assert_eq!(parsed.id, "_rcx_asrt_1");
    let parsed_scd = parsed.subject.as_ref().unwrap().confirmations[0]
        .confirmation_data
        .as_ref()
        .unwrap();
    assert_eq!(
        parsed_scd.xsi_type.as_deref(),
        Some("saml:KeyInfoConfirmationDataType")
    );
    assert!(
        parsed_scd
            .key_info_xml
            .as_deref()
            .unwrap()
            .contains("X509Certificate")
    );
    assert!(parsed.conditions.as_ref().unwrap().one_time_use);
    assert_eq!(
        parsed
            .conditions
            .as_ref()
            .unwrap()
            .proxy_restriction
            .as_ref()
            .unwrap()
            .count,
        Some(2)
    );
    assert!(parsed.advice_xml.as_deref().unwrap().contains("_prev_1"));
    assert_eq!(
        parsed.authn_statements[0]
            .subject_locality
            .as_ref()
            .unwrap()
            .address
            .as_deref(),
        Some("192.0.2.10")
    );
    assert_eq!(
        parsed.authn_statements[0]
            .authn_context
            .authenticating_authorities,
        vec!["https://auth.example.org".to_owned()]
    );
    assert_eq!(parsed.authz_decision_statements.len(), 1);
    assert_eq!(parsed.authz_decision_statements[0].decision, "Permit");
    assert_eq!(
        parsed.attribute_statements[0].attributes[0]
            .structured_values
            .len(),
        2
    );

    // Raw-XML sign_assertion_xml preserves XSD placement
    let raw_unsigned = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_raw_1" Version="2.0" IssueInstant="2025-10-09T08:53:15Z"><saml:Issuer>https://idp.example.org</saml:Issuer><saml:Subject><saml:NameID>bob</saml:NameID></saml:Subject></saml:Assertion>"#;
    let raw_signed = sign_assertion_xml(
        raw_unsigned,
        "_raw_1",
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    let raw_s = std::str::from_utf8(raw_signed.as_slice()).unwrap();
    assert!(raw_s.find("</saml:Issuer>").unwrap() < raw_s.find("<ds:Signature").unwrap());
    assert!(raw_s.find("<ds:Signature").unwrap() < raw_s.find("<saml:Subject").unwrap());

    // Async sign_assertion_async (AwsLcEcdsaSigner implements AsyncXmlDigestSigner directly)
    let async_signed = block_on(sign_assertion_async(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    ))
    .unwrap();
    verify_signed_assertion(
        async_signed.as_slice(),
        &trust,
        &Saml2VerificationOptions {
            evaluation_time_unix: NOW,
            ..Saml2VerificationOptions::default()
        },
    )
    .unwrap();
}

#[test]
fn rcx02_rcx03_negative_out_of_order_children_and_malformed_fragments_fail_closed() {
    // Out-of-order SAML 2.0 children (<Conditions> before <Subject>) rejected with CXML_SAML2_ASSERTION_ORDER
    let out_of_order = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_bad_order" Version="2.0" IssueInstant="2025-10-09T08:53:15Z"><saml:Issuer>https://idp.example.org</saml:Issuer><saml:Conditions NotBefore="2025-10-09T08:50:00Z" NotOnOrAfter="2025-10-09T09:00:00Z"/><saml:Subject><saml:NameID>bob</saml:NameID></saml:Subject></saml:Assertion>"#;
    let err = parse_assertion(out_of_order, &Saml2Limits::default()).unwrap_err();
    assert_eq!(err.kind, Saml2FailureKind::InvalidInput);
    assert_eq!(err.code, "CXML_SAML2_ASSERTION_ORDER");

    // Malformed XML / DTD inside structured attribute value rejected fail-closed
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let bad_attr_assertion = Saml2Assertion {
        id: "_bad_frag".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        subject: None,
        conditions: None,
        advice_xml: None,
        authn_statements: Vec::new(),
        authz_decision_statements: Vec::new(),
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![Saml2Attribute::new_structured(
                "urn:test:attr",
                vec![Saml2AttributeValue::XmlFragment(
                    "<!DOCTYPE evil><X/>".to_owned(),
                )],
            )],
        }],
    };
    assert!(
        sign_assertion(
            &bad_attr_assertion,
            &signer,
            XmlDigestAlgorithm::Sha384,
            &Saml2Limits::default()
        )
        .is_err()
    );
}
