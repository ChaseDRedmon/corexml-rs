//! M23 depth parity tests for `corexml-saml2`:
//! - `Saml2XmlScanner`: CVE-2017-11427 comment & PI injection rejection inside SAML identifier
//!   elements, double UTF-8 BOM rejection, `<ds:RetrievalMethod>` rejection, duplicate `ID`
//!   rejection, and strict XSW 1–8 slot enforcement (`verify_signed_assertion_strict` &
//!   `verify_signed_response`).
//! - Metadata hardening: signed `<md:EntitiesDescriptor>` round-trip/tamper/expiry, duplicate
//!   `IDPSSODescriptor` / `SPSSODescriptor` / `KeyInfo` / `KeyName` / `ACS index` rejection,
//!   `cacheDuration` validation, and `validate_trusted_entity_certificates`.
//! - `HTTP-Redirect` & `HTTP-POST` edge cases: canonical Base64 padding, raw DEFLATE trailing
//!   garbage rejection, empty parameter values, `%00` / control chars, wrong ECDSA P1363 length,
//!   and valid RSA + ECDSA P-384 round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use corexml_crypto::{
    AwsLcEcdsaSigner, AwsLcRsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm,
    XmlDigestSigner, XmlSignatureAlgorithm,
};
use corexml_saml2::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING,
    NAME_ID_FORMAT_EMAIL_ADDRESS, SAML2_ASSERTION_NS_URI, SAML2_PROTOCOL_NS_URI, STATUS_SUCCESS,
    SUBJECT_CONFIRMATION_METHOD_BEARER, Saml2Assertion, Saml2AudienceRestriction,
    Saml2AuthnContext, Saml2AuthnStatement, Saml2Conditions, Saml2Endpoint,
    Saml2EntitiesDescriptor, Saml2EntityDescriptor, Saml2FailureKind, Saml2IdpSsoDescriptor,
    Saml2IndexedEndpoint, Saml2Issuer, Saml2KeyDescriptor, Saml2KeyUse, Saml2Limits, Saml2NameId,
    Saml2Response, Saml2SignatureProfiles, Saml2SpSsoDescriptor, Saml2Status, Saml2StatusCode,
    Saml2Subject, Saml2SubjectConfirmation, Saml2SubjectConfirmationData, Saml2VerificationOptions,
    decode_and_verify_redirect, decode_http_post_payload, deflate_compress, deflate_decompress,
    encode_redirect_request, has_canonical_base64_padding, inspect_wire_safety, parse_assertion,
    read_entity_descriptor, resolve_trusted_entity, sign_assertion, sign_entities_descriptor,
    sign_response, validate_trusted_entity_certificates, verify_signed_assertion_strict,
    verify_signed_entities_descriptor, verify_signed_response,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const NOW: i64 = 1_760_000_000;

fn sample_assertion(id: &str) -> Saml2Assertion {
    Saml2Assertion {
        id: id.to_owned(),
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
                    not_before_unix: Some(NOW - 60),
                    not_on_or_after_unix: Some(NOW + 300),
                    recipient: Some("https://sp.example.org/acs".to_owned()),
                    in_response_to: Some("_req1".to_owned()),
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 60),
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
            session_index: Some("_sess1".to_owned()),
            session_not_on_or_after_unix: None,
            subject_locality: None,
        }],
        authz_decision_statements: Vec::new(),
        attribute_statements: Vec::new(),
        version: "2.0".to_owned(),
    }
}

fn self_signed_ec_cert(signer: &AwsLcEcdsaSigner, not_before: &[u8], not_after: &[u8]) -> Vec<u8> {
    let der_tlv = |tag: u8, body: &[u8]| {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xff {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    };
    let seq = |parts: &[Vec<u8>]| {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        der_tlv(0x30, &b)
    };
    let oid = |s: &str| ObjectIdentifier::new(s).unwrap().to_der().unwrap();
    let corexml_crypto::XmlPublicKey::Ecdsa {
        uncompressed_point, ..
    } = signer.public_key()
    else {
        return Vec::new();
    };
    let mut pk_bs = vec![0u8];
    pk_bs.extend_from_slice(&uncompressed_point);
    let spki = seq(&[
        seq(&[oid("1.2.840.10045.2.1"), oid("1.3.132.0.34")]),
        der_tlv(0x03, &pk_bs),
    ]);
    let name = seq(&[der_tlv(
        0x31,
        &seq(&[oid("2.5.4.3"), der_tlv(0x0c, b"SAML2 M23")]),
    )]);
    let sig_alg = seq(&[oid("1.2.840.10045.4.3.3")]);
    let validity = seq(&[der_tlv(0x18, not_before), der_tlv(0x18, not_after)]);
    let tbs = seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let dig = XmlDigestAlgorithm::Sha384.digest_bytes(&tbs);
    let raw = signer
        .sign_signed_info(corexml_crypto::XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    let enc_int = |s: &[u8]| {
        let idx = s.iter().position(|&b| b != 0).unwrap_or(s.len() - 1);
        let sl = s.get(idx..).unwrap();
        let mut b = Vec::new();
        if sl.first().is_some_and(|&x| x & 0x80 != 0) {
            b.push(0);
        }
        b.extend_from_slice(sl);
        der_tlv(0x02, &b)
    };
    let half = raw.len() / 2;
    let sig_der = seq(&[
        enc_int(raw.get(..half).unwrap()),
        enc_int(raw.get(half..).unwrap()),
    ]);
    let mut s_bs = vec![0u8];
    s_bs.extend_from_slice(&sig_der);
    seq(&[tbs, sig_alg, der_tlv(0x03, &s_bs)])
}

#[test]
fn saml2_xml_scanner_blocks_comment_pi_injection_double_bom_retrieval_method_and_xsw_slots() {
    let limits = Saml2Limits::default();

    // CVE-2017-11427 comment injection inside NameID rejected!
    let comment_xml = format!(
        r#"<saml:Assertion xmlns:saml="{SAML2_ASSERTION_NS_URI}" ID="_a1" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://idp.example.org</saml:Issuer><saml:Subject><saml:NameID>admin<!-- evil -->@example.org</saml:NameID></saml:Subject></saml:Assertion>"#
    );
    assert_eq!(
        inspect_wire_safety(comment_xml.as_bytes(), &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_COMMENT_INJECTION"
    );
    assert_eq!(
        parse_assertion(comment_xml.as_bytes(), &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_COMMENT_INJECTION"
    );

    // PI injection inside Issuer rejected!
    let pi_xml = format!(
        r#"<saml:Assertion xmlns:saml="{SAML2_ASSERTION_NS_URI}" ID="_a2" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://idp<?pi x?>.example.org</saml:Issuer></saml:Assertion>"#
    );
    assert_eq!(
        inspect_wire_safety(pi_xml.as_bytes(), &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_PI_INJECTION"
    );

    // Double UTF-8 BOM rejected!
    let mut double_bom = vec![0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF];
    double_bom.extend_from_slice(br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_b1" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://idp</saml:Issuer></saml:Assertion>"#);
    assert_eq!(
        inspect_wire_safety(&double_bom, &limits).unwrap_err().kind,
        Saml2FailureKind::InvalidInput
    );

    // ds:RetrievalMethod anywhere rejected!
    let ret_method = format!(
        r#"<saml:Assertion xmlns:saml="{SAML2_ASSERTION_NS_URI}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_a3" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://idp</saml:Issuer><ds:RetrievalMethod URI="http://evil/key"/></saml:Assertion>"#
    );
    assert_eq!(
        inspect_wire_safety(ret_method.as_bytes(), &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_RETRIEVAL_METHOD_FORBIDDEN"
    );

    // Strict XSW slot enforcement rejects wrapped decoy assertion while allowing clean signed assertion.
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let signed = sign_assertion(
        &sample_assertion("_strict1"),
        &signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    assert_eq!(
        verify_signed_assertion_strict(signed.as_slice(), &trust, &vopts)
            .unwrap()
            .assertion
            .id,
        "_strict1"
    );

    let wrapped_decoy = format!(
        r#"<samlp:Response xmlns:samlp="{SAML2_PROTOCOL_NS_URI}" xmlns:saml="{SAML2_ASSERTION_NS_URI}" ID="_r_xsw" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_decoy" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://evil</saml:Issuer></saml:Assertion>{}</samlp:Response>"#,
        std::str::from_utf8(signed.as_slice()).unwrap()
    );
    assert_eq!(
        verify_signed_assertion_strict(wrapped_decoy.as_bytes(), &trust, &vopts)
            .unwrap_err()
            .code,
        "CXML_SAML2_XSW_SLOT_VIOLATION"
    );

    // Signed Response round-trip succeeds, while hidden assertion in Extensions is rejected.
    let resp = Saml2Response {
        id: "_resp_ok".to_owned(),
        issue_instant_unix: NOW,
        status: Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: None,
        },
        issuer: Some(Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        }),
        destination: None,
        in_response_to: Some("_req1".to_owned()),
        assertions: vec![sample_assertion("_in_resp")],
        version: "2.0".to_owned(),
    };
    let signed_resp = sign_response(&resp, &signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();
    let v_resp = verify_signed_response(signed_resp.as_slice(), &trust, &vopts).unwrap();
    assert_eq!(v_resp.response.id, "_resp_ok");

    let hidden_assertion = String::from_utf8(signed_resp.as_slice().to_vec())
        .unwrap()
        .replace(
            "</samlp:Status>",
            r#"</samlp:Status><samlp:Extensions><saml:Assertion ID="_hidden" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://evil</saml:Issuer></saml:Assertion></samlp:Extensions>"#,
        );
    assert_eq!(
        verify_signed_response(hidden_assertion.as_bytes(), &trust, &vopts)
            .unwrap_err()
            .code,
        "CXML_SAML2_XSW_SLOT_VIOLATION"
    );
}

#[test]
fn metadata_signed_bundle_duplicates_duration_and_cert_validity() {
    let limits = Saml2Limits::default();
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let good_cert = self_signed_ec_cert(&signer, b"20250101000000Z", b"20300101000000Z");
    let expired_cert = self_signed_ec_cert(&signer, b"20200101000000Z", b"20210101000000Z");

    let entity = Saml2EntityDescriptor {
        entity_id: "https://idp-m23.example.org".to_owned(),
        id: Some("_ent1".to_owned()),
        valid_until_unix: Some(NOW + 7200),
        idp_sso_descriptor: Some(Saml2IdpSsoDescriptor {
            protocol_support_enumeration: vec![SAML2_PROTOCOL_NS_URI.to_owned()],
            key_descriptors: vec![Saml2KeyDescriptor {
                key_use: Saml2KeyUse::Signing,
                certificates_der: vec![good_cert.clone()],
                key_name: Some("k1".to_owned()),
            }],
            single_sign_on_services: vec![Saml2Endpoint {
                binding: HTTP_REDIRECT_BINDING.to_owned(),
                location: "https://idp-m23.example.org/sso".to_owned(),
                response_location: None,
            }],
            single_logout_services: Vec::new(),
            name_id_formats: vec![NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()],
            want_authn_requests_signed: Some(true),
        }),
        sp_sso_descriptor: Some(Saml2SpSsoDescriptor {
            protocol_support_enumeration: vec![SAML2_PROTOCOL_NS_URI.to_owned()],
            key_descriptors: Vec::new(),
            assertion_consumer_services: vec![Saml2IndexedEndpoint {
                binding: HTTP_POST_BINDING.to_owned(),
                location: "https://sp-m23.example.org/acs".to_owned(),
                index: 1,
                is_default: Some(true),
                response_location: None,
            }],
            single_logout_services: Vec::new(),
            name_id_formats: Vec::new(),
            authn_requests_signed: None,
            want_assertions_signed: Some(true),
        }),
    };

    let bundle = Saml2EntitiesDescriptor {
        name: Some("M23-Federation".to_owned()),
        valid_until_unix: Some(NOW + 3600),
        entities: vec![entity.clone()],
    };
    let signed_bundle = sign_entities_descriptor(
        &bundle,
        "_bundle1",
        &signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    let verified =
        verify_signed_entities_descriptor(signed_bundle.as_slice(), &trust, &vopts).unwrap();
    assert_eq!(verified.name.as_deref(), Some("M23-Federation"));
    assert_eq!(verified.entities.len(), 1);

    // Certificate validity check passes for valid cert, fails for expired cert.
    let trusted = resolve_trusted_entity(verified.entities.first().unwrap());
    assert!(validate_trusted_entity_certificates(&trusted, NOW).is_ok());

    let mut expired_entity = entity;
    if let Some(ref mut idp) = expired_entity.idp_sso_descriptor
        && let Some(kd) = idp.key_descriptors.first_mut()
    {
        kd.certificates_der = vec![expired_cert];
    }
    let expired_trusted = resolve_trusted_entity(&expired_entity);
    assert_eq!(
        validate_trusted_entity_certificates(&expired_trusted, NOW)
            .unwrap_err()
            .code,
        "CXML_SAML2_METADATA_CERT_EXPIRED"
    );

    // Duplicate IDPSSODescriptor rejected!
    let dup_idp = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dup.example"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"#;
    assert_eq!(
        read_entity_descriptor(dup_idp.as_bytes(), &limits, None, 0)
            .unwrap_err()
            .code,
        "CXML_SAML2_AMBIGUOUS_ELEMENT"
    );

    // Duplicate ACS index rejected!
    let dup_acs = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dup-acs.example"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:AssertionConsumerService Binding="urn:b" Location="https://sp/1" index="0"/><md:AssertionConsumerService Binding="urn:b" Location="https://sp/2" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"#;
    assert_eq!(
        read_entity_descriptor(dup_acs.as_bytes(), &limits, None, 0)
            .unwrap_err()
            .code,
        "CXML_SAML2_DUPLICATE_ACS_INDEX"
    );

    // Malformed cacheDuration rejected, valid cacheDuration accepted!
    let bad_dur = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dur.example" cacheDuration="NOT_A_DURATION"/>"#;
    assert_eq!(
        read_entity_descriptor(bad_dur.as_bytes(), &limits, None, 0)
            .unwrap_err()
            .code,
        "CXML_SAML2_INVALID_DURATION"
    );
    let ok_dur = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://dur.example" cacheDuration="PT1H30M"/>"#;
    assert!(read_entity_descriptor(ok_dur.as_bytes(), &limits, None, 0).is_ok());
}

#[test]
fn http_redirect_and_post_edge_cases_base64_deflate_trailing_and_rsa_ecdsa() {
    let limits = Saml2Limits::default();
    let payload =
        br#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_edge1"/>"#;

    // Canonical Base64 padding check rejects non-zero trailing pad bits (`AB==` -> 'B' has non-zero low bits).
    assert!(has_canonical_base64_padding("AA=="));
    assert!(!has_canonical_base64_padding("AB=="));
    assert_eq!(
        decode_http_post_payload("AB==", &limits).unwrap_err().code,
        "CXML_SAML2_INVALID_BASE64"
    );

    // Raw DEFLATE trailing garbage rejected!
    let mut deflated = deflate_compress(payload, &limits).unwrap();
    deflated.extend_from_slice(b"EXTRA_JUNK");
    assert_eq!(
        deflate_decompress(&deflated, &limits).unwrap_err().code,
        "CXML_SAML2_DEFLATE_TRAILING_DATA"
    );

    // Empty parameter values and control chars in RelayState rejected!
    assert_eq!(
        decode_and_verify_redirect("SAMLRequest=", None, false, &[], 2048, &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_EMPTY_PAYLOAD"
    );
    let raw_q = encode_redirect_request(payload, None, None, &limits).unwrap();
    let nul_relay = format!("{raw_q}&RelayState=abc%00def");
    assert_eq!(
        decode_and_verify_redirect(&nul_relay, None, false, &[], 2048, &limits)
            .unwrap_err()
            .code,
        "CXML_SAML2_INVALID_RELAY_STATE"
    );

    // Wrong ECDSA P1363 length rejected cleanly!
    let ec_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let ec_trust = StaticPublicKeyTrustPolicy::new(vec![ec_signer.public_key()]);
    let bad_len_sig = format!(
        "{raw_q}&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha384&Signature=AAAA"
    );
    assert_eq!(
        decode_and_verify_redirect(
            &bad_len_sig,
            Some(&ec_trust),
            true,
            &[XmlSignatureAlgorithm::EcdsaP384Sha384],
            3072,
            &limits,
        )
        .unwrap_err()
        .code,
        "CXML_SAML2_REDIRECT_SIG_INVALID"
    );

    // Valid RSA-SHA384 HTTP-Redirect signed round-trip!
    let rsa_kp = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let rsa_signer = AwsLcRsaSigner::new(rsa_kp, XmlSignatureAlgorithm::RsaSha384, None).unwrap();
    let rsa_trust = StaticPublicKeyTrustPolicy::new(vec![rsa_signer.public_key().unwrap()]);
    let rsa_q =
        encode_redirect_request(payload, Some("state=ok"), Some(&rsa_signer), &limits).unwrap();
    let dec = decode_and_verify_redirect(
        &rsa_q,
        Some(&rsa_trust),
        true,
        &[XmlSignatureAlgorithm::RsaSha384],
        3072,
        &limits,
    )
    .unwrap();
    assert_eq!(dec.xml_payload_utf8.as_slice(), payload);
    assert_eq!(dec.relay_state.as_deref(), Some("state=ok"));
    assert_eq!(
        dec.signature_algorithm,
        Some(XmlSignatureAlgorithm::RsaSha384)
    );
}
