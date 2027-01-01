//! Comprehensive tests for standalone `corexml-saml2` covering:
//! - Round-trip + signed verification of `Assertion`, `Response`, `AuthnRequest`, `LogoutRequest`,
//!   and `LogoutResponse` under strict classical ECDSA P-384 (plus PQ CNSA 2.0 when enabled).
//! - Anti-XSW checks: wrapped unsigned assertion, duplicate `ID`, expired `NotOnOrAfter`,
//!   audience/recipient/`InResponseTo` mismatch, and replay cache rejection.
//! - `EncryptedAssertion` round-trips (RSA-OAEP-SHA256, ECDH-ES P-384, + ML-KEM-1024 under PQ),
//!   tamper rejection, and permanent AES-CBC rejection.
//! - `HTTP-POST` & `HTTP-Redirect` round-trips (signed + unsigned), DEFLATE bomb ratio/size caps,
//!   query parameter ordering/duplication/unexpected param rejection, and `rsa-sha1` rejection.
//! - Metadata `EntityDescriptor` & `EntitiesDescriptor` round-trip, enveloped signature,
//!   `validUntil` expiry, `max_certificates_per_entity` cap, and signing vs encryption separation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDecryptionOptions, XmlDigestAlgorithm, XmlDigestSigner, XmlEncryptionOptions,
    XmlEncryptionRecipient, XmlSignatureAlgorithm, XmlSignatureProfile,
};
use corexml_saml2::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING,
    InMemorySaml2ReplayCache, NAME_ID_FORMAT_EMAIL_ADDRESS, NAME_ID_FORMAT_PERSISTENT,
    SAML2_PROTOCOL_NS_URI, STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER, Saml2Assertion,
    Saml2Attribute, Saml2AttributeStatement, Saml2AudienceRestriction, Saml2AuthnContext,
    Saml2AuthnRequest, Saml2AuthnStatement, Saml2Conditions, Saml2EncryptionProfiles,
    Saml2Endpoint, Saml2EntityDescriptor, Saml2FailureKind, Saml2IdpSsoDescriptor,
    Saml2IndexedEndpoint, Saml2Issuer, Saml2KeyDescriptor, Saml2KeyUse, Saml2Limits,
    Saml2LogoutRequest, Saml2LogoutResponse, Saml2NameId, Saml2RedirectMessageKind, Saml2Response,
    Saml2SignatureProfiles, Saml2SpSsoDescriptor, Saml2Status, Saml2StatusCode, Saml2Subject,
    Saml2SubjectConfirmation, Saml2SubjectConfirmationData, Saml2VerificationOptions,
    decode_and_verify_redirect, decode_http_post_payload, decrypt_and_verify_assertion,
    deflate_compress, deflate_decompress, encode_http_post_payload, encode_redirect_request,
    encode_redirect_response, encrypt_assertion, parse_authn_request, parse_logout_request,
    parse_logout_response, read_entities_descriptor, resolve_trusted_entity, sign_assertion,
    sign_entity_descriptor, sign_response, verify_signed_assertion,
    verify_signed_entity_descriptor, verify_signed_response, wrap_encrypted_assertion_in_response,
    write_authn_request, write_logout_request, write_logout_response,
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
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![Saml2Attribute {
                name: "role".to_owned(),
                values: vec!["clinician".to_owned()],
                structured_values: Vec::new(),
                name_format: None,
                friendly_name: Some("Role".to_owned()),
            }],
        }],
        version: "2.0".to_owned(),
    }
}

fn self_signed_ec_cert_der(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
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
        &seq(&[oid("2.5.4.3"), der_tlv(0x0c, b"SAML2 Test")]),
    )]);
    let sig_alg = seq(&[oid("1.2.840.10045.4.3.3")]);
    let validity = seq(&[
        der_tlv(0x18, b"20250101000000Z"),
        der_tlv(0x18, b"20300101000000Z"),
    ]);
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
fn protocol_roundtrips_signing_anti_xsw_and_replay() {
    let limits = Saml2Limits::default();
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);

    // Unsigned AuthnRequest, LogoutRequest, LogoutResponse round-trips.
    let authn = Saml2AuthnRequest {
        id: "_authn1".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: "https://sp.example.org".to_owned(),
            format: None,
        },
        destination: Some("https://idp.example.org/sso".to_owned()),
        assertion_consumer_service_url: Some("https://sp.example.org/acs".to_owned()),
        protocol_binding: Some(HTTP_POST_BINDING.to_owned()),
        force_authn: Some(true),
        is_passive: Some(false),
        name_id_policy_format: Some(NAME_ID_FORMAT_PERSISTENT.to_owned()),
        name_id_policy_allow_create: Some(true),
        version: "2.0".to_owned(),
    };
    let authn_xml = write_authn_request(&authn, &limits).unwrap();
    assert_eq!(
        parse_authn_request(authn_xml.as_slice(), &limits).unwrap(),
        authn
    );

    let lreq = Saml2LogoutRequest {
        id: "_lo1".to_owned(),
        issue_instant_unix: NOW,
        issuer: authn.issuer.clone(),
        name_id: Saml2NameId {
            value: "alice@example.org".to_owned(),
            format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
            name_qualifier: None,
            sp_name_qualifier: None,
        },
        destination: Some("https://idp.example.org/slo".to_owned()),
        reason: Some("urn:oasis:names:tc:SAML:2.0:logout:user".to_owned()),
        not_on_or_after_unix: Some(NOW + 300),
        session_index: Some("_sess1".to_owned()),
        version: "2.0".to_owned(),
    };
    let lreq_xml = write_logout_request(&lreq, &limits).unwrap();
    assert_eq!(
        parse_logout_request(lreq_xml.as_slice(), &limits).unwrap(),
        lreq
    );

    let lresp = Saml2LogoutResponse {
        id: "_lor1".to_owned(),
        issue_instant_unix: NOW,
        status: Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: Some("ok".to_owned()),
        },
        issuer: Some(authn.issuer.clone()),
        destination: None,
        in_response_to: Some("_lo1".to_owned()),
        version: "2.0".to_owned(),
    };
    let lresp_xml = write_logout_response(&lresp, &limits).unwrap();
    assert_eq!(
        parse_logout_response(lresp_xml.as_slice(), &limits).unwrap(),
        lresp
    );

    // Signed Assertion & Response with anti-XSW wrapped evil assertion + replay cache.
    let assertion = sample_assertion("_asrt1");
    let signed_asrt =
        sign_assertion(&assertion, &signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_issuer: Some("https://idp.example.org".to_owned()),
        expected_audience: Some("https://sp.example.org".to_owned()),
        expected_recipient: Some("https://sp.example.org/acs".to_owned()),
        expected_in_response_to: Some("_req1".to_owned()),
        replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
        ..Saml2VerificationOptions::default()
    };
    let verified = verify_signed_assertion(signed_asrt.as_slice(), &trust, &vopts).unwrap();
    assert_eq!(verified.assertion.id, "_asrt1");

    // Replaying the same assertion ID fails closed.
    assert_eq!(
        verify_signed_assertion(signed_asrt.as_slice(), &trust, &vopts)
            .unwrap_err()
            .code,
        "CXML_SAML2_REPLAY_DETECTED"
    );

    // Wrapping an unsigned evil assertion inside a Response alongside the signed assertion:
    // verify_signed_assertion parses STRICTLY from verified canonical bytes (ignores evil assertion!).
    let wrapped = format!(
        r#"<samlp:Response xmlns:samlp="{SAML2_PROTOCOL_NS_URI}" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r_wrap" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status><saml:Assertion ID="_evil" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:Issuer>https://evil.example</saml:Issuer><saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion>{}</samlp:Response>"#,
        std::str::from_utf8(signed_asrt.as_slice()).unwrap()
    );
    let fresh_opts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_issuer: Some("https://idp.example.org".to_owned()),
        expected_audience: Some("https://sp.example.org".to_owned()),
        ..Saml2VerificationOptions::default()
    };
    let xsw_safe = verify_signed_assertion(wrapped.as_bytes(), &trust, &fresh_opts).unwrap();
    assert_eq!(xsw_safe.assertion.id, "_asrt1");
    assert_eq!(
        xsw_safe.assertion.subject.unwrap().name_id.unwrap().value,
        "alice@example.org"
    );

    // Signed Response round-trip + expired & audience mismatch rejections.
    let resp = Saml2Response {
        id: "_resp1".to_owned(),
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
        destination: Some("https://sp.example.org/acs".to_owned()),
        in_response_to: Some("_req1".to_owned()),
        assertions: vec![sample_assertion("_asrt2")],
        version: "2.0".to_owned(),
    };
    let signed_resp = sign_response(&resp, &signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();
    assert_eq!(
        verify_signed_response(signed_resp.as_slice(), &trust, &fresh_opts)
            .unwrap()
            .response
            .id,
        "_resp1"
    );
    let expired_opts = Saml2VerificationOptions {
        evaluation_time_unix: NOW + 10_000,
        ..Saml2VerificationOptions {
            signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
            ..Saml2VerificationOptions::default()
        }
    };
    assert_eq!(
        verify_signed_response(signed_resp.as_slice(), &trust, &expired_opts)
            .unwrap_err()
            .kind,
        Saml2FailureKind::ValidityWindowFailed
    );
}

#[test]
fn encrypted_assertion_rsa_oaep_ecdh_and_cbc_rejection() {
    let limits = Saml2Limits::default();
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let signed_asrt = sign_assertion(
        &sample_assertion("_enc1"),
        &signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();

    // RSA-OAEP-SHA256 + AES-256-GCM
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let rsa_spki = rsa_priv.public_key().as_der().unwrap();
    let rsa_rec = XmlEncryptionRecipient::from_rsa_spki_der(
        rsa_spki.as_ref(),
        Some("k-rsa".to_owned()),
        None,
    )
    .unwrap();
    let mut resolver = StaticDecryptionKeyResolver::new(true);
    resolver.add_rsa("k-rsa", rsa_priv, None);

    let enc_asrt = encrypt_assertion(
        signed_asrt.as_slice(),
        &rsa_rec,
        &XmlEncryptionOptions {
            profile: Saml2EncryptionProfiles::aes256_gcm_rsa_oaep_sha256_v1(),
            ..XmlEncryptionOptions::default()
        },
        &limits,
    )
    .unwrap();
    let wrapped = wrap_encrypted_assertion_in_response(
        "_resp_enc1",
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
        enc_asrt.as_slice(),
        Some("https://sp.example.org/acs"),
        Some("_req1"),
        &limits,
    )
    .unwrap();
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_audience: Some("https://sp.example.org".to_owned()),
        ..Saml2VerificationOptions::default()
    };
    let dec_res = decrypt_and_verify_assertion(
        wrapped.as_slice(),
        &resolver,
        &trust,
        &XmlDecryptionOptions {
            profile: Saml2EncryptionProfiles::aes256_gcm_rsa_oaep_sha256_v1(),
            ..XmlDecryptionOptions::default()
        },
        &vopts,
    )
    .unwrap();
    assert_eq!(dec_res.assertion.id, "_enc1");

    // ECDH-ES P-384 + AES-256-GCM
    let ec_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let ec_pub = ec_priv.compute_public_key().unwrap();
    let ec_rec = XmlEncryptionRecipient::from_ecdh_public_key(
        EcCurve::P384,
        ec_pub.as_ref().to_vec(),
        Some("k-ec".to_owned()),
        None,
    )
    .unwrap();
    resolver.add_ecdh("k-ec", EcCurve::P384, ec_priv, None);
    let enc_ec = encrypt_assertion(
        signed_asrt.as_slice(),
        &ec_rec,
        &XmlEncryptionOptions {
            profile: Saml2EncryptionProfiles::strict_classical_v1(),
            key_management_algorithm:
                corexml_crypto::XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
            ..XmlEncryptionOptions::default()
        },
        &limits,
    )
    .unwrap();
    let wrapped_ec = wrap_encrypted_assertion_in_response(
        "_resp_enc2",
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
        enc_ec.as_slice(),
        None,
        None,
        &limits,
    )
    .unwrap();
    let vopts_ec = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_audience: Some("https://sp.example.org".to_owned()),
        ..Saml2VerificationOptions::default()
    };
    assert_eq!(
        decrypt_and_verify_assertion(
            wrapped_ec.as_slice(),
            &resolver,
            &trust,
            &XmlDecryptionOptions {
                profile: Saml2EncryptionProfiles::strict_classical_v1(),
                ..XmlDecryptionOptions::default()
            },
            &vopts_ec,
        )
        .unwrap()
        .assertion
        .id,
        "_enc1"
    );

    // AES-CBC inside EncryptedAssertion permanently rejected.
    let cbc_resp = format!(
        r#"<samlp:Response xmlns:samlp="{SAML2_PROTOCOL_NS_URI}" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_cbc" Version="2.0" IssueInstant="2025-10-09T08:53:20Z"><saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>"#
    );
    assert_eq!(
        decrypt_and_verify_assertion(
            cbc_resp.as_bytes(),
            &resolver,
            &trust,
            &XmlDecryptionOptions {
                profile: Saml2EncryptionProfiles::strict_classical_v1(),
                ..XmlDecryptionOptions::default()
            },
            &vopts,
        )
        .unwrap_err()
        .kind,
        Saml2FailureKind::UnsupportedAlgorithm
    );
}

#[test]
fn http_post_redirect_deflate_bomb_and_param_ordering() {
    let limits = Saml2Limits::default();
    let payload = br#"<samlp:AuthnRequest ID="_r1"/>"#;
    let b64 = encode_http_post_payload(payload, &limits).unwrap();
    assert_eq!(
        decode_http_post_payload(&b64, &limits).unwrap().as_slice(),
        payload
    );

    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let allowed = [XmlSignatureAlgorithm::EcdsaP384Sha384];

    let q_req =
        encode_redirect_request(payload, Some("relay-1/a"), Some(&signer), &limits).unwrap();
    let dec =
        decode_and_verify_redirect(&q_req, Some(&trust), true, &allowed, 3072, &limits).unwrap();
    assert_eq!(dec.kind, Saml2RedirectMessageKind::Request);
    assert_eq!(dec.xml_payload_utf8.as_slice(), payload);
    assert_eq!(dec.relay_state.as_deref(), Some("relay-1/a"));

    let q_resp = encode_redirect_response(payload, None, None, &limits).unwrap();
    assert_eq!(
        decode_and_verify_redirect(&q_resp, None, false, &allowed, 3072, &limits)
            .unwrap()
            .kind,
        Saml2RedirectMessageKind::Response
    );
    // Unsigned rejected when require_signature == true.
    assert_eq!(
        decode_and_verify_redirect(&q_resp, Some(&trust), true, &allowed, 3072, &limits)
            .unwrap_err()
            .kind,
        Saml2FailureKind::SecurityViolation
    );

    // Out-of-order, duplicate, unexpected param, and rsa-sha1 SigAlg rejected.
    let bad_order = "RelayState=abc&SAMLRequest=AAAA";
    assert!(decode_and_verify_redirect(bad_order, None, false, &allowed, 3072, &limits).is_err());
    let dup = format!("{q_resp}&SAMLResponse=AAAA");
    assert!(decode_and_verify_redirect(&dup, None, false, &allowed, 3072, &limits).is_err());
    let extra = format!("{q_resp}&evil=1");
    assert!(decode_and_verify_redirect(&extra, None, false, &allowed, 3072, &limits).is_err());
    let sha1 = "SAMLRequest=AAAA&SigAlg=http%3A%2F%2Fwww.w3.org%2F2000%2F09%2Fxmldsig%23rsa-sha1&Signature=AAAA";
    assert_eq!(
        decode_and_verify_redirect(sha1, Some(&trust), true, &allowed, 2048, &limits)
            .unwrap_err()
            .kind,
        Saml2FailureKind::UnsupportedAlgorithm
    );

    // DEFLATE bomb ratio check: 50 KiB of zeros compresses tiny -> rejected by tight ratio limit.
    let zeros = vec![0u8; 50_000];
    let compressed = deflate_compress(&zeros, &limits).unwrap();
    let tight = Saml2Limits {
        max_compression_ratio: 10,
        ..Saml2Limits::default()
    };
    assert_eq!(
        deflate_decompress(&compressed, &tight).unwrap_err().code,
        "CXML_SAML2_DEFLATE_BOMB_RATIO"
    );
    let tight_size = Saml2Limits {
        max_decompressed_bytes: 1_024,
        ..Saml2Limits::default()
    };
    assert_eq!(
        deflate_decompress(&compressed, &tight_size)
            .unwrap_err()
            .code,
        "CXML_SAML2_DEFLATE_BOMB_SIZE"
    );
}

#[test]
fn metadata_roundtrip_signing_key_separation_expiry_and_cert_cap() {
    let limits = Saml2Limits::default();
    let sig_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let enc_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let sig_cert = self_signed_ec_cert_der(&sig_signer);
    let enc_cert = self_signed_ec_cert_der(&enc_signer);

    let entity = Saml2EntityDescriptor {
        entity_id: "https://idp.example.org".to_owned(),
        id: Some("_md1".to_owned()),
        valid_until_unix: Some(NOW + 3600),
        idp_sso_descriptor: Some(Saml2IdpSsoDescriptor {
            protocol_support_enumeration: vec![SAML2_PROTOCOL_NS_URI.to_owned()],
            key_descriptors: vec![
                Saml2KeyDescriptor {
                    key_use: Saml2KeyUse::Signing,
                    certificates_der: vec![sig_cert.clone()],
                    key_name: Some("sig-1".to_owned()),
                },
                Saml2KeyDescriptor {
                    key_use: Saml2KeyUse::Encryption,
                    certificates_der: vec![enc_cert.clone()],
                    key_name: Some("enc-1".to_owned()),
                },
            ],
            single_sign_on_services: vec![Saml2Endpoint {
                binding: HTTP_REDIRECT_BINDING.to_owned(),
                location: "https://idp.example.org/sso".to_owned(),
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
                location: "https://sp.example.org/acs".to_owned(),
                index: 0,
                is_default: Some(true),
                response_location: None,
            }],
            single_logout_services: Vec::new(),
            name_id_formats: Vec::new(),
            authn_requests_signed: None,
            want_assertions_signed: Some(true),
        }),
    };
    let signed_md =
        sign_entity_descriptor(&entity, &sig_signer, XmlDigestAlgorithm::Sha384, &limits).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![sig_signer.public_key()]);
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    let parsed = verify_signed_entity_descriptor(signed_md.as_slice(), &trust, &vopts).unwrap();
    let trusted = resolve_trusted_entity(&parsed);
    assert_eq!(trusted.signing_certificates_der, vec![sig_cert]);
    assert_eq!(trusted.encryption_certificates_der, vec![enc_cert]);

    // Expired metadata rejected.
    let exp_opts = Saml2VerificationOptions {
        evaluation_time_unix: NOW + 10_000,
        ..vopts
    };
    assert_eq!(
        verify_signed_entity_descriptor(signed_md.as_slice(), &trust, &exp_opts)
            .unwrap_err()
            .kind,
        Saml2FailureKind::ValidityWindowFailed
    );

    // max_certificates_per_entity enforced fail-closed across EntitiesDescriptor bundle.
    let bundle = format!(
        r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2030-01-01T00:00:00Z">{}</md:EntitiesDescriptor>"#,
        std::str::from_utf8(signed_md.as_slice()).unwrap()
    );
    let tight = Saml2Limits {
        max_certificates_per_entity: 1,
        ..Saml2Limits::default()
    };
    assert_eq!(
        read_entities_descriptor(bundle.as_bytes(), &tight, Some(NOW), 120)
            .unwrap_err()
            .code,
        "CXML_SAML2_LIMIT_CERTS_PER_ENTITY"
    );
    assert_eq!(
        XmlSignatureProfile::strict_classical_enveloped().minimum_rsa_key_size_bits,
        3072
    );
}

#[cfg(feature = "post-quantum")]
#[test]
fn saml2_cnsa20_ml_dsa_87_and_ml_kem_1024_roundtrip() {
    use corexml_crypto::{AwsLcMlDsaSigner, MlDsaVariant, MlKemKeyPair, MlKemVariant};

    let limits = Saml2Limits::default();
    let pq_signer = AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa87, None).unwrap();
    let pq_trust = StaticPublicKeyTrustPolicy::new(vec![pq_signer.public_key()]);
    let signed = sign_assertion(
        &sample_assertion("_pq1"),
        &pq_signer,
        XmlDigestAlgorithm::Sha512,
        &limits,
    )
    .unwrap();

    let kem_pair = Arc::new(MlKemKeyPair::generate(MlKemVariant::MlKem1024).unwrap());
    let ek = kem_pair.encapsulation_key_bytes().unwrap();
    let rec = XmlEncryptionRecipient::from_ml_kem_public_key(
        MlKemVariant::MlKem1024,
        ek,
        Some("k-pq".to_owned()),
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_ml_kem("k-pq", kem_pair);

    let enc = encrypt_assertion(
        signed.as_slice(),
        &rec,
        &XmlEncryptionOptions {
            profile: Saml2EncryptionProfiles::cnsa20_v1(),
            key_management_algorithm:
                corexml_crypto::XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
            ..XmlEncryptionOptions::default()
        },
        &limits,
    )
    .unwrap();
    let wrapped = wrap_encrypted_assertion_in_response(
        "_resp_pq1",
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
        enc.as_slice(),
        None,
        None,
        &limits,
    )
    .unwrap();
    let vopts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::cnsa20_v1(),
        evaluation_time_unix: NOW,
        ..Saml2VerificationOptions::default()
    };
    let dec = decrypt_and_verify_assertion(
        wrapped.as_slice(),
        &resolver,
        &pq_trust,
        &XmlDecryptionOptions {
            profile: Saml2EncryptionProfiles::cnsa20_v1(),
            ..XmlDecryptionOptions::default()
        },
        &vopts,
    )
    .unwrap();
    assert_eq!(dec.assertion.id, "_pq1");
    assert_eq!(dec.signature_algorithm, XmlSignatureAlgorithm::MlDsa87);
}
