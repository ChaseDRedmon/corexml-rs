//! Integration tests for `corexml-soap`: SOAP 1.2 + opt-in SOAP 1.1/BSP 1.1,
//! WS-Security SignedOnly / Sign-then-Encrypt / XUA SAML 2.0, WS-Trust 1.3/1.4 + assertion
//! extraction, Tower `WsSecurityLayer`, and optional post-quantum ML-DSA/ML-KEM.

#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use bytes::Bytes;
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDigestAlgorithm, XmlEncryptionOptions, XmlEncryptionRecipient, XmlKeyManagementAlgorithm,
    XmlSignatureAlgorithm,
};
use corexml_saml2::{
    Saml2Assertion, Saml2Issuer, Saml2Limits, Saml2VerificationOptions, sign_assertion,
    verify_signed_assertion,
};
use corexml_soap::{
    AuthenticatedWsSecurityContext, InMemorySoapReplayCache, SAML2_TOKEN_TYPE, SoapEnvelopeLimits,
    SoapProtectOptions, SoapSecurityFailureKind, SoapValidationOptions, SoapVersion,
    WSTRUST_ISSUE_REQUEST_TYPE, WSTRUST_PUBLIC_KEY_TYPE, WsAddressingEndpointReference,
    WsAddressingHeaders, WsSecurityLayer, WsSecuritySoapProfile, WsTrustClaimType, WsTrustLifetime,
    WsTrustRequestSecurityToken, WsTrustRequestSecurityTokenResponse,
    WsTrustRequestSecurityTokenResponseCollection, WsTrustVersion, build_soap_fault_xml,
    extract_issued_saml2_assertion_utf8, parse_rst, parse_rstr, parse_rstrc, parse_soap_envelope,
    protect_soap_envelope, validate_soap_envelope, write_rst, write_rstr, write_rstrc,
};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use tower::{ServiceBuilder, ServiceExt as _};

const NOW: i64 = 1_760_000_000;

fn sample_wsa(msg_id: &str) -> WsAddressingHeaders {
    WsAddressingHeaders {
        action: Some("urn:example:Echo".to_owned()),
        to: Some("https://service.example.org/soap".to_owned()),
        message_id: Some(msg_id.to_owned()),
        relates_to: None,
        reply_to: Some(WsAddressingEndpointReference {
            address: "http://www.w3.org/2005/08/addressing/anonymous".to_owned(),
        }),
        fault_to: None,
        from: None,
    }
}

#[test]
fn soap12_signed_encrypt_replay_and_soap11_bsp11_policy() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let limits = SoapEnvelopeLimits::default();
    let wsa = sample_wsa("urn:uuid:soap-msg-1");

    // Signed-only SOAP 1.2 + replay rejection.
    let signed = protect_soap_envelope(
        "<Echo xmlns=\"urn:example\">hi</Echo>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let profile = WsSecuritySoapProfile::soap12_signed_v1();
    let replay = InMemorySoapReplayCache::default();
    let vopts = SoapValidationOptions {
        profile: &profile,
        signer_trust_policy: &trust,
        decryption_resolver: None,
        replay_cache: Some(&replay),
        xua_trust_policy: None,
        xua_options: None,
        now_unix: NOW,
    };
    let ctx = validate_soap_envelope(signed.as_slice(), &vopts).unwrap();
    assert_eq!(ctx.soap_version, SoapVersion::Soap12);
    assert!(ctx.soap_body_is_protected);

    // Replay rejected.
    assert_eq!(
        validate_soap_envelope(signed.as_slice(), &vopts)
            .unwrap_err()
            .kind,
        SoapSecurityFailureKind::ReplayDetected
    );

    // Sign-then-Encrypt / Decrypt-then-Verify using ECDH-ES P-384 + AES-256-GCM.
    let ec_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let ec_pub = ec_priv.compute_public_key().unwrap();
    let ec_rec = XmlEncryptionRecipient::from_ecdh_public_key(
        EcCurve::P384,
        ec_pub.as_ref().to_vec(),
        Some("soap-ec".to_owned()),
        None,
    )
    .unwrap();
    let mut resolver = StaticDecryptionKeyResolver::new(true);
    resolver.add_ecdh("soap-ec", EcCurve::P384, ec_priv, None);
    let enc_prof = WsSecuritySoapProfile::soap12_sign_then_encrypt_v1();
    let enc_opts = XmlEncryptionOptions {
        profile: enc_prof.encryption_profile.clone(),
        key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    let enc_env = protect_soap_envelope(
        "<Echo xmlns=\"urn:example\">secret</Echo>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:soap-msg-enc"),
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&ec_rec),
            encrypt_options: Some(&enc_opts),
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert!(
        std::str::from_utf8(enc_env.as_slice())
            .unwrap()
            .contains("EncryptedData")
    );
    let dec_ctx = validate_soap_envelope(
        enc_env.as_slice(),
        &SoapValidationOptions {
            profile: &enc_prof,
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            xua_trust_policy: None,
            xua_options: None,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert!(
        std::str::from_utf8(dec_ctx.verified_envelope_xml.as_slice())
            .unwrap()
            .contains("secret")
    );

    // SOAP 1.1 rejected by default SOAP 1.2 profile.
    let soap11 = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><h:Foo xmlns:h="urn:h" s:mustUnderstand="true"/></s:Header><s:Body/></s:Envelope>"#;
    assert_eq!(
        parse_soap_envelope(soap11, false, false, &[], &limits)
            .unwrap_err()
            .kind,
        SoapSecurityFailureKind::Soap11Unsupported
    );
    // Opt-in SOAP 1.1 + BSP 1.1 rejects non-numeric mustUnderstand="true".
    assert_eq!(
        parse_soap_envelope(soap11, true, true, &[("urn:h", "Foo")], &limits)
            .unwrap_err()
            .kind,
        SoapSecurityFailureKind::Bsp11Violation
    );
    // Fault builder emits SOAP 1.2 NotUnderstood.
    let fault = build_soap_fault_xml(
        SoapVersion::Soap12,
        "MustUnderstand",
        None,
        "Header not understood.",
        Some(("urn:h", "Foo")),
    );
    assert!(
        std::str::from_utf8(fault.as_slice())
            .unwrap()
            .contains("NotUnderstood")
    );
}

#[test]
fn wstrust_13_14_and_saml2_assertion_extraction_preserves_signature() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let limits = SoapEnvelopeLimits::default();

    let rst = WsTrustRequestSecurityToken {
        version: WsTrustVersion::WsTrust14,
        context: Some("ctx-1".to_owned()),
        request_type: WSTRUST_ISSUE_REQUEST_TYPE.to_owned(),
        token_type: Some(SAML2_TOKEN_TYPE.to_owned()),
        applies_to: Some(WsAddressingEndpointReference {
            address: "https://rp.example.org/xds".to_owned(),
        }),
        key_type: Some(WSTRUST_PUBLIC_KEY_TYPE.to_owned()),
        key_size: Some(384),
        lifetime: Some(WsTrustLifetime {
            created_unix: Some(NOW),
            expires_unix: Some(NOW + 300),
        }),
        use_key_cert_der: Some(vec![0x30, 0x03, 0x02, 0x01, 0x01]),
        act_as_raw_xml: None,
        claims_dialect: Some(corexml_soap::IDENTITY_CLAIMS_DIALECT.to_owned()),
        claims: vec![WsTrustClaimType {
            uri: "urn:example:claim:role".to_owned(),
            is_optional: false,
        }],
    };
    let rst_xml = write_rst(&rst, &limits).unwrap();
    assert_eq!(parse_rst(rst_xml.as_slice(), &limits).unwrap(), rst);

    let assertion = Saml2Assertion {
        id: "_trust_asrt_1".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: "https://sts.example.org".to_owned(),
            format: None,
        },
        subject: None,
        conditions: None,
        advice_xml: None,
        authn_statements: Vec::new(),
        authz_decision_statements: Vec::new(),
        attribute_statements: Vec::new(),
        version: "2.0".to_owned(),
    };
    let signed_saml = sign_assertion(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap();
    let rstr = WsTrustRequestSecurityTokenResponse {
        version: WsTrustVersion::WsTrust13,
        context: Some("ctx-1".to_owned()),
        token_type: Some(SAML2_TOKEN_TYPE.to_owned()),
        applies_to: rst.applies_to.clone(),
        lifetime: rst.lifetime.clone(),
        key_size: Some(384),
        requested_security_token_utf8: signed_saml,
    };
    let rstr_xml = write_rstr(&rstr, &limits).unwrap();
    let parsed_rstr = parse_rstr(rstr_xml.as_slice(), &limits).unwrap();
    assert_eq!(parsed_rstr.context.as_deref(), Some("ctx-1"));

    let rstrc = WsTrustRequestSecurityTokenResponseCollection {
        responses: vec![rstr],
    };
    let rstrc_xml = write_rstrc(&rstrc, &limits).unwrap();
    assert_eq!(
        parse_rstrc(rstrc_xml.as_slice(), &limits)
            .unwrap()
            .responses
            .len(),
        1
    );

    let extracted = extract_issued_saml2_assertion_utf8(rstrc_xml.as_slice(), &limits).unwrap();
    let verified = verify_signed_assertion(
        extracted.as_slice(),
        &trust,
        &Saml2VerificationOptions {
            evaluation_time_unix: NOW,
            ..Saml2VerificationOptions::default()
        },
    )
    .unwrap();
    assert_eq!(verified.assertion.id, "_trust_asrt_1");
}

#[tokio::test]
async fn tower_ws_security_layer_guards_inner_service() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust: Arc<dyn corexml_crypto::XmlTrustPolicy> =
        Arc::new(StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_svc = Arc::clone(&hits);

    let layer = WsSecurityLayer::new(WsSecuritySoapProfile::soap12_signed_v1(), trust)
        .with_replay_cache(Arc::new(InMemorySoapReplayCache::default()))
        .with_clock(|| NOW);

    let inner = tower::service_fn(move |req: Request<Full<Bytes>>| {
        let h = Arc::clone(&hits_svc);
        async move {
            let ctx = req
                .extensions()
                .get::<Arc<AuthenticatedWsSecurityContext>>();
            assert!(ctx.is_some());
            h.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"<ok/>")))
                    .unwrap(),
            )
        }
    });
    let svc = ServiceBuilder::new().layer(layer).service(inner);

    let valid_env = protect_soap_envelope(
        "<Ping/>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:mw-1"),
            created_unix: NOW - 5,
            expires_unix: NOW + 120,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();

    let req1 = Request::builder()
        .method("POST")
        .uri("/soap")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(valid_env.as_slice())))
        .unwrap();
    let resp1 = svc.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Replay short-circuits with SOAP Fault without calling inner service.
    let req2 = Request::builder()
        .method("POST")
        .uri("/soap")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(valid_env.as_slice())))
        .unwrap();
    let resp2 = svc.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let body = resp2.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("Fault"));
}

#[cfg(feature = "post-quantum")]
#[test]
fn soap12_post_quantum_mldsa_and_mlkem_roundtrip() {
    use corexml_crypto::{AwsLcMlDsaSigner, MlDsaVariant, MlKemKeyPair, MlKemVariant};

    let signer = AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa65, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let kem = Arc::new(MlKemKeyPair::generate(MlKemVariant::MlKem768).unwrap());
    let rec = XmlEncryptionRecipient::from_ml_kem_public_key(
        MlKemVariant::MlKem768,
        kem.encapsulation_key_bytes().unwrap(),
        Some("pq-soap".to_owned()),
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_ml_kem("pq-soap", kem);
    let profile = WsSecuritySoapProfile::soap12_post_quantum_v1();
    let enc_opts = XmlEncryptionOptions {
        profile: profile.encryption_profile.clone(),
        key_management_algorithm: XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };

    let env = protect_soap_envelope(
        "<Echo xmlns=\"urn:pq\">quantum-soap</Echo>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:pq-soap-1"),
            created_unix: NOW - 5,
            expires_unix: NOW + 120,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&rec),
            encrypt_options: Some(&enc_opts),
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let ctx = validate_soap_envelope(
        env.as_slice(),
        &SoapValidationOptions {
            profile: &profile,
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            xua_trust_policy: None,
            xua_options: None,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert!(
        std::str::from_utf8(ctx.verified_envelope_xml.as_slice())
            .unwrap()
            .contains("quantum-soap")
    );
}

#[tokio::test]
async fn tower_ws_security_layer_rejects_replays_by_default_without_manual_cache() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust: Arc<dyn corexml_crypto::XmlTrustPolicy> =
        Arc::new(StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_svc = Arc::clone(&hits);

    // Notice: NO `.with_replay_cache(...)` call — default layer must still block replays.
    let layer =
        WsSecurityLayer::new(WsSecuritySoapProfile::soap12_signed_v1(), trust).with_clock(|| NOW);
    let inner = tower::service_fn(move |_req: Request<Full<Bytes>>| {
        let h = Arc::clone(&hits_svc);
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"<ok/>")))
                    .unwrap(),
            )
        }
    });
    let svc = ServiceBuilder::new().layer(layer).service(inner);

    let env = protect_soap_envelope(
        "<Ping/>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:default-replay-1"),
            created_unix: NOW - 5,
            expires_unix: NOW + 120,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();

    let req1 = Request::builder()
        .method("POST")
        .uri("/soap")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(env.as_slice())))
        .unwrap();
    assert_eq!(
        svc.clone().oneshot(req1).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Replayed identical SOAP message MUST fail closed with a SOAP Fault.
    let req2 = Request::builder()
        .method("POST")
        .uri("/soap")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(env.as_slice())))
        .unwrap();
    let resp2 = svc.oneshot(req2).await.unwrap();
    assert_ne!(resp2.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
