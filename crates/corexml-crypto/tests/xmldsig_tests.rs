//! Integration tests for `corexml-crypto`: XMLDSig 1.1 enveloped/enveloping/detached/
//! multi-reference sign & verify, async signer trait, DER ECDSA conversion, anti-XSW
//! guarantees, legacy algorithm bans, resource limits, and admission gate saturation.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, AwsLcRsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm,
    XmlSecurityAdmissionGate, XmlSecurityFailureKind, XmlSecurityLimits, XmlSignatureAlgorithm,
    XmlSignatureProfile, XmlTransformAlgorithm, ecdsa_der_to_raw_rs, sign_detached_xml,
    sign_enveloped_xml, sign_enveloped_xml_async, sign_enveloping_xml,
    sign_multi_reference_enveloped_xml, verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

fn block_on_ready<F: Future>(fut: F) -> Option<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = std::pin::pin!(fut);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(val) => Some(val),
        Poll::Pending => None,
    }
}

fn generate_rsa_signer(size: KeySize, alg: XmlSignatureAlgorithm) -> Option<AwsLcRsaSigner> {
    let pair = RsaKeyPair::generate(size).ok()?;
    AwsLcRsaSigner::new(pair, alg, None).ok()
}

#[test]
fn enveloped_ecdsa_p256_p384_p521_and_async_roundtrip() {
    let xml = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"><saml:Subject>alice</saml:Subject></saml:Assertion>"#;

    for (alg, digest, profile) in [
        (
            XmlSignatureAlgorithm::EcdsaP256Sha256,
            XmlDigestAlgorithm::Sha256,
            XmlSignatureProfile::saml2_tefca_enveloped(),
        ),
        (
            XmlSignatureAlgorithm::EcdsaP384Sha384,
            XmlDigestAlgorithm::Sha384,
            XmlSignatureProfile::strict_classical_enveloped(),
        ),
        (
            XmlSignatureAlgorithm::EcdsaP521Sha512,
            XmlDigestAlgorithm::Sha512,
            XmlSignatureProfile::strict_classical_enveloped(),
        ),
    ] {
        let signer_opt = AwsLcEcdsaSigner::generate(alg, None).ok();
        assert!(signer_opt.is_some());
        let Some(signer) = signer_opt else {
            return;
        };
        let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);

        let signed = sign_enveloped_xml(
            xml,
            Some("_a1"),
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &[],
            digest,
            &signer,
        );
        assert!(
            signed.is_ok(),
            "sign failed for {alg:?}: {:?}",
            signed.err()
        );
        let signed = signed.unwrap_or_default();

        let verified = verify_xml_signature(signed.as_slice(), &profile, &trust, None, None);
        assert!(
            verified.is_ok(),
            "verify failed for {alg:?}: {:?}",
            verified.err()
        );
        let Some(verified) = verified.ok() else {
            return;
        };
        assert_eq!(verified.signature_algorithm, alg);
        let primary = verified
            .primary_target_xml_utf8()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("");
        assert!(primary.contains("alice"));
        assert!(!primary.contains("SignatureValue"));

        // Async signer path produces a verifiable signature as well.
        let async_signed = block_on_ready(sign_enveloped_xml_async(
            xml,
            Some("_a1"),
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &[],
            digest,
            &signer,
        ));
        assert!(matches!(async_signed, Some(Ok(_))));
        let Some(Ok(async_signed)) = async_signed else {
            return;
        };
        assert!(
            verify_xml_signature(async_signed.as_slice(), &profile, &trust, None, None).is_ok()
        );
    }
}

#[test]
fn enveloped_rsa_2048_3072_pss_and_strict_profile_key_size_floor() {
    let xml = br#"<Root ID="r1"><Item>payload</Item></Root>"#;

    let Some(rsa2048) = generate_rsa_signer(KeySize::Rsa2048, XmlSignatureAlgorithm::RsaSha256)
    else {
        return;
    };
    let Ok(pk2048) = rsa2048.public_key() else {
        return;
    };
    let trust2048 = StaticPublicKeyTrustPolicy::new(vec![pk2048]);
    let signed2048 = sign_enveloped_xml(
        xml,
        Some("r1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &rsa2048,
    );
    assert!(signed2048.is_ok());
    let signed2048 = signed2048.unwrap_or_default();
    assert!(
        verify_xml_signature(
            signed2048.as_slice(),
            &XmlSignatureProfile::saml2_tefca_enveloped(),
            &trust2048,
            None,
            None
        )
        .is_ok()
    );

    // RSA-3072 with RSA-PSS-SHA384 passes strict_classical_enveloped().
    let Some(rsa3072) = generate_rsa_signer(KeySize::Rsa3072, XmlSignatureAlgorithm::RsaPssSha384)
    else {
        return;
    };
    let Ok(pk3072) = rsa3072.public_key() else {
        return;
    };
    let trust3072 = StaticPublicKeyTrustPolicy::new(vec![pk3072]);
    let signed3072 = sign_enveloped_xml(
        xml,
        Some("r1"),
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &rsa3072,
    );
    assert!(signed3072.is_ok());
    let signed3072 = signed3072.unwrap_or_default();
    assert!(
        verify_xml_signature(
            signed3072.as_slice(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &trust3072,
            None,
            None
        )
        .is_ok()
    );

    // RSA-2048 signed with SHA-384 is rejected by strict_classical_enveloped (requires >= 3072).
    let Some(rsa2048_384) = generate_rsa_signer(KeySize::Rsa2048, XmlSignatureAlgorithm::RsaSha384)
    else {
        return;
    };
    let Ok(pk2048_384) = rsa2048_384.public_key() else {
        return;
    };
    let trust2048_384 = StaticPublicKeyTrustPolicy::new(vec![pk2048_384]);
    let signed_weak = sign_enveloped_xml(
        xml,
        Some("r1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &rsa2048_384,
    );
    assert!(signed_weak.is_ok());
    let signed_weak = signed_weak.unwrap_or_default();
    assert_eq!(
        verify_xml_signature(
            signed_weak.as_slice(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &trust2048_384,
            None,
            None
        )
        .err()
        .map(|e| e.kind),
        Some(XmlSecurityFailureKind::UnsupportedAlgorithm)
    );
}

#[test]
fn enveloping_detached_and_soap_multi_reference_roundtrip() {
    let Ok(signer) = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None)
    else {
        return;
    };
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let prof = XmlSignatureProfile::enveloping_and_detached();

    // Enveloping <ds:Object Id="obj1">
    let env_sig = sign_enveloping_xml(
        "obj1",
        b"<Clinical>ok</Clinical>",
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha256,
        &signer,
    );
    assert!(env_sig.is_ok(), "{:?}", env_sig.err());
    let env_sig = env_sig.unwrap_or_default();
    let v_env = verify_xml_signature(env_sig.as_slice(), &prof, &trust, None, None);
    assert!(v_env.is_ok(), "{:?}", v_env.err());

    // Detached local resource map (never external http:///file://)
    let mut detached = HashMap::new();
    let _ = detached.insert("cid:att-1".to_owned(), b"binary-payload".to_vec());
    let det_sig = sign_detached_xml(
        &[("cid:att-1", b"binary-payload")],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha256,
        &signer,
    );
    assert!(det_sig.is_ok());
    let det_sig = det_sig.unwrap_or_default();
    assert!(verify_xml_signature(det_sig.as_slice(), &prof, &trust, Some(&detached), None).is_ok());
    assert_eq!(
        sign_detached_xml(
            &[("https://evil.example/a", b"x")],
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            XmlDigestAlgorithm::Sha256,
            &signer
        )
        .err()
        .map(|e| e.kind),
        Some(XmlSecurityFailureKind::ProfileMismatch)
    );

    // Multi-reference SOAP envelope with wsu:Id
    let soap = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><wsu:Timestamp wsu:Id="ts-1"><wsu:Created>2026-12-27T00:00:00Z</wsu:Created></wsu:Timestamp></s:Header><s:Body wsu:Id="body-1"><Echo>hi</Echo></s:Body></s:Envelope>"#;
    let doc = XmlDocument::parse(soap, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let header_id = doc
        .root()
        .first_child_element("Header", "http://www.w3.org/2003/05/soap-envelope")
        .map(|h| h.node_id());
    assert!(header_id.is_some());
    let Some(header_id) = header_id else {
        return;
    };

    let multi_signed = sign_multi_reference_enveloped_xml(
        soap,
        header_id,
        &["ts-1", "body-1"],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &["s"],
        XmlDigestAlgorithm::Sha256,
        &signer,
    );
    assert!(multi_signed.is_ok(), "{:?}", multi_signed.err());
    let multi_signed = multi_signed.unwrap_or_default();
    let v_multi = verify_xml_signature(
        multi_signed.as_slice(),
        &XmlSignatureProfile::soap_multi_reference(),
        &trust,
        None,
        None,
    );
    assert!(v_multi.is_ok(), "{:?}", v_multi.err());
    assert_eq!(v_multi.ok().map(|v| v.references.len()), Some(2));
}

#[test]
fn anti_xsw_tamper_legacy_bans_and_admission_gate() {
    let xml = br#"<Assertion ID="good"><User>alice</User></Assertion>"#;
    let Ok(signer) = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None)
    else {
        return;
    };
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let profile = XmlSignatureProfile::saml2_tefca_enveloped();

    let signed = sign_enveloped_xml(
        xml,
        Some("good"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &signer,
    );
    assert!(signed.is_ok());
    let signed = signed.unwrap_or_default();
    let signed_str = std::str::from_utf8(signed.as_slice()).unwrap_or("");

    // Tampered payload rejected.
    let tampered = signed_str.replace("alice", "mallory");
    assert_eq!(
        verify_xml_signature(tampered.as_bytes(), &profile, &trust, None, None)
            .err()
            .map(|e| e.kind),
        Some(XmlSecurityFailureKind::AuthenticationFailed)
    );

    // Cross-prefix duplicate ID rejected as AmbiguousTarget.
    let xsw = signed_str.replace(
        "<User>alice</User>",
        r#"<User wsu:Id="good" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">alice</User>"#,
    );
    assert_eq!(
        verify_xml_signature(xsw.as_bytes(), &profile, &trust, None, None)
            .err()
            .map(|e| e.kind),
        Some(XmlSecurityFailureKind::AmbiguousTarget)
    );

    // Untrusted key rejected.
    let Ok(other) = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None) else {
        return;
    };
    let wrong_trust = StaticPublicKeyTrustPolicy::new(vec![other.public_key()]);
    assert_eq!(
        verify_xml_signature(signed.as_slice(), &profile, &wrong_trust, None, None)
            .err()
            .map(|e| e.kind),
        Some(XmlSecurityFailureKind::AuthenticationFailed)
    );

    // Legacy algorithms & dangerous transforms permanently banned.
    assert!(XmlDigestAlgorithm::from_uri("http://www.w3.org/2000/09/xmldsig#sha1").is_err());
    assert!(XmlSignatureAlgorithm::from_uri("http://www.w3.org/2000/09/xmldsig#rsa-sha1").is_err());
    assert!(
        XmlTransformAlgorithm::from_uri("http://www.w3.org/TR/1999/REC-xpath-19991116").is_err()
    );
    assert!(
        XmlTransformAlgorithm::from_uri("http://www.w3.org/TR/1999/REC-xslt-19991116").is_err()
    );

    // Admission gate saturation.
    let gate = XmlSecurityAdmissionGate::new(1);
    assert!(gate.is_ok());
    let Some(gate) = gate.ok() else {
        return;
    };
    let permit = gate.try_acquire();
    assert!(permit.is_ok());
    assert_eq!(
        verify_xml_signature(signed.as_slice(), &profile, &trust, None, Some(&gate))
            .err()
            .map(|e| e.kind),
        Some(XmlSecurityFailureKind::ConcurrencyLimitExceeded)
    );
    drop(permit);
    assert!(verify_xml_signature(signed.as_slice(), &profile, &trust, None, Some(&gate)).is_ok());

    // Strict input limit enforced.
    let tiny = XmlSignatureProfile {
        limits: XmlSecurityLimits {
            max_input_bytes: 16,
            ..XmlSecurityLimits::default()
        },
        ..profile
    };
    assert_eq!(
        verify_xml_signature(signed.as_slice(), &tiny, &trust, None, None)
            .err()
            .map(|e| e.kind),
        Some(XmlSecurityFailureKind::LimitExceeded)
    );

    // DER ECDSA -> raw r || s sanity & trailing-byte rejection.
    let valid_der = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let raw = ecdsa_der_to_raw_rs(&valid_der, 4);
    assert!(raw.is_ok());
    let raw = raw.unwrap_or_default();
    assert_eq!(raw.as_slice(), &[0, 0, 0, 1, 0, 0, 0, 2]);
    assert!(
        ecdsa_der_to_raw_rs(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00], 4).is_err()
    );
}
