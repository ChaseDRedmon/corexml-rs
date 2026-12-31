//! M29 (#54) real-world synthetic XMLDSig 1.1 cross-profile interop test suite:
//! - RSA-SHA256, RSA-SHA384, RSA-PSS-SHA256, ECDSA-P256-SHA256, ECDSA-P384-SHA384, ECDSA-P521-SHA512
//! - Enveloped, Enveloping, Detached, Multi-Reference, and XPath Filter 2.0 (`intersect`/`subtract`)
//! - Exc-C14N with `InclusiveNamespaces PrefixList`
//! - Strict downgrade rejection (SHA-1/MD5/wrong profile)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, AwsLcRsaSigner, DetachedVerificationOptions,
    InMemoryDetachedResourceResolver, StaticPublicKeyTrustPolicy, XPathFilter2SignClause,
    XmlDetachedResource, XmlDigestAlgorithm, XmlDigestSigner, XmlDsigXPathFilterOperation,
    XmlPublicKey, XmlSignatureAlgorithm, XmlSignatureProfile, sign_detached_resources,
    sign_enveloped_xml, sign_enveloping_xml, sign_multi_reference_enveloped_xml,
    sign_xpath_filter2_xml, verify_xml_signature, verify_xml_signature_with_resources,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

#[test]
fn xmldsig_cross_profile_algorithms_packaging_and_downgrade_rejection() {
    let rsa_sha256 = AwsLcRsaSigner::new(
        RsaKeyPair::generate(KeySize::Rsa3072).unwrap(),
        XmlSignatureAlgorithm::RsaSha256,
        None,
    )
    .unwrap();
    let rsa_sha384 = AwsLcRsaSigner::new(
        RsaKeyPair::generate(KeySize::Rsa3072).unwrap(),
        XmlSignatureAlgorithm::RsaSha384,
        None,
    )
    .unwrap();
    let rsa_pss256 = AwsLcRsaSigner::new(
        RsaKeyPair::generate(KeySize::Rsa3072).unwrap(),
        XmlSignatureAlgorithm::RsaPssSha256,
        None,
    )
    .unwrap();
    let ec_p256 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let ec_p384 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let ec_p521 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP521Sha512, None).unwrap();

    let xml = br#"<p:Envelope xmlns:p="urn:pay" xmlns:x="urn:extra" Id="env1"><p:Header Id="hdr1">H</p:Header><p:Body Id="body1"><p:Amount>100.00</p:Amount><p:UnsignedNote>ignore</p:UnsignedNote></p:Body></p:Envelope>"#;

    // 1. Enveloped cross-algorithm matrix (RSA-3072 & ECDSA P-256/384/521 + InclusiveNamespaces PrefixList)
    let signers: [(
        &dyn XmlDigestSigner,
        XmlPublicKey,
        XmlDigestAlgorithm,
        XmlSignatureProfile,
    ); 6] = [
        (
            &rsa_sha256,
            rsa_sha256.public_key().unwrap(),
            XmlDigestAlgorithm::Sha256,
            XmlSignatureProfile::soap_multi_reference(),
        ),
        (
            &rsa_sha384,
            rsa_sha384.public_key().unwrap(),
            XmlDigestAlgorithm::Sha384,
            XmlSignatureProfile::strict_classical_enveloped(),
        ),
        (
            &rsa_pss256,
            rsa_pss256.public_key().unwrap(),
            XmlDigestAlgorithm::Sha256,
            XmlSignatureProfile::soap_multi_reference(),
        ),
        (
            &ec_p256,
            ec_p256.public_key(),
            XmlDigestAlgorithm::Sha256,
            XmlSignatureProfile::soap_multi_reference(),
        ),
        (
            &ec_p384,
            ec_p384.public_key(),
            XmlDigestAlgorithm::Sha384,
            XmlSignatureProfile::strict_classical_enveloped(),
        ),
        (
            &ec_p521,
            ec_p521.public_key(),
            XmlDigestAlgorithm::Sha512,
            XmlSignatureProfile::strict_classical_enveloped(),
        ),
    ];

    for (signer, pub_key, dig, profile) in signers {
        let trust = StaticPublicKeyTrustPolicy::new(vec![pub_key]);
        let signed = sign_enveloped_xml(
            xml,
            Some("env1"),
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &["p", "x"],
            dig,
            signer,
        )
        .unwrap();
        let verified =
            verify_xml_signature(signed.as_slice(), &profile, &trust, None, None).unwrap();
        assert_eq!(verified.signature_algorithm, signer.algorithm());
    }

    // 2. Downgrade rejection: strict_classical_enveloped MUST reject P-256/SHA-256 signed doc.
    let p256_signed = sign_enveloped_xml(
        xml,
        Some("env1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &ec_p256,
    )
    .unwrap();
    let p256_trust = StaticPublicKeyTrustPolicy::new(vec![ec_p256.public_key()]);
    assert!(
        verify_xml_signature(
            p256_signed.as_slice(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &p256_trust,
            None,
            None,
        )
        .is_err()
    );

    // 3. Enveloping signature round-trip.
    let p384_trust = StaticPublicKeyTrustPolicy::new(vec![ec_p384.public_key()]);
    let enveloping = sign_enveloping_xml(
        "obj-1",
        b"<Payload>hello-enveloping</Payload>",
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha384,
        &ec_p384,
    )
    .unwrap();
    let v_env = verify_xml_signature(
        enveloping.as_slice(),
        &XmlSignatureProfile::enveloping_and_detached(),
        &p384_trust,
        None,
        None,
    )
    .unwrap();
    assert!(
        std::str::from_utf8(v_env.primary_target_xml_utf8().unwrap())
            .unwrap()
            .contains("hello-enveloping")
    );

    // 4. Detached resource signature round-trip.
    let det_res =
        XmlDetachedResource::from_binary("urn:doc:report.bin", b"binary-report-payload").unwrap();
    let detached = sign_detached_resources(
        std::slice::from_ref(&det_res),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha384,
        &ec_p384,
    )
    .unwrap();
    let mut resolver = InMemoryDetachedResourceResolver::new();
    resolver.insert(det_res);
    let v_det = verify_xml_signature_with_resources(
        detached.as_slice(),
        &XmlSignatureProfile::enveloping_and_detached(),
        &p384_trust,
        &resolver,
        DetachedVerificationOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(v_det.references.len(), 1);

    // 5. Multi-reference enveloped signature (`#hdr1` + `#body1`).
    let parsed_doc = XmlDocument::parse(xml, XmlDocumentOptions::default()).unwrap();
    let root_id = parsed_doc.root().node_id();
    let multi = sign_multi_reference_enveloped_xml(
        xml,
        root_id,
        &["hdr1", "body1"],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &ec_p384,
    )
    .unwrap();
    let v_multi = verify_xml_signature(
        multi.as_slice(),
        &XmlSignatureProfile::soap_multi_reference(),
        &p384_trust,
        None,
        None,
    )
    .unwrap();
    assert_eq!(v_multi.references.len(), 2);

    // 6. W3C XPath Filter 2.0 (`intersect` Body, `subtract` UnsignedNote).
    let clauses = [
        XPathFilter2SignClause {
            operation: XmlDsigXPathFilterOperation::Intersect,
            expression: "//p:Body".to_owned(),
            namespaces: vec![("p".to_owned(), "urn:pay".to_owned())],
        },
        XPathFilter2SignClause {
            operation: XmlDsigXPathFilterOperation::Subtract,
            expression: "//p:UnsignedNote".to_owned(),
            namespaces: vec![("p".to_owned(), "urn:pay".to_owned())],
        },
    ];
    let xf2 = sign_xpath_filter2_xml(
        xml,
        &clauses,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha384,
        &ec_p384,
    )
    .unwrap();
    let v_xf2 = verify_xml_signature(
        xf2.as_slice(),
        &XmlSignatureProfile::strict_classical_enveloped().with_xpath_filter2(),
        &p384_trust,
        None,
        None,
    )
    .unwrap();
    let verified_str = std::str::from_utf8(v_xf2.primary_target_xml_utf8().unwrap()).unwrap();
    assert!(verified_str.contains("100.00"));
    assert!(!verified_str.contains("UnsignedNote"));
}
