//! Targeted positive & negative regression tests for RCX-01 (inbound STR resolution),
//! RCX-02 (`EnvelopedSignaturePlacement`), RCX-04 (multi-cert chain + async multi-ref signing),
//! and RCX-12 (any-of EKU, async OCSP/revocation hook, multi-signature element verification).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, EnvelopedSignaturePlacement, PinnedCertificateTrustPolicy,
    StaticPublicKeyTrustPolicy, X509AsyncRevocationChecker, X509ChainTrustPolicy,
    X509ChainTrustPolicyOptions, X509RevocationPolicy, X509RevocationScope, X509RevocationStatus,
    XmlDigestAlgorithm, XmlDigestSigner, XmlKeyInfoMatcher, XmlPublicKey, XmlSecurityError,
    XmlSecurityFailureKind, XmlSecurityLimits, XmlSignatureAlgorithm, XmlSignatureProfile,
    XmlSigningInput, find_signature_nodes, sign_enveloped_xml_with_placement,
    sign_multi_reference_enveloped_xml_async, verify_element_signature, verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use der::Encode;
use der::asn1::ObjectIdentifier;

const BASE_TIME: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = BASE_TIME - 86_400 * 30;
const NOT_AFTER: i64 = BASE_TIME + 86_400 * 365;
const EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const KU_DIGITAL_SIGNATURE: u8 = 0x80;
const KU_KEY_CERT_SIGN: u8 = 0x04;
const KU_CRL_SIGN: u8 = 0x02;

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

// --- Minimal ASN.1 DER X.509 v3 test builder ---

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

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    for p in parts {
        b.extend_from_slice(p);
    }
    der_tlv(0x31, &b)
}

fn der_oid(s: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(s).to_der().unwrap()
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut slice = bytes[start..].to_vec();
    if slice[0] & 0x80 != 0 {
        slice.insert(0, 0x00);
    }
    der_tlv(0x02, &slice)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.3"),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn der_utc_time(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    let txt = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, mo, d, h, m, s);
    der_tlv(0x17, txt.as_bytes())
}

fn raw_rs_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let encode_int = |b: &[u8]| {
        let start = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
        let mut v = b[start..].to_vec();
        if v[0] & 0x80 != 0 {
            v.insert(0, 0x00);
        }
        der_tlv(0x02, &v)
    };
    der_seq(&[encode_int(&raw[..half]), encode_int(&raw[half..])])
}

fn ext_tlv(oid: &str, critical: bool, val: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, val));
    der_seq(&parts)
}

fn build_cert(
    subject_cn: &str,
    issuer_cn: &str,
    serial: u64,
    is_ca: bool,
    ekus: &[&str],
    ski: Option<&[u8]>,
    aki: Option<&[u8]>,
    subject_pub: &XmlPublicKey,
    issuer_signer: &dyn XmlDigestSigner,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]);
    let spki = subject_pub.to_spki_der().unwrap();
    let mut exts = Vec::new();
    let bc = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(ext_tlv("2.5.29.19", true, &bc));
    let ku = if is_ca {
        KU_KEY_CERT_SIGN | KU_CRL_SIGN
    } else {
        KU_DIGITAL_SIGNATURE
    };
    exts.push(ext_tlv("2.5.29.15", true, &der_tlv(0x03, &[0x00, ku])));
    if !ekus.is_empty() {
        let eku_oids: Vec<Vec<u8>> = ekus.iter().map(|o| der_oid(o)).collect();
        exts.push(ext_tlv("2.5.29.37", false, &der_seq(&eku_oids)));
    }
    if let Some(s) = ski {
        exts.push(ext_tlv("2.5.29.14", false, &der_tlv(0x04, s)));
    }
    if let Some(a) = aki {
        exts.push(ext_tlv("2.5.29.35", false, &der_seq(&[der_tlv(0x80, a)])));
    }
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)),
        der_int_u64(serial),
        sig_alg.clone(),
        der_cn_name(issuer_cn),
        der_seq(&[der_utc_time(NOT_BEFORE), der_utc_time(NOT_AFTER)]),
        der_cn_name(subject_cn),
        spki,
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let alg = issuer_signer.algorithm();
    let dig = alg.digest_algorithm().digest_bytes(&tbs);
    let sig_raw = issuer_signer
        .sign_signed_info(XmlSigningInput {
            algorithm: alg,
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    let sig_der = raw_rs_to_der(&sig_raw);
    let mut bit_str = vec![0x00];
    bit_str.extend_from_slice(&sig_der);
    der_seq(&[tbs, sig_alg, der_tlv(0x03, &bit_str)])
}

#[test]
fn rcx01_key_info_matcher_resolves_wsse_str_bst_ski_thumbprint_and_rejects_bad_vectors() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let ski = [0x11u8; 20];
    let cert_der = build_cert(
        "str-leaf.example",
        "str-leaf.example",
        101,
        false,
        &[EKU_CLIENT_AUTH],
        Some(&ski),
        None,
        &signer.public_key(),
        &signer,
    );
    let cert_b64 = BASE64_STD.encode(&cert_der);
    let ski_b64 = BASE64_STD.encode(ski);
    let thumb_sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &cert_der);
    let thumb_b64 = BASE64_STD.encode(thumb_sha1.as_ref());

    // 1. Positive: <wsse:Reference URI="#_bst-1" ValueType="...#X509v3"/>
    let xml_bst = format!(
        r##"<Envelope xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><wsse:BinarySecurityToken wsu:Id="_bst-1" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{cert_b64}</wsse:BinarySecurityToken><ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#_bst-1" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"/></wsse:SecurityTokenReference></ds:KeyInfo></Envelope>"##
    );
    let doc_bst = XmlDocument::parse(xml_bst.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let ki_bst = doc_bst
        .root()
        .first_child_element("KeyInfo", "http://www.w3.org/2000/09/xmldsig#")
        .unwrap();
    let mut budget = 64 * 1024;
    let parsed_bst = XmlKeyInfoMatcher::parse_key_info_element_in_document(
        Some(&doc_bst),
        ki_bst,
        &XmlSecurityLimits::default(),
        2048,
        &mut budget,
    )
    .unwrap();
    assert_eq!(parsed_bst.raw_certificates_der, vec![cert_der.clone()]);

    // 2. Positive: <wsse:KeyIdentifier ValueType="...#X509SubjectKeyIdentifier"> and #ThumbprintSHA1
    let xml_ki = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:SecurityTokenReference><wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier">{ski_b64}</wsse:KeyIdentifier><wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#ThumbprintSHA1">{thumb_b64}</wsse:KeyIdentifier></wsse:SecurityTokenReference></ds:KeyInfo>"#
    );
    let doc_ki = XmlDocument::parse(xml_ki.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let parsed_ki = XmlKeyInfoMatcher::parse_key_info_element_in_document(
        Some(&doc_ki),
        doc_ki.root(),
        &XmlSecurityLimits::default(),
        2048,
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        parsed_ki.subject_key_identifier.as_deref(),
        Some(ski.as_slice())
    );
    assert_eq!(
        parsed_ki.certificate_thumbprint_sha1.as_deref(),
        Some(thumb_sha1.as_ref())
    );
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der.clone()]);
    let resolved = corexml_crypto::XmlTrustPolicy::resolve_verification_keys(
        &trust,
        &parsed_ki.to_xml_key_info(),
    )
    .unwrap();
    assert_eq!(resolved.len(), 1);

    // 3. Negative: external URI in wsse:Reference rejected
    let xml_ext = r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:SecurityTokenReference><wsse:Reference URI="https://evil.example/cert.der"/></wsse:SecurityTokenReference></ds:KeyInfo>"#;
    let doc_ext = XmlDocument::parse(xml_ext.as_bytes(), XmlDocumentOptions::default()).unwrap();
    assert!(
        XmlKeyInfoMatcher::parse_key_info_element_in_document(
            Some(&doc_ext),
            doc_ext.root(),
            &XmlSecurityLimits::default(),
            2048,
            &mut budget,
        )
        .is_err()
    );

    // 4. Negative: missing BST target rejected
    let xml_missing = r##"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:SecurityTokenReference><wsse:Reference URI="#_missing-bst"/></wsse:SecurityTokenReference></ds:KeyInfo>"##;
    let doc_missing =
        XmlDocument::parse(xml_missing.as_bytes(), XmlDocumentOptions::default()).unwrap();
    assert!(
        XmlKeyInfoMatcher::parse_key_info_element_in_document(
            Some(&doc_missing),
            doc_missing.root(),
            &XmlSecurityLimits::default(),
            2048,
            &mut budget,
        )
        .is_err()
    );

    // 5. Negative: ds:RetrievalMethod remains permanently forbidden
    let xml_rm = r##"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:RetrievalMethod URI="#_bst-1"/></ds:KeyInfo>"##;
    let doc_rm = XmlDocument::parse(xml_rm.as_bytes(), XmlDocumentOptions::default()).unwrap();
    assert_eq!(
        XmlKeyInfoMatcher::parse_key_info_element_in_document(
            Some(&doc_rm),
            doc_rm.root(),
            &XmlSecurityLimits::default(),
            2048,
            &mut budget,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::ProfileMismatch
    );
}

#[test]
fn rcx02_rcx04_placement_cert_chain_and_async_multiref_sign() {
    let root_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let root_ski = [0xAAu8; 20];
    let root_der = build_cert(
        "Test Root CA",
        "Test Root CA",
        1,
        true,
        &[],
        Some(&root_ski),
        None,
        &root_signer.public_key(),
        &root_signer,
    );

    let leaf_raw =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let leaf_ski = [0xBBu8; 20];
    let leaf_der = build_cert(
        "leaf.example",
        "Test Root CA",
        2,
        false,
        &[EKU_CLIENT_AUTH],
        Some(&leaf_ski),
        Some(&root_ski),
        &leaf_raw.public_key(),
        &root_signer,
    );
    let leaf_signer =
        leaf_raw.with_x509_certificate_chain_der(vec![leaf_der.clone(), root_der.clone()]);

    // 1. Placement AfterFirstChildOrStart places <ds:Signature> between <First/> and <Second/>
    let doc = br#"<Root ID="_r1"><First>issuer</First><Second>body</Second></Root>"#;
    let signed = sign_enveloped_xml_with_placement(
        doc,
        Some("_r1"),
        EnvelopedSignaturePlacement::AfterFirstChildOrStart {
            namespace_uri: "",
            local_name: "First",
        },
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &leaf_signer,
    )
    .unwrap();
    let signed_str = std::str::from_utf8(signed.as_slice()).unwrap();
    let pos_first = signed_str.find("</First>").unwrap();
    let pos_sig = signed_str.find("<ds:Signature").unwrap();
    let pos_second = signed_str.find("<Second>").unwrap();
    assert!(pos_first < pos_sig && pos_sig < pos_second);

    // Leaf-first chain: BOTH certificates embedded inside <ds:X509Data>
    assert_eq!(signed_str.matches("<ds:X509Certificate>").count(), 2);
    let leaf_b64 = BASE64_STD.encode(&leaf_der);
    let root_b64 = BASE64_STD.encode(&root_der);
    assert!(signed_str.find(&leaf_b64).unwrap() < signed_str.find(&root_b64).unwrap());

    let trust = PinnedCertificateTrustPolicy::new(vec![leaf_der.clone()]);
    verify_xml_signature(
        signed.as_slice(),
        &XmlSignatureProfile::strict_classical_enveloped(),
        &trust,
        None,
        None,
    )
    .unwrap();

    // 2. Async multi-reference signing (AwsLcEcdsaSigner implements AsyncXmlDigestSigner directly)
    let env = br#"<Env><Header><Sec/></Header><Body Id="_b1"><A Id="_a1">1</A><B Id="_b2">2</B></Body></Env>"#;
    let parsed_env = XmlDocument::parse(env, XmlDocumentOptions::default()).unwrap();
    let sec_id = parsed_env
        .root()
        .first_child_element("Header", "")
        .unwrap()
        .first_child_element("Sec", "")
        .unwrap()
        .node_id();
    let async_signed = block_on(sign_multi_reference_enveloped_xml_async(
        env,
        sec_id,
        &["_a1", "_b2"],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &leaf_signer,
    ))
    .unwrap();
    let mut prof = XmlSignatureProfile::strict_classical_enveloped();
    prof.allow_multiple_references = true;
    let verified = verify_element_signature(
        async_signed.as_slice(),
        "Sec",
        "",
        &prof,
        &trust,
        None,
        None,
    )
    .unwrap();
    assert_eq!(verified.references.len(), 2);
}

#[test]
fn rcx12_any_of_eku_async_revocation_checker_and_multi_sig_verification() {
    let root_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let root_ski = [0x10u8; 20];
    let root_der = build_cert(
        "Root CA",
        "Root CA",
        10,
        true,
        &[],
        Some(&root_ski),
        None,
        &root_signer.public_key(),
        &root_signer,
    );

    let leaf_server =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let leaf_server_der = build_cert(
        "srv.example",
        "Root CA",
        11,
        false,
        &[EKU_SERVER_AUTH],
        Some(&[0x11u8; 20]),
        Some(&root_ski),
        &leaf_server.public_key(),
        &root_signer,
    );

    let leaf_no_eku =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let leaf_no_eku_der = build_cert(
        "noeku.example",
        "Root CA",
        12,
        false,
        &[],
        Some(&[0x12u8; 20]),
        Some(&root_ski),
        &leaf_no_eku.public_key(),
        &root_signer,
    );

    let leaf_wrong_eku =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let leaf_wrong_eku_der = build_cert(
        "code.example",
        "Root CA",
        13,
        false,
        &[EKU_CODE_SIGNING],
        Some(&[0x13u8; 20]),
        Some(&root_ski),
        &leaf_wrong_eku.public_key(),
        &root_signer,
    );

    let opts = X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der.clone()],
        any_of_eku_oids: vec![EKU_CLIENT_AUTH.to_owned(), EKU_SERVER_AUTH.to_owned()],
        allow_absent_eku_for_any_of: true,
        revocation_policy: X509RevocationPolicy::NoCheck,
        ..X509ChainTrustPolicyOptions::default()
    };
    let policy = X509ChainTrustPolicy::new(opts).unwrap();

    // ServerAuth satisfies any_of([clientAuth, serverAuth])
    assert!(
        policy
            .validate_certificate_der_at(&leaf_server_der, &[], BASE_TIME)
            .is_ok()
    );
    // Absent EKU accepted when allow_absent_eku_for_any_of = true
    assert!(
        policy
            .validate_certificate_der_at(&leaf_no_eku_der, &[], BASE_TIME)
            .is_ok()
    );
    // Wrong EKU (codeSigning) rejected fail-closed
    assert!(
        policy
            .validate_certificate_der_at(&leaf_wrong_eku_der, &[], BASE_TIME)
            .is_err()
    );

    // Async OCSP/revocation hook: Good passes, Revoked & Unknown fail closed
    #[derive(Debug)]
    struct StaticRevocation(X509RevocationStatus);
    impl X509AsyncRevocationChecker for StaticRevocation {
        fn check_revocation_async<'a>(
            &'a self,
            _cert_der: &'a [u8],
            _issuer_der: &'a [u8],
            _now_unix: i64,
        ) -> Pin<Box<dyn Future<Output = Result<X509RevocationStatus, XmlSecurityError>> + Send + 'a>>
        {
            let status = self.0;
            Box::pin(async move { Ok(status) })
        }
    }

    let rev_opts = X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der],
        revocation_policy: X509RevocationPolicy::NoCheck,
        revocation_scope: X509RevocationScope::EndCertificateOnly,
        ..X509ChainTrustPolicyOptions::default()
    };
    let rev_policy = X509ChainTrustPolicy::new(rev_opts).unwrap();

    assert!(
        block_on(rev_policy.validate_certificate_der_at_async(
            &leaf_server_der,
            &[],
            BASE_TIME,
            Some(&StaticRevocation(X509RevocationStatus::Good)),
        ))
        .is_ok()
    );
    assert!(
        block_on(rev_policy.validate_certificate_der_at_async(
            &leaf_server_der,
            &[],
            BASE_TIME,
            Some(&StaticRevocation(X509RevocationStatus::Revoked)),
        ))
        .is_err()
    );
    assert!(
        block_on(rev_policy.validate_certificate_der_at_async(
            &leaf_server_der,
            &[],
            BASE_TIME,
            Some(&StaticRevocation(X509RevocationStatus::Unknown)),
        ))
        .is_err()
    );

    // Multi-signature document: two signed sibling elements verified independently via `verify_element_signature`
    let s1 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let s2 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let part1 = sign_enveloped_xml_with_placement(
        br#"<PartA ID="_p1"><Val>one</Val></PartA>"#,
        Some("_p1"),
        EnvelopedSignaturePlacement::AppendEnd,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &s1,
    )
    .unwrap();
    let part2 = sign_enveloped_xml_with_placement(
        br#"<PartB ID="_p2"><Val>two</Val></PartB>"#,
        Some("_p2"),
        EnvelopedSignaturePlacement::AppendEnd,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &s2,
    )
    .unwrap();
    let combined = format!(
        "<Bundle>{}{}</Bundle>",
        std::str::from_utf8(part1.as_slice()).unwrap(),
        std::str::from_utf8(part2.as_slice()).unwrap()
    );
    let doc = XmlDocument::parse(combined.as_bytes(), XmlDocumentOptions::default()).unwrap();
    assert_eq!(find_signature_nodes(&doc).len(), 2);

    let prof = XmlSignatureProfile::strict_classical_enveloped();
    // Single-sig verify_xml_signature still fails closed on >1 signatures
    assert!(
        verify_xml_signature(
            combined.as_bytes(),
            &prof,
            &StaticPublicKeyTrustPolicy::new(vec![s1.public_key()]),
            None,
            None,
        )
        .is_err()
    );
    // Element-targeted verification succeeds cleanly for both elements
    verify_element_signature(
        combined.as_bytes(),
        "PartA",
        "",
        &prof,
        &StaticPublicKeyTrustPolicy::new(vec![s1.public_key()]),
        None,
        None,
    )
    .unwrap();
    verify_element_signature(
        combined.as_bytes(),
        "PartB",
        "",
        &prof,
        &StaticPublicKeyTrustPolicy::new(vec![s2.public_key()]),
        None,
        None,
    )
    .unwrap();
}
