//! M28 (#50) telemetry regression tests for `corexml-xades`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_crypto::{
    AwsLcEcdsaSigner, CollectingXmlSecurityAuditSink, PinnedCertificateTrustPolicy,
    XmlDigestSigner, XmlSignatureAlgorithm, XmlSigningInput, sha256_hex_upper,
};
use corexml_xades::{
    XadesLevel, XadesPackaging, XadesSigningOptions, XadesVerificationOptions, sign_xades,
    verify_xades,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const BASE_TIME: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = BASE_TIME - 86_400 * 30;
const NOT_AFTER: i64 = BASE_TIME + 86_400 * 365;
const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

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
    let mut out = Vec::with_capacity(body.len() + 6);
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
    ObjectIdentifier::new(s).unwrap().to_der().unwrap()
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = bytes.get(idx..).unwrap();
    let mut body = Vec::new();
    if slice.first().is_some_and(|&b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(bytes.len() + 1);
    b.push(0);
    b.extend_from_slice(bytes);
    der_tlv(0x03, &b)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid("2.5.4.3"), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[atv])])
}

fn der_gtime(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let s = format!(
        "{year:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    der_tlv(0x18, s.as_bytes())
}

fn raw_rs_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let enc = |s: &[u8]| {
        let idx = s
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(s.len().saturating_sub(1));
        let sl = s.get(idx..).unwrap();
        let mut b = Vec::new();
        if sl.first().is_some_and(|&x| x & 0x80 != 0) {
            b.push(0);
        }
        b.extend_from_slice(sl);
        der_tlv(0x02, &b)
    };
    der_seq(&[enc(raw.get(..half).unwrap()), enc(raw.get(half..).unwrap())])
}

fn make_self_signed_cert(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.2")]);
    let spki = signer.public_key().to_spki_der().unwrap();
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)),
        der_int_u64(42),
        sig_alg.clone(),
        der_name_cn("XAdES M28 Signer"),
        der_seq(&[der_gtime(NOT_BEFORE), der_gtime(NOT_AFTER)]),
        der_name_cn("XAdES M28 Signer"),
        spki,
    ]);
    let dig = signer.algorithm().digest_algorithm().digest_bytes(&tbs);
    let raw = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: signer.algorithm(),
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    der_seq(&[tbs, sig_alg, der_bit_string(&raw_rs_to_der(&raw))])
}

#[test]
fn xades_verification_emits_unified_audit_events_without_phi_leakage() {
    let key = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let cert_der = make_self_signed_cert(&key);
    let expected_thumb = sha256_hex_upper(&cert_der);
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der.clone()]);

    let xml = format!("<Invoice><PatientId>{SENTINEL}</PatientId></Invoice>");
    let sign_opts = XadesSigningOptions {
        level: XadesLevel::BaselineB,
        packaging: XadesPackaging::Enveloped,
        signing_time_unix: BASE_TIME,
        ..XadesSigningOptions::default()
    };
    let signed = sign_xades(xml.as_bytes(), &key, &cert_der, &sign_opts).unwrap();

    let sink = Arc::new(CollectingXmlSecurityAuditSink::default());
    let verify_opts = XadesVerificationOptions {
        minimum_level: XadesLevel::BaselineB,
        evaluation_time_unix: BASE_TIME,
        audit_sink: Some(Arc::clone(&sink) as _),
        ..XadesVerificationOptions::default()
    };
    let res = verify_xades(signed.as_slice(), &trust, &verify_opts).unwrap();
    assert_eq!(res.detected_level, XadesLevel::BaselineB);

    let tampered = String::from_utf8(signed.as_slice().to_vec())
        .unwrap()
        .replace(SENTINEL, "TAMPERED_PHI_999");
    assert!(verify_xades(tampered.as_bytes(), &trust, &verify_opts).is_err());

    let events = sink.snapshot();
    assert_eq!(events.len(), 2);
    let dumped = format!("{events:?}");
    assert!(!dumped.contains(SENTINEL));
    assert!(!dumped.contains("TAMPERED_PHI"));

    let ev0 = events.first().unwrap();
    assert_eq!(ev0.component, "xades");
    assert_eq!(ev0.operation, "verify");
    assert!(ev0.succeeded);
    assert_eq!(ev0.stage, "accepted");
    assert_eq!(
        ev0.signer_thumbprint_sha256.as_deref(),
        Some(expected_thumb.as_str())
    );
    assert_eq!(
        ev0.algorithm_uri,
        Some(XmlSignatureAlgorithm::EcdsaP256Sha256.uri())
    );

    let ev1 = events.get(1).unwrap();
    assert_eq!(ev1.component, "xades");
    assert_eq!(ev1.operation, "verify");
    assert!(!ev1.succeeded);
    assert_eq!(ev1.stage, "verify");
    assert!(ev1.signer_thumbprint_sha256.is_none());
    assert!(ev1.failure_code.is_some());
}
