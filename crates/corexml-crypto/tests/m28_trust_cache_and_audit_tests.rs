//! M28 (#50 & #52) regression tests for `corexml-crypto`:
//! - Unified `XmlSecurityAuditEvent` capture across XMLDSig, inline XMLEnc, and detached XMLEnc
//!   with zero PHI leakage and thumbprint omission on failure.
//! - `X509ChainTrustPolicy` pre-parsed offline CRLs and bounded LRU leaf cache eviction,
//!   untrusted/revoked non-caching, and live expiration/CRL freshness re-evaluation on cache hits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AES_256_GCM_URI, AwsLcEcdsaSigner, CollectingXmlSecurityAuditSink, StaticDecryptionKeyResolver,
    StaticPublicKeyTrustPolicy, X509ChainTrustPolicy, X509ChainTrustPolicyOptions,
    X509RevocationPolicy, XmlDecryptionOptions, XmlDigestAlgorithm, XmlDigestSigner,
    XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient,
    XmlSecurityFailureKind, XmlSignatureAlgorithm, XmlSignatureProfile, XmlSigningInput,
    decrypt_detached_binary, decrypt_xml_document, encrypt_detached_binary, encrypt_xml_document,
    sha256_hex_upper, sign_enveloped_xml, verify_xml_signature_with_audit,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";
const BASE_TIME: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = BASE_TIME - 86_400 * 30;
const NOT_AFTER: i64 = BASE_TIME + 86_400 * 365;
const KU_DIGITAL_SIGNATURE: u8 = 0x80;
const KU_KEY_CERT_SIGN: u8 = 0x04;
const KU_CRL_SIGN: u8 = 0x02;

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

fn sign_der_tbs(tbs: &[u8], signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let alg = signer.algorithm();
    let dig = alg.digest_algorithm().digest_bytes(tbs);
    let raw = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: alg,
            canonical_signed_info: tbs,
            digest: &dig,
        })
        .unwrap();
    raw_rs_to_der(&raw)
}

#[allow(clippy::too_many_arguments)]
fn make_cert_der(
    serial: u64,
    subject_cn: &str,
    issuer_cn: &str,
    subject_signer: &AwsLcEcdsaSigner,
    issuer_signer: &AwsLcEcdsaSigner,
    is_ca: bool,
    ku_byte: u8,
    not_before: i64,
    not_after: i64,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.2")]); // ecdsa-with-SHA256
    let spki = subject_signer.public_key().to_spki_der().unwrap();
    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    let bc_ext = der_seq(&[
        der_oid("2.5.29.19"),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &bc_val),
    ]);
    let ku_bits = der_tlv(0x03, &[0x00, ku_byte]);
    let ku_ext = der_seq(&[
        der_oid("2.5.29.15"),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &ku_bits),
    ]);
    let exts = der_tlv(0xa3, &der_seq(&[bc_ext, ku_ext]));
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)), // v3
        der_int_u64(serial),
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_seq(&[der_gtime(not_before), der_gtime(not_after)]),
        der_name_cn(subject_cn),
        spki,
        exts,
    ]);
    let sig = sign_der_tbs(&tbs, issuer_signer);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

fn make_crl_der(
    issuer_cn: &str,
    issuer_signer: &AwsLcEcdsaSigner,
    this_update: i64,
    next_update: i64,
    revoked_serials: &[u64],
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.2")]);
    let mut tbs_parts = vec![
        der_int_u64(1), // v2
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_gtime(this_update),
        der_gtime(next_update),
    ];
    if !revoked_serials.is_empty() {
        let entries: Vec<Vec<u8>> = revoked_serials
            .iter()
            .map(|&s| der_seq(&[der_int_u64(s), der_gtime(this_update)]))
            .collect();
        tbs_parts.push(der_seq(&entries));
    }
    let tbs = der_seq(&tbs_parts);
    let sig = sign_der_tbs(&tbs, issuer_signer);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

#[test]
fn xmldsig_and_xmlenc_emit_privacy_safe_audit_events_on_success_and_failure() {
    let ca_key = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let cert_der = make_cert_der(
        1,
        "M28 Signer",
        "M28 Signer",
        &ca_key,
        &ca_key,
        false,
        KU_DIGITAL_SIGNATURE,
        NOT_BEFORE,
        NOT_AFTER,
    );
    let expected_thumb = sha256_hex_upper(&cert_der);
    let signer = AwsLcEcdsaSigner::generate(
        XmlSignatureAlgorithm::EcdsaP384Sha384,
        Some(cert_der.clone()),
    )
    .unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let profile = XmlSignatureProfile::strict_classical_enveloped();

    let xml = format!("<ClinicalRecord><Ssn>{SENTINEL}</Ssn></ClinicalRecord>");
    let signed = sign_enveloped_xml(
        xml.as_bytes(),
        None,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &signer,
    )
    .unwrap();

    let sink = Arc::new(CollectingXmlSecurityAuditSink::default());
    let verified = verify_xml_signature_with_audit(
        signed.as_slice(),
        &profile,
        &trust,
        None,
        None,
        Some(sink.as_ref()),
    )
    .unwrap();
    assert_eq!(
        verified.signature_algorithm,
        XmlSignatureAlgorithm::EcdsaP384Sha384
    );

    // Tamper the signed XML and verify failure event omits thumbprint & PHI sentinel.
    let tampered = String::from_utf8(signed.as_slice().to_vec())
        .unwrap()
        .replace(SENTINEL, "TAMPERED_PHI_SSN_999_00_1234");
    assert!(
        verify_xml_signature_with_audit(
            tampered.as_bytes(),
            &profile,
            &trust,
            None,
            None,
            Some(sink.as_ref()),
        )
        .is_err()
    );

    // Inline + detached XMLEnc decryption telemetry.
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let recipient = XmlEncryptionRecipient::from_rsa_public_key(
        &rsa_priv.public_key(),
        Some("m28-rsa".to_owned()),
        None,
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_rsa("m28-rsa", Arc::clone(&rsa_priv));

    let enc_inline = encrypt_xml_document(
        xml.as_bytes(),
        XmlEncryptionMode::Element,
        &recipient,
        &XmlEncryptionOptions::default(),
    )
    .unwrap();
    let dec_opts = XmlDecryptionOptions {
        audit_sink: Some(Arc::clone(&sink) as _),
        ..XmlDecryptionOptions::default()
    };
    let dec = decrypt_xml_document(enc_inline.as_slice(), &resolver, &dec_opts).unwrap();
    assert!(dec.as_str().unwrap().contains(SENTINEL));
    assert!(decrypt_xml_document(b"<NotEncrypted/>", &resolver, &dec_opts).is_err());

    let det_enc_opts = XmlEncryptionOptions {
        profile: XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1(),
        ..XmlEncryptionOptions::default()
    };
    let det_enc = encrypt_detached_binary(
        SENTINEL.as_bytes(),
        "cid:att-m28@example.org",
        &recipient,
        &det_enc_opts,
    )
    .unwrap();
    let det_dec_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1(),
        audit_sink: Some(Arc::clone(&sink) as _),
        ..XmlDecryptionOptions::default()
    };
    let det_dec = decrypt_detached_binary(
        det_enc.cipher_payload(),
        det_enc.encrypted_data_xml_utf8(),
        &resolver,
        &det_dec_opts,
    )
    .unwrap();
    assert_eq!(det_dec.plaintext(), SENTINEL.as_bytes());
    let mut bad_ct = det_enc.cipher_payload().to_vec();
    if let Some(last) = bad_ct.last_mut() {
        *last ^= 0xFF;
    }
    assert!(
        decrypt_detached_binary(
            &bad_ct,
            det_enc.encrypted_data_xml_utf8(),
            &resolver,
            &det_dec_opts,
        )
        .is_err()
    );

    let events = sink.snapshot();
    assert_eq!(events.len(), 6);
    let dumped = format!("{events:?}");
    assert!(!dumped.contains(SENTINEL));
    assert!(!dumped.contains("TAMPERED_PHI"));

    let ev0 = events.first().unwrap();
    assert_eq!(ev0.component, "xmldsig");
    assert_eq!(ev0.operation, "verify");
    assert!(ev0.succeeded);
    assert_eq!(ev0.stage, "accepted");
    assert_eq!(
        ev0.signer_thumbprint_sha256.as_deref(),
        Some(expected_thumb.as_str())
    );

    let ev1 = events.get(1).unwrap();
    assert_eq!(ev1.component, "xmldsig");
    assert!(!ev1.succeeded);
    assert_eq!(ev1.stage, "verify");
    assert!(ev1.signer_thumbprint_sha256.is_none());
    assert!(ev1.failure_code.is_some());

    let ev2 = events.get(2).unwrap();
    assert_eq!(ev2.component, "xmlenc");
    assert_eq!(ev2.operation, "decrypt");
    assert!(ev2.succeeded);
    assert_eq!(ev2.algorithm_uri, Some(AES_256_GCM_URI));

    let ev3 = events.get(3).unwrap();
    assert_eq!(ev3.component, "xmlenc");
    assert_eq!(ev3.operation, "decrypt");
    assert!(!ev3.succeeded);
    assert_eq!(ev3.stage, "decrypt");

    let ev4 = events.get(4).unwrap();
    assert_eq!(ev4.component, "xmlenc");
    assert_eq!(ev4.operation, "decrypt-detached");
    assert!(ev4.succeeded);
    assert_eq!(ev4.algorithm_uri, Some(AES_256_GCM_URI));

    let ev5 = events.get(5).unwrap();
    assert_eq!(ev5.component, "xmlenc");
    assert_eq!(ev5.operation, "decrypt-detached");
    assert!(!ev5.succeeded);
    assert_eq!(ev5.stage, "decrypt");
}

#[test]
fn x509_policy_preparses_crls_bounds_lru_leaf_cache_and_rechecks_freshness() {
    let root_key =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let root_der = make_cert_der(
        10,
        "M28 Root CA",
        "M28 Root CA",
        &root_key,
        &root_key,
        true,
        KU_KEY_CERT_SIGN | KU_CRL_SIGN,
        NOT_BEFORE,
        NOT_AFTER,
    );

    let untrusted_root_key =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let make_leaf = |serial: u64, cn: &str, issuer_cn: &str, issuer_key: &AwsLcEcdsaSigner| {
        let k = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
        make_cert_der(
            serial,
            cn,
            issuer_cn,
            &k,
            issuer_key,
            false,
            KU_DIGITAL_SIGNATURE,
            NOT_BEFORE,
            NOT_AFTER,
        )
    };

    let leaf1 = make_leaf(101, "Leaf-1", "M28 Root CA", &root_key);
    let leaf2 = make_leaf(102, "Leaf-2", "M28 Root CA", &root_key);
    let leaf3 = make_leaf(103, "Leaf-3", "M28 Root CA", &root_key);
    let leaf_revoked = make_leaf(104, "Leaf-Revoked", "M28 Root CA", &root_key);
    let leaf_untrusted = make_leaf(105, "Leaf-Untrusted", "Evil Root CA", &untrusted_root_key);

    let crl_der = make_crl_der(
        "M28 Root CA",
        &root_key,
        BASE_TIME - 3_600,
        BASE_TIME + 3_600,
        &[104],
    );

    let policy = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der.clone()],
        offline_crls_der: vec![crl_der],
        revocation_policy: X509RevocationPolicy::OfflineCrls,
        evaluation_time_unix: Some(BASE_TIME),
        max_cached_leaf_certificates: 2,
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();

    // 1. Untrusted leaf fails and NEVER enters the leaf cache.
    assert!(
        policy
            .validate_certificate_der(&leaf_untrusted, &[])
            .is_err()
    );
    assert_eq!(policy.cached_leaf_count(), 0);

    // 2. Revoked leaf fails with CXML_TRUST_CERT_REVOKED and NEVER enters the leaf cache.
    let rev_err = policy
        .validate_certificate_der(&leaf_revoked, &[])
        .unwrap_err();
    assert_eq!(rev_err.code, "CXML_TRUST_CERT_REVOKED");
    assert_eq!(policy.cached_leaf_count(), 0);

    // 3. Valid leaves populate bounded LRU cache up to max_cached_leaf_certificates == 2.
    assert!(policy.validate_certificate_der(&leaf1, &[]).is_ok());
    assert_eq!(policy.cached_leaf_count(), 1);
    assert!(policy.validate_certificate_der(&leaf2, &[]).is_ok());
    assert_eq!(policy.cached_leaf_count(), 2);

    // Promote leaf1 to MRU, then insert leaf3 -> cache remains strictly bounded at 2.
    assert!(policy.validate_certificate_der(&leaf1, &[]).is_ok());
    assert!(policy.validate_certificate_der(&leaf3, &[]).is_ok());
    assert_eq!(policy.cached_leaf_count(), 2);

    // 4. Cached leaf1 MUST still fail when evaluation time advances past CRL nextUpdate!
    let stale_err = policy
        .validate_certificate_der_at(&leaf1, &[], BASE_TIME + 7_200)
        .unwrap_err();
    assert_eq!(stale_err.kind, XmlSecurityFailureKind::UntrustedSigner);
    assert_eq!(stale_err.code, "CXML_TRUST_REVOCATION_STALE");

    // 5. Even with NoCheck revocation, cached leaf1 MUST fail when expired at eval time!
    let no_rev_policy = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der],
        revocation_policy: X509RevocationPolicy::NoCheck,
        evaluation_time_unix: Some(BASE_TIME),
        max_cached_leaf_certificates: 2,
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();
    assert!(no_rev_policy.validate_certificate_der(&leaf1, &[]).is_ok());
    assert_eq!(no_rev_policy.cached_leaf_count(), 1);
    let exp_err = no_rev_policy
        .validate_certificate_der_at(&leaf1, &[], NOT_AFTER + 3_600)
        .unwrap_err();
    assert_eq!(exp_err.code, "CXML_TRUST_CERT_EXPIRED");
}

#[derive(Debug)]
struct PanickingXmlAuditSink;

impl corexml_crypto::XmlSecurityAuditSink for PanickingXmlAuditSink {
    #[allow(clippy::panic)]
    fn record(&self, _event: &corexml_crypto::XmlSecurityAuditEvent) {
        panic!("simulated XmlSecurityAuditSink panic must be isolated");
    }
}

#[test]
fn parity_1521_1522_1497_required_key_usage_ec_curves_audit_isolation_and_raw_sig() {
    use corexml_crypto::{
        EcCurve, X509RequiredKeyUsage, XmlKeyInfo, XmlTrustPolicy, sign_raw_bytes,
        verify_raw_signature_with_key,
    };

    const KU_CRL_SIGN_ONLY: u8 = 0x02; // bit 6 (cRLSign) only, without bit 0 (digitalSignature)
    let root_key =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let root_der = make_cert_der(
        1,
        "Usage Root CA",
        "Usage Root CA",
        &root_key,
        &root_key,
        true,
        KU_KEY_CERT_SIGN | KU_CRL_SIGN,
        NOT_BEFORE,
        NOT_AFTER,
    );
    let crl_issuer_key =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let crl_issuer_der = make_cert_der(
        2,
        "CRL-Only Issuer",
        "Usage Root CA",
        &crl_issuer_key,
        &root_key,
        false,
        KU_CRL_SIGN_ONLY,
        NOT_BEFORE,
        NOT_AFTER,
    );

    let policy = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der.clone()],
        revocation_policy: X509RevocationPolicy::NoCheck,
        evaluation_time_unix: Some(BASE_TIME),
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();

    let ki = XmlKeyInfo::from_certificates(vec![crl_issuer_der.clone()]);
    // CRL-only cert succeeds for CrlSign, fails for DigitalSignature even AFTER caching CrlSign!
    assert!(
        policy
            .resolve_verification_keys_for_usage(&ki, X509RequiredKeyUsage::CrlSign)
            .is_ok()
    );
    assert_eq!(policy.cached_leaf_count(), 1);
    let ds_err = policy
        .resolve_verification_keys_for_usage(&ki, X509RequiredKeyUsage::DigitalSignature)
        .unwrap_err();
    assert_eq!(ds_err.code, "CXML_TRUST_KEY_USAGE_INVALID");
    assert_eq!(policy.cached_leaf_count(), 1);

    // allowed_ec_curves rejects P-256 when only P-384 is permitted.
    let p384_only = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![root_der],
        revocation_policy: X509RevocationPolicy::NoCheck,
        evaluation_time_unix: Some(BASE_TIME),
        allowed_ec_curves: vec![EcCurve::P384],
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();
    let curve_err = p384_only
        .resolve_verification_keys_for_usage(&ki, X509RequiredKeyUsage::CrlSign)
        .unwrap_err();
    assert_eq!(curve_err.code, "CXML_TRUST_ALGORITHM_UNSUPPORTED");

    // Shared raw sign/verify helpers (#1497) roundtrip both fixed P1363 and ASN.1 DER ECDSA.
    let p384_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let pk = p384_signer.public_key();
    let msg = b"canonical-raw-payload";
    let raw_sig = sign_raw_bytes(&p384_signer, msg, false).unwrap();
    verify_raw_signature_with_key(
        &pk,
        XmlSignatureAlgorithm::EcdsaP384Sha384,
        2048,
        msg,
        &raw_sig,
        false,
    )
    .unwrap();
    let der_sig = sign_raw_bytes(&p384_signer, msg, true).unwrap();
    verify_raw_signature_with_key(
        &pk,
        XmlSignatureAlgorithm::EcdsaP384Sha384,
        2048,
        msg,
        &der_sig,
        true,
    )
    .unwrap();
    assert!(
        verify_raw_signature_with_key(
            &pk,
            XmlSignatureAlgorithm::EcdsaP384Sha384,
            2048,
            b"tampered",
            &der_sig,
            true,
        )
        .is_err()
    );

    // Panicking XmlSecurityAuditSink is isolated during XMLDSig verify (#1522).
    let signed = sign_enveloped_xml(
        b"<Doc/>",
        None,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &p384_signer,
    )
    .unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![pk]);
    let panic_sink = PanickingXmlAuditSink;
    let verified = verify_xml_signature_with_audit(
        signed.as_slice(),
        &XmlSignatureProfile::strict_classical_enveloped(),
        &trust,
        None,
        None,
        Some(&panic_sink),
    );
    assert!(verified.is_ok());
}
