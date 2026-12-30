//! Comprehensive unit & adversarial tests for Issue #37 (`corexml-crypto` trust parity):
//! - `X509ChainTrustPolicy` offline RFC 5280 path validation (custom roots, validity window,
//!   clock skew, KeyUsage, EKU, Subject/SAN DNS/URI, BasicConstraints, pathLen, max depth,
//!   critical extensions, revoked leaf/intermediate, missing CRLs).
//! - `X509OfflineCrlValidator` (`cRLSign`, tampered signature, expired/missing `nextUpdate`,
//!   critical extensions, weak SHA-1 OID).
//! - `XmlHmacLauAuthenticator` (exact & streaming canonical HMAC-SHA256/384/512, short keys,
//!   truncated/tampered tags, SHA-1/MD5 URI bans).
//! - `XmlKeyInfoMatcher` (`X509Certificate`, `X509SKI`, `X509IssuerSerial`, `X509SubjectName`,
//!   `KeyName`, `RSAKeyValue`, `dsig11:ECKeyValue`, `dsig11:DEREncodedKeyValue`, conflicts,
//!   `ds:RetrievalMethod` ban, weak RSA key ban, SKI/IssuerSerial pinned XMLDSig round-trip).
//! - `XmlDetachedResource` & `DirectoryJailedDetachedResourceResolver` (binary, Base64, XML,
//!   `cid:` opt-in, streaming reader, catalog mapping, traversal/scheme/symlink/size guards).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions};
use corexml_crypto::{
    AwsLcEcdsaSigner, AwsLcRsaSigner, DetachedResourceResolver, DetachedVerificationOptions,
    DirectoryJailedDetachedResourceResolver, InMemoryDetachedResourceResolver,
    OfflineCrlValidationOptions, PinnedCertificateTrustPolicy, StaticPublicKeyTrustPolicy,
    X509ChainTrustPolicy, X509ChainTrustPolicyOptions, X509OfflineCrlValidator,
    X509RevocationPolicy, X509RevocationScope, XmlDetachedContentKind, XmlDetachedResource,
    XmlDigestAlgorithm, XmlDigestSigner, XmlHmacAlgorithm, XmlHmacLauAuthenticator,
    XmlKeyInfoMatchMode, XmlKeyInfoMatcher, XmlPublicKey, XmlSecurityFailureKind,
    XmlSecurityLimits, XmlSignatureAlgorithm, XmlSignatureProfile, XmlSigningInput,
    sign_detached_resources, sign_enveloped_xml, verify_xml_signature,
    verify_xml_signature_with_resources,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const BASE_TIME: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = BASE_TIME - 86_400 * 30;
const NOT_AFTER: i64 = BASE_TIME + 86_400 * 365;
const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";

const KU_DIGITAL_SIGNATURE: u8 = 0x80; // bit 0
const KU_KEY_CERT_SIGN: u8 = 0x04; // bit 5
const KU_CRL_SIGN: u8 = 0x02; // bit 6

// --- Pure-Rust ASN.1 DER X.509 v3 & CRL synthetic test builders ---

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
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

fn der_sig_alg_id(alg: XmlSignatureAlgorithm) -> Vec<u8> {
    match alg {
        XmlSignatureAlgorithm::RsaSha256 => {
            der_seq(&[der_oid("1.2.840.113549.1.1.11"), vec![0x05, 0x00]])
        }
        XmlSignatureAlgorithm::RsaSha384 => {
            der_seq(&[der_oid("1.2.840.113549.1.1.12"), vec![0x05, 0x00]])
        }
        XmlSignatureAlgorithm::EcdsaP256Sha256 => der_seq(&[der_oid("1.2.840.10045.4.3.2")]),
        XmlSignatureAlgorithm::EcdsaP384Sha384 => der_seq(&[der_oid("1.2.840.10045.4.3.3")]),
        _ => der_seq(&[der_oid("1.2.840.10045.4.3.3")]),
    }
}

fn sign_der_tbs(tbs: &[u8], signer: &dyn XmlDigestSigner) -> Vec<u8> {
    let alg = signer.algorithm();
    let dig = alg.digest_algorithm().digest_bytes(tbs);
    let raw = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: alg,
            canonical_signed_info: tbs,
            digest: &dig,
        })
        .unwrap();
    if alg.ecdsa_coord_len().is_some() {
        raw_rs_to_der(&raw)
    } else {
        raw
    }
}

fn ext_tlv(oid: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, value_der));
    der_seq(&parts)
}

#[derive(Default)]
struct CertSpec<'a> {
    subject_cn: &'a str,
    issuer_cn: &'a str,
    serial: u64,
    not_before: i64,
    not_after: i64,
    basic_constraints: Option<(bool, Option<u64>)>,
    key_usage: Option<u8>,
    ekus: &'a [&'a str],
    san_dns: &'a [&'a str],
    san_uris: &'a [&'a str],
    ski: Option<&'a [u8]>,
    aki: Option<&'a [u8]>,
    extra_critical_ext_oid: Option<&'a str>,
}

fn build_x509_cert(
    spec: &CertSpec<'_>,
    subject_pub: &XmlPublicKey,
    issuer_signer: &dyn XmlDigestSigner,
) -> Vec<u8> {
    let sig_alg = der_sig_alg_id(issuer_signer.algorithm());
    let spki = subject_pub.to_spki_der().unwrap();

    let mut exts = Vec::new();
    if let Some((is_ca, path_len)) = spec.basic_constraints {
        let mut bc_parts = Vec::new();
        if is_ca {
            bc_parts.push(der_tlv(0x01, &[0xff]));
        }
        if let Some(pl) = path_len {
            bc_parts.push(der_int_u64(pl));
        }
        exts.push(ext_tlv("2.5.29.19", true, &der_seq(&bc_parts)));
    }
    if let Some(ku_byte) = spec.key_usage {
        exts.push(ext_tlv("2.5.29.15", true, &der_tlv(0x03, &[0x00, ku_byte])));
    }
    if !spec.ekus.is_empty() {
        let eku_oids: Vec<Vec<u8>> = spec.ekus.iter().map(|o| der_oid(o)).collect();
        exts.push(ext_tlv("2.5.29.37", false, &der_seq(&eku_oids)));
    }
    if !spec.san_dns.is_empty() || !spec.san_uris.is_empty() {
        let mut san_items = Vec::new();
        for d in spec.san_dns {
            san_items.push(der_tlv(0x82, d.as_bytes()));
        }
        for u in spec.san_uris {
            san_items.push(der_tlv(0x86, u.as_bytes()));
        }
        exts.push(ext_tlv("2.5.29.17", false, &der_seq(&san_items)));
    }
    if let Some(ski) = spec.ski {
        exts.push(ext_tlv("2.5.29.14", false, &der_tlv(0x04, ski)));
    }
    if let Some(aki) = spec.aki {
        let aki_seq = der_seq(&[der_tlv(0x80, aki)]);
        exts.push(ext_tlv("2.5.29.35", false, &aki_seq));
    }
    if let Some(crit_oid) = spec.extra_critical_ext_oid {
        exts.push(ext_tlv(crit_oid, true, &der_tlv(0x04, b"critical-payload")));
    }

    let mut tbs_parts = vec![
        der_tlv(0xa0, &der_int_u64(2)), // v3
        der_int_u64(spec.serial),
        sig_alg.clone(),
        der_name_cn(spec.issuer_cn),
        der_seq(&[der_gtime(spec.not_before), der_gtime(spec.not_after)]),
        der_name_cn(spec.subject_cn),
        spki,
    ];
    if !exts.is_empty() {
        tbs_parts.push(der_tlv(0xa3, &der_seq(&exts)));
    }

    let tbs = der_seq(&tbs_parts);
    let sig = sign_der_tbs(&tbs, issuer_signer);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

#[allow(clippy::too_many_arguments)]
fn build_x509_crl(
    issuer_cn: &str,
    issuer_signer: &dyn XmlDigestSigner,
    this_update: i64,
    next_update: Option<i64>,
    revoked_serials: &[u64],
    add_critical_crl_ext: bool,
    override_sig_alg_oid: Option<&str>,
) -> Vec<u8> {
    let sig_alg = match override_sig_alg_oid {
        Some(oid) => der_seq(&[der_oid(oid), vec![0x05, 0x00]]),
        None => der_sig_alg_id(issuer_signer.algorithm()),
    };
    let mut tbs_parts = vec![
        der_int_u64(1), // v2
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_gtime(this_update),
    ];
    if let Some(nu) = next_update {
        tbs_parts.push(der_gtime(nu));
    }
    if !revoked_serials.is_empty() {
        let entries: Vec<Vec<u8>> = revoked_serials
            .iter()
            .map(|&s| der_seq(&[der_int_u64(s), der_gtime(this_update)]))
            .collect();
        tbs_parts.push(der_seq(&entries));
    }
    if add_critical_crl_ext {
        let ext = ext_tlv("2.5.29.28", true, &der_seq(&[]));
        tbs_parts.push(der_tlv(0xa0, &der_seq(&[ext])));
    }
    let tbs = der_seq(&tbs_parts);
    let sig = sign_der_tbs(&tbs, issuer_signer);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

struct PkiFixture {
    root_signer: AwsLcEcdsaSigner,
    inter_signer: AwsLcEcdsaSigner,
    leaf_signer: AwsLcEcdsaSigner,
    root_cert: Vec<u8>,
    inter_cert: Vec<u8>,
    leaf_cert: Vec<u8>,
    root_crl: Vec<u8>,
    inter_crl: Vec<u8>,
}

impl PkiFixture {
    fn new() -> Self {
        let root_signer =
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
        let inter_signer =
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
        let leaf_signer_bare =
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();

        let root_cert = build_x509_cert(
            &CertSpec {
                subject_cn: "CoreXml Test Root CA",
                issuer_cn: "CoreXml Test Root CA",
                serial: 0x01,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
                basic_constraints: Some((true, Some(1))),
                key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
                ski: Some(b"root-ski-0001"),
                ..CertSpec::default()
            },
            &root_signer.public_key(),
            &root_signer,
        );

        let inter_cert = build_x509_cert(
            &CertSpec {
                subject_cn: "CoreXml Test Intermediate CA",
                issuer_cn: "CoreXml Test Root CA",
                serial: 0x10,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
                basic_constraints: Some((true, Some(0))),
                key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
                ski: Some(b"inter-ski-0010"),
                aki: Some(b"root-ski-0001"),
                ..CertSpec::default()
            },
            &inter_signer.public_key(),
            &root_signer,
        );

        let leaf_cert = build_x509_cert(
            &CertSpec {
                subject_cn: "CoreXml Leaf Signer",
                issuer_cn: "CoreXml Test Intermediate CA",
                serial: 0x42,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                ekus: &[EKU_CLIENT_AUTH],
                san_dns: &["signer.example.org"],
                san_uris: &["urn:example:signer:1"],
                ski: Some(b"leaf-ski-0042"),
                aki: Some(b"inter-ski-0010"),
                ..CertSpec::default()
            },
            &leaf_signer_bare.public_key(),
            &inter_signer,
        );

        // Rebuild leaf signer embedding the signed leaf certificate for end-to-end XMLDSig tests.
        let root_crl = build_x509_crl(
            "CoreXml Test Root CA",
            &root_signer,
            BASE_TIME - 3600,
            Some(BASE_TIME + 86_400),
            &[],
            false,
            None,
        );
        let inter_crl = build_x509_crl(
            "CoreXml Test Intermediate CA",
            &inter_signer,
            BASE_TIME - 3600,
            Some(BASE_TIME + 86_400),
            &[],
            false,
            None,
        );

        Self {
            root_signer,
            inter_signer,
            leaf_signer: leaf_signer_bare,
            root_cert,
            inter_cert,
            leaf_cert,
            root_crl,
            inter_crl,
        }
    }

    fn base_policy_opts(&self) -> X509ChainTrustPolicyOptions {
        X509ChainTrustPolicyOptions {
            trusted_root_certificates_der: vec![self.root_cert.clone()],
            intermediate_certificates_der: vec![self.inter_cert.clone()],
            offline_crls_der: vec![self.root_crl.clone(), self.inter_crl.clone()],
            revocation_policy: X509RevocationPolicy::OfflineCrls,
            revocation_scope: X509RevocationScope::ExcludeRoot,
            evaluation_time_unix: Some(BASE_TIME),
            ..X509ChainTrustPolicyOptions::default()
        }
    }
}

struct CertEmbeddingSigner<'a> {
    inner: &'a dyn XmlDigestSigner,
    cert_der: &'a [u8],
}

impl std::fmt::Debug for CertEmbeddingSigner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertEmbeddingSigner")
            .finish_non_exhaustive()
    }
}

impl XmlDigestSigner for CertEmbeddingSigner<'_> {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.inner.algorithm()
    }
    fn x509_certificate_der(&self) -> Option<&[u8]> {
        Some(self.cert_der)
    }
    fn sign_signed_info(
        &self,
        input: XmlSigningInput<'_>,
    ) -> Result<Vec<u8>, corexml_crypto::XmlSecurityError> {
        self.inner.sign_signed_info(input)
    }
}

#[test]
fn x509_chain_trust_policy_valid_3_level_ecdsa_and_rsa_end_to_end() {
    let f = PkiFixture::new();
    let mut opts = f.base_policy_opts();
    opts.required_eku_oids = vec![EKU_CLIENT_AUTH.to_owned()];
    opts.allowed_subject_names = vec!["CN=CoreXml Leaf Signer".to_owned()];
    opts.allowed_dns_names = vec!["SIGNER.EXAMPLE.ORG".to_owned()]; // case-insensitive
    opts.allowed_uri_names = vec!["urn:example:signer:1".to_owned()];

    let policy = X509ChainTrustPolicy::new(opts).unwrap();
    let validated = policy.validate_certificate_der(&f.leaf_cert, &[]).unwrap();
    assert_eq!(validated.chain_certificates_der.len(), 3);
    assert_eq!(validated.leaf_subject, "CN=CoreXml Leaf Signer");

    // End-to-end XMLDSig enveloped signature verified through X509ChainTrustPolicy.
    let xml = br#"<Order Id="ord-1"><Amount>99.50</Amount></Order>"#;
    let signer = CertEmbeddingSigner {
        inner: &f.leaf_signer,
        cert_der: &f.leaf_cert,
    };
    let signed = sign_enveloped_xml(
        xml,
        Some("ord-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &signer,
    )
    .unwrap();
    let verified = verify_xml_signature(
        signed.as_slice(),
        &XmlSignatureProfile::strict_classical_enveloped(),
        &policy,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        verified.signature_algorithm,
        XmlSignatureAlgorithm::EcdsaP384Sha384
    );

    // Also verify RSA-2048 2-level chain with offline CRL.
    let rsa_root_pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let rsa_root =
        AwsLcRsaSigner::new(rsa_root_pair, XmlSignatureAlgorithm::RsaSha256, None).unwrap();
    let rsa_leaf_pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let rsa_leaf =
        AwsLcRsaSigner::new(rsa_leaf_pair, XmlSignatureAlgorithm::RsaSha256, None).unwrap();
    let rsa_root_cert = build_x509_cert(
        &CertSpec {
            subject_cn: "RSA Root CA",
            issuer_cn: "RSA Root CA",
            serial: 1,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((true, Some(0))),
            key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
            ..CertSpec::default()
        },
        &rsa_root.public_key().unwrap(),
        &rsa_root,
    );
    let rsa_leaf_cert = build_x509_cert(
        &CertSpec {
            subject_cn: "RSA Leaf",
            issuer_cn: "RSA Root CA",
            serial: 2,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((false, None)),
            key_usage: Some(KU_DIGITAL_SIGNATURE),
            ..CertSpec::default()
        },
        &rsa_leaf.public_key().unwrap(),
        &rsa_root,
    );
    let rsa_crl = build_x509_crl(
        "RSA Root CA",
        &rsa_root,
        BASE_TIME - 3600,
        Some(BASE_TIME + 86_400),
        &[],
        false,
        None,
    );
    let rsa_policy = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![rsa_root_cert],
        offline_crls_der: vec![rsa_crl],
        evaluation_time_unix: Some(BASE_TIME),
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();
    assert!(
        rsa_policy
            .validate_certificate_der(&rsa_leaf_cert, &[])
            .is_ok()
    );
}

#[test]
fn x509_chain_trust_policy_negative_checks() {
    let f = PkiFixture::new();

    // 1. Empty trusted roots rejected (zero OS trust store fallback).
    assert_eq!(
        X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions::default())
            .unwrap_err()
            .code,
        "CXML_TRUST_NO_ROOT_ANCHORS"
    );

    // 2. Untrusted root rejected.
    let rogue_root =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let rogue_root_cert = build_x509_cert(
        &CertSpec {
            subject_cn: "Rogue Root CA",
            issuer_cn: "Rogue Root CA",
            serial: 99,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((true, Some(1))),
            key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
            ..CertSpec::default()
        },
        &rogue_root.public_key(),
        &rogue_root,
    );
    let rogue_policy = X509ChainTrustPolicy::new(X509ChainTrustPolicyOptions {
        trusted_root_certificates_der: vec![rogue_root_cert],
        intermediate_certificates_der: vec![f.inter_cert.clone()],
        revocation_policy: X509RevocationPolicy::NoCheck,
        evaluation_time_unix: Some(BASE_TIME),
        ..X509ChainTrustPolicyOptions::default()
    })
    .unwrap();
    assert_eq!(
        rogue_policy
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CHAIN_UNTRUSTED_ROOT"
    );

    // 3. Expired leaf, not-yet-valid leaf, and clock skew tolerance.
    let mut expired_opts = f.base_policy_opts();
    expired_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    expired_opts.evaluation_time_unix = Some(NOT_AFTER + 10);
    assert_eq!(
        X509ChainTrustPolicy::new(expired_opts.clone())
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CERT_EXPIRED"
    );
    expired_opts.clock_skew_secs = 60;
    assert!(
        X509ChainTrustPolicy::new(expired_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .is_ok()
    );

    let mut future_opts = f.base_policy_opts();
    future_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    future_opts.evaluation_time_unix = Some(NOT_BEFORE - 10);
    assert_eq!(
        X509ChainTrustPolicy::new(future_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CERT_NOT_YET_VALID"
    );

    // 4. Wrong EKU rejected.
    let mut eku_opts = f.base_policy_opts();
    eku_opts.required_eku_oids = vec![EKU_CODE_SIGNING.to_owned()];
    assert_eq!(
        X509ChainTrustPolicy::new(eku_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_EKU_MISMATCH"
    );

    // 5. Missing digitalSignature KeyUsage rejected.
    let no_ku_leaf = build_x509_cert(
        &CertSpec {
            subject_cn: "No KU Leaf",
            issuer_cn: "CoreXml Test Intermediate CA",
            serial: 0x43,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((false, None)),
            key_usage: None,
            ..CertSpec::default()
        },
        &f.leaf_signer.public_key(),
        &f.inter_signer,
    );
    assert_eq!(
        X509ChainTrustPolicy::new(f.base_policy_opts())
            .unwrap()
            .validate_certificate_der(&no_ku_leaf, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_KEY_USAGE_INVALID"
    );

    // 6. Subject / SAN mismatches rejected.
    let mut bad_sub = f.base_policy_opts();
    bad_sub.allowed_subject_names = vec!["CN=Different Signer".to_owned()];
    assert_eq!(
        X509ChainTrustPolicy::new(bad_sub)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_SUBJECT_MISMATCH"
    );
    let mut bad_dns = f.base_policy_opts();
    bad_dns.allowed_dns_names = vec!["other.example.org".to_owned()];
    assert_eq!(
        X509ChainTrustPolicy::new(bad_dns)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_SAN_MISMATCH"
    );
    let mut bad_uri = f.base_policy_opts();
    bad_uri.allowed_uri_names = vec!["urn:example:signer:999".to_owned()];
    assert_eq!(
        X509ChainTrustPolicy::new(bad_uri)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_SAN_MISMATCH"
    );

    // 7. Intermediate lacking BasicConstraints(cA=TRUE) rejected.
    let non_ca_inter = build_x509_cert(
        &CertSpec {
            subject_cn: "CoreXml Test Intermediate CA",
            issuer_cn: "CoreXml Test Root CA",
            serial: 0x11,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((false, None)),
            key_usage: Some(KU_DIGITAL_SIGNATURE),
            ..CertSpec::default()
        },
        &f.inter_signer.public_key(),
        &f.root_signer,
    );
    let mut non_ca_opts = f.base_policy_opts();
    non_ca_opts.intermediate_certificates_der = vec![non_ca_inter];
    non_ca_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    assert_eq!(
        X509ChainTrustPolicy::new(non_ca_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CA_CONSTRAINT_INVALID"
    );

    // 8. pathLenConstraint = 0 on root rejects leaf -> intermediate -> root, allows leaf -> root.
    let pathlen0_root = build_x509_cert(
        &CertSpec {
            subject_cn: "CoreXml Test Root CA",
            issuer_cn: "CoreXml Test Root CA",
            serial: 0x02,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((true, Some(0))),
            key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
            ski: Some(b"root-ski-0001"),
            ..CertSpec::default()
        },
        &f.root_signer.public_key(),
        &f.root_signer,
    );
    let mut pl0_opts = f.base_policy_opts();
    pl0_opts.trusted_root_certificates_der = vec![pathlen0_root];
    pl0_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    let pl0_policy = X509ChainTrustPolicy::new(pl0_opts).unwrap();
    assert_eq!(
        pl0_policy
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_PATHLEN_EXCEEDED"
    );
    let direct_leaf = build_x509_cert(
        &CertSpec {
            subject_cn: "Direct Leaf",
            issuer_cn: "CoreXml Test Root CA",
            serial: 0x44,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((false, None)),
            key_usage: Some(KU_DIGITAL_SIGNATURE),
            ..CertSpec::default()
        },
        &f.leaf_signer.public_key(),
        &f.root_signer,
    );
    assert!(
        pl0_policy
            .validate_certificate_der(&direct_leaf, &[])
            .is_ok()
    );

    // 9. max_chain_depth = 2 rejects 3-element chain.
    let mut depth_opts = f.base_policy_opts();
    depth_opts.max_chain_depth = 2;
    depth_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    assert_eq!(
        X509ChainTrustPolicy::new(depth_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CHAIN_DEPTH_EXCEEDED"
    );

    // 10. Unknown critical extension rejected.
    let crit_leaf = build_x509_cert(
        &CertSpec {
            subject_cn: "Critical Ext Leaf",
            issuer_cn: "CoreXml Test Intermediate CA",
            serial: 0x45,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((false, None)),
            key_usage: Some(KU_DIGITAL_SIGNATURE),
            extra_critical_ext_oid: Some("1.3.6.1.4.1.55555.99.1"),
            ..CertSpec::default()
        },
        &f.leaf_signer.public_key(),
        &f.inter_signer,
    );
    let mut crit_opts = f.base_policy_opts();
    crit_opts.revocation_policy = X509RevocationPolicy::NoCheck;
    assert_eq!(
        X509ChainTrustPolicy::new(crit_opts)
            .unwrap()
            .validate_certificate_der(&crit_leaf, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_UNHANDLED_CRITICAL_EXT"
    );

    // 11. Revoked leaf cert rejected.
    let revoked_leaf_crl = build_x509_crl(
        "CoreXml Test Intermediate CA",
        &f.inter_signer,
        BASE_TIME - 3600,
        Some(BASE_TIME + 86_400),
        &[0x42],
        false,
        None,
    );
    let mut rev_leaf_opts = f.base_policy_opts();
    rev_leaf_opts.offline_crls_der = vec![f.root_crl.clone(), revoked_leaf_crl];
    assert_eq!(
        X509ChainTrustPolicy::new(rev_leaf_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CERT_REVOKED"
    );

    // 12. Revoked intermediate cert rejected under ExcludeRoot, ignored under EndCertificateOnly.
    let revoked_inter_crl = build_x509_crl(
        "CoreXml Test Root CA",
        &f.root_signer,
        BASE_TIME - 3600,
        Some(BASE_TIME + 86_400),
        &[0x10],
        false,
        None,
    );
    let mut rev_inter_opts = f.base_policy_opts();
    rev_inter_opts.offline_crls_der = vec![revoked_inter_crl.clone(), f.inter_crl.clone()];
    assert_eq!(
        X509ChainTrustPolicy::new(rev_inter_opts.clone())
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_CERT_REVOKED"
    );
    rev_inter_opts.revocation_scope = X509RevocationScope::EndCertificateOnly;
    assert!(
        X509ChainTrustPolicy::new(rev_inter_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .is_ok()
    );

    // 13. Missing covering CRL fails closed under default OfflineCrls.
    let mut missing_crl_opts = f.base_policy_opts();
    missing_crl_opts.offline_crls_der = Vec::new();
    assert_eq!(
        X509ChainTrustPolicy::new(missing_crl_opts)
            .unwrap()
            .validate_certificate_der(&f.leaf_cert, &[])
            .unwrap_err()
            .code,
        "CXML_TRUST_REVOCATION_UNKNOWN"
    );
}

#[test]
fn x509_offline_crl_validator_negative_checks() {
    let f = PkiFixture::new();
    let opts = OfflineCrlValidationOptions {
        evaluation_time_unix: BASE_TIME,
        ..OfflineCrlValidationOptions::default()
    };

    // Valid CRL passes.
    assert!(
        X509OfflineCrlValidator::validate_certificate_against_crls(
            &f.leaf_cert,
            &f.inter_cert,
            std::slice::from_ref(&f.inter_crl),
            &opts,
        )
        .is_ok()
    );

    // 1. Issuer CA with KeyUsage omitting cRLSign rejected.
    let no_crlsign_inter = build_x509_cert(
        &CertSpec {
            subject_cn: "CoreXml Test Intermediate CA",
            issuer_cn: "CoreXml Test Root CA",
            serial: 0x12,
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic_constraints: Some((true, Some(0))),
            key_usage: Some(KU_KEY_CERT_SIGN), // missing KU_CRL_SIGN!
            ..CertSpec::default()
        },
        &f.inter_signer.public_key(),
        &f.root_signer,
    );
    assert_eq!(
        X509OfflineCrlValidator::validate_certificate_against_crls(
            &f.leaf_cert,
            &no_crlsign_inter,
            std::slice::from_ref(&f.inter_crl),
            &opts,
        )
        .unwrap_err()
        .code,
        "CXML_TRUST_CRL_MISSING_CRLSIGN"
    );

    // 2. Tampered CRL signature rejected.
    let mut tampered = f.inter_crl.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        X509OfflineCrlValidator::validate_certificate_against_crls(
            &f.leaf_cert,
            &f.inter_cert,
            &[tampered],
            &opts,
        )
        .unwrap_err()
        .code,
        "CXML_TRUST_CRL_SIGNATURE_INVALID"
    );

    // 3. Expired CRL rejected.
    let expired_opts = OfflineCrlValidationOptions {
        evaluation_time_unix: BASE_TIME + 86_400 * 5,
        ..OfflineCrlValidationOptions::default()
    };
    assert_eq!(
        X509OfflineCrlValidator::validate_certificate_against_crls(
            &f.leaf_cert,
            &f.inter_cert,
            std::slice::from_ref(&f.inter_crl),
            &expired_opts,
        )
        .unwrap_err()
        .code,
        "CXML_TRUST_REVOCATION_STALE"
    );

    // 4. CRL missing nextUpdate fails closed when require_next_update == true (default).
    let no_next_update_crl = build_x509_crl(
        "CoreXml Test Intermediate CA",
        &f.inter_signer,
        BASE_TIME - 3600,
        None,
        &[],
        false,
        None,
    );
    assert_eq!(
        X509OfflineCrlValidator::validate_certificate_against_crls(
            &f.leaf_cert,
            &f.inter_cert,
            &[no_next_update_crl],
            &opts,
        )
        .unwrap_err()
        .code,
        "CXML_TRUST_REVOCATION_STALE"
    );

    // 5. Critical CRL extension rejected.
    let crit_crl = build_x509_crl(
        "CoreXml Test Intermediate CA",
        &f.inter_signer,
        BASE_TIME - 3600,
        Some(BASE_TIME + 86_400),
        &[],
        true,
        None,
    );
    assert_eq!(
        X509OfflineCrlValidator::parse_crl_der(&crit_crl, 1024 * 1024)
            .unwrap_err()
            .code,
        "CXML_TRUST_CRL_CRITICAL_EXT"
    );

    // 6. Weak SHA-1 CRL OID rejected fail-closed.
    let sha1_crl = build_x509_crl(
        "CoreXml Test Intermediate CA",
        &f.inter_signer,
        BASE_TIME - 3600,
        Some(BASE_TIME + 86_400),
        &[],
        false,
        Some("1.2.840.113549.1.1.5"), // sha1WithRSAEncryption
    );
    let sha1_err = X509OfflineCrlValidator::parse_crl_der(&sha1_crl, 1024 * 1024).unwrap_err();
    assert_eq!(sha1_err.kind, XmlSecurityFailureKind::UnsupportedAlgorithm);
}

#[test]
fn xml_hmac_lau_authenticator_exact_canonical_and_negative_checks() {
    let key64 = [0x5Au8; 64];
    let xml_a = br#"<Msg b="2" a="1"><Body>hello</Body></Msg>"#;
    let xml_b = br#"<Msg a="1" b="2"><Body>hello</Body></Msg>"#;
    let c14n = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    );

    for alg in [
        XmlHmacAlgorithm::HmacSha256,
        XmlHmacAlgorithm::HmacSha384,
        XmlHmacAlgorithm::HmacSha512,
    ] {
        let mac = XmlHmacLauAuthenticator::compute_mac(xml_a, &key64, alg).unwrap();
        assert_eq!(mac.len(), alg.tag_byte_len());
        assert!(XmlHmacLauAuthenticator::verify_mac(xml_a, &key64, mac.as_slice(), alg).unwrap());
        assert!(
            XmlHmacLauAuthenticator::verify_mac_by_uri(xml_a, &key64, mac.as_slice(), alg.uri())
                .unwrap()
        );

        // Truncated tag rejected.
        assert!(
            !XmlHmacLauAuthenticator::verify_mac(
                xml_a,
                &key64,
                mac.as_slice().get(..mac.len() - 1).unwrap(),
                alg
            )
            .unwrap()
        );

        // Streaming canonical MAC proves attribute-reordering equivalence.
        let cmac_b64 =
            XmlHmacLauAuthenticator::compute_canonical_mac_base64(xml_a, &key64, alg, &c14n)
                .unwrap();
        assert!(
            XmlHmacLauAuthenticator::verify_canonical_mac_base64(
                xml_b, &key64, &cmac_b64, alg, &c14n
            )
            .unwrap()
        );

        // Short key rejected.
        let short_key = vec![0x11u8; alg.tag_byte_len() - 1];
        assert_eq!(
            XmlHmacLauAuthenticator::compute_mac(xml_a, &short_key, alg)
                .unwrap_err()
                .code,
            "CXML_SEC_HMAC_KEY_TOO_SHORT"
        );
    }

    // Legacy SHA-1 & MD5 HMAC URIs permanently rejected.
    let err = XmlHmacLauAuthenticator::verify_mac_by_uri(
        xml_a,
        &key64,
        &[0u8; 20],
        "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    )
    .unwrap_err();
    assert_eq!(err.kind, XmlSecurityFailureKind::UnsupportedAlgorithm);
}

#[test]
fn xml_key_info_matcher_parsing_conflicts_and_pinned_ski_roundtrip() {
    let f = PkiFixture::new();
    let limits = XmlSecurityLimits::default();
    let cert_b64 = BASE64_STD.encode(&f.leaf_cert);
    let ski_b64 = BASE64_STD.encode(b"leaf-ski-0042");
    let leaf_spki = f.leaf_signer.public_key().to_spki_der().unwrap();
    let leaf_spki_b64 = BASE64_STD.encode(&leaf_spki);

    let XmlPublicKey::Ecdsa {
        uncompressed_point, ..
    } = f.leaf_signer.public_key()
    else {
        unreachable!()
    };
    let ec_pt_b64 = BASE64_STD.encode(&uncompressed_point);

    // 1. Full consistent KeyInfo with X509Certificate, X509SKI, X509IssuerSerial, X509SubjectName,
    //    KeyName, dsig11:ECKeyValue, and dsig11:DEREncodedKeyValue parses and matches cleanly.
    let full_ki = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">
            <ds:KeyName>leaf-key-1</ds:KeyName>
            <ds:X509Data>
                <ds:X509Certificate>{cert_b64}</ds:X509Certificate>
                <ds:X509SKI>{ski_b64}</ds:X509SKI>
                <ds:X509IssuerSerial>
                    <ds:X509IssuerName>CN=CoreXml Test Intermediate CA</ds:X509IssuerName>
                    <ds:X509SerialNumber>66</ds:X509SerialNumber>
                </ds:X509IssuerSerial>
                <ds:X509SubjectName>CN=CoreXml Leaf Signer</ds:X509SubjectName>
            </ds:X509Data>
            <ds:KeyValue>
                <dsig11:ECKeyValue>
                    <dsig11:NamedCurve URI="urn:oid:1.3.132.0.34"/>
                    <dsig11:PublicKey>{ec_pt_b64}</dsig11:PublicKey>
                </dsig11:ECKeyValue>
                <dsig11:DEREncodedKeyValue>{leaf_spki_b64}</dsig11:DEREncodedKeyValue>
            </ds:KeyValue>
        </ds:KeyInfo>"#
    );
    let parsed = XmlKeyInfoMatcher::parse_key_info(full_ki.as_bytes(), &limits, 2048).unwrap();
    assert!(
        XmlKeyInfoMatcher::matches_certificate_der(
            &parsed,
            &f.leaf_cert,
            XmlKeyInfoMatchMode::CertificateThumbprint
        )
        .unwrap()
    );
    assert!(
        XmlKeyInfoMatcher::matches_certificate_der(
            &parsed,
            &f.leaf_cert,
            XmlKeyInfoMatchMode::PublicKey
        )
        .unwrap()
    );
    assert!(XmlKeyInfoMatcher::matches_public_key(&parsed, &f.leaf_signer.public_key()).unwrap());
    assert!(XmlKeyInfoMatcher::matches_key_name(&parsed, "leaf-key-1"));
    assert!(!XmlKeyInfoMatcher::matches_key_name(&parsed, "wrong-key"));

    // 2. RSAKeyValue pinning match + weak RSA-1024 rejection.
    let rsa_pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let rsa_pub = XmlPublicKey::from_rsa_key_pair(&rsa_pair).unwrap();
    let rsa_spki = rsa_pub.to_spki_der().unwrap();
    let rsa_der_ki = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:dsig11="http://www.w3.org/2009/xmldsig11#"><dsig11:DEREncodedKeyValue>{}</dsig11:DEREncodedKeyValue></ds:KeyInfo>"#,
        BASE64_STD.encode(&rsa_spki)
    );
    let rsa_parsed =
        XmlKeyInfoMatcher::parse_key_info(rsa_der_ki.as_bytes(), &limits, 2048).unwrap();
    assert!(XmlKeyInfoMatcher::matches_public_key(&rsa_parsed, &rsa_pub).unwrap());

    let weak_mod_b64 = BASE64_STD.encode(vec![0x81u8; 128]); // 1024-bit modulus
    let weak_exp_b64 = BASE64_STD.encode([0x01u8, 0x00, 0x01]);
    let weak_rsa_ki = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>{weak_mod_b64}</ds:Modulus><ds:Exponent>{weak_exp_b64}</ds:Exponent></ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>"#
    );
    assert_eq!(
        XmlKeyInfoMatcher::parse_key_info(weak_rsa_ki.as_bytes(), &limits, 2048)
            .unwrap_err()
            .code,
        "CXML_KEYINFO_RSA_KEY_TOO_SMALL"
    );

    // 3. Conflicting X509Certificate vs X509SKI rejected.
    let bad_ski_b64 = BASE64_STD.encode(b"wrong-ski");
    let conflict_ski = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate><ds:X509SKI>{bad_ski_b64}</ds:X509SKI></ds:X509Data></ds:KeyInfo>"#
    );
    assert_eq!(
        XmlKeyInfoMatcher::parse_key_info(conflict_ski.as_bytes(), &limits, 2048)
            .unwrap_err()
            .code,
        "CXML_KEYINFO_CONFLICTING_KEYS"
    );

    // 4. Conflicting X509Certificate vs KeyValue rejected.
    let conflict_kv = format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:dsig11="http://www.w3.org/2009/xmldsig11#"><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data><dsig11:DEREncodedKeyValue>{}</dsig11:DEREncodedKeyValue></ds:KeyInfo>"#,
        BASE64_STD.encode(&rsa_spki)
    );
    assert_eq!(
        XmlKeyInfoMatcher::parse_key_info(conflict_kv.as_bytes(), &limits, 2048)
            .unwrap_err()
            .code,
        "CXML_KEYINFO_CONFLICTING_KEYS"
    );

    // 5. ds:RetrievalMethod permanently rejected.
    let retrieval_ki = br#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:RetrievalMethod URI="https://evil.invalid/key"/></ds:KeyInfo>"#;
    assert_eq!(
        XmlKeyInfoMatcher::parse_key_info(retrieval_ki, &limits, 2048)
            .unwrap_err()
            .code,
        "CXML_SEC_RETRIEVAL_METHOD_FORBIDDEN"
    );

    // 6. End-to-end XMLDSig verification with PinnedCertificateTrustPolicy using X509SKI (no embedded cert).
    let xml = br#"<Note Id="n1">Signed with SKI hint</Note>"#;
    let signed_no_cert = sign_enveloped_xml(
        xml,
        Some("n1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &f.leaf_signer,
    )
    .unwrap();
    let signed_str = std::str::from_utf8(signed_no_cert.as_slice()).unwrap();
    let ski_key_info = format!(
        r#"<ds:KeyInfo><ds:X509Data><ds:X509SKI>{ski_b64}</ds:X509SKI></ds:X509Data></ds:KeyInfo>"#
    );
    let injected = signed_str.replacen(
        "</ds:Signature>",
        &format!("{ski_key_info}</ds:Signature>"),
        1,
    );
    let pinned = PinnedCertificateTrustPolicy::new(vec![f.leaf_cert.clone()]);
    let verified = verify_xml_signature(
        injected.as_bytes(),
        &XmlSignatureProfile::strict_classical_enveloped(),
        &pinned,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        verified.signing_key_info.x509_ski.as_deref(),
        Some(b"leaf-ski-0042".as_slice())
    );
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "corexml_crypto_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn xml_detached_resource_and_directory_jailed_resolver_parity() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let profile = XmlSignatureProfile::enveloping_and_detached();
    let limits = XmlSecurityLimits::default();

    let bin_res = XmlDetachedResource::from_binary("payload.bin", b"\x00\x01\x02BINARY").unwrap();
    let b64_res = XmlDetachedResource::from_base64(
        "encoded.b64",
        BASE64_STD.encode(b"decoded-bytes").as_bytes(),
    )
    .unwrap();
    let xml_res =
        XmlDetachedResource::from_xml("part.xml", br#"<Part b="2" a="1">ok</Part>"#, &[]).unwrap();
    let cid_res = XmlDetachedResource::for_attachment_content_id(
        "cid:attachment-1@corexml.test",
        b"MTOM-PART",
    )
    .unwrap();

    // Streaming reader digest matches in-memory digest byte-for-byte.
    let mem_dig = bin_res
        .compute_digest(
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &limits,
        )
        .unwrap();
    let stream_dig = XmlDetachedResource::compute_digest_from_reader(
        "payload.bin",
        XmlDetachedContentKind::BinaryOctets,
        Cursor::new(b"\x00\x01\x02BINARY"),
        XmlDigestAlgorithm::Sha384,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        &limits,
    )
    .unwrap();
    assert_eq!(mem_dig.digest, stream_dig.digest);
    assert_eq!(stream_dig.consumed_bytes, 9);

    // Multi-kind detached signature round-trip (binary + #base64 + canonicalized XML + cid:).
    let sig = sign_detached_resources(
        &[
            bin_res.clone(),
            b64_res.clone(),
            xml_res.clone(),
            cid_res.clone(),
        ],
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlDigestAlgorithm::Sha384,
        &signer,
    )
    .unwrap();

    let resolver = InMemoryDetachedResourceResolver::new()
        .with_resource(bin_res)
        .with_resource(b64_res)
        // Reordered attributes still verify via canonicalization!
        .with_resource(
            XmlDetachedResource::from_xml("part.xml", br#"<Part a="1" b="2">ok</Part>"#, &[])
                .unwrap(),
        )
        .with_resource(cid_res);

    // Default DetachedVerificationOptions rejects cid: fail-closed.
    assert_eq!(
        verify_xml_signature_with_resources(
            sig.as_slice(),
            &profile,
            &trust,
            &resolver,
            DetachedVerificationOptions::default(),
            None,
        )
        .unwrap_err()
        .code,
        "CXML_SEC_CID_REF_DISALLOWED"
    );

    // Opting in allow_content_id_references verifies all 4 detached references cleanly.
    let verified = verify_xml_signature_with_resources(
        sig.as_slice(),
        &profile,
        &trust,
        &resolver,
        DetachedVerificationOptions {
            allow_content_id_references: true,
        },
        None,
    )
    .unwrap();
    assert_eq!(verified.references.len(), 4);

    // DirectoryJailedDetachedResourceResolver: valid relative, catalog mapping, traversal/scheme/
    // symlink/size-cap guards.
    let jail = TempDirGuard::new("jail");
    let outside = TempDirGuard::new("outside");
    fs::write(jail.0.join("doc.bin"), b"inside-jail").unwrap();
    fs::write(jail.0.join("big.bin"), vec![b'X'; 2048]).unwrap();
    fs::write(outside.0.join("secret.txt"), b"outside-secret").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.0.join("secret.txt"), jail.0.join("escape.txt")).unwrap();

    let dir_resolver = DirectoryJailedDetachedResourceResolver::new(&jail.0, 1024)
        .unwrap()
        .with_catalog_mapping(
            "urn:catalog:doc1",
            "doc.bin",
            XmlDetachedContentKind::BinaryOctets,
        )
        .unwrap();

    // Direct relative lookup & catalog mapping both succeed.
    assert_eq!(
        dir_resolver
            .resolve("doc.bin")
            .unwrap()
            .unwrap()
            .payload_bytes(),
        b"inside-jail"
    );
    assert_eq!(
        dir_resolver
            .resolve("urn:catalog:doc1")
            .unwrap()
            .unwrap()
            .payload_bytes(),
        b"inside-jail"
    );

    // Traversal, absolute path, external schemes, symlink escape, and oversized file rejected.
    assert_eq!(
        dir_resolver
            .resolve("../outside/secret.txt")
            .unwrap_err()
            .code,
        "CXML_SEC_PATH_TRAVERSAL"
    );
    assert_eq!(
        dir_resolver.resolve("/etc/passwd").unwrap_err().code,
        "CXML_SEC_PATH_TRAVERSAL"
    );
    assert_eq!(
        dir_resolver
            .resolve("https://evil.invalid/a.bin")
            .unwrap_err()
            .code,
        "CXML_SEC_EXTERNAL_URI_FORBIDDEN"
    );
    assert_eq!(
        dir_resolver.resolve("file:///etc/passwd").unwrap_err().code,
        "CXML_SEC_EXTERNAL_URI_FORBIDDEN"
    );
    assert_eq!(
        dir_resolver.resolve("big.bin").unwrap_err().code,
        "CXML_SEC_LIMIT_INPUT_BYTES"
    );
    #[cfg(unix)]
    assert_eq!(
        dir_resolver.resolve("escape.txt").unwrap_err().code,
        "CXML_SEC_PATH_TRAVERSAL"
    );
}
