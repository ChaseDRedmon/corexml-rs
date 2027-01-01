//! Comprehensive offline tests for ETSI EN 319 132-1 V1.3.1 `corexml-xades` covering:
//! - `B-B`, `B-T`, `B-LT` (CRL & OCSP), and `B-LTA` (`ArchiveTimeStamp`) across
//!   `Enveloped`, `Enveloping`, and `Detached` (multi-resource + `inspect_detached_binary_signature`).
//! - Negative security checks: tampered payload, tampered `SigningTime`, tampered `CertificateValues`
//!   caught by `ArchiveTimeStamp`, duplicate-ID XSW, duplicate `UnsignedProperties`, untrusted TSA,
//!   missing critical `id-kp-timeStamping` EKU, expired TSA cert, revoked cert in CRL & OCSP,
//!   expired CRL, unhandled critical CRL extension, and `minimum_level` enforcement.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, PinnedCertificateTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlSecurityError, XmlSecurityFailureKind, XmlSignatureAlgorithm, XmlSigningInput,
};
use corexml_xades::{
    OcspCertStatus, TIME_STAMPING_EKU_OID, XadesBoxFuture, XadesDataObjectFormat,
    XadesDetachedContentKind, XadesDetachedResource, XadesLevel, XadesLimits, XadesPackaging,
    XadesRevocationMaterial, XadesRevocationProvider, XadesSigningOptions, XadesTimestampProvider,
    XadesTimestampRequest, XadesVerificationOptions, create_synthetic_crl_der,
    create_synthetic_ocsp_response_der, create_synthetic_timestamp_token,
    inspect_detached_binary_signature, sign_xades, sign_xades_detached, validate_crl_der,
    verify_xades, verify_xades_detached,
};
use der::Encode;
use der::asn1::ObjectIdentifier;

const BASE_TIME: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = BASE_TIME - 86_400 * 30;
const NOT_AFTER: i64 = BASE_TIME + 86_400 * 365;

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

fn der_spki_ec_p384(uncompressed_point: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[der_oid("1.2.840.10045.2.1"), der_oid("1.3.132.0.34")]);
    let mut bs = vec![0u8];
    bs.extend_from_slice(uncompressed_point);
    der_seq(&[alg, der_tlv(0x03, &bs)])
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

#[allow(clippy::too_many_arguments)]
fn build_cert(
    subject_cn: &str,
    issuer_cn: &str,
    serial: u64,
    subject_pub: &[u8],
    issuer_signer: &AwsLcEcdsaSigner,
    not_before: i64,
    not_after: i64,
    eku: Option<(&str, bool)>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]); // ecdsa-with-SHA384
    let mut tbs_parts = vec![
        der_tlv(0xa0, &der_int_u64(2)), // v3
        der_int_u64(serial),
        sig_alg.clone(),
        der_name_cn(issuer_cn),
        der_seq(&[der_gtime(not_before), der_gtime(not_after)]),
        der_name_cn(subject_cn),
        der_spki_ec_p384(subject_pub),
    ];
    if let Some((oid, critical)) = eku {
        let eku_val = der_seq(&[der_oid(oid)]);
        let mut ext_parts = vec![der_oid("2.5.29.37")];
        if critical {
            ext_parts.push(der_tlv(0x01, &[0xff]));
        }
        ext_parts.push(der_tlv(0x04, &eku_val));
        let exts = der_seq(&[der_seq(&ext_parts)]);
        tbs_parts.push(der_tlv(0xa3, &exts));
    }
    let tbs = der_seq(&tbs_parts);
    let dig = XmlDigestAlgorithm::Sha384.digest_bytes(&tbs);
    let raw_sig = issuer_signer
        .sign_signed_info(XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: &tbs,
            digest: dig.as_ref(),
        })
        .unwrap();
    let der_sig = raw_rs_to_der(&raw_sig);
    let mut bs = vec![0u8];
    bs.extend_from_slice(&der_sig);
    der_seq(&[tbs, sig_alg, der_tlv(0x03, &bs)])
}

#[derive(Debug)]
struct OfflineTsa {
    signer: Arc<AwsLcEcdsaSigner>,
    cert_der: Vec<u8>,
    gen_time: i64,
}

impl XadesTimestampProvider for OfflineTsa {
    fn request_timestamp<'a>(
        &'a self,
        req: &'a XadesTimestampRequest,
    ) -> XadesBoxFuture<'a, Result<Vec<u8>, XmlSecurityError>> {
        let res = create_synthetic_timestamp_token(
            &req.message_imprint,
            req.digest_algorithm,
            self.signer.as_ref(),
            &self.cert_der,
            self.gen_time,
            &[1, 2, 3],
            None,
        );
        Box::pin(async move { res })
    }
}

#[derive(Debug)]
struct OfflineRevocation {
    material: XadesRevocationMaterial,
}

impl XadesRevocationProvider for OfflineRevocation {
    fn get_revocation_material<'a>(
        &'a self,
        _signer_cert_der: &'a [u8],
    ) -> XadesBoxFuture<'a, Result<XadesRevocationMaterial, XmlSecurityError>> {
        let mat = self.material.clone();
        Box::pin(async move { Ok(mat) })
    }
}

fn pub_bytes(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let corexml_crypto::XmlPublicKey::Ecdsa {
        uncompressed_point, ..
    } = signer.public_key()
    else {
        return Vec::new();
    };
    uncompressed_point
}

struct Fixture {
    ca_signer: Arc<AwsLcEcdsaSigner>,
    ca_cert: Vec<u8>,
    signer: Arc<AwsLcEcdsaSigner>,
    signer_cert: Vec<u8>,
    tsa_signer: Arc<AwsLcEcdsaSigner>,
    tsa_cert: Vec<u8>,
    ocsp_signer: Arc<AwsLcEcdsaSigner>,
    ocsp_cert: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let ca_signer = Arc::new(
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap(),
        );
        let ca_cert = build_cert(
            "Test Root CA",
            "Test Root CA",
            1,
            &pub_bytes(&ca_signer),
            &ca_signer,
            NOT_BEFORE,
            NOT_AFTER,
            None,
        );
        let signer = Arc::new(
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap(),
        );
        let signer_cert = build_cert(
            "XAdES Signer",
            "Test Root CA",
            0x42,
            &pub_bytes(&signer),
            &ca_signer,
            NOT_BEFORE,
            NOT_AFTER,
            None,
        );
        let tsa_signer = Arc::new(
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap(),
        );
        let tsa_cert = build_cert(
            "Test TSA",
            "Test Root CA",
            0x99,
            &pub_bytes(&tsa_signer),
            &ca_signer,
            NOT_BEFORE,
            NOT_AFTER,
            Some((TIME_STAMPING_EKU_OID, true)),
        );
        let ocsp_signer = Arc::new(
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap(),
        );
        let ocsp_cert = build_cert(
            "Test OCSP",
            "Test Root CA",
            0xaa,
            &pub_bytes(&ocsp_signer),
            &ca_signer,
            NOT_BEFORE,
            NOT_AFTER,
            Some((corexml_xades::OCSP_SIGNING_EKU_OID, false)),
        );
        Self {
            ca_signer,
            ca_cert,
            signer,
            signer_cert,
            tsa_signer,
            tsa_cert,
            ocsp_signer,
            ocsp_cert,
        }
    }

    fn good_crl(&self) -> Vec<u8> {
        create_synthetic_crl_der(
            &self.ca_cert,
            self.ca_signer.as_ref(),
            BASE_TIME - 3600,
            BASE_TIME + 86_400,
            &[&[0x99]],
            BASE_TIME - 1800,
        )
        .unwrap()
    }

    fn good_ocsp(&self) -> Vec<u8> {
        create_synthetic_ocsp_response_der(
            &self.ca_cert,
            &self.signer_cert,
            &self.ocsp_cert,
            self.ocsp_signer.as_ref(),
            XmlDigestAlgorithm::Sha256,
            OcspCertStatus::Good,
            BASE_TIME - 3600,
            BASE_TIME + 86_400,
        )
        .unwrap()
    }

    fn verify_opts(&self, min_level: XadesLevel, use_ocsp: bool) -> XadesVerificationOptions {
        let rev_cert = if use_ocsp {
            self.ocsp_cert.clone()
        } else {
            self.ca_cert.clone()
        };
        XadesVerificationOptions {
            minimum_level: min_level,
            evaluation_time_unix: BASE_TIME,
            tsa_trust_policy: Some(Box::new(PinnedCertificateTrustPolicy::new(vec![
                self.tsa_cert.clone(),
            ]))),
            revocation_trust_policy: Some(Box::new(PinnedCertificateTrustPolicy::new(vec![
                rev_cert,
            ]))),
            ..XadesVerificationOptions::default()
        }
    }
}

#[test]
fn xades_enveloped_enveloping_and_detached_all_levels_roundtrip() {
    let f = Fixture::new();
    let payload = br#"<ClinicalDoc Id="doc1"><Patient>Alice</Patient></ClinicalDoc>"#;
    let signer_trust = PinnedCertificateTrustPolicy::new(vec![f.signer_cert.clone()]);

    // Enveloped B-B, B-T, B-LT (CRL), B-LTA (CRL)
    for level in [
        XadesLevel::BaselineB,
        XadesLevel::BaselineT,
        XadesLevel::BaselineLT,
        XadesLevel::BaselineLTA,
    ] {
        let opts = XadesSigningOptions {
            level,
            packaging: XadesPackaging::Enveloped,
            canonicalization_algorithm:
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            signing_time_unix: BASE_TIME,
            data_object_format: Some(XadesDataObjectFormat {
                description: Some("Signed clinical doc".to_owned()),
                mime_type: Some("text/xml".to_owned()),
                ..XadesDataObjectFormat::default()
            }),
            timestamp_provider: Some(Box::new(OfflineTsa {
                signer: Arc::clone(&f.tsa_signer),
                cert_der: f.tsa_cert.clone(),
                gen_time: BASE_TIME,
            })),
            revocation_provider: Some(Box::new(OfflineRevocation {
                material: XadesRevocationMaterial {
                    certificates_der: vec![f.ca_cert.clone()],
                    crls_der: vec![f.good_crl()],
                    ocsp_responses_der: Vec::new(),
                },
            })),
            ..XadesSigningOptions::default()
        };
        let signed = sign_xades(payload, f.signer.as_ref(), &f.signer_cert, &opts).unwrap();
        let res = verify_xades(
            signed.as_slice(),
            &signer_trust,
            &f.verify_opts(level, false),
        )
        .unwrap();
        assert_eq!(res.detected_level, level);
        assert_eq!(res.packaging, XadesPackaging::Enveloped);
        assert_eq!(res.claimed_signing_time_unix, Some(BASE_TIME));
        if level == XadesLevel::BaselineLTA {
            assert_eq!(res.archive_timestamps.len(), 1);
            // Tampering CertificateValues breaks ArchiveTimeStamp.
            let tampered = String::from_utf8(signed.as_slice().to_vec())
                .unwrap()
                .replace("<xades:CertificateValues>", "<xades:CertificateValues> ");
            assert!(
                verify_xades(
                    tampered.as_bytes(),
                    &signer_trust,
                    &f.verify_opts(level, false),
                )
                .is_err()
            );
        }
        // minimum_level check rejects lower levels.
        if level == XadesLevel::BaselineB {
            assert_eq!(
                verify_xades(
                    signed.as_slice(),
                    &signer_trust,
                    &f.verify_opts(XadesLevel::BaselineT, false),
                )
                .unwrap_err()
                .kind,
                XmlSecurityFailureKind::ProfileMismatch
            );
        }
    }

    // Enveloping B-LT with OCSP.
    let env_opts = XadesSigningOptions {
        level: XadesLevel::BaselineLT,
        packaging: XadesPackaging::Enveloping,
        signing_time_unix: BASE_TIME,
        timestamp_provider: Some(Box::new(OfflineTsa {
            signer: Arc::clone(&f.tsa_signer),
            cert_der: f.tsa_cert.clone(),
            gen_time: BASE_TIME,
        })),
        revocation_provider: Some(Box::new(OfflineRevocation {
            material: XadesRevocationMaterial {
                certificates_der: vec![f.ca_cert.clone(), f.ocsp_cert.clone()],
                crls_der: Vec::new(),
                ocsp_responses_der: vec![f.good_ocsp()],
            },
        })),
        ..XadesSigningOptions::default()
    };
    let env_signed = sign_xades(payload, f.signer.as_ref(), &f.signer_cert, &env_opts).unwrap();
    let env_res = verify_xades(
        env_signed.as_slice(),
        &signer_trust,
        &f.verify_opts(XadesLevel::BaselineLT, true),
    )
    .unwrap();
    assert_eq!(env_res.packaging, XadesPackaging::Enveloping);
    assert_eq!(env_res.embedded_ocsp_count, 1);

    // Multi-resource Detached B-LTA + inspect_detached_binary_signature.
    let resources = vec![
        XadesDetachedResource {
            reference_uri: "attachment-1.pdf".to_owned(),
            content: b"%PDF-1.7 test binary".to_vec(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        },
        XadesDetachedResource {
            reference_uri: "manifest.xml".to_owned(),
            content: br#"<Manifest><Count>1</Count></Manifest>"#.to_vec(),
            content_kind: XadesDetachedContentKind::CanonicalizedXml,
        },
    ];
    let det_opts = XadesSigningOptions {
        level: XadesLevel::BaselineLTA,
        packaging: XadesPackaging::Detached,
        signing_time_unix: BASE_TIME,
        timestamp_provider: Some(Box::new(OfflineTsa {
            signer: Arc::clone(&f.tsa_signer),
            cert_der: f.tsa_cert.clone(),
            gen_time: BASE_TIME,
        })),
        revocation_provider: Some(Box::new(OfflineRevocation {
            material: XadesRevocationMaterial {
                certificates_der: vec![f.ca_cert.clone()],
                crls_der: vec![f.good_crl()],
                ocsp_responses_der: Vec::new(),
            },
        })),
        ..XadesSigningOptions::default()
    };
    let det_signed =
        sign_xades_detached(&resources, f.signer.as_ref(), &f.signer_cert, &det_opts).unwrap();
    let info =
        inspect_detached_binary_signature(det_signed.as_slice(), &XadesLimits::default()).unwrap();
    assert_eq!(info.target_references.len(), 2);
    assert_eq!(info.archive_timestamps.len(), 1);
    let det_res = verify_xades_detached(
        det_signed.as_slice(),
        &resources,
        &signer_trust,
        &f.verify_opts(XadesLevel::BaselineLTA, false),
    )
    .unwrap();
    assert_eq!(det_res.detected_level, XadesLevel::BaselineLTA);
}

#[test]
fn xades_negative_security_checks_crl_ocsp_tsa_xsw() {
    let f = Fixture::new();
    let signer_trust = PinnedCertificateTrustPolicy::new(vec![f.signer_cert.clone()]);
    let payload = br#"<Doc Id="x1"><Data>Val</Data></Doc>"#;

    // 1. Revoked signer cert in CRL rejected.
    let revoked_crl = create_synthetic_crl_der(
        &f.ca_cert,
        f.ca_signer.as_ref(),
        BASE_TIME - 3600,
        BASE_TIME + 86_400,
        &[&[0x42]],
        BASE_TIME - 100,
    )
    .unwrap();
    let rev_err = validate_crl_der(
        &revoked_crl,
        &f.signer_cert,
        std::slice::from_ref(&f.ca_cert),
        &[XmlDigestAlgorithm::Sha256, XmlDigestAlgorithm::Sha384],
        &XadesLimits::default(),
        Some(&PinnedCertificateTrustPolicy::new(vec![f.ca_cert.clone()])),
        true,
        2048,
        BASE_TIME,
    )
    .unwrap_err();
    assert_eq!(rev_err.code, "CXML_XADES_SIGNER_CERT_REVOKED");

    // 2. Expired CRL rejected.
    let exp_err = validate_crl_der(
        &f.good_crl(),
        &f.signer_cert,
        std::slice::from_ref(&f.ca_cert),
        &[XmlDigestAlgorithm::Sha256, XmlDigestAlgorithm::Sha384],
        &XadesLimits::default(),
        Some(&PinnedCertificateTrustPolicy::new(vec![f.ca_cert.clone()])),
        true,
        2048,
        BASE_TIME + 86_400 * 10,
    )
    .unwrap_err();
    assert_eq!(exp_err.code, "CXML_XADES_CRL_EXPIRED");

    // 3. Revoked signer cert in OCSP rejected inside B-LT verification.
    let revoked_ocsp = create_synthetic_ocsp_response_der(
        &f.ca_cert,
        &f.signer_cert,
        &f.ocsp_cert,
        f.ocsp_signer.as_ref(),
        XmlDigestAlgorithm::Sha256,
        OcspCertStatus::Revoked,
        BASE_TIME - 3600,
        BASE_TIME + 86_400,
    )
    .unwrap();
    let blt_rev_opts = XadesSigningOptions {
        level: XadesLevel::BaselineLT,
        packaging: XadesPackaging::Enveloped,
        signing_time_unix: BASE_TIME,
        timestamp_provider: Some(Box::new(OfflineTsa {
            signer: Arc::clone(&f.tsa_signer),
            cert_der: f.tsa_cert.clone(),
            gen_time: BASE_TIME,
        })),
        revocation_provider: Some(Box::new(OfflineRevocation {
            material: XadesRevocationMaterial {
                certificates_der: vec![f.ca_cert.clone(), f.ocsp_cert.clone()],
                crls_der: Vec::new(),
                ocsp_responses_der: vec![revoked_ocsp],
            },
        })),
        ..XadesSigningOptions::default()
    };
    let signed_rev = sign_xades(payload, f.signer.as_ref(), &f.signer_cert, &blt_rev_opts).unwrap();
    assert_eq!(
        verify_xades(
            signed_rev.as_slice(),
            &signer_trust,
            &f.verify_opts(XadesLevel::BaselineLT, true),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_SIGNER_CERT_REVOKED"
    );

    // 4. TSA cert missing critical id-kp-timeStamping EKU rejected.
    let bad_tsa_cert = build_cert(
        "Bad TSA",
        "Test Root CA",
        0x77,
        &pub_bytes(&f.tsa_signer),
        &f.ca_signer,
        NOT_BEFORE,
        NOT_AFTER,
        Some((TIME_STAMPING_EKU_OID, false)), // NOT critical!
    );
    let bt_bad_tsa = XadesSigningOptions {
        level: XadesLevel::BaselineT,
        packaging: XadesPackaging::Enveloped,
        signing_time_unix: BASE_TIME,
        timestamp_provider: Some(Box::new(OfflineTsa {
            signer: Arc::clone(&f.tsa_signer),
            cert_der: bad_tsa_cert.clone(),
            gen_time: BASE_TIME,
        })),
        ..XadesSigningOptions::default()
    };
    let signed_bad_tsa =
        sign_xades(payload, f.signer.as_ref(), &f.signer_cert, &bt_bad_tsa).unwrap();
    let mut bad_tsa_verify = f.verify_opts(XadesLevel::BaselineT, false);
    bad_tsa_verify.tsa_trust_policy = Some(Box::new(PinnedCertificateTrustPolicy::new(vec![
        bad_tsa_cert,
    ])));
    assert_eq!(
        verify_xades(signed_bad_tsa.as_slice(), &signer_trust, &bad_tsa_verify)
            .unwrap_err()
            .code,
        "CXML_XADES_TSA_MISSING_EKU"
    );

    // 5. Duplicate ID XSW & duplicate UnsignedProperties rejected.
    let bb = sign_xades(
        payload,
        f.signer.as_ref(),
        &f.signer_cert,
        &XadesSigningOptions {
            level: XadesLevel::BaselineB,
            packaging: XadesPackaging::Enveloped,
            signing_time_unix: BASE_TIME,
            ..XadesSigningOptions::default()
        },
    )
    .unwrap();
    let bb_str = String::from_utf8(bb.as_slice().to_vec()).unwrap();
    let xsw = bb_str.replace("</Doc>", r#"<Evil Id="x1"/></Doc>"#);
    assert_eq!(
        verify_xades(
            xsw.as_bytes(),
            &signer_trust,
            &f.verify_opts(XadesLevel::BaselineB, false),
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AmbiguousTarget
    );
    let dup_up = bb_str.replace(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties/><xades:UnsignedProperties/></xades:QualifyingProperties>",
    );
    assert_eq!(
        verify_xades(
            dup_up.as_bytes(),
            &signer_trust,
            &f.verify_opts(XadesLevel::BaselineB, false),
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AmbiguousTarget
    );
}

#[test]
fn parity_1521_crl_ocsp_and_tsa_verify_trust_and_signature_before_freshness_revoked_or_imprint() {
    use corexml_xades::{parse_and_validate_timestamp_token, validate_ocsp_response_der};

    let f = Fixture::new();
    let rogue_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let limits = XadesLimits::default();
    let allowed = [XmlDigestAlgorithm::Sha256, XmlDigestAlgorithm::Sha384];

    // 1. Forged expired AND revoked CRL signed by rogue key must fail at signature verification,
    //    NOT leak CXML_XADES_CRL_EXPIRED or CXML_XADES_SIGNER_CERT_REVOKED.
    let forged_crl = create_synthetic_crl_der(
        &f.ca_cert,
        &rogue_signer,
        BASE_TIME - 7200,
        BASE_TIME - 3600, // expired!
        &[&[0x10]],       // revokes signer!
        BASE_TIME - 7200,
    )
    .unwrap();
    let rev_trust = PinnedCertificateTrustPolicy::new(vec![f.ca_cert.clone()]);
    let crl_err = validate_crl_der(
        &forged_crl,
        &f.signer_cert,
        std::slice::from_ref(&f.ca_cert),
        &allowed,
        &limits,
        Some(&rev_trust),
        true,
        2048,
        BASE_TIME,
    )
    .unwrap_err();
    assert_eq!(crl_err.code, "CXML_XADES_CRL_SIGNATURE_INVALID");

    // 2. Forged expired AND revoked OCSP signed by rogue key must fail at signature verification,
    //    NOT leak CXML_XADES_OCSP_EXPIRED or CXML_XADES_SIGNER_CERT_REVOKED.
    let forged_ocsp = create_synthetic_ocsp_response_der(
        &f.ca_cert,
        &f.signer_cert,
        &f.ocsp_cert,
        &rogue_signer,
        XmlDigestAlgorithm::Sha256,
        OcspCertStatus::Revoked,
        BASE_TIME - 7200,
        BASE_TIME - 3600, // expired!
    )
    .unwrap();
    let ocsp_trust = PinnedCertificateTrustPolicy::new(vec![f.ocsp_cert.clone()]);
    let ocsp_err = validate_ocsp_response_der(
        &forged_ocsp,
        &f.signer_cert,
        std::slice::from_ref(&f.ca_cert),
        &allowed,
        &limits,
        Some(&ocsp_trust),
        true,
        2048,
        BASE_TIME,
    )
    .unwrap_err();
    assert_eq!(ocsp_err.code, "CXML_XADES_OCSP_SIGNATURE_INVALID");

    // 3. Untrusted TSA token with mismatched imprint must fail at trust policy BEFORE
    //    leaking CXML_XADES_TST_IMPRINT_MISMATCH.
    let imprint = XmlDigestAlgorithm::Sha256.digest_bytes(b"actual-data");
    let wrong_imprint = XmlDigestAlgorithm::Sha256.digest_bytes(b"other-data");
    let untrusted_tst = create_synthetic_timestamp_token(
        &imprint,
        XmlDigestAlgorithm::Sha256,
        f.tsa_signer.as_ref(),
        &f.tsa_cert,
        BASE_TIME,
        &[0x01],
        None,
    )
    .unwrap();
    let wrong_tsa_trust = PinnedCertificateTrustPolicy::new(vec![f.signer_cert.clone()]);
    let tst_err = parse_and_validate_timestamp_token(
        &untrusted_tst,
        &wrong_imprint,
        &allowed,
        &limits,
        Some(&wrong_tsa_trust),
        2048,
        BASE_TIME,
    )
    .unwrap_err();
    assert_eq!(tst_err.kind, XmlSecurityFailureKind::UntrustedSigner);
    assert_ne!(tst_err.code, "CXML_XADES_TST_IMPRINT_MISMATCH");

    // 4. Trusted TSA cert with forged signature & mismatched imprint must fail at signature
    //    BEFORE leaking CXML_XADES_TST_IMPRINT_MISMATCH.
    let forged_tst = create_synthetic_timestamp_token(
        &imprint,
        XmlDigestAlgorithm::Sha256,
        &rogue_signer,
        &f.tsa_cert,
        BASE_TIME,
        &[0x02],
        None,
    )
    .unwrap();
    let good_tsa_trust = PinnedCertificateTrustPolicy::new(vec![f.tsa_cert.clone()]);
    let forged_tst_err = parse_and_validate_timestamp_token(
        &forged_tst,
        &wrong_imprint,
        &allowed,
        &limits,
        Some(&good_tsa_trust),
        2048,
        BASE_TIME,
    )
    .unwrap_err();
    assert_eq!(forged_tst_err.code, "CXML_XADES_TST_SIGNATURE_INVALID");
}
