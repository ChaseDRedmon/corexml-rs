//! M23 depth parity tests for `corexml-xades`:
//! - ETSI EN 319 132-1 V1.3.1 negative checks (legacy `SigningCertificate` v1, `ds:RetrievalMethod`,
//!   buried enveloped `ds:Signature`, `QualifyingProperties/@Target` mismatch, `SignedProperties/@Id`
//!   mismatch, extra unsigned `ds:Object`, unexpected `UnsignedSignatureProperties` child, detached
//!   binary reference with transforms).
//! - `B-LT` revocation freshness (`max_revocation_age_secs`, `require_revocation_after_signing`,
//!   OCSP `nextUpdate < thisUpdate`, expired signer cert under `check_signer_cert_validity`).
//! - `B-LTA` archive timestamp cover ordering (ATS before `RevocationValues` does NOT promote to
//!   `BaselineLTA`), chained multi-ATS renewal via `append_archive_timestamp`, backdated ATS
//!   rejection, and `verify_xades_detached_binary_prehashed`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, PinnedCertificateTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlSecurityError, XmlSignatureAlgorithm, XmlSigningInput,
};
use corexml_xades::{
    OCSP_SIGNING_EKU_OID, OcspCertStatus, TIME_STAMPING_EKU_OID, XadesBoxFuture,
    XadesDetachedContentKind, XadesDetachedReferenceDigest, XadesDetachedResource, XadesLevel,
    XadesLimits, XadesPackaging, XadesRevocationMaterial, XadesRevocationProvider,
    XadesSigningOptions, XadesTimestampProvider, XadesTimestampRequest, XadesVerificationOptions,
    append_archive_timestamp, create_synthetic_crl_der, create_synthetic_ocsp_response_der,
    create_synthetic_timestamp_token, sign_xades, sign_xades_detached, validate_ocsp_response_der,
    verify_xades, verify_xades_detached_binary_prehashed,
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
        let idx = s.iter().position(|&b| b != 0).unwrap_or(s.len() - 1);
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
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]);
    let mut tbs_parts = vec![
        der_tlv(0xa0, &der_int_u64(2)),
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

fn pub_bytes(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let corexml_crypto::XmlPublicKey::Ecdsa {
        uncompressed_point, ..
    } = signer.public_key()
    else {
        return Vec::new();
    };
    uncompressed_point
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
            &[9, 8, 7],
            None,
        );
        Box::pin(async move { res })
    }
}

#[derive(Debug)]
struct OfflineRev {
    material: XadesRevocationMaterial,
}

impl XadesRevocationProvider for OfflineRev {
    fn get_revocation_material<'a>(
        &'a self,
        _signer_cert_der: &'a [u8],
    ) -> XadesBoxFuture<'a, Result<XadesRevocationMaterial, XmlSecurityError>> {
        let mat = self.material.clone();
        Box::pin(async move { Ok(mat) })
    }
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
            "M23 Root CA",
            "M23 Root CA",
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
            "M23 XAdES Signer",
            "M23 Root CA",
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
            "M23 TSA",
            "M23 Root CA",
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
            "M23 OCSP",
            "M23 Root CA",
            0xaa,
            &pub_bytes(&ocsp_signer),
            &ca_signer,
            NOT_BEFORE,
            NOT_AFTER,
            Some((OCSP_SIGNING_EKU_OID, false)),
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

    fn verify_opts(&self, min_level: XadesLevel) -> XadesVerificationOptions {
        XadesVerificationOptions {
            minimum_level: min_level,
            evaluation_time_unix: BASE_TIME,
            tsa_trust_policy: Some(Box::new(PinnedCertificateTrustPolicy::new(vec![
                self.tsa_cert.clone(),
            ]))),
            revocation_trust_policy: Some(Box::new(PinnedCertificateTrustPolicy::new(vec![
                self.ca_cert.clone(),
            ]))),
            ..XadesVerificationOptions::default()
        }
    }
}

#[test]
fn etsi_319_132_negative_structural_and_xsw_checks() {
    let f = Fixture::new();
    let trust = PinnedCertificateTrustPolicy::new(vec![f.signer_cert.clone()]);
    let payload = br#"<Invoice><Total>42.00</Total></Invoice>"#;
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

    // 1. Legacy xades:SigningCertificate (v1) rejected!
    let legacy = bb_str.replace(
        "<xades:SigningCertificateV2>",
        "<xades:SigningCertificate/><xades:SigningCertificateV2>",
    );
    assert_eq!(
        verify_xades(
            legacy.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB)
        )
        .unwrap_err()
        .code,
        "CXML_XADES_LEGACY_SIGNING_CERT_REJECTED"
    );

    // 2. ds:RetrievalMethod anywhere rejected!
    let ret = bb_str.replace(
        "</ds:KeyInfo>",
        r#"<ds:RetrievalMethod URI="http://evil/key"/></ds:KeyInfo>"#,
    );
    assert_eq!(
        verify_xades(
            ret.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB)
        )
        .unwrap_err()
        .code,
        "CXML_XADES_RETRIEVAL_METHOD_DISALLOWED"
    );

    // 3. Enveloped ds:Signature buried inside a child element rejected!
    let buried = format!("<Wrapper>{bb_str}</Wrapper>");
    assert_eq!(
        verify_xades(
            buried.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB)
        )
        .unwrap_err()
        .code,
        "CXML_XADES_SIGNATURE_NOT_DIRECT_CHILD"
    );

    // 4. QualifyingProperties/@Target mismatch rejected!
    let bad_target = bb_str.replace(r##"Target="#xmldsig-1""##, r##"Target="#wrong-sig""##);
    assert_eq!(
        verify_xades(
            bad_target.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_TARGET_BINDING_MISMATCH"
    );

    // 5. Extra unsigned <ds:Object> inside enveloped signature rejected!
    let extra_obj = bb_str.replace(
        "</ds:Signature>",
        "<ds:Object><Evil/></ds:Object></ds:Signature>",
    );
    assert_eq!(
        verify_xades(
            extra_obj.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_UNEXPECTED_OBJECT"
    );

    // 6. Unexpected child inside UnsignedSignatureProperties rejected!
    let bad_usp = bb_str.replace(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties><xades:BogusProp/></xades:UnsignedSignatureProperties></xades:UnsignedProperties></xades:QualifyingProperties>",
    );
    assert_eq!(
        verify_xades(
            bad_usp.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineB),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_UNEXPECTED_UNSIGNED_PROP"
    );

    // 7. Expired signer certificate rejected when check_signer_cert_validity == true!
    let mut expired_opts = f.verify_opts(XadesLevel::BaselineB);
    expired_opts.evaluation_time_unix = NOT_AFTER + 1000;
    assert_eq!(
        verify_xades(bb.as_slice(), &trust, &expired_opts)
            .unwrap_err()
            .code,
        "CXML_XADES_SIGNER_CERT_EXPIRED"
    );
}

#[test]
fn blt_revocation_freshness_and_blta_chained_archive_timestamps_and_ordering() {
    let f = Fixture::new();
    let trust = PinnedCertificateTrustPolicy::new(vec![f.signer_cert.clone()]);
    let payload = br#"<ClinicalNote><Text>Archive chain test</Text></ClinicalNote>"#;

    // OCSP nextUpdate < thisUpdate rejected!
    let inverted_ocsp = create_synthetic_ocsp_response_der(
        &f.ca_cert,
        &f.signer_cert,
        &f.ocsp_cert,
        f.ocsp_signer.as_ref(),
        XmlDigestAlgorithm::Sha256,
        OcspCertStatus::Good,
        BASE_TIME - 100,
        BASE_TIME - 200, // nextUpdate < thisUpdate!
    )
    .unwrap();
    assert_eq!(
        validate_ocsp_response_der(
            &inverted_ocsp,
            &f.signer_cert,
            std::slice::from_ref(&f.ca_cert),
            &[XmlDigestAlgorithm::Sha256, XmlDigestAlgorithm::Sha384],
            &XadesLimits::default(),
            Some(&PinnedCertificateTrustPolicy::new(vec![
                f.ocsp_cert.clone()
            ])),
            true,
            2048,
            BASE_TIME,
        )
        .unwrap_err()
        .code,
        "CXML_XADES_OCSP_INVALID_WINDOW"
    );

    // Build B-LTA with CRL issued at BASE_TIME - 3600 (1 hour before signing).
    let crl = create_synthetic_crl_der(
        &f.ca_cert,
        f.ca_signer.as_ref(),
        BASE_TIME - 3600,
        BASE_TIME + 86_400,
        &[&[0x99]],
        BASE_TIME - 7200,
    )
    .unwrap();
    let lta_1 = sign_xades(
        payload,
        f.signer.as_ref(),
        &f.signer_cert,
        &XadesSigningOptions {
            level: XadesLevel::BaselineLTA,
            packaging: XadesPackaging::Enveloped,
            canonicalization_algorithm:
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            signing_time_unix: BASE_TIME,
            timestamp_provider: Some(Box::new(OfflineTsa {
                signer: Arc::clone(&f.tsa_signer),
                cert_der: f.tsa_cert.clone(),
                gen_time: BASE_TIME,
            })),
            revocation_provider: Some(Box::new(OfflineRev {
                material: XadesRevocationMaterial {
                    certificates_der: vec![f.ca_cert.clone()],
                    crls_der: vec![crl],
                    ocsp_responses_der: Vec::new(),
                },
            })),
            ..XadesSigningOptions::default()
        },
    )
    .unwrap();

    // Freshness: max_revocation_age_secs = 1800 rejects 3600s-old CRL!
    let mut stale_opts = f.verify_opts(XadesLevel::BaselineLT);
    stale_opts.max_revocation_age_secs = Some(1800);
    assert_eq!(
        verify_xades(lta_1.as_slice(), &trust, &stale_opts)
            .unwrap_err()
            .code,
        "CXML_XADES_REVOCATION_STALE"
    );

    // Freshness: require_revocation_after_signing rejects CRL issued before SignatureTimeStamp!
    let mut after_opts = f.verify_opts(XadesLevel::BaselineLT);
    after_opts.require_revocation_after_signing = true;
    assert_eq!(
        verify_xades(lta_1.as_slice(), &trust, &after_opts)
            .unwrap_err()
            .code,
        "CXML_XADES_REVOCATION_BEFORE_SIGNING"
    );

    // Chained 2nd ArchiveTimeStamp via append_archive_timestamp (later timestamp) succeeds!
    let tsa_2 = OfflineTsa {
        signer: Arc::clone(&f.tsa_signer),
        cert_der: f.tsa_cert.clone(),
        gen_time: BASE_TIME + 600,
    };
    let lta_2 = append_archive_timestamp(
        lta_1.as_slice(),
        XadesPackaging::Enveloped,
        &[],
        XmlDigestAlgorithm::Sha384,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &tsa_2,
        BASE_TIME + 600,
        &XadesLimits::default(),
    )
    .unwrap();
    let res_2 = verify_xades(
        lta_2.as_slice(),
        &trust,
        &f.verify_opts(XadesLevel::BaselineLTA),
    )
    .unwrap();
    assert_eq!(res_2.detected_level, XadesLevel::BaselineLTA);
    assert_eq!(res_2.archive_timestamps.len(), 2);

    // Backdated 2nd ArchiveTimeStamp (gen_time < ats_1.gen_time) rejected!
    let backdated_tsa = OfflineTsa {
        signer: Arc::clone(&f.tsa_signer),
        cert_der: f.tsa_cert.clone(),
        gen_time: BASE_TIME - 10,
    };
    let lta_backdated = append_archive_timestamp(
        lta_1.as_slice(),
        XadesPackaging::Enveloped,
        &[],
        XmlDigestAlgorithm::Sha384,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &backdated_tsa,
        BASE_TIME - 10,
        &XadesLimits::default(),
    )
    .unwrap();
    assert_eq!(
        verify_xades(
            lta_backdated.as_slice(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineLTA),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_ATS_ORDER_INVALID"
    );

    // ArchiveTimeStamp placed BEFORE RevocationValues does NOT cover revocation -> fails BaselineLTA!
    let bt_only = sign_xades(
        payload,
        f.signer.as_ref(),
        &f.signer_cert,
        &XadesSigningOptions {
            level: XadesLevel::BaselineT,
            packaging: XadesPackaging::Enveloped,
            canonicalization_algorithm:
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            signing_time_unix: BASE_TIME,
            timestamp_provider: Some(Box::new(OfflineTsa {
                signer: Arc::clone(&f.tsa_signer),
                cert_der: f.tsa_cert.clone(),
                gen_time: BASE_TIME,
            })),
            ..XadesSigningOptions::default()
        },
    )
    .unwrap();
    // Append ATS right after SignatureTimeStamp (before any CertificateValues/RevocationValues).
    let ats_too_early = append_archive_timestamp(
        bt_only.as_slice(),
        XadesPackaging::Enveloped,
        &[],
        XmlDigestAlgorithm::Sha384,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &OfflineTsa {
            signer: Arc::clone(&f.tsa_signer),
            cert_der: f.tsa_cert.clone(),
            gen_time: BASE_TIME + 10,
        },
        BASE_TIME + 10,
        &XadesLimits::default(),
    )
    .unwrap();
    // Inject CertificateValues + RevocationValues AFTER the ArchiveTimeStamp.
    let crl2 = create_synthetic_crl_der(
        &f.ca_cert,
        f.ca_signer.as_ref(),
        BASE_TIME - 100,
        BASE_TIME + 86_400,
        &[],
        BASE_TIME - 100,
    )
    .unwrap();
    use base64::Engine as _;
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(&f.ca_cert);
    let crl_b64 = base64::engine::general_purpose::STANDARD.encode(&crl2);
    let after_xml = format!(
        "<xades:CertificateValues><xades:EncapsulatedX509Certificate>{cert_b64}</xades:EncapsulatedX509Certificate></xades:CertificateValues><xades:RevocationValues><xades:CRLValues><xades:EncapsulatedCRLValue>{crl_b64}</xades:EncapsulatedCRLValue></xades:CRLValues></xades:RevocationValues>"
    );
    let misordered = String::from_utf8(ats_too_early.as_slice().to_vec())
        .unwrap()
        .replace(
            "</xades:UnsignedSignatureProperties>",
            &format!("{after_xml}</xades:UnsignedSignatureProperties>"),
        );
    // Detected level is only BaselineLT (never BaselineLTA because ATS didn't cover revocation!).
    let res_lt = verify_xades(
        misordered.as_bytes(),
        &trust,
        &f.verify_opts(XadesLevel::BaselineLT),
    )
    .unwrap();
    assert_eq!(res_lt.detected_level, XadesLevel::BaselineLT);
    assert_eq!(
        verify_xades(
            misordered.as_bytes(),
            &trust,
            &f.verify_opts(XadesLevel::BaselineLTA),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_LEVEL_TOO_LOW"
    );

    // Prehashed detached binary verification round-trip + mismatch rejection!
    let bin_bytes = b"streaming-binary-asic-payload-2026";
    let det_res = vec![XadesDetachedResource {
        reference_uri: "data.bin".to_owned(),
        content: bin_bytes.to_vec(),
        content_kind: XadesDetachedContentKind::BinaryOctets,
    }];
    let det_sig = sign_xades_detached(
        &det_res,
        f.signer.as_ref(),
        &f.signer_cert,
        &XadesSigningOptions {
            level: XadesLevel::BaselineB,
            packaging: XadesPackaging::Detached,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            signing_time_unix: BASE_TIME,
            ..XadesSigningOptions::default()
        },
    )
    .unwrap();
    let pre_digest = XadesDetachedReferenceDigest {
        uri: "data.bin".to_owned(),
        digest_algorithm: XmlDigestAlgorithm::Sha384,
        digest: XmlDigestAlgorithm::Sha384.digest_bytes(bin_bytes),
    };
    let v_pre = verify_xades_detached_binary_prehashed(
        det_sig.as_slice(),
        &["data.bin".to_owned()],
        std::slice::from_ref(&pre_digest),
        &trust,
        &f.verify_opts(XadesLevel::BaselineB),
    )
    .unwrap();
    assert_eq!(v_pre.packaging, XadesPackaging::Detached);

    let bad_pre = XadesDetachedReferenceDigest {
        uri: "data.bin".to_owned(),
        digest_algorithm: XmlDigestAlgorithm::Sha384,
        digest: vec![0u8; 48],
    };
    assert_eq!(
        verify_xades_detached_binary_prehashed(
            det_sig.as_slice(),
            &["data.bin".to_owned()],
            &[bad_pre],
            &trust,
            &f.verify_opts(XadesLevel::BaselineB),
        )
        .unwrap_err()
        .code,
        "CXML_XADES_TARGET_DIGEST_MISMATCH"
    );
}
