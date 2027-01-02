//! Integration tests for `corexml-asic`: ETSI ASiC-S & ASiC-E signed container round-trips,
//! tamper rejection, manifest bijection checks, incomplete coverage, and zero-signature wrappers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_asic::{
    ASIC_E_MEDIA_TYPE, ASIC_S_MEDIA_TYPE, AsicContainerProfile, AsicDataObject, AsicFailureKind,
    AsicVerificationOptions, create_asic_e, create_asic_s, parse_asic_signatures_xml,
    verify_asic_container, write_odf_manifest,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlSignatureAlgorithm,
};
use corexml_xades::{XadesLevel, XadesSigningOptions, XadesVerificationOptions};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};
use der::Encode;
use der::asn1::ObjectIdentifier;

const NOW: i64 = 1_760_000_000;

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
        &seq(&[oid("2.5.4.3"), der_tlv(0x0C, b"ASiC Test Signer")]),
    )]);
    let validity = seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let sig_alg = seq(&[oid("1.2.840.10045.4.3.3")]);
    let tbs = seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let dig = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &tbs);
    let raw = signer
        .sign_signed_info(corexml_crypto::XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: &tbs,
            digest: dig.as_ref(),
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
fn asic_s_and_asic_e_sign_and_verify_round_trip() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let cert_der = self_signed_ec_cert_der(&signer);
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let sign_opts = XadesSigningOptions {
        level: XadesLevel::BaselineB,
        digest_algorithm: XmlDigestAlgorithm::Sha384,
        signing_time_unix: NOW,
        ..XadesSigningOptions::default()
    };
    let ver_opts = XadesVerificationOptions {
        minimum_level: XadesLevel::BaselineB,
        evaluation_time_unix: NOW,
        ..XadesVerificationOptions::default()
    };

    // ASiC-S round-trip.
    let single = AsicDataObject {
        entry_path: "document.xml".to_owned(),
        media_type: "application/xml".to_owned(),
        content: b"<Document>signed-asic-s</Document>".to_vec(),
    };
    let asics = create_asic_s(
        &single,
        &signer,
        &cert_der,
        &sign_opts,
        XmlZipPackageLimits::default(),
    )
    .unwrap();
    let res_s = verify_asic_container(
        asics.as_slice(),
        &AsicVerificationOptions {
            expected_profile: Some(AsicContainerProfile::AsicS),
            zip_limits: XmlZipPackageLimits::default(),
            signer_trust_policy: &trust,
            xades_options: &ver_opts,
        },
    )
    .unwrap();
    assert_eq!(res_s.media_type, ASIC_S_MEDIA_TYPE);
    assert_eq!(res_s.signatures.len(), 1);

    // ASiC-E round-trip with multiple payloads.
    let objs = vec![
        AsicDataObject {
            entry_path: "records/a.xml".to_owned(),
            media_type: "application/xml".to_owned(),
            content: b"<A/>".to_vec(),
        },
        AsicDataObject {
            entry_path: "attachments/note.txt".to_owned(),
            media_type: "text/plain".to_owned(),
            content: b"clinical note".to_vec(),
        },
    ];
    let asice = create_asic_e(
        &objs,
        &signer,
        &cert_der,
        &sign_opts,
        XmlZipPackageLimits::default(),
    )
    .unwrap();
    let res_e = verify_asic_container(
        asice.as_slice(),
        &AsicVerificationOptions {
            expected_profile: Some(AsicContainerProfile::AsicE),
            zip_limits: XmlZipPackageLimits::default(),
            signer_trust_policy: &trust,
            xades_options: &ver_opts,
        },
    )
    .unwrap();
    assert_eq!(res_e.media_type, ASIC_E_MEDIA_TYPE);
    assert_eq!(res_e.payload_paths.len(), 2);
    assert_eq!(res_e.manifest_entries.len(), 2);
}

#[test]
fn rejects_zero_signature_wrapper_and_manifest_bijection_mismatch() {
    let empty_sig = br#"<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#"/>"#;
    assert_eq!(
        parse_asic_signatures_xml(empty_sig).unwrap_err().kind,
        AsicFailureKind::InvalidSignaturesWrapper
    );

    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let mf = write_odf_manifest(ASIC_E_MEDIA_TYPE, &[]).unwrap();
    let mut zw = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    zw.write_stored_first_entry("mimetype", ASIC_E_MEDIA_TYPE.as_bytes())
        .unwrap();
    zw.write_entry("extra.bin", b"unlisted", false).unwrap();
    zw.write_xml_entry("META-INF/manifest.xml", mf.as_slice(), false)
        .unwrap();
    zw.write_xml_entry("META-INF/signatures.xml", empty_sig, false)
        .unwrap();
    let bad = zw.finish().unwrap();
    assert_eq!(
        verify_asic_container(
            bad.as_slice(),
            &AsicVerificationOptions {
                expected_profile: None,
                zip_limits: XmlZipPackageLimits::default(),
                signer_trust_policy: &trust,
                xades_options: &XadesVerificationOptions::default(),
            },
        )
        .unwrap_err()
        .kind,
        AsicFailureKind::ManifestMismatch
    );
}

#[derive(Debug)]
struct NeverCalledSigner(std::sync::atomic::AtomicUsize);

impl corexml_crypto::XmlDigestSigner for NeverCalledSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        XmlSignatureAlgorithm::EcdsaP384Sha384
    }

    fn sign_signed_info(
        &self,
        _input: corexml_crypto::XmlSigningInput<'_>,
    ) -> Result<Vec<u8>, corexml_crypto::XmlSecurityError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(corexml_crypto::XmlSecurityError::new(
            corexml_crypto::XmlSecurityFailureKind::AuthenticationFailed,
            "SIGNER_SHOULD_NOT_BE_CALLED",
        ))
    }
}

#[test]
fn parity_1527_asic_prevalidates_entry_count_nested_archives_and_collisions_before_signing() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let signer = NeverCalledSigner(AtomicUsize::new(0));
    let xades_opts = XadesSigningOptions::default();

    // 1. ASiC-S rejects nested archive extension BEFORE invoking signer.
    let nested_obj = AsicDataObject {
        entry_path: "payload.zip".to_owned(),
        media_type: "application/zip".to_owned(),
        content: b"PK\x03\x04".to_vec(),
    };
    let err_nested = create_asic_s(
        &nested_obj,
        &signer,
        &[],
        &xades_opts,
        XmlZipPackageLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err_nested.kind, AsicFailureKind::ZipFailure);
    assert_eq!(signer.0.load(Ordering::SeqCst), 0);

    // 2. ASiC-S rejects max_entries < 3 BEFORE invoking signer.
    let normal_obj = AsicDataObject {
        entry_path: "doc.xml".to_owned(),
        media_type: "application/xml".to_owned(),
        content: b"<Doc/>".to_vec(),
    };
    let tight_limits = XmlZipPackageLimits {
        max_entries: 2,
        ..XmlZipPackageLimits::default()
    };
    let err_entries =
        create_asic_s(&normal_obj, &signer, &[], &xades_opts, tight_limits.clone()).unwrap_err();
    assert_eq!(err_entries.code, "CXML_ZIP_LIMIT_ENTRIES");
    assert_eq!(signer.0.load(Ordering::SeqCst), 0);

    // 3. ASiC-E rejects case-colliding duplicate paths and over-limit entry counts BEFORE signing.
    let dup_objs = vec![
        AsicDataObject {
            entry_path: "Doc.xml".to_owned(),
            media_type: "application/xml".to_owned(),
            content: b"<A/>".to_vec(),
        },
        AsicDataObject {
            entry_path: "doc.xml".to_owned(),
            media_type: "application/xml".to_owned(),
            content: b"<B/>".to_vec(),
        },
    ];
    let err_dup = create_asic_e(
        &dup_objs,
        &signer,
        &[],
        &xades_opts,
        XmlZipPackageLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err_dup.code, "CXML_ZIP_DUP_ENTRY");
    assert_eq!(signer.0.load(Ordering::SeqCst), 0);

    let err_e_limit =
        create_asic_e(&dup_objs, &signer, &[], &xades_opts, tight_limits).unwrap_err();
    assert_eq!(err_e_limit.code, "CXML_ZIP_LIMIT_ENTRIES");
    assert_eq!(signer.0.load(Ordering::SeqCst), 0);
}
