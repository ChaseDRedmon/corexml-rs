//! M23 depth parity tests for `corexml-asic`: percent-encoded space/UTF-8 paths, stateful
//! `AsicContainerReader` fail-closed payload gating, multi-signature files & cross-file unique
//! `ds:Signature/@Id`, unexpected `META-INF/` & directory entry rejection, strict ODF 1.2
//! manifest validation, and `<asic:XAdESSignatures>` anti-XSW & namespace hoisting checks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_asic::{
    ASIC_E_MEDIA_TYPE, ASIC_S_MEDIA_TYPE, AsicContainerProfile, AsicContainerReader,
    AsicDataObject, AsicFailureKind, AsicManifestEntry, AsicVerificationOptions, create_asic_e,
    encode_entry_path_to_reference_uri, parse_asic_signatures_xml, parse_odf_manifest,
    verify_asic_container, write_asic_signatures_xml, write_odf_manifest,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlSignatureAlgorithm,
};
use corexml_xades::{
    XadesDetachedContentKind, XadesDetachedResource, XadesLevel, XadesPackaging,
    XadesSigningOptions, XadesVerificationOptions, sign_xades_detached,
};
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
        &seq(&[oid("2.5.4.3"), der_tlv(0x0C, b"ASiC Depth Signer")]),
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
fn percent_encoded_utf8_paths_and_stateful_container_reader_gating() {
    assert_eq!(
        encode_entry_path_to_reference_uri("clinical notes/résumé 2026.xml", 512).unwrap(),
        "clinical%20notes/r%C3%A9sum%C3%A9%202026.xml"
    );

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

    let objs = vec![AsicDataObject {
        entry_path: "clinical notes/patient report.xml".to_owned(),
        media_type: "application/xml".to_owned(),
        content: b"<Report>verified-content</Report>".to_vec(),
    }];
    let archive = create_asic_e(
        &objs,
        &signer,
        &cert_der,
        &sign_opts,
        XmlZipPackageLimits::default(),
    )
    .unwrap();

    let opts = AsicVerificationOptions {
        expected_profile: Some(AsicContainerProfile::AsicE),
        zip_limits: XmlZipPackageLimits::default(),
        signer_trust_policy: &trust,
        xades_options: &ver_opts,
    };
    let mut reader = AsicContainerReader::open(archive.as_slice(), &opts).unwrap();
    // Refuses payload reads before verify() succeeds.
    assert_eq!(
        reader
            .read_verified_entry_bytes("clinical notes/patient report.xml")
            .unwrap_err()
            .code,
        "CXML_ASIC_NOT_VERIFIED"
    );

    let res = reader.verify().unwrap();
    assert_eq!(res.signatures.len(), 1);
    let verified_entries = reader.verified_entries().unwrap();
    assert_eq!(
        verified_entries.first().unwrap().reference_uri,
        "clinical%20notes/patient%20report.xml"
    );
    assert_eq!(
        reader
            .read_verified_entry_bytes("clinical notes/patient report.xml")
            .unwrap()
            .as_slice(),
        b"<Report>verified-content</Report>"
    );
}

#[test]
fn rejects_strict_manifest_wrapper_metainf_dir_and_duplicate_cross_file_sig_ids() {
    // Manifest missing manifest:version="1.2" rejected.
    let no_ver = br#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.etsi.asic-e+zip"/></manifest:manifest>"#;
    assert_eq!(
        parse_odf_manifest(no_ver).unwrap_err().kind,
        AsicFailureKind::ManifestMismatch
    );

    // Manifest with unexpected attribute or mimetype entry rejected.
    let bad_mt_entry = br#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.etsi.asic-e+zip"/><manifest:file-entry manifest:full-path="mimetype" manifest:media-type="text/plain"/></manifest:manifest>"#;
    assert_eq!(
        parse_odf_manifest(bad_mt_entry).unwrap_err().kind,
        AsicFailureKind::ManifestMismatch
    );

    // Wrapper with attribute or duplicate XML IDs rejected; inherited namespace hoisted cleanly.
    let wrapper_with_attr = br#"<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xml:base="http://evil"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="s1"/></asic:XAdESSignatures>"#;
    assert_eq!(
        parse_asic_signatures_xml(wrapper_with_attr)
            .unwrap_err()
            .kind,
        AsicFailureKind::InvalidSignaturesWrapper
    );
    let wrapper_dup_id = br#"<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature Id="dup"/><ds:Signature Id="dup"/></asic:XAdESSignatures>"#;
    assert_eq!(
        parse_asic_signatures_xml(wrapper_dup_id).unwrap_err().kind,
        AsicFailureKind::InvalidSignaturesWrapper
    );
    let wrapper_inherited = br#"<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature Id="s1"/></asic:XAdESSignatures>"#;
    let extracted = parse_asic_signatures_xml(wrapper_inherited).unwrap();
    let sig_str = std::str::from_utf8(extracted.first().unwrap().as_slice()).unwrap();
    assert!(sig_str.contains("xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""));

    // Unexpected META-INF/evil.xml and cross-file duplicate ds:Signature/@Id rejected.
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let cert_der = self_signed_ec_cert_der(&signer);
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let ver_opts = XadesVerificationOptions {
        minimum_level: XadesLevel::BaselineB,
        evaluation_time_unix: NOW,
        ..XadesVerificationOptions::default()
    };

    let mf_entries = vec![AsicManifestEntry {
        full_path: "doc.xml".to_owned(),
        media_type: "application/xml".to_owned(),
    }];
    let mf = write_odf_manifest(ASIC_E_MEDIA_TYPE, &mf_entries).unwrap();
    let detached = vec![
        XadesDetachedResource {
            reference_uri: "doc.xml".to_owned(),
            content: b"<D/>".to_vec(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        },
        XadesDetachedResource {
            reference_uri: "META-INF/manifest.xml".to_owned(),
            content: mf.as_slice().to_vec(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        },
    ];
    let sign_opts = XadesSigningOptions {
        level: XadesLevel::BaselineB,
        packaging: XadesPackaging::Detached,
        digest_algorithm: XmlDigestAlgorithm::Sha384,
        signing_time_unix: NOW,
        signature_id: Some("same-sig-id".to_owned()),
        ..XadesSigningOptions::default()
    };
    let sig = sign_xades_detached(&detached, &signer, &cert_der, &sign_opts).unwrap();
    let wrap = write_asic_signatures_xml(&[sig.as_slice()]).unwrap();

    // Two signature files sharing the exact same Signature/@Id -> rejected!
    let mut zw = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    zw.write_stored_first_entry("mimetype", ASIC_E_MEDIA_TYPE.as_bytes())
        .unwrap();
    zw.write_entry("doc.xml", b"<D/>", true).unwrap();
    zw.write_xml_entry("META-INF/manifest.xml", mf.as_slice(), true)
        .unwrap();
    zw.write_xml_entry("META-INF/signatures1.xml", wrap.as_slice(), true)
        .unwrap();
    zw.write_xml_entry("META-INF/signatures2.xml", wrap.as_slice(), true)
        .unwrap();
    let dup_sig_archive = zw.finish().unwrap();
    let opts = AsicVerificationOptions {
        expected_profile: Some(AsicContainerProfile::AsicE),
        zip_limits: XmlZipPackageLimits::default(),
        signer_trust_policy: &trust,
        xades_options: &ver_opts,
    };
    assert_eq!(
        verify_asic_container(dup_sig_archive.as_slice(), &opts)
            .unwrap_err()
            .code,
        "CXML_ASIC_DUPLICATE_SIGNATURE_ID"
    );

    // Unexpected META-INF/evil.xml in ASiC-S rejected.
    let mut zw2 = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    zw2.write_stored_first_entry("mimetype", ASIC_S_MEDIA_TYPE.as_bytes())
        .unwrap();
    zw2.write_entry("doc.xml", b"<D/>", true).unwrap();
    zw2.write_xml_entry("META-INF/signatures.xml", wrap.as_slice(), true)
        .unwrap();
    zw2.write_xml_entry("META-INF/evil.xml", b"<Evil/>", true)
        .unwrap();
    let evil_meta = zw2.finish().unwrap();
    assert_eq!(
        verify_asic_container(
            evil_meta.as_slice(),
            &AsicVerificationOptions {
                expected_profile: Some(AsicContainerProfile::AsicS),
                zip_limits: XmlZipPackageLimits::default(),
                signer_trust_policy: &trust,
                xades_options: &ver_opts,
            },
        )
        .unwrap_err()
        .code,
        "CXML_ASIC_UNEXPECTED_METAINF"
    );
}
