//! Integration tests for `corexml-imf`.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcRsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlSignatureAlgorithm,
    sign_enveloped_xml,
};
use corexml_imf::{
    ImfHashAlgorithm, ImfIntegrityVerifier, ImfOptions, ImfPackageReader, SmpteSt4302TrustPolicy,
};

fn unique_temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("corexml_imf_test_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn reads_imp_verifies_sha256_fixity_and_blocks_traversal_and_symlinks() {
    let root = unique_temp_dir("fixity");
    let mxf_payload = b"MXF-SYNTHETIC-TRACK-PAYLOAD";
    let mxf_sha256 = BASE64_STD.encode(digest(&SHA256, mxf_payload).as_ref());
    let mxf_sha1 = BASE64_STD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, mxf_payload).as_ref());

    assert!(fs::write(root.join("track1.mxf"), mxf_payload).is_ok());
    assert!(
        fs::write(
            root.join("VOLINDEX.xml"),
            "<VolumeIndex><Index>1</Index><RootPath>.</RootPath></VolumeIndex>",
        )
        .is_ok()
    );
    let pkl_xml = format!(
        r#"<PackingList xmlns="http://www.smpte-ra.org/schemas/429-8/2007/PKL">
          <Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id>
          <Issuer>Acme</Issuer><Creator>corexml-imf</Creator>
          <AssetList>
            <Asset>
              <Id>urn:uuid:22222222-2222-4222-8222-222222222222</Id>
              <Hash>{mxf_sha256}</Hash>
              <HashAlgorithm Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
              <Size>{}</Size>
              <Type>application/mxf</Type>
              <OriginalFileName>track1.mxf</OriginalFileName>
            </Asset>
          </AssetList>
        </PackingList>"#,
        mxf_payload.len()
    );
    assert!(fs::write(root.join("PKL.xml"), &pkl_xml).is_ok());
    assert!(
        fs::write(
            root.join("CPL.xml"),
            r#"<CompositionPlaylist xmlns="http://www.smpte-ra.org/schemas/2067-3/2016">
              <Id>urn:uuid:33333333-3333-4333-8333-333333333333</Id>
              <Issuer>Acme</Issuer><Creator>corexml-imf</Creator>
              <ContentTitle>Demo Feature</ContentTitle>
              <EditRate>24000 1001</EditRate>
              <SegmentList><Segment><Id>urn:uuid:44444444-4444-4444-8444-444444444444</Id>
                <SequenceList><MainImageSequence><TrackId>urn:uuid:55555555-5555-4555-8555-555555555555</TrackId>
                  <ResourceList><Resource><Id>urn:uuid:66666666-6666-4666-8666-666666666666</Id>
                    <TrackFileId>urn:uuid:22222222-2222-4222-8222-222222222222</TrackFileId>
                    <IntrinsicDuration>100</IntrinsicDuration><EntryPoint>0</EntryPoint><SourceDuration>100</SourceDuration>
                  </Resource></ResourceList>
                </MainImageSequence></SequenceList>
              </Segment></SegmentList>
            </CompositionPlaylist>"#,
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("ASSETMAP.xml"),
            r#"<AssetMap xmlns="http://www.smpte-ra.org/schemas/429-9/2007/AM">
              <Id>urn:uuid:99999999-9999-4999-8999-999999999999</Id>
              <Creator>corexml-imf</Creator><VolumeCount>1</VolumeCount><Issuer>Acme</Issuer>
              <AssetList>
                <Asset><Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id><PackingList>true</PackingList><ChunkList><Chunk><Path>PKL.xml</Path></Chunk></ChunkList></Asset>
                <Asset><Id>urn:uuid:33333333-3333-4333-8333-333333333333</Id><ChunkList><Chunk><Path>CPL.xml</Path></Chunk></ChunkList></Asset>
                <Asset><Id>urn:uuid:22222222-2222-4222-8222-222222222222</Id><ChunkList><Chunk><Path>track1.mxf</Path></Chunk></ChunkList></Asset>
              </AssetList>
            </AssetMap>"#,
        )
        .is_ok()
    );

    let opts = ImfOptions::default();
    let pkg = ImfPackageReader::read_package(&root, &opts);
    assert!(pkg.is_ok(), "{pkg:?}");
    if let Ok(pkg) = pkg {
        assert_eq!(pkg.packing_lists.len(), 1);
        assert_eq!(pkg.composition_playlists.len(), 1);
        if let Some(pkl) = pkg.packing_lists.first() {
            let report =
                ImfIntegrityVerifier::verify_packing_list(&root, &pkg.asset_map, pkl, &opts);
            assert!(report.is_ok(), "{report:?}");
            assert!(report.is_ok_and(|r| r.all_valid() && !r.used_legacy_non_cryptographic_hash()));
        }
    }

    // Traversal and scheme confinement.
    assert!(ImfPackageReader::resolve_asset_path(&root, "../secret.mxf").is_err());
    assert!(ImfPackageReader::resolve_asset_path(&root, "file:///etc/passwd").is_err());
    assert!(ImfPackageReader::resolve_asset_path(&root, "a\\b.mxf").is_err());

    #[cfg(unix)]
    {
        let link = root.join("evil_link.mxf");
        let _ = std::os::unix::fs::symlink("/etc/hosts", &link);
        assert_eq!(
            ImfPackageReader::resolve_asset_path(&root, "evil_link.mxf")
                .err()
                .map(|e| e.code),
            Some("IMF_PATH_SYMLINK_REJECTED".to_owned())
        );
    }

    // Legacy SHA-1 double opt-in gate.
    assert_eq!(
        ImfIntegrityVerifier::verify_legacy_sha1_bit_rot_non_cryptographic(
            Cursor::new(mxf_payload),
            &mxf_sha1,
            true,
            &opts,
        )
        .err()
        .map(|e| e.code),
        Some("IMF_LEGACY_SHA1_DISABLED".to_owned())
    );
    let legacy_opts = ImfOptions {
        allow_legacy_sha1_bit_rot_check: true,
        ..ImfOptions::default()
    };
    assert!(
        ImfIntegrityVerifier::verify_legacy_sha1_bit_rot_non_cryptographic(
            Cursor::new(mxf_payload),
            &mxf_sha1,
            true,
            &legacy_opts,
        )
        .is_ok_and(|v| v)
    );
    assert!(
        ImfIntegrityVerifier::compute_asset_digest(
            Cursor::new(mxf_payload),
            ImfHashAlgorithm::Sha384,
            &opts,
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn verifies_signed_pkl_and_rejects_sha1_xmldsig_and_dtd() {
    let opts = ImfOptions::default();
    let pkl = br#"<PackingList xmlns="http://www.smpte-ra.org/schemas/429-8/2007/PKL"><Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id><Issuer>Acme</Issuer><Creator>Signer</Creator><AssetList/></PackingList>"#;
    let kp = RsaKeyPair::generate(KeySize::Rsa2048);
    assert!(kp.is_ok(), "{kp:?}");
    let Ok(key_pair) = kp else { return };
    let signer_res = AwsLcRsaSigner::new(key_pair, XmlSignatureAlgorithm::RsaSha256, None);
    assert!(signer_res.is_ok(), "{signer_res:?}");
    let Ok(signer) = signer_res else { return };
    let signed = sign_enveloped_xml(
        pkl,
        None,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &signer,
    );
    assert!(signed.is_ok(), "{signed:?}");
    let Ok(signed_buf) = signed else { return };

    let pk_res = signer.public_key();
    assert!(pk_res.is_ok(), "{pk_res:?}");
    let Ok(pk) = pk_res else { return };
    let policy =
        SmpteSt4302TrustPolicy::new(Arc::new(StaticPublicKeyTrustPolicy::new(vec![pk])), 2048);
    assert!(policy.is_ok(), "{policy:?}");
    if let Ok(pol) = policy {
        let verified = pol.verify_signed_packing_list(signed_buf.as_slice(), &opts);
        assert!(verified.is_ok(), "{verified:?}");
        if let Ok(v) = verified {
            assert!(v.document.has_xml_signature);
            assert_eq!(v.document.issuer, "Acme");
        }

        let sha1_xml = br#"<PackingList><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/></ds:SignedInfo></ds:Signature></PackingList>"#;
        assert_eq!(
            pol.verify_signed_packing_list(sha1_xml, &opts)
                .err()
                .map(|e| e.code),
            Some("IMF_ST4302_SHA1_XMLDSIG_REJECTED".to_owned())
        );
    }

    assert_eq!(
        ImfPackageReader::read_packing_list(b"<!DOCTYPE PackingList><PackingList/>", &opts)
            .err()
            .map(|e| e.code),
        Some("IMF_DTD_PROHIBITED".to_owned())
    );
}
