//! M25 depth, fixity-tampering, and fail-closed trust tests for `corexml-imf`.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;

use corexml_crypto::{StaticPublicKeyTrustPolicy, XmlTrustPolicy};
use corexml_imf::{
    ImfHashAlgorithm, ImfIntegrityVerifier, ImfOptions, ImfPackageReader, SmpteSt4302TrustPolicy,
};

#[test]
fn detects_mxf_fixity_mismatch_weak_rsa_policy_and_unsigned_pkl() {
    let dir: PathBuf = std::env::temp_dir().join(format!("corexml_imf_m25_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);

    assert!(fs::write(dir.join("track.mxf"), b"TAMPERED-MXF-BYTES").is_ok());
    assert!(
        fs::write(
            dir.join("VOLINDEX.xml"),
            "<VolumeIndex><Index>1</Index><RootPath>.</RootPath></VolumeIndex>",
        )
        .is_ok()
    );
    assert!(
        fs::write(
            dir.join("PKL.xml"),
            r#"<PackingList xmlns="http://www.smpte-ra.org/schemas/429-8/2007/PKL">
              <Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id>
              <Issuer>Acme</Issuer><Creator>corexml-imf</Creator>
              <AssetList>
                <Asset>
                  <Id>urn:uuid:22222222-2222-4222-8222-222222222222</Id>
                  <Hash>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</Hash>
                  <HashAlgorithm Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                  <Size>18</Size>
                  <Type>application/mxf</Type>
                  <OriginalFileName>track.mxf</OriginalFileName>
                </Asset>
              </AssetList>
            </PackingList>"#,
        )
        .is_ok()
    );
    assert!(
        fs::write(
            dir.join("ASSETMAP.xml"),
            r#"<AssetMap xmlns="http://www.smpte-ra.org/schemas/429-9/2007/AM">
              <Id>urn:uuid:99999999-9999-4999-8999-999999999999</Id>
              <Creator>corexml-imf</Creator><VolumeCount>1</VolumeCount><Issuer>Acme</Issuer>
              <AssetList>
                <Asset><Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id><PackingList>true</PackingList><ChunkList><Chunk><Path>PKL.xml</Path></Chunk></ChunkList></Asset>
                <Asset><Id>urn:uuid:22222222-2222-4222-8222-222222222222</Id><ChunkList><Chunk><Path>track.mxf</Path></Chunk></ChunkList></Asset>
              </AssetList>
            </AssetMap>"#,
        )
        .is_ok()
    );

    let opts = ImfOptions::default();
    let pkg = ImfPackageReader::read_package(&dir, &opts);
    assert!(pkg.is_ok(), "{pkg:?}");
    if let Ok(pkg) = pkg
        && let Some(pkl) = pkg.packing_lists.first()
    {
        let rep = ImfIntegrityVerifier::verify_packing_list(&dir, &pkg.asset_map, pkl, &opts);
        assert!(rep.is_ok(), "{rep:?}");
        assert!(rep.is_ok_and(|r| !r.all_valid()));
    }

    // Weak RSA minimum key size (< 2048) rejected by ST 430-2 trust policy.
    let empty_trust: Arc<dyn XmlTrustPolicy> =
        Arc::new(StaticPublicKeyTrustPolicy::new(Vec::new()));
    assert!(SmpteSt4302TrustPolicy::new(Arc::clone(&empty_trust), 1024).is_err());

    // Unsigned PKL fails verification under ST 430-2 trust policy.
    if let Ok(pol) = SmpteSt4302TrustPolicy::new(empty_trust, 2048) {
        let unsigned = br#"<PackingList xmlns="http://www.smpte-ra.org/schemas/429-8/2007/PKL"><Id>urn:uuid:11111111-1111-4111-8111-111111111111</Id><AssetList/></PackingList>"#;
        assert!(pol.verify_signed_packing_list(unsigned, &opts).is_err());
    }

    // SHA-512 asset digest helper works cleanly.
    assert!(
        ImfIntegrityVerifier::compute_asset_digest(
            Cursor::new(b"hello-imf"),
            ImfHashAlgorithm::Sha512,
            &opts,
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&dir);
}
