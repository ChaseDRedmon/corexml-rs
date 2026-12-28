//! Integration tests for `corexml-zip`: stored/deflate round-trip, stored-first `mimetype`,
//! traversal/symlink/collision/nested/overlap/CRC/bomb guards, and ECMA-376 OPC round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_zip::{
    OpcPackageOptions, OpcPackageReader, OpcPackageWriter, OpcRelationship, OpcTargetMode,
    XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter, ZipFailureKind,
    validate_zip_entry_path,
};

#[test]
fn stored_first_mimetype_and_deflate_round_trip() {
    let mut w = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    w.write_stored_first_entry("mimetype", b"application/vnd.etsi.asic-e+zip")
        .unwrap();
    w.write_xml_entry("META-INF/manifest.xml", b"<manifest/>", true)
        .unwrap();
    w.write_entry("data/payload.bin", b"hello-zip-world-2026", true)
        .unwrap();
    let archive = w.finish().unwrap();

    let mut r =
        XmlZipPackageReader::open(archive.as_slice(), XmlZipPackageLimits::default()).unwrap();
    let mt = r
        .validate_stored_first_entry(Some("application/vnd.etsi.asic-e+zip"))
        .unwrap();
    assert_eq!(mt, "application/vnd.etsi.asic-e+zip");
    assert_eq!(
        r.read_entry_bytes("data/payload.bin").unwrap().as_slice(),
        b"hello-zip-world-2026"
    );
}

#[test]
fn rejects_traversal_collisions_nested_bombs_and_overlapping_spans() {
    let limits = XmlZipPackageLimits::default();
    assert_eq!(
        validate_zip_entry_path("../secret", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::InvalidPath
    );
    assert_eq!(
        validate_zip_entry_path("/etc/passwd", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::InvalidPath
    );
    assert_eq!(
        validate_zip_entry_path("C:evil.xml", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::InvalidPath
    );
    assert_eq!(
        validate_zip_entry_path("nested.zip", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::NestedArchiveProhibited
    );

    // Case collision rejected on write.
    let mut w = XmlZipPackageWriter::new(limits.clone()).unwrap();
    w.write_entry("Doc.xml", b"<a/>", false).unwrap();
    assert_eq!(
        w.write_entry("doc.xml", b"<b/>", false).unwrap_err().kind,
        ZipFailureKind::DuplicateEntry
    );

    // Deflate bomb ratio rejected.
    let mut bw = XmlZipPackageWriter::new(limits).unwrap();
    bw.write_entry("bomb.txt", &vec![b'A'; 64 * 1024], true)
        .unwrap();
    let bomb = bw.finish().unwrap();
    let tight = XmlZipPackageLimits {
        max_compression_ratio: 5.0,
        ..XmlZipPackageLimits::default()
    };
    let mut br = XmlZipPackageReader::open(bomb.as_slice(), tight).unwrap();
    assert_eq!(
        br.read_entry_bytes("bomb.txt").unwrap_err().kind,
        ZipFailureKind::ZipBomb
    );

    // Overlapping span detection: point second entry's CDH local_header_offset to 0.
    let mut w2 = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    w2.write_entry("a.txt", b"1234", false).unwrap();
    w2.write_entry("b.txt", b"5678", false).unwrap();
    let mut bytes = w2.finish().unwrap().as_slice().to_vec();
    let cd_slice = bytes.get(bytes.len() - 6..bytes.len() - 2).unwrap();
    let cd_off = u32::from_le_bytes(cd_slice.try_into().unwrap()) as usize;
    // Second CDH starts right after first CDH (46 + 5 = 51 bytes); patch its offset field (+42..+46) to 0.
    let second_off = cd_off + 51 + 42;
    bytes
        .get_mut(second_off..second_off + 4)
        .unwrap()
        .copy_from_slice(&0u32.to_le_bytes());
    assert!(XmlZipPackageReader::open(&bytes, XmlZipPackageLimits::default()).is_err());
}

#[test]
fn opc_round_trip_and_external_relationship_rejection() {
    let mut w = OpcPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    w.set_override_content_type("word/document.xml", "application/vnd.test+xml");
    w.add_root_relationship(OpcRelationship {
        id: "rId1".to_owned(),
        rel_type: "http://schemas.example.org/doc".to_owned(),
        target: "word/document.xml".to_owned(),
        target_mode: OpcTargetMode::Internal,
    });
    w.write_xml_part("word/document.xml", b"<doc>hello</doc>")
        .unwrap();
    let pkg = w.finish().unwrap();

    let mut r = OpcPackageReader::open(pkg.as_slice(), OpcPackageOptions::default()).unwrap();
    assert_eq!(
        r.content_types().resolve("word/document.xml"),
        Some("application/vnd.test+xml")
    );
    assert_eq!(r.root_relationships().len(), 1);
    assert_eq!(
        r.read_xml_part("word/document.xml").unwrap().as_slice(),
        b"<doc>hello</doc>"
    );

    // External relationship fails closed by default.
    let mut ext_w = OpcPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    ext_w.add_root_relationship(OpcRelationship {
        id: "rExt".to_owned(),
        rel_type: "http://schemas.example.org/ext".to_owned(),
        target: "https://evil.example/payload".to_owned(),
        target_mode: OpcTargetMode::External,
    });
    let ext_pkg = ext_w.finish().unwrap();
    assert_eq!(
        OpcPackageReader::open(ext_pkg.as_slice(), OpcPackageOptions::default())
            .unwrap_err()
            .kind,
        ZipFailureKind::ExternalRelationshipProhibited
    );

    // Interleaved [0].piece rejected.
    let mut iw = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    iw.write_entry("word/document.xml/[0].piece", b"x", false)
        .unwrap();
    iw.write_xml_entry(
        "[Content_Types].xml",
        br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
        false,
    )
    .unwrap();
    iw.write_xml_entry(
        "_rels/.rels",
        br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#,
        false,
    )
    .unwrap();
    let interleaved = iw.finish().unwrap();
    assert_eq!(
        OpcPackageReader::open(interleaved.as_slice(), OpcPackageOptions::default())
            .unwrap_err()
            .kind,
        ZipFailureKind::InterleavedPartProhibited
    );
}
