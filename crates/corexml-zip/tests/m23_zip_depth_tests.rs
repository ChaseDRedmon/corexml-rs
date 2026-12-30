//! M23 depth parity tests for `corexml-zip`: synthetic ZIP64 EOCD + ZIP64 extra-field reading,
//! streaming `XmlZipXmlPartReader`/`Writer`, strict `[Content_Types].xml` validation, eager
//! per-part `_rels/*.rels` external/escape/duplicate-ID checks, and symlink/directory guards.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_core::{Utf8XmlReaderOptions, Utf8XmlWriterOptions, XmlEvent};
use corexml_zip::{
    OpcPackageOptions, OpcPackageReader, OpcPackageWriter, OpcRelationship, OpcTargetMode,
    XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter, ZipFailureKind, crc32_ieee,
    get_relationships_part_path, resolve_internal_target,
};

#[test]
fn streaming_xml_part_writer_and_reader_roundtrip_and_dtd_rejection() {
    let mut zw = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).unwrap();
    {
        let mut pw = zw
            .open_xml_part_writer("parts/invoice.xml", Utf8XmlWriterOptions::default(), true)
            .unwrap();
        pw.write_xml_decl().unwrap();
        pw.write_start_element("Invoice").unwrap();
        pw.write_attribute("id", "INV-1").unwrap();
        pw.write_text("42.00").unwrap();
        pw.write_end_element().unwrap();
        let written = pw.finish().unwrap();
        assert!(written > 20);
    }
    zw.write_entry("parts/dtd.xml", b"<!DOCTYPE x><x/>", true)
        .unwrap();
    let archive = zw.finish().unwrap();

    let zr = XmlZipPackageReader::open(archive.as_slice(), XmlZipPackageLimits::default()).unwrap();
    let mut pr = zr
        .open_xml_part_reader("parts/invoice.xml", Utf8XmlReaderOptions::default())
        .unwrap();
    let mut saw_invoice = false;
    while let Some(ev) = pr.read_event().unwrap() {
        if let XmlEvent::StartElement { local_name, .. } = ev
            && local_name == "Invoice"
        {
            saw_invoice = true;
        }
    }
    assert!(saw_invoice);
    assert!(pr.finish_verify().unwrap() > 20);

    // DTD inside ZIP XML part fails closed.
    let err = zr
        .open_xml_part_reader("parts/dtd.xml", Utf8XmlReaderOptions::default())
        .unwrap_err();
    assert_eq!(err.kind, ZipFailureKind::DtdProhibited);
}

#[test]
fn reads_synthetic_zip64_eocd_and_extra_field_and_rejects_symlinks() {
    // Build a valid minimal ZIP64 archive with 1 stored entry using ZIP64 extra field (0x0001)
    // and ZIP64 EOCD + ZIP64 EOCD Locator.
    let name = b"data/z64.xml";
    let payload = b"<Z64>ok</Z64>";
    let crc = crc32_ieee(payload);
    let mut buf = Vec::new();

    // Local File Header at offset 0
    buf.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    buf.extend_from_slice(&45u16.to_le_bytes()); // version needed 4.5
    buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
    buf.extend_from_slice(&0u16.to_le_bytes()); // stored
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(payload);

    let cd_offset = buf.len() as u64;
    // ZIP64 extra field containing uncomp_size, comp_size, lfh_offset (all 8 bytes each).
    let mut z64_extra = Vec::new();
    z64_extra.extend_from_slice(&0x0001u16.to_le_bytes());
    z64_extra.extend_from_slice(&24u16.to_le_bytes());
    z64_extra.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    z64_extra.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    z64_extra.extend_from_slice(&0u64.to_le_bytes());

    // Central Directory Header with 0xFFFFFFFF sentinels pointing to ZIP64 extra field.
    buf.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    buf.extend_from_slice(&0x032Du16.to_le_bytes());
    buf.extend_from_slice(&45u16.to_le_bytes());
    buf.extend_from_slice(&0x0800u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(z64_extra.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0x81A4_0000u32.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(&z64_extra);

    let cd_size = (buf.len() as u64) - cd_offset;
    let z64_eocd_offset = buf.len() as u64;

    // ZIP64 EOCD (56 bytes)
    buf.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
    buf.extend_from_slice(&44u64.to_le_bytes());
    buf.extend_from_slice(&45u16.to_le_bytes());
    buf.extend_from_slice(&45u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&1u64.to_le_bytes());
    buf.extend_from_slice(&1u64.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());

    // ZIP64 EOCD Locator (20 bytes)
    buf.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&z64_eocd_offset.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());

    // Standard EOCD with ZIP64 sentinels
    buf.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&u16::MAX.to_le_bytes());
    buf.extend_from_slice(&u16::MAX.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(&u32::MAX.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    let mut zr = XmlZipPackageReader::open(&buf, XmlZipPackageLimits::default()).unwrap();
    assert_eq!(
        zr.read_entry_bytes("data/z64.xml").unwrap().as_slice(),
        payload
    );

    // Patch external_attrs in CDH to Unix symlink 0xA1FF0000 with non-Unix version_made_by=0;
    // must still reject symlink!
    let mut sym_buf = buf.clone();
    let cd_pos = cd_offset as usize;
    sym_buf
        .get_mut(cd_pos + 4..cd_pos + 6)
        .unwrap()
        .copy_from_slice(&0x002Du16.to_le_bytes());
    sym_buf
        .get_mut(cd_pos + 38..cd_pos + 42)
        .unwrap()
        .copy_from_slice(&0xA1FF_0000u32.to_le_bytes());
    assert_eq!(
        XmlZipPackageReader::open(&sym_buf, XmlZipPackageLimits::default())
            .unwrap_err()
            .kind,
        ZipFailureKind::SymlinkProhibited
    );
}

#[test]
fn opc_per_part_relationships_and_strict_validation() {
    assert_eq!(
        get_relationships_part_path("word/document.xml"),
        "word/_rels/document.xml.rels"
    );
    let limits = XmlZipPackageLimits::default();
    assert_eq!(
        resolve_internal_target(Some("word/document.xml"), "../media/img.png#1", &limits).unwrap(),
        "media/img.png"
    );
    assert_eq!(
        resolve_internal_target(Some("word/document.xml"), "../../etc/passwd", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::InvalidPath
    );
    assert_eq!(
        resolve_internal_target(Some("word/document.xml"), "https://evil.example/x", &limits)
            .unwrap_err()
            .kind,
        ZipFailureKind::InvalidPath
    );

    // Full per-part relationship round-trip via OpcPackageWriter + OpcPackageReader.
    let mut w = OpcPackageWriter::new(limits.clone()).unwrap();
    w.add_root_relationship(OpcRelationship {
        id: "rId1".to_owned(),
        rel_type: "http://schemas.example.org/main".to_owned(),
        target: "word/document.xml".to_owned(),
        target_mode: OpcTargetMode::Internal,
    });
    w.add_part_relationship(
        "word/document.xml",
        OpcRelationship {
            id: "rSub1".to_owned(),
            rel_type: "http://schemas.example.org/styles".to_owned(),
            target: "styles.xml".to_owned(),
            target_mode: OpcTargetMode::Internal,
        },
    )
    .unwrap();
    {
        let mut pw = w
            .open_part_xml_writer(
                "word/document.xml",
                "application/vnd.test.doc+xml",
                Utf8XmlWriterOptions::default(),
                true,
            )
            .unwrap();
        pw.write_start_element("Doc").unwrap();
        pw.write_end_element().unwrap();
        pw.finish().unwrap();
    }
    w.write_part("word/styles.xml", "application/xml", b"<Styles/>", true)
        .unwrap();
    let pkg = w.finish().unwrap();

    let r = OpcPackageReader::open(pkg.as_slice(), OpcPackageOptions::default()).unwrap();
    assert!(r.part_exists("word/document.xml"));
    assert_eq!(r.part_relationships("word/document.xml").len(), 1);
    let mut pr = r
        .open_part_xml_reader("word/document.xml", Utf8XmlReaderOptions::default())
        .unwrap();
    assert!(pr.read_event().unwrap().is_some());

    // Eager per-part .rels external target fails closed on open.
    let mut bad = XmlZipPackageWriter::new(limits).unwrap();
    bad.write_xml_entry(
        "[Content_Types].xml",
        br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/></Types>"#,
        false,
    )
    .unwrap();
    bad.write_xml_entry(
        "word/_rels/document.xml.rels",
        br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="urn:t" Target="https://evil.example/x" TargetMode="External"/></Relationships>"#,
        false,
    )
    .unwrap();
    let bad_bytes = bad.finish().unwrap();
    assert_eq!(
        OpcPackageReader::open(bad_bytes.as_slice(), OpcPackageOptions::default())
            .unwrap_err()
            .kind,
        ZipFailureKind::ExternalRelationshipProhibited
    );
}
