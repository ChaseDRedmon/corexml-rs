//! M29 (#54) real-world synthetic ECMA-376 Open Packaging Conventions (OPC) `.docx` & `.xlsx`
//! interop test suite:
//! - `.docx`: `[Content_Types].xml`, `_rels/.rels`, `word/document.xml`,
//!   `word/_rels/document.xml.rels`, `word/styles.xml`, `docProps/core.xml`
//! - `.xlsx`: `[Content_Types].xml`, `_rels/.rels`, `xl/workbook.xml`,
//!   `xl/_rels/workbook.xml.rels`, `xl/worksheets/sheet1.xml`, `xl/sharedStrings.xml`
//! - Fail-closed rejection of `../` path traversal targets in per-part `.rels`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_zip::{
    OpcPackageOptions, OpcPackageReader, OpcPackageWriter, OpcRelationship, OpcTargetMode,
    XmlZipPackageLimits, XmlZipPackageWriter, ZipFailureKind, resolve_internal_target,
};

const DOCX_MAIN_CT: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const DOCX_STYLES_CT: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml";
const CORE_PROPS_CT: &str = "application/vnd.openxmlformats-package.core-properties+xml";

const XLSX_WORKBOOK_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
const XLSX_SHEET_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
const XLSX_SHARED_STRINGS_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml";

const REL_OFFICE_DOC: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
const REL_CORE_PROPS: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
const REL_STYLES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles";
const REL_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
const REL_SHARED_STRINGS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings";

#[test]
fn synthetic_docx_opc_package_round_trips_content_types_relationships_and_xml_parts() {
    let limits = XmlZipPackageLimits::default();
    let mut w = OpcPackageWriter::new(limits.clone()).unwrap();

    w.add_root_relationship(OpcRelationship {
        id: "rId1".to_owned(),
        rel_type: REL_OFFICE_DOC.to_owned(),
        target: "word/document.xml".to_owned(),
        target_mode: OpcTargetMode::Internal,
    });
    w.add_root_relationship(OpcRelationship {
        id: "rId2".to_owned(),
        rel_type: REL_CORE_PROPS.to_owned(),
        target: "docProps/core.xml".to_owned(),
        target_mode: OpcTargetMode::Internal,
    });
    w.add_part_relationship(
        "word/document.xml",
        OpcRelationship {
            id: "rIdStyles".to_owned(),
            rel_type: REL_STYLES.to_owned(),
            target: "styles.xml".to_owned(),
            target_mode: OpcTargetMode::Internal,
        },
    )
    .unwrap();

    let document_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Clinical Discharge Summary</w:t></w:r></w:p></w:body></w:document>"#;
    let styles_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:style w:type="paragraph" w:styleId="Normal"><w:name w:val="Normal"/></w:style></w:styles>"#;
    let core_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Discharge Summary</dc:title><dc:creator>CoreXml</dc:creator></cp:coreProperties>"#;

    w.write_part("word/document.xml", DOCX_MAIN_CT, document_xml, true)
        .unwrap();
    w.write_part("word/styles.xml", DOCX_STYLES_CT, styles_xml, true)
        .unwrap();
    w.write_part("docProps/core.xml", CORE_PROPS_CT, core_xml, true)
        .unwrap();

    let pkg = w.finish().unwrap();
    let mut reader = OpcPackageReader::open(pkg.as_slice(), OpcPackageOptions::default()).unwrap();

    assert_eq!(
        reader.content_types().resolve("word/document.xml"),
        Some(DOCX_MAIN_CT)
    );
    assert_eq!(
        reader.content_types().resolve("word/styles.xml"),
        Some(DOCX_STYLES_CT)
    );
    assert_eq!(
        reader.content_types().resolve("docProps/core.xml"),
        Some(CORE_PROPS_CT)
    );
    assert_eq!(reader.root_relationships().len(), 2);

    let doc_rels = reader.part_relationships("word/document.xml");
    assert_eq!(doc_rels.len(), 1);
    let styles_rel = doc_rels.first().unwrap();
    assert_eq!(styles_rel.id, "rIdStyles");
    let resolved_styles =
        resolve_internal_target(Some("word/document.xml"), &styles_rel.target, &limits).unwrap();
    assert_eq!(resolved_styles, "word/styles.xml");

    let read_doc = reader.read_xml_part("word/document.xml").unwrap();
    assert!(
        std::str::from_utf8(read_doc.as_slice())
            .unwrap()
            .contains("Clinical Discharge Summary")
    );
    let read_styles = reader.read_xml_part(&resolved_styles).unwrap();
    assert!(
        std::str::from_utf8(read_styles.as_slice())
            .unwrap()
            .contains("w:styleId=\"Normal\"")
    );
    let read_core = reader.read_xml_part("docProps/core.xml").unwrap();
    assert!(
        std::str::from_utf8(read_core.as_slice())
            .unwrap()
            .contains("Discharge Summary")
    );
}

#[test]
fn synthetic_xlsx_opc_package_round_trips_workbook_sheet_and_shared_strings() {
    let limits = XmlZipPackageLimits::default();
    let mut w = OpcPackageWriter::new(limits.clone()).unwrap();

    w.add_root_relationship(OpcRelationship {
        id: "rId1".to_owned(),
        rel_type: REL_OFFICE_DOC.to_owned(),
        target: "xl/workbook.xml".to_owned(),
        target_mode: OpcTargetMode::Internal,
    });
    w.add_part_relationship(
        "xl/workbook.xml",
        OpcRelationship {
            id: "rIdSheet1".to_owned(),
            rel_type: REL_WORKSHEET.to_owned(),
            target: "worksheets/sheet1.xml".to_owned(),
            target_mode: OpcTargetMode::Internal,
        },
    )
    .unwrap();
    w.add_part_relationship(
        "xl/workbook.xml",
        OpcRelationship {
            id: "rIdStrings".to_owned(),
            rel_type: REL_SHARED_STRINGS.to_owned(),
            target: "sharedStrings.xml".to_owned(),
            target_mode: OpcTargetMode::Internal,
        },
    )
    .unwrap();

    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Vitals" sheetId="1" r:id="rIdSheet1"/></sheets></workbook>"#;
    let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>98.60</v></c></row></sheetData></worksheet>"#;
    let shared_strings_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>BodyTempDegF</t></si></sst>"#;

    w.write_part("xl/workbook.xml", XLSX_WORKBOOK_CT, workbook_xml, true)
        .unwrap();
    w.write_part("xl/worksheets/sheet1.xml", XLSX_SHEET_CT, sheet1_xml, true)
        .unwrap();
    w.write_part(
        "xl/sharedStrings.xml",
        XLSX_SHARED_STRINGS_CT,
        shared_strings_xml,
        true,
    )
    .unwrap();

    let pkg = w.finish().unwrap();
    let mut reader = OpcPackageReader::open(pkg.as_slice(), OpcPackageOptions::default()).unwrap();

    assert_eq!(
        reader.content_types().resolve("xl/workbook.xml"),
        Some(XLSX_WORKBOOK_CT)
    );
    assert_eq!(
        reader.content_types().resolve("xl/worksheets/sheet1.xml"),
        Some(XLSX_SHEET_CT)
    );
    assert_eq!(
        reader.content_types().resolve("xl/sharedStrings.xml"),
        Some(XLSX_SHARED_STRINGS_CT)
    );

    let wb_rels = reader.part_relationships("xl/workbook.xml");
    assert_eq!(wb_rels.len(), 2);
    let sheet_rel = wb_rels.iter().find(|r| r.id == "rIdSheet1").unwrap();
    let strings_rel = wb_rels.iter().find(|r| r.id == "rIdStrings").unwrap();
    let resolved_sheet =
        resolve_internal_target(Some("xl/workbook.xml"), &sheet_rel.target, &limits).unwrap();
    let resolved_strings =
        resolve_internal_target(Some("xl/workbook.xml"), &strings_rel.target, &limits).unwrap();
    assert_eq!(resolved_sheet, "xl/worksheets/sheet1.xml");
    assert_eq!(resolved_strings, "xl/sharedStrings.xml");

    assert!(
        std::str::from_utf8(reader.read_xml_part(&resolved_sheet).unwrap().as_slice())
            .unwrap()
            .contains("<v>98.60</v>")
    );
    assert!(
        std::str::from_utf8(reader.read_xml_part(&resolved_strings).unwrap().as_slice())
            .unwrap()
            .contains("BodyTempDegF")
    );
}

#[test]
fn opc_rejects_parent_directory_traversal_targets_in_rels() {
    let limits = XmlZipPackageLimits::default();

    // Direct helper check: escaping past package root must fail closed.
    let escape_err =
        resolve_internal_target(Some("word/document.xml"), "../../etc/passwd", &limits)
            .unwrap_err();
    assert_eq!(escape_err.kind, ZipFailureKind::InvalidPath);

    // Crafted OPC ZIP whose per-part `.rels` declares a `../../` escape must fail on `open`.
    let mut raw = XmlZipPackageWriter::new(limits).unwrap();
    raw.write_xml_entry(
        "[Content_Types].xml",
        br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#,
        false,
    )
    .unwrap();
    raw.write_xml_entry(
        "_rels/.rels",
        br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        false,
    )
    .unwrap();
    raw.write_xml_entry("word/document.xml", b"<doc/>", false)
        .unwrap();
    raw.write_xml_entry(
        "word/_rels/document.xml.rels",
        br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rEvil" Type="http://schemas.example.org/evil" Target="../../etc/passwd"/></Relationships>"#,
        false,
    )
    .unwrap();
    let malicious_pkg = raw.finish().unwrap();

    let open_err =
        OpcPackageReader::open(malicious_pkg.as_slice(), OpcPackageOptions::default()).unwrap_err();
    assert_eq!(open_err.kind, ZipFailureKind::InvalidPath);
}
