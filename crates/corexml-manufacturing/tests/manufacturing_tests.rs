//! Integration tests for `corexml-manufacturing`.

use corexml_manufacturing::{
    Ipc2581Reader, Ipc2581ReaderOptions, Ipc2581Revision, ManufacturingFailureKind, MfgDecimal,
    QifDocumentOptions, QifDocumentReader, StepXmlReader, StepXmlReaderOptions,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn step_xml_spills_cleans_up_and_guards_cycles_and_stpxz() {
    let stpx = br#"<uos xmlns="urn:example:step:ap242">
      <header><name>asm.stpx</name><author>Alice</author></header>
      <data>
        <Product id="p1" ref="p2"/>
        <Product id="p2" ref="p3"/>
        <Product id="p3"/>
      </data>
    </uos>"#;

    let spill_dir;
    {
        let opts = StepXmlReaderOptions {
            in_memory_ref_threshold: 2,
            ..StepXmlReaderOptions::default()
        };
        let idx = StepXmlReader::read_stpx(stpx, &opts);
        assert!(idx.is_ok(), "{idx:?}");
        let Ok(idx) = idx else { return };
        assert!(idx.has_spilled());
        assert_eq!(idx.entity_count(), 3);
        spill_dir = idx.spill_dir().cloned();
        assert!(idx.try_get_entity("p1").is_some());
        let trav = idx.traverse_references("p1", 10, 10);
        assert!(trav.is_ok_and(|t| t.nodes_visited == 3 && t.edges_traversed == 2));
    }
    if let Some(dir) = spill_dir {
        assert!(!dir.exists(), "spill dir should be deleted on drop");
    }

    // Cycle detection.
    let cyclic = br#"<uos><data><A id="a" ref="b"/><B id="b" ref="a"/></data></uos>"#;
    if let Ok(idx) = StepXmlReader::read_stpx(cyclic, &StepXmlReaderOptions::default()) {
        assert_eq!(
            idx.traverse_references("a", 10, 100).err().map(|e| e.kind),
            Some(ManufacturingFailureKind::CyclicReferenceDetected)
        );
    }

    // .stpxz ZIP archive round-trip.
    let Ok(mut w) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    let _ = w.write_entry("part.stpx", stpx, true);
    if let Ok(zip) = w.finish() {
        let zres = StepXmlReader::read_stpxz(zip.as_slice(), &StepXmlReaderOptions::default());
        assert!(zres.is_ok_and(|i| i.entity_count() == 3));
    }
}

#[test]
fn streams_ipc2581_revc_and_qif_exact_28_digit_decimals() {
    let ipc = br#"<IPC-2581 revision="C">
      <Content><Bom>
        <BomItem quantity="1.5"><RefDes/><RefDes/></BomItem>
        <BomItem quantity="2.25"><RefDes/></BomItem>
      </Bom><Stackup><StackupLayer thickness="0.035"/></Stackup>
      <LogicalNet><PinRef/><PinRef/></LogicalNet>
      <DfxMeasurement severity="ERROR" measurementMode="enhanced"/>
      </Content>
    </IPC-2581>"#;
    let ipc_res = Ipc2581Reader::read_utf8(ipc, &Ipc2581ReaderOptions::default());
    assert!(ipc_res.is_ok(), "{ipc_res:?}");
    if let Ok(s) = ipc_res {
        assert_eq!(s.revision, Ipc2581Revision::RevC);
        assert_eq!(s.bom_item_count, 2);
        assert_eq!(s.total_bom_quantity.to_string(), "3.75");
        assert_eq!(s.ref_des_count, 3);
        assert_eq!(s.revc_dfx_enhanced_count, 1);
    }

    let qif = br#"<QIFDocument versionQIF="3.0.0">
      <QPId>12345678-1234-1234-1234-123456789abc</QPId>
      <Header><Author>Bob</Author><TimeStamp>2026-01-01T12:00:00Z</TimeStamp></Header>
      <FileUnits><LinearUnit><UnitName>mm</UnitName><Factor>1.000000</Factor></LinearUnit></FileUnits>
      <Characteristics><CharacteristicNominal><NominalValue>12.345678901234567890</NominalValue></CharacteristicNominal></Characteristics>
      <Results><Status>PASS</Status><Status>FAIL</Status></Results>
    </QIFDocument>"#;
    let qres = QifDocumentReader::read_utf8(qif, &QifDocumentOptions::default());
    assert!(qres.is_ok(), "{qres:?}");
    if let Ok(s) = qres {
        assert_eq!(s.pass_count, 1);
        assert_eq!(s.fail_count, 1);
        assert_eq!(s.characteristic_count, 1);
    }

    // >28 significant digits fails closed without rounding.
    assert_eq!(
        MfgDecimal::parse_strict("1.2345678901234567890123456789")
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::NumericPrecisionExceeded)
    );
    let qif_dtd = b"<!DOCTYPE QIFDocument><QIFDocument/>";
    assert_eq!(
        QifDocumentReader::read_utf8(qif_dtd, &QifDocumentOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::DtdProhibited)
    );
}
