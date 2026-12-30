//! M24 depth parity and adversarial tests for `corexml-manufacturing`.

use std::cmp::Ordering;
use std::path::PathBuf;

use corexml_manufacturing::{
    Ipc2581Callbacks, Ipc2581Reader, Ipc2581ReaderOptions, Ipc2581Revision,
    ManufacturingFailureKind, MfgDecimal, QifDocumentOptions, QifDocumentReader, StepXmlReader,
    StepXmlReaderOptions,
};

#[test]
fn step_xml_binary_spill_detects_post_spill_duplicates_child_refs_and_guards_path() {
    // 1. Child-element `ref` extraction + special characters in IDs/refs across spill.
    let stpx = br#"<uos xmlns="urn:example:step:ap242">
      <header>
        <name>bracket.stpx</name>
        <time_stamp>2026-04-01T08:30:00Z</time_stamp>
        <author>Eng</author>
      </header>
      <data>
        <Product id="p,1">
          <formation ref="p&#x9;2"/>
          <aux refs="p3 p4"/>
        </Product>
        <Product id="p&#x9;2"><child ref="p4"/></Product>
        <Product id="p3"><child ref="p4"/></Product>
        <Product id="p4"/>
      </data>
    </uos>"#;

    let opts = StepXmlReaderOptions {
        in_memory_ref_threshold: 2,
        ..StepXmlReaderOptions::default()
    };
    let mut streamed_ids = Vec::new();
    let idx_res = StepXmlReader::read_stpx_with_callback(stpx, &opts, |e| {
        streamed_ids.push(e.id.clone());
    });
    assert!(idx_res.is_ok(), "{idx_res:?}");
    if let Ok(idx) = idx_res {
        assert!(idx.has_spilled());
        assert_eq!(idx.entity_count(), 4);
        assert_eq!(streamed_ids, vec!["p,1", "p\t2", "p3", "p4"]);
        let p1 = idx.try_get_entity("p,1");
        assert!(p1.is_some());
        if let Some(ent) = p1 {
            assert_eq!(ent.references, vec!["p\t2", "p3", "p4"]);
        }
        // Diamond DAG: p,1 -> p\t2 -> p4, p,1 -> p3 -> p4, p,1 -> p4 (6 visits total).
        let trav = idx.traverse_references("p,1", 10, 20);
        assert!(trav.is_ok(), "{trav:?}");
        if let Ok(t) = trav {
            assert_eq!(t.nodes_visited, 6);
            assert_eq!(t.edges_traversed, 5);
            assert_eq!(t.max_depth_reached, 2);
        }
        // Tight visit cap catches diamond-DAG amplification.
        assert_eq!(
            idx.traverse_references("p,1", 10, 4).err().map(|e| e.kind),
            Some(ManufacturingFailureKind::GraphAmplificationLimitExceeded)
        );
    }

    // 2. Post-spill duplicate ID MUST fail closed with DuplicateElement!
    let dup_after_spill = br#"<uos><data>
      <A id="e1"/><A id="e2"/><A id="e3"/><A id="e1"/>
    </data></uos>"#;
    assert_eq!(
        StepXmlReader::read_stpx(dup_after_spill, &opts)
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::DuplicateElement)
    );

    // 3. Duplicate header, invalid time_stamp, empty id, and parent-traversal spill directory rejected.
    let dup_header =
        br#"<uos><header><name>a</name></header><header><name>b</name></header></uos>"#;
    assert_eq!(
        StepXmlReader::read_stpx(dup_header, &StepXmlReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::DuplicateElement)
    );
    let bad_ts = br#"<uos><header><time_stamp>not-a-date</time_stamp></header></uos>"#;
    assert_eq!(
        StepXmlReader::read_stpx(bad_ts, &StepXmlReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::InvalidValue)
    );
    let empty_id = br#"<uos><data><A id=""/></data></uos>"#;
    assert_eq!(
        StepXmlReader::read_stpx(empty_id, &StepXmlReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::MissingRequiredContent)
    );
    let bad_spill_opts = StepXmlReaderOptions {
        in_memory_ref_threshold: 1,
        spill_directory: Some(PathBuf::from("/tmp/../etc/step_spill")),
        ..StepXmlReaderOptions::default()
    };
    assert_eq!(
        StepXmlReader::read_stpx(stpx, &bad_spill_opts)
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::PathTraversalBlocked)
    );
}

#[test]
fn ipc2581_validates_revisions_stackup_layers_dfx_query_and_cardinality_cap() {
    let ipc = br#"<IPC-2581 revision="C">
      <Content>
        <Bom>
          <BomItem OEMDesignNumberRef="R100" description="10k" quantity="10.25" category="ELECTRICAL">
            <RefDes/><RefDes/>
          </BomItem>
        </Bom>
      </Content>
      <Ecad>
        <CadHeader/>
        <CadData>
          <Stackup>
            <Layer name="TOP" layerFunction="CONDUCTOR" side="TOP" polarity="POSITIVE">
              <Spec thickness="0.0355"/>
            </Layer>
          </Stackup>
          <Step>
            <LogicalNet name="VCC"><PinRef/><PinRef/><PinRef/></LogicalNet>
            <DfxMeasurementList>
              <DfxMeasurement id="dfx-1" severity="WARNING" category="DFM"><DfxQuery/></DfxMeasurement>
            </DfxMeasurementList>
          </Step>
        </CadData>
      </Ecad>
    </IPC-2581>"#;

    let mut layer_names = Vec::new();
    let mut net_names = Vec::new();
    let mut dfx_ids = Vec::new();
    let mut on_layer = |l: &corexml_manufacturing::Ipc2581StackupLayer| {
        layer_names.push((l.name.clone(), l.thickness.map(|t| t.to_string())));
    };
    let mut on_net = |n: &corexml_manufacturing::Ipc2581Net| {
        net_names.push((n.name.clone(), n.pin_ref_count));
    };
    let mut on_dfx = |d: &corexml_manufacturing::Ipc2581DfxMeasurement| {
        dfx_ids.push((d.id.clone(), d.is_revc_enhanced));
    };
    let mut cbs = Ipc2581Callbacks {
        on_bom_item: None,
        on_stackup_layer: Some(&mut on_layer),
        on_net: Some(&mut on_net),
        on_dfx_measurement: Some(&mut on_dfx),
    };
    let res = Ipc2581Reader::read_utf8_strict(ipc, &Ipc2581ReaderOptions::default(), &mut cbs);
    assert!(res.is_ok(), "{res:?}");
    if let Ok(s) = res {
        assert_eq!(s.revision, Ipc2581Revision::RevC);
        assert_eq!(s.stackup_layer_count, 1);
        assert_eq!(s.logical_net_count, 1);
        assert_eq!(s.pin_ref_count, 3);
        assert_eq!(s.revc_dfx_enhanced_count, 1);
    }
    assert_eq!(
        layer_names,
        vec![("TOP".to_owned(), Some("0.0355".to_owned()))]
    );
    assert_eq!(net_names, vec![("VCC".to_owned(), 3)]);
    assert_eq!(dfx_ids, vec![("dfx-1".to_owned(), true)]);

    // Unsupported/missing revision fails closed.
    assert_eq!(
        Ipc2581Reader::read_utf8(
            br#"<IPC-2581 revision="A"/>"#,
            &Ipc2581ReaderOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(ManufacturingFailureKind::UnsupportedVersion)
    );
    assert_eq!(
        Ipc2581Reader::read_utf8(br#"<IPC-2581/>"#, &Ipc2581ReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::UnsupportedVersion)
    );

    // Nested BomItem fails closed.
    let nested = br#"<IPC-2581 revision="B"><Bom><BomItem quantity="1"><BomItem quantity="2"/></BomItem></Bom></IPC-2581>"#;
    assert_eq!(
        Ipc2581Reader::read_utf8(nested, &Ipc2581ReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(ManufacturingFailureKind::InvalidXml)
    );

    // >64 distinct DFX severities collapse excess keys into "OTHER".
    let mut big_dfx = String::from(r#"<IPC-2581 revision="C"><Content>"#);
    for i in 0..70 {
        big_dfx.push_str(&format!(r#"<DfxMeasurement id="d{i}" severity="S{i}"/>"#));
    }
    big_dfx.push_str("</Content></IPC-2581>");
    let capped = Ipc2581Reader::read_utf8(big_dfx.as_bytes(), &Ipc2581ReaderOptions::default());
    assert!(capped.is_ok(), "{capped:?}");
    if let Ok(s) = capped {
        assert_eq!(s.dfx_severity_counts.get("OTHER").copied(), Some(6));
        assert!(s.dfx_severity_counts.len() <= 65);
    }
}

#[test]
fn qif_validates_version_date_primary_units_strict_characteristics_and_decimals() {
    let qif = br#"<QIFDocument versionQIF="3.0">
      <QPId>12345678-1234-1234-1234-123456789abc</QPId>
      <Header>
        <Application>CMM</Application>
        <Date>2026-03-15T10:20:30Z</Date>
      </Header>
      <FileUnits>
        <PrimaryUnits><UnitName>mm</UnitName><Factor>1.0</Factor></PrimaryUnits>
      </FileUnits>
      <Characteristics>
        <CharacteristicItem id="c1">
          <Name>BoreDia</Name>
          <TargetValue>25.000</TargetValue>
          <Value>25.002</Value>
          <PlusTolerance>0.010</PlusTolerance>
          <MinusTolerance>0.010</MinusTolerance>
          <Status>PASS</Status>
        </CharacteristicItem>
      </Characteristics>
    </QIFDocument>"#;

    let mut chars = Vec::new();
    let res = QifDocumentReader::read_utf8_strict(qif, &QifDocumentOptions::default(), |c| {
        chars.push(c.clone());
    });
    assert!(res.is_ok(), "{res:?}");
    if let Ok(s) = res {
        assert_eq!(s.version, "3.0");
        assert_eq!(s.units.len(), 1);
        assert_eq!(s.characteristic_count, 1);
        assert_eq!(s.pass_count, 1);
        assert_eq!(
            s.header.and_then(|h| h.creation_date).as_deref(),
            Some("2026-03-15T10:20:30Z")
        );
    }
    assert_eq!(chars.len(), 1);
    if let Some(c) = chars.first() {
        assert_eq!(c.id, "c1");
        assert_eq!(c.name, "BoreDia");
        assert_eq!(
            c.nominal_value.map(|v| v.to_string()).as_deref(),
            Some("25.000")
        );
    }

    // Unsupported QIF version & duplicate Header rejected.
    assert_eq!(
        QifDocumentReader::read_utf8(
            br#"<QIFDocument versionQIF="2.1"/>"#,
            &QifDocumentOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(ManufacturingFailureKind::UnsupportedVersion)
    );
    assert_eq!(
        QifDocumentReader::read_utf8(
            br#"<QIFDocument versionQIF="3.0"><Header/><Header/></QIFDocument>"#,
            &QifDocumentOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(ManufacturingFailureKind::DuplicateElement)
    );

    // Decimal edge cases: bare "." and trailing dot rejected; exact cmp & sub work.
    assert!(MfgDecimal::parse_strict(".").is_err());
    assert!(MfgDecimal::parse_strict("12.").is_err());
    let a = MfgDecimal::parse_strict("10.50");
    let b = MfgDecimal::parse_strict("10.5");
    if let (Ok(da), Ok(db)) = (a, b) {
        assert_eq!(da.cmp_exact(db), Some(Ordering::Equal));
        assert_eq!(da.checked_sub(db).map(|d| d.mantissa), Some(0));
    }
}
