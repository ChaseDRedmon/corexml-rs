//! Integration tests for `corexml-s1000d`.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use corexml_s1000d::{
    ActTable, ApplicabilityEvaluationOptions, ApplicabilityEvaluator, BrexDocument,
    BrexValidationOptions, BrexValidator, CsdbPackageOptions, CsdbPackageReader, DmcParser,
    IcnParser, PctTable, PmcParser, S1000DFailureKind, S1000DIssue,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn parses_dmc_pmc_icn_41_to_60_and_rejects_traversal() {
    let dmc5 = DmcParser::parse(
        "DMC-BIKE-AAA-D00-00-00-00AA-041A-A_00001-00_en-US.XML",
        true,
    );
    assert!(dmc5.is_ok(), "{dmc5:?}");
    if let Ok(d) = dmc5 {
        assert!(d.has_extended_issue_number());
        assert_eq!(d.inferred_minimum_issue(), S1000DIssue::Issue50);
        assert_eq!(d.language_iso_code.as_deref(), Some("EN"));
    }
    assert!(DmcParser::parse("DMC-BIKE-../D00-00-00-00AA-041A-A", false).is_err());

    let pmc = PmcParser::parse("PMC-BIKE-12345-00001-00_001-00_en-US.xml", true);
    assert!(pmc.is_ok(), "{pmc:?}");

    let icn_cage = IcnParser::parse("ICN-12345-00001-00001-01.SVG", true);
    assert!(icn_cage.is_ok(), "{icn_cage:?}");
    if let Ok(i) = icn_cage {
        assert!(i.is_cage_based);
        assert!(i.has_extended_issue_number());
        assert_eq!(i.file_extension.as_deref(), Some("SVG"));
    }
}

#[test]
fn evaluates_applicability_and_validates_layered_brex() {
    let act = ActTable::parse(
        br#"<act><productAttribute id="model"><enumeration applicPropertyValues="A|B|C"/></productAttribute>
            <productAttribute id="serial"><enumeration applicPropertyValues="100~200"/></productAttribute></act>"#,
    );
    assert!(act.is_ok(), "{act:?}");
    let Ok(act) = act else { return };

    let pct = PctTable::parse(
        br#"<pct><product id="p1"><assign applicPropertyIdent="model" applicPropertyType="prodattr" applicPropertyValue="B"/>
            <assign applicPropertyIdent="serial" applicPropertyType="prodattr" applicPropertyValue="150"/></product></pct>"#,
    );
    assert!(pct.is_ok(), "{pct:?}");
    let Ok(pct) = pct else { return };
    let Some(prod) = pct.products.get("p1") else {
        assert!(pct.products.contains_key("p1"));
        return;
    };

    let doc_xml = br#"<dmodule><applic><evaluate andOr="and">
      <assert applicPropertyIdent="model" applicPropertyType="prodattr" applicPropertyValues="A|B"/>
      <assert applicPropertyIdent="serial" applicPropertyType="prodattr" applicPropertyValues="120~180"/>
    </evaluate></applic></dmodule>"#;
    let doc = corexml_dom::XmlDocument::parse(doc_xml, corexml_dom::XmlDocumentOptions::default());
    assert!(doc.is_ok());
    if let Ok(d) = doc
        && let Some(app_el) = d.root().first_child_element("applic", "")
    {
        let opts = ApplicabilityEvaluationOptions {
            act: Some(&act),
            ..ApplicabilityEvaluationOptions::default()
        };
        let node = ApplicabilityEvaluator::parse_applic_element(app_el, &opts);
        assert!(node.is_ok(), "{node:?}");
        if let Ok(n) = node {
            let eval = ApplicabilityEvaluator::evaluate_product(&n, prod, &opts);
            assert!(eval.is_ok_and(|r| r.is_applicable));
        }
    }

    let brex = br#"<dmodule><content><brex><contextRules><structureObjectRuleGroup>
      <structureObjectRule>
        <objectPath allowedObjectFlag="0">//forbidden</objectPath>
        <objectUse>No forbidden element</objectUse>
      </structureObjectRule>
      <structureObjectRule>
        <objectPath allowedObjectFlag="2">//identAndStatusSection</objectPath>
      </structureObjectRule>
    </structureObjectRuleGroup></contextRules></brex></content></dmodule>"#;
    let dm = br#"<dmodule>
      <identAndStatusSection><dmStatus><brexDmRef><dmRef><dmRefIdent>
        <dmCode modelIdentCode="BIKE" systemDiffCode="AAA" systemCode="D00" subSystemCode="0" subSubSystemCode="0" assyCode="00" disassyCode="00" disassyCodeVariant="AA" infoCode="022" infoCodeVariant="A" itemLocationCode="D"/>
      </dmRefIdent></dmRef></brexDmRef></dmStatus></identAndStatusSection>
      <content><forbidden/></content>
    </dmodule>"#;
    let res = BrexValidator::validate(
        dm,
        |_| Some(brex.to_vec()),
        &BrexValidationOptions::default(),
    );
    assert!(res.is_ok(), "{res:?}");
    if let Ok(r) = res {
        assert!(!r.is_valid);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "S1000D_BREX_PROHIBITED_OBJECT")
        );
    }

    // XSLT queryBinding prohibited.
    let xslt_brex = br#"<dmodule queryBinding="xslt2"/>"#;
    assert_eq!(
        BrexDocument::parse(xslt_brex).err().map(|e| e.kind),
        Some(S1000DFailureKind::XsltProhibited)
    );
}

#[test]
fn opens_csdb_zip_sanitizes_svg_icn_extracts_ndata_and_rejects_dir_symlink() {
    let mut w = match XmlZipPackageWriter::new(XmlZipPackageLimits::default()) {
        Ok(w) => w,
        Err(_) => return,
    };
    let dm = br#"<!DOCTYPE dmodule [
      <!NOTATION svg SYSTEM "svg">
      <!ENTITY ICN-12345-00001-00001-01 SYSTEM "ICN-12345-00001-00001-01.SVG" NDATA svg>
    ]><dmodule><content><graphic infoEntityIdent="ICN-12345-00001-00001-01"/></content></dmodule>"#;
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><circle r="5"/></svg>"#;
    let _ = w.write_entry("DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML", dm, true);
    let _ = w.write_entry("ICN-12345-00001-00001-01.SVG", svg, true);
    let Ok(zip_buf) = w.finish() else { return };

    let opts = CsdbPackageOptions {
        enable_dtd_infoset_for_unparsed_entities: true,
        ..CsdbPackageOptions::default()
    };
    let csdb = CsdbPackageReader::open_zip(zip_buf.as_slice(), opts);
    assert!(csdb.is_ok(), "{csdb:?}");
    if let Ok(pkg) = csdb {
        let san = pkg.read_and_sanitize_svg_icn("ICN-12345-00001-00001-01.SVG");
        assert!(san.is_ok_and(|s| s.report.removed_elements >= 1));
        let dtd_res = pkg.read_with_dtd_infoset("DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML");
        assert!(dtd_res.is_ok(), "{dtd_res:?}");
        if let Ok(d) = dtd_res {
            assert_eq!(d.unparsed_entities.len(), 1);
            assert!(
                d.unparsed_entities
                    .first()
                    .and_then(|e| e.parsed_icn.as_ref())
                    .is_some()
            );
        }
    }

    #[cfg(unix)]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("corexml_s1000d_csdb_{nanos}"));
        if fs::create_dir_all(&dir).is_ok() {
            let link = dir.join("bad.xml");
            if std::os::unix::fs::symlink("/etc/hosts", &link).is_ok() {
                let rej = CsdbPackageReader::open_directory(&dir, CsdbPackageOptions::default());
                assert_eq!(
                    rej.err().map(|e| e.kind),
                    Some(S1000DFailureKind::PathTraversalBlocked)
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
