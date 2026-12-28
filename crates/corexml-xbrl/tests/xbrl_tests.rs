//! Integration tests for `corexml-xbrl`.

use std::collections::BTreeMap;

use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_xbrl::{
    InlineXbrlExtractor, NS_ISO4217, OimConverter, XbrlAssertionKind, XbrlDecimal, XbrlDtsLoader,
    XbrlExpandedName, XbrlFailureKind, XbrlFormulaAssertion, XbrlFormulaEvaluator,
    XbrlInstanceReader, XbrlLimits, XbrlTaxonomyPackageReader, XdtDimensionValidator, XdtSchema,
    extract_table_linkbases, write_xbrl_xml,
};
use corexml_xpath::XmlNamespaceContext;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

const SAMPLE_XBRL_INSTANCE: &[u8] = br##"<xbrli:xbrl
    xmlns:xbrli="http://www.xbrl.org/2003/instance"
    xmlns:link="http://www.xbrl.org/2003/linkbase"
    xmlns:xlink="http://www.w3.org/1999/xlink"
    xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
    xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
    xmlns:ex="urn:example:fin"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <link:schemaRef xlink:type="simple" xlink:href="urn:example:fin.xsd"/>
  <xbrli:context id="C1">
    <xbrli:entity>
      <xbrli:identifier scheme="urn:example:lei">5493001KJTIIGC8Y1R12</xbrli:identifier>
      <xbrli:segment>
        <xbrldi:explicitMember dimension="ex:RegionDim">ex:UsMem</xbrldi:explicitMember>
      </xbrli:segment>
    </xbrli:entity>
    <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
  </xbrli:context>
  <xbrli:unit id="USD"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
  <ex:Assets id="F1" contextRef="C1" unitRef="USD" decimals="2">1000.50</ex:Assets>
  <ex:Liabilities id="F2" contextRef="C1" unitRef="USD" decimals="2">400.25</ex:Liabilities>
  <ex:Equity id="F3" contextRef="C1" unitRef="USD" decimals="2">600.25</ex:Equity>
  <link:footnoteLink xlink:type="extended">
    <link:loc xlink:type="locator" xlink:href="#F1" xlink:label="lF1"/>
    <link:footnote id="FN1" xml:lang="en" xlink:type="resource" xlink:label="fn1">Verified balance</link:footnote>
    <link:footnoteArc xlink:type="arc" xlink:from="lF1" xlink:to="fn1" xlink:arcrole="http://www.xbrl.org/2003/arcrole/fact-footnote"/>
  </link:footnoteLink>
</xbrli:xbrl>"##;

fn build_synthetic_taxonomy_zip() -> ScrubbedBuf {
    let mut w = XmlZipPackageWriter::new(XmlZipPackageLimits::default()).ok();
    let meta = br#"<tp:taxonomyPackage xmlns:tp="http://xbrl.org/2016/taxonomy-package">
      <tp:identifier>urn:example:pkg:1</tp:identifier>
      <tp:name>Synthetic Fin Taxonomy</tp:name>
      <tp:entryPoints>
        <tp:entryPoint>
          <tp:name>Main</tp:name>
          <tp:entryPointDocument href="../tax/fin.xsd"/>
        </tp:entryPoint>
      </tp:entryPoints>
    </tp:taxonomyPackage>"#;
    let catalog = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <uri name="http://tax.invalid/fin.xsd" uri="../tax/fin.xsd"/>
    </catalog>"#;
    let fin_xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        xmlns:link="http://www.xbrl.org/2003/linkbase"
        xmlns:xlink="http://www.w3.org/1999/xlink"
        xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:xbrldt="http://xbrl.org/2005/xbrldt"
        targetNamespace="urn:example:fin"
        elementFormDefault="qualified">
      <xs:annotation><xs:appinfo>
        <link:linkbaseRef xlink:type="simple" xlink:href="def.xml"/>
      </xs:appinfo></xs:annotation>
      <xs:element id="ex_Assets" name="Assets" type="xs:decimal"/>
      <xs:element id="ex_Hc" name="Hc" abstract="true"/>
      <xs:element id="ex_RegionDim" name="RegionDim" abstract="true"/>
      <xs:element id="ex_UsMem" name="UsMem" abstract="true"/>
      <xs:element id="ex_EuMem" name="EuMem" abstract="true"/>
    </xs:schema>"#;
    let def_xml = br##"<link:linkbase xmlns:link="http://www.xbrl.org/2003/linkbase"
        xmlns:xlink="http://www.w3.org/1999/xlink"
        xmlns:xbrldt="http://xbrl.org/2005/xbrldt"
        xmlns:table="http://xbrl.org/2014/table">
      <link:definitionLink xlink:type="extended" xlink:role="http://www.xbrl.org/2003/role/link">
        <link:loc xlink:type="locator" xlink:href="fin.xsd#ex_Assets" xlink:label="assets"/>
        <link:loc xlink:type="locator" xlink:href="fin.xsd#ex_Hc" xlink:label="hc"/>
        <link:loc xlink:type="locator" xlink:href="fin.xsd#ex_RegionDim" xlink:label="dim"/>
        <link:loc xlink:type="locator" xlink:href="fin.xsd#ex_UsMem" xlink:label="us"/>
        <link:loc xlink:type="locator" xlink:href="fin.xsd#ex_EuMem" xlink:label="eu"/>
        <link:definitionArc xlink:type="arc" xlink:from="assets" xlink:to="hc" xlink:arcrole="http://xbrl.org/int/dim/arcrole/all" xbrldt:contextElement="segment" xbrldt:closed="true"/>
        <link:definitionArc xlink:type="arc" xlink:from="hc" xlink:to="dim" xlink:arcrole="http://xbrl.org/int/dim/arcrole/hypercube-dimension"/>
        <link:definitionArc xlink:type="arc" xlink:from="dim" xlink:to="us" xlink:arcrole="http://xbrl.org/int/dim/arcrole/dimension-domain"/>
        <link:definitionArc xlink:type="arc" xlink:from="us" xlink:to="eu" xlink:arcrole="http://xbrl.org/int/dim/arcrole/domain-member" priority="1"/>
        <link:definitionArc xlink:type="arc" xlink:from="us" xlink:to="eu" xlink:arcrole="http://xbrl.org/int/dim/arcrole/domain-member" priority="2" use="prohibited"/>
      </link:definitionLink>
      <link:roleRef/>
      <table:table id="T1" parentChildOrder="parent-first"/>
      <table:breakdown id="BD1"/>
      <table:ruleNode id="RN1" abstract="false"/>
    </link:linkbase>"##;
    if let Some(writer) = w.as_mut() {
        let _ = writer.write_entry("pkg/META-INF/taxonomyPackage.xml", meta, true);
        let _ = writer.write_entry("pkg/META-INF/catalog.xml", catalog, true);
        let _ = writer.write_entry("pkg/tax/fin.xsd", fin_xsd, true);
        let _ = writer.write_entry("pkg/tax/def.xml", def_xml, true);
    }
    w.and_then(|writer| writer.finish().ok())
        .unwrap_or_default()
}

#[test]
fn parses_instance_and_round_trips_xml_json_and_csv() {
    let limits = XbrlLimits::default();
    let inst = XbrlInstanceReader::parse_utf8(SAMPLE_XBRL_INSTANCE, &limits);
    assert!(inst.is_ok(), "{inst:?}");
    let Ok(inst) = inst else { return };
    assert_eq!(inst.facts.len(), 3);
    assert_eq!(inst.footnotes.len(), 1);
    let f1 = inst.facts.first();
    assert_eq!(f1.map(|f| f.raw_value.as_str()), Some("1000.50"));
    assert_eq!(
        f1.map(|f| f.footnote_refs.clone()),
        Some(vec!["FN1".to_owned()])
    );
    assert_eq!(
        inst.units
            .get("USD")
            .and_then(|u| u.numerator_measures.first())
            .map(|m| m.namespace_uri.as_str()),
        Some(NS_ISO4217)
    );

    let xml_rt = write_xbrl_xml(&inst);
    assert!(xml_rt.is_ok(), "{xml_rt:?}");
    if let Ok(bytes) = xml_rt {
        let reparsed = XbrlInstanceReader::parse_utf8(&bytes, &limits);
        assert!(reparsed.is_ok(), "{reparsed:?}");
        assert_eq!(reparsed.map(|r| r.facts.len()), Ok(3));
    }

    let json = OimConverter::to_json(&inst);
    assert!(json.is_ok(), "{json:?}");
    if let Ok(jbytes) = json {
        let j_inst = OimConverter::from_json(&jbytes, &limits);
        assert!(j_inst.is_ok(), "{j_inst:?}");
        if let Ok(ji) = j_inst {
            assert_eq!(ji.facts.len(), 3);
            assert_eq!(ji.footnotes.len(), 1);
            assert_eq!(
                ji.facts.first().map(|f| f.raw_value.as_str()),
                Some("1000.50")
            );
        }
    }

    let csv_pkg = OimConverter::to_csv(&inst);
    assert!(csv_pkg.is_ok(), "{csv_pkg:?}");
    if let Ok(pkg) = csv_pkg {
        let c_inst = OimConverter::from_csv(&pkg, &limits);
        assert!(c_inst.is_ok(), "{c_inst:?}");
        assert_eq!(c_inst.map(|ci| ci.facts.len()), Ok(3));
    }
}

#[test]
fn loads_taxonomy_package_dts_xdt_with_prohibition_and_table_linkbase() {
    let zip_bytes = build_synthetic_taxonomy_zip();
    let limits = XbrlLimits::default();
    let pkg_res = XbrlTaxonomyPackageReader::from_bytes(zip_bytes.as_slice(), &limits);
    assert!(pkg_res.is_ok(), "{pkg_res:?}");
    let Ok(mut pkg) = pkg_res else { return };
    assert_eq!(pkg.package_root(), "pkg");
    assert_eq!(pkg.metadata().name, "Synthetic Fin Taxonomy");

    let dts = XbrlDtsLoader::load_from_package(&mut pkg, None, &limits, false);
    assert!(dts.is_ok(), "{dts:?}");
    let Ok(dts) = dts else { return };
    assert!(
        dts.concepts
            .contains_key(&XbrlExpandedName::new("urn:example:fin", "Assets"))
    );

    let xdt = XdtSchema::from_dts(&dts);
    let inst = match XbrlInstanceReader::parse_utf8(SAMPLE_XBRL_INSTANCE, &limits) {
        Ok(i) => i,
        Err(_) => return,
    };
    let ok_val = XdtDimensionValidator::validate(&inst, &xdt);
    assert!(ok_val.is_valid, "{:?}", ok_val.findings);

    // eu member was prohibited by priority=2 arc -> must fail XDT validation!
    let eu_xml = std::str::from_utf8(SAMPLE_XBRL_INSTANCE)
        .unwrap_or("")
        .replace("ex:UsMem", "ex:EuMem");
    if let Ok(eu_inst) = XbrlInstanceReader::parse_utf8(eu_xml.as_bytes(), &limits) {
        let bad_val = XdtDimensionValidator::validate(&eu_inst, &xdt);
        assert!(!bad_val.is_valid);
        assert!(
            bad_val
                .findings
                .iter()
                .any(|f| f.code == "XDT_INVALID_MEMBER")
        );
    }

    let tables = extract_table_linkbases(&dts, &limits);
    assert!(tables.is_ok(), "{tables:?}");
    assert_eq!(tables.map(|t| t.len()), Ok(1));

    // Reject unmapped remote reference in catalog loader.
    let remote = XbrlDtsLoader::load_from_catalog(
        XmlCatalog::empty(),
        |_| None,
        &["https://blocked.invalid/tax.xsd"],
        &limits,
        false,
    );
    assert_eq!(
        remote.err().map(|e| e.kind),
        Some(XbrlFailureKind::RemoteReferenceProhibited)
    );
    let _ = XmlCatalogOptions::default();
}

#[test]
fn extracts_ixbrl_continuations_scale_sign_and_detects_cycles() {
    let limits = XbrlLimits::default();
    let xhtml = br#"<html xmlns="http://www.w3.org/1999/xhtml"
        xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
        xmlns:ixt="http://www.xbrl.org/inlineXBRL/transformation/2020-02-12"
        xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:ex="urn:example:fin" xml:lang="en">
      <head><title>Report</title></head>
      <body>
        <ix:header><ix:resources>
          <xbrli:context id="C1"><xbrli:entity><xbrli:identifier scheme="urn:x">E1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period></xbrli:context>
          <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
        </ix:resources></ix:header>
        <ix:nonFraction id="NF1" name="ex:Loss" contextRef="C1" unitRef="U1" decimals="-3" scale="3" sign="-" format="ixt:num-dot-decimal">1,250.50</ix:nonFraction>
        <ix:nonNumeric id="NN1" name="ex:Note" contextRef="C1" continuedAt="CONT1">Hello <ix:exclude>SKIP</ix:exclude></ix:nonNumeric>
        <ix:continuation id="CONT1">World</ix:continuation>
      </body>
    </html>"#;

    let inst = InlineXbrlExtractor::extract(xhtml, &limits, true);
    assert!(inst.is_ok(), "{inst:?}");
    let Ok(inst) = inst else { return };
    assert_eq!(inst.facts.len(), 2);
    assert_eq!(
        inst.facts.first().map(|f| f.raw_value.as_str()),
        Some("-1250500")
    );
    assert_eq!(
        inst.facts.get(1).map(|f| f.raw_value.as_str()),
        Some("Hello World")
    );

    let cycle_xhtml = br#"<html xmlns="http://www.w3.org/1999/xhtml"
        xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
        xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:ex="urn:example:fin" xml:lang="en">
      <body>
        <ix:header><ix:resources>
          <xbrli:context id="C1"><xbrli:entity><xbrli:identifier scheme="urn:x">E1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period></xbrli:context>
        </ix:resources></ix:header>
        <ix:nonNumeric id="NN1" name="ex:Note" contextRef="C1" continuedAt="A">x</ix:nonNumeric>
        <ix:continuation id="A" continuedAt="B">a</ix:continuation>
        <ix:continuation id="B" continuedAt="A">b</ix:continuation>
      </body>
    </html>"#;
    assert_eq!(
        InlineXbrlExtractor::extract(cycle_xhtml, &limits, true)
            .err()
            .map(|e| e.kind),
        Some(XbrlFailureKind::ContinuationCycle)
    );
}

#[test]
fn evaluates_formula_value_existence_and_consistency_assertions() {
    let limits = XbrlLimits::default();
    let inst = match XbrlInstanceReader::parse_utf8(SAMPLE_XBRL_INSTANCE, &limits) {
        Ok(i) => i,
        Err(_) => return,
    };

    let assets = XbrlExpandedName::new("urn:example:fin", "Assets");
    let liab = XbrlExpandedName::new("urn:example:fin", "Liabilities");
    let eq = XbrlExpandedName::new("urn:example:fin", "Equity");

    let mut v_vars = BTreeMap::new();
    v_vars.insert("a".to_owned(), assets.clone());
    v_vars.insert("l".to_owned(), liab.clone());
    v_vars.insert("e".to_owned(), eq.clone());

    let mut c_vars = BTreeMap::new();
    c_vars.insert("l".to_owned(), liab);
    c_vars.insert("e".to_owned(), eq);

    let mut e_vars = BTreeMap::new();
    e_vars.insert("a".to_owned(), assets.clone());

    let assertions = vec![
        XbrlFormulaAssertion {
            id: "BALANCE-VAL".to_owned(),
            kind: XbrlAssertionKind::Value,
            test_expression: "$a eq ($l + $e)".to_owned(),
            message: "Assets must equal Liabilities + Equity".to_owned(),
            fact_variables: v_vars,
            consistency_target_concept: None,
            tolerance: XbrlDecimal::ZERO,
        },
        XbrlFormulaAssertion {
            id: "ASSETS-EXIST".to_owned(),
            kind: XbrlAssertionKind::Existence,
            test_expression: "$count eq 1".to_owned(),
            message: "Exactly one Assets fact required".to_owned(),
            fact_variables: e_vars,
            consistency_target_concept: None,
            tolerance: XbrlDecimal::ZERO,
        },
        XbrlFormulaAssertion {
            id: "BALANCE-CONS".to_owned(),
            kind: XbrlAssertionKind::Consistency,
            test_expression: "$l + $e".to_owned(),
            message: "Computed Assets must match reported Assets".to_owned(),
            fact_variables: c_vars,
            consistency_target_concept: Some(assets),
            tolerance: XbrlDecimal::ZERO,
        },
    ];

    let ns = XmlNamespaceContext::new();
    let res = XbrlFormulaEvaluator::evaluate(&inst, &assertions, Some(&ns), None);
    assert!(res.is_ok(), "{res:?}");
    if let Ok(results) = res {
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|r| r.passed), "{results:?}");
    }
}
