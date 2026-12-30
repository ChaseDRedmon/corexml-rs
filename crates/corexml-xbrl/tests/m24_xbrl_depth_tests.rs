//! M24 depth parity tests for `corexml-xbrl`.

use std::collections::{BTreeMap, HashSet};

use corexml_xbrl::{
    InlineXbrlExtractor, XbrlAssertionKind, XbrlDecimal, XbrlExpandedName, XbrlFailureKind,
    XbrlFormulaAssertion, XbrlFormulaEvaluator, XbrlInstanceReader, XbrlLimits, XbrlTableRenderer,
    XbrlTableRuleNode, XdtDimensionDefinition, XdtDimensionValidator, XdtHypercube,
    XdtPrimaryItemRule, XdtSchema, write_xbrl_xml,
};
use corexml_xpath::XmlNamespaceContext;

#[test]
fn rejects_duplicate_context_children_mixed_periods_bad_dates_empty_denom_bad_precision_and_roundtrips_footnotes()
 {
    let limits = XbrlLimits::default();

    // Duplicate <xbrli:entity>
    let dup_entity = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance">
      <xbrli:context id="C1">
        <xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity>
        <xbrli:entity><xbrli:identifier scheme="urn:x">2</xbrli:identifier></xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
      </xbrli:context>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(dup_entity, &limits)
            .err()
            .map(|e| e.kind),
        Some(XbrlFailureKind::DuplicateDefinition)
    );

    // Mixed period (instant + forever)
    let mixed_period = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance">
      <xbrli:context id="C1">
        <xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant><xbrli:forever/></xbrli:period>
      </xbrli:context>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(mixed_period, &limits)
            .err()
            .map(|e| e.kind),
        Some(XbrlFailureKind::InvalidInstance)
    );

    // Invalid calendar date (2026-02-29) and startDate > endDate
    let bad_date = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance">
      <xbrli:context id="C1">
        <xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity>
        <xbrli:period><xbrli:instant>2026-02-29</xbrli:instant></xbrli:period>
      </xbrli:context>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(bad_date, &limits)
            .err()
            .map(|e| e.code),
        Some("CXML_XBRL_BAD_PERIOD_DATE")
    );

    let bad_range = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance">
      <xbrli:context id="C1">
        <xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity>
        <xbrli:period>
          <xbrli:startDate>2026-06-01</xbrli:startDate>
          <xbrli:endDate>2026-05-31</xbrli:endDate>
        </xbrli:period>
      </xbrli:context>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(bad_range, &limits)
            .err()
            .map(|e| e.code),
        Some("CXML_XBRL_BAD_PERIOD_RANGE")
    );

    // Empty unitDenominator
    let bad_unit = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance" xmlns:iso4217="http://www.xbrl.org/2003/iso4217">
      <xbrli:unit id="U1">
        <xbrli:divide>
          <xbrli:unitNumerator><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unitNumerator>
          <xbrli:unitDenominator/>
        </xbrli:divide>
      </xbrli:unit>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(bad_unit, &limits)
            .err()
            .map(|e| e.code),
        Some("CXML_XBRL_UNIT_EMPTY_DENOM")
    );

    // Negative precision rejected
    let bad_prec = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance" xmlns:iso4217="http://www.xbrl.org/2003/iso4217" xmlns:ex="urn:ex">
      <xbrli:context id="C1"><xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2024-02-29</xbrli:instant></xbrli:period></xbrli:context>
      <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
      <ex:A contextRef="C1" unitRef="U1" precision="-1">10</ex:A>
    </xbrli:xbrl>"#;
    assert_eq!(
        XbrlInstanceReader::parse_utf8(bad_prec, &limits)
            .err()
            .map(|e| e.code),
        Some("CXML_XBRL_BAD_PRECISION")
    );

    // FootnoteLink round-trip via write_xbrl_xml
    let with_fn = br##"<xbrli:xbrl
        xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:link="http://www.xbrl.org/2003/linkbase"
        xmlns:xlink="http://www.w3.org/1999/xlink"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:ex="urn:ex">
      <xbrli:context id="C1"><xbrli:entity><xbrli:identifier scheme="urn:x">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period></xbrli:context>
      <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
      <ex:Rev id="F1" contextRef="C1" unitRef="U1" decimals="2">42.50</ex:Rev>
      <link:footnoteLink xlink:type="extended">
        <link:loc xlink:type="locator" xlink:href="#F1" xlink:label="l1"/>
        <link:footnote id="FN1" xml:lang="en" xlink:type="resource" xlink:label="fn1">Audited note</link:footnote>
        <link:footnoteArc xlink:type="arc" xlink:from="l1" xlink:to="fn1" xlink:arcrole="http://www.xbrl.org/2003/arcrole/fact-footnote"/>
      </link:footnoteLink>
    </xbrli:xbrl>"##;
    let parsed = XbrlInstanceReader::parse_utf8(with_fn, &limits);
    assert!(parsed.is_ok(), "{parsed:?}");
    let Ok(parsed) = parsed else { return };
    let serialized = write_xbrl_xml(&parsed);
    assert!(serialized.is_ok(), "{serialized:?}");
    let Ok(bytes) = serialized else { return };
    let reparsed = XbrlInstanceReader::parse_utf8(&bytes, &limits);
    assert!(reparsed.is_ok(), "{reparsed:?}");
    let Ok(reparsed) = reparsed else { return };
    assert_eq!(reparsed.footnotes.len(), 1);
    assert_eq!(
        reparsed.footnotes.get("FN1").map(|f| f.text.as_str()),
        Some("Audited note")
    );
    assert_eq!(
        reparsed.facts.first().map(|f| f.footnote_refs.clone()),
        Some(vec!["FN1".to_owned()])
    );
}

#[test]
fn ixbrl_strips_nested_exclude_under_escape_and_validates_ixt_formats_and_dates() {
    let limits = XbrlLimits::default();
    let xhtml = r#"<html xmlns="http://www.w3.org/1999/xhtml"
        xmlns:ix="http://www.xbrl.org/2013/inlineXBRL"
        xmlns:ixt="http://www.xbrl.org/inlineXBRL/transformation/2020-02-12"
        xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:ex="urn:ex" xml:lang="en">
      <body>
        <ix:header><ix:resources>
          <xbrli:context id="C1"><xbrli:entity><xbrli:identifier scheme="urn:x">E1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period></xbrli:context>
          <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
        </ix:resources></ix:header>
        <ix:nonNumeric id="E1" name="ex:Html" contextRef="C1" escape="true"><div>Keep<span><ix:exclude>SECRET_LEAK</ix:exclude>Visible</span></div></ix:nonNumeric>
        <ix:nonFraction id="N1" name="ex:Amt1" contextRef="C1" unitRef="U1" decimals="2" format="ixt:numdotcomma">1.234,56</ix:nonFraction>
        <ix:nonFraction id="N2" name="ex:Amt2" contextRef="C1" unitRef="U1" decimals="2" format="ixt:numspacecomma">1 234,50</ix:nonFraction>
        <ix:nonNumeric id="D1" name="ex:Dt" contextRef="C1" format="ixt:dateyearmonthday">2024.02.29</ix:nonNumeric>
        <ix:nonNumeric id="B1" name="ex:Flag" contextRef="C1" format="ixt:fixedtrue">yes</ix:nonNumeric>
        <ix:nonNumeric id="X1" name="ex:Empty" contextRef="C1" format="ixt:nocontent">ignored</ix:nonNumeric>
      </body>
    </html>"#;

    let inst = InlineXbrlExtractor::extract_str(xhtml, &limits, true);
    assert!(inst.is_ok(), "{inst:?}");
    let Ok(inst) = inst else { return };
    assert_eq!(inst.facts.len(), 6);
    if let Some(html_fact) = inst.facts.first() {
        assert!(!html_fact.raw_value.contains("SECRET_LEAK"));
        assert!(
            html_fact
                .raw_value
                .contains("<div>Keep<span>Visible</span></div>")
        );
    }
    assert_eq!(
        inst.facts.get(1).map(|f| f.raw_value.as_str()),
        Some("1234.56")
    );
    assert_eq!(
        inst.facts.get(2).map(|f| f.raw_value.as_str()),
        Some("1234.50")
    );
    assert_eq!(
        inst.facts.get(3).map(|f| f.raw_value.as_str()),
        Some("2024-02-29")
    );
    assert_eq!(
        inst.facts.get(4).map(|f| f.raw_value.as_str()),
        Some("true")
    );
    assert_eq!(inst.facts.get(5).map(|f| f.raw_value.as_str()), Some(""));

    // Invalid calendar date (02/30/2026) rejected.
    let bad_date = xhtml.replace("2024.02.29", "2026.02.30");
    assert_eq!(
        InlineXbrlExtractor::extract_str(&bad_date, &limits, true)
            .err()
            .map(|e| e.code),
        Some("CXML_IXBRL_BAD_DATE")
    );

    // Unknown ixt namespace rejected.
    let bad_ns = xhtml.replace(
        "http://www.xbrl.org/inlineXBRL/transformation/2020-02-12",
        "urn:evil:ixt",
    );
    assert_eq!(
        InlineXbrlExtractor::extract_str(&bad_ns, &limits, true)
            .err()
            .map(|e| e.code),
        Some("CXML_IXBRL_UNKNOWN_IXT_NS")
    );
}

#[test]
fn xdt_enforces_context_element_disjunction_not_all_and_typed_namespace() {
    let limits = XbrlLimits::default();
    let ns = "urn:ex";
    let item = XbrlExpandedName::new(ns, "Sales");
    let dim_a = XbrlExpandedName::new(ns, "DimA");
    let dim_b = XbrlExpandedName::new(ns, "DimB");
    let dim_t = XbrlExpandedName::new(ns, "DimTyped");
    let mem_a = XbrlExpandedName::new(ns, "MemA");
    let mem_b = XbrlExpandedName::new(ns, "MemB");

    let mut dimensions = BTreeMap::new();
    dimensions.insert(
        dim_a.clone(),
        XdtDimensionDefinition {
            name: dim_a.clone(),
            is_typed: false,
            allowed_members: Some(HashSet::from([mem_a])),
            default_member: None,
            typed_domain_element: None,
        },
    );
    dimensions.insert(
        dim_b.clone(),
        XdtDimensionDefinition {
            name: dim_b.clone(),
            is_typed: false,
            allowed_members: Some(HashSet::from([mem_b])),
            default_member: None,
            typed_domain_element: None,
        },
    );
    dimensions.insert(
        dim_t.clone(),
        XdtDimensionDefinition {
            name: dim_t.clone(),
            is_typed: true,
            allowed_members: None,
            default_member: None,
            typed_domain_element: Some(XbrlExpandedName::new(ns, "Code")),
        },
    );

    let hc_a = XdtHypercube {
        name: XbrlExpandedName::new(ns, "HcA"),
        closed: true,
        dimensions: vec![dim_a.clone()],
    };
    let hc_b = XdtHypercube {
        name: XbrlExpandedName::new(ns, "HcB"),
        closed: true,
        dimensions: vec![dim_b.clone()],
    };
    let hc_forbid = XdtHypercube {
        name: XbrlExpandedName::new(ns, "HcForbid"),
        closed: false,
        dimensions: vec![dim_a.clone(), dim_b.clone()],
    };
    let schema = XdtSchema {
        dimensions,
        hypercubes: BTreeMap::from([
            (hc_a.name.clone(), hc_a.clone()),
            (hc_b.name.clone(), hc_b.clone()),
            (hc_forbid.name.clone(), hc_forbid.clone()),
        ]),
        primary_item_rules: vec![
            // Disjunction: either HcA (segment) OR HcB (scenario) satisfies the fact.
            XdtPrimaryItemRule {
                concept: item.clone(),
                is_all: true,
                context_element: "segment".to_owned(),
                hypercube: hc_a,
            },
            XdtPrimaryItemRule {
                concept: item.clone(),
                is_all: true,
                context_element: "scenario".to_owned(),
                hypercube: hc_b,
            },
            // notAll forbids ONLY when BOTH DimA and DimB are present in segment.
            XdtPrimaryItemRule {
                concept: item,
                is_all: false,
                context_element: "segment".to_owned(),
                hypercube: hc_forbid,
            },
        ],
    };

    // Context with DimB in scenario satisfies HcB (disjunction) and does NOT trigger HcForbid!
    let ok_xml = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:ex="urn:ex">
      <xbrli:context id="C1">
        <xbrli:entity><xbrli:identifier scheme="urn:x">E1</xbrli:identifier></xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
        <xbrli:scenario>
          <xbrldi:explicitMember dimension="ex:DimB">ex:MemB</xbrldi:explicitMember>
        </xbrli:scenario>
      </xbrli:context>
      <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
      <ex:Sales contextRef="C1" unitRef="U1" decimals="0">100</ex:Sales>
    </xbrli:xbrl>"#;
    let ok_inst = XbrlInstanceReader::parse_utf8(ok_xml, &limits);
    assert!(ok_inst.is_ok(), "{ok_inst:?}");
    if let Ok(inst) = ok_inst {
        let res = XdtDimensionValidator::validate(&inst, &schema);
        assert!(res.is_valid, "{:?}", res.findings);
    }

    // Putting DimB in segment instead of scenario violates context_element.
    let wrong_container = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:ex="urn:ex">
      <xbrli:context id="C1">
        <xbrli:entity>
          <xbrli:identifier scheme="urn:x">E1</xbrli:identifier>
          <xbrli:segment>
            <xbrldi:explicitMember dimension="ex:DimB">ex:MemB</xbrldi:explicitMember>
          </xbrli:segment>
        </xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
      </xbrli:context>
      <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
      <ex:Sales contextRef="C1" unitRef="U1" decimals="0">100</ex:Sales>
    </xbrli:xbrl>"#;
    if let Ok(inst) = XbrlInstanceReader::parse_utf8(wrong_container, &limits) {
        let res = XdtDimensionValidator::validate(&inst, &schema);
        assert!(!res.is_valid);
    }

    // Typed member with wrong namespace URI fails XDT_INVALID_TYPED_DOMAIN.
    let bad_typed = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
        xmlns:ex="urn:ex" xmlns:other="urn:other">
      <xbrli:context id="C1">
        <xbrli:entity>
          <xbrli:identifier scheme="urn:x">E1</xbrli:identifier>
          <xbrli:segment>
            <xbrldi:typedMember dimension="ex:DimTyped"><other:Code>ABC</other:Code></xbrldi:typedMember>
          </xbrli:segment>
        </xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
      </xbrli:context>
    </xbrli:xbrl>"#;
    if let Ok(inst) = XbrlInstanceReader::parse_utf8(bad_typed, &limits) {
        let res = XdtDimensionValidator::validate(&inst, &schema);
        assert!(
            res.findings
                .iter()
                .any(|f| f.code == "XDT_INVALID_TYPED_DOMAIN")
        );
    }
}

#[test]
fn formula_maps_nil_to_empty_sequence_and_table_renderer_builds_2d_grid() {
    let limits = XbrlLimits::default();
    let xml = br#"<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance"
        xmlns:xbrldi="http://xbrl.org/2006/xbrldi"
        xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xmlns:ex="urn:ex">
      <xbrli:context id="C_US">
        <xbrli:entity>
          <xbrli:identifier scheme="urn:x">E1</xbrli:identifier>
          <xbrli:segment>
            <xbrldi:explicitMember dimension="ex:Geo">ex:US</xbrldi:explicitMember>
          </xbrli:segment>
        </xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
      </xbrli:context>
      <xbrli:context id="C_EU">
        <xbrli:entity>
          <xbrli:identifier scheme="urn:x">E1</xbrli:identifier>
          <xbrli:segment>
            <xbrldi:explicitMember dimension="ex:Geo">ex:EU</xbrldi:explicitMember>
          </xbrli:segment>
        </xbrli:entity>
        <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
      </xbrli:context>
      <xbrli:unit id="U1"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
      <ex:Rev contextRef="C_US" unitRef="U1" decimals="0">500</ex:Rev>
      <ex:Rev contextRef="C_EU" unitRef="U1" decimals="0">300</ex:Rev>
      <ex:Note contextRef="C_US" xsi:nil="true"/>
    </xbrli:xbrl>"#;
    let inst = XbrlInstanceReader::parse_utf8(xml, &limits);
    assert!(inst.is_ok(), "{inst:?}");
    let Ok(inst) = inst else { return };

    // Nil fact maps to empty XDM sequence -> empty($n) is true!
    let mut vars = BTreeMap::new();
    vars.insert("n".to_owned(), XbrlExpandedName::new("urn:ex", "Note"));
    let assertion = XbrlFormulaAssertion {
        id: "NIL-EMPTY".to_owned(),
        kind: XbrlAssertionKind::Value,
        test_expression: "empty($n)".to_owned(),
        message: "Nil fact must evaluate as empty sequence".to_owned(),
        fact_variables: vars,
        consistency_target_concept: None,
        tolerance: XbrlDecimal::ZERO,
    };
    let ns = XmlNamespaceContext::new();
    let eval = XbrlFormulaEvaluator::evaluate(&inst, &[assertion], Some(&ns), None);
    assert!(eval.is_ok(), "{eval:?}");
    if let Ok(results) = eval {
        assert_eq!(results.first().map(|r| r.passed), Some(true));
        assert_eq!(results.first().map(|r| r.evaluated_count), Some(1));
    }

    // 2D XbrlTableRenderer
    let geo = XbrlExpandedName::new("urn:ex", "Geo");
    let rows = vec![XbrlTableRuleNode {
        id: "Revenue".to_owned(),
        concept: Some(XbrlExpandedName::new("urn:ex", "Rev")),
        period: Some("2026-12-31".to_owned()),
        dimensions: BTreeMap::new(),
    }];
    let cols = vec![
        XbrlTableRuleNode {
            id: "US".to_owned(),
            concept: None,
            period: None,
            dimensions: BTreeMap::from([(geo.clone(), XbrlExpandedName::new("urn:ex", "US"))]),
        },
        XbrlTableRuleNode {
            id: "EU".to_owned(),
            concept: None,
            period: None,
            dimensions: BTreeMap::from([(geo, XbrlExpandedName::new("urn:ex", "EU"))]),
        },
    ];
    let grid = XbrlTableRenderer::render("T_REV", &rows, &cols, &inst);
    assert_eq!(grid.table_id, "T_REV");
    assert_eq!(grid.row_headers, vec!["Revenue"]);
    assert_eq!(grid.column_headers, vec!["US", "EU"]);
    assert_eq!(
        grid.cells
            .first()
            .and_then(|r| r.first())
            .map(|c| c.display_value.as_str()),
        Some("500")
    );
    assert_eq!(
        grid.cells
            .first()
            .and_then(|r| r.get(1))
            .map(|c| c.display_value.as_str()),
        Some("300")
    );
}
