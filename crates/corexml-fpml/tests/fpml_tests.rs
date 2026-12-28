//! Integration tests for `corexml-fpml`.

use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_fpml::{
    FPML_CONFIRMATION_NS, FpmlEnvelopeReader, FpmlFailureKind, FpmlLimits, FpmlReferenceGraph,
    FpmlRulePack, FpmlVersion,
};

const VALID_FPML_514_IRS: &[u8] = br##"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation" fpmlVersion="5-14">
  <header>
    <messageId messageIdScheme="urn:example:msg">MSG-100</messageId>
    <sentBy>BANKA</sentBy>
    <sendTo>BANKB</sendTo>
    <creationTimestamp>2026-04-01T12:00:00Z</creationTimestamp>
  </header>
  <trade id="T1">
    <tradeHeader>
      <partyTradeIdentifier>
        <partyReference href="#P1"/>
        <tradeId tradeIdScheme="urn:example:trd">TRD-001</tradeId>
      </partyTradeIdentifier>
      <tradeDate>2026-04-01</tradeDate>
    </tradeHeader>
    <swap>
      <swapStream id="LEG1">
        <payerPartyReference href="#P1"/>
        <receiverPartyReference href="#P2"/>
        <calculationPeriodDates id="CPD1">
          <effectiveDate><unadjustedDate>2026-04-05</unadjustedDate></effectiveDate>
          <terminationDate><unadjustedDate>2031-04-05</unadjustedDate></terminationDate>
        </calculationPeriodDates>
        <calculationPeriodAmount>
          <calculation>
            <notionalSchedule>
              <notionalStepSchedule>
                <initialValue>10000000.25</initialValue>
                <currency>USD</currency>
              </notionalStepSchedule>
            </notionalSchedule>
            <fixedRateSchedule>
              <initialValue>0.0425</initialValue>
            </fixedRateSchedule>
          </calculation>
        </calculationPeriodAmount>
      </swapStream>
    </swap>
  </trade>
  <party id="P1">
    <partyId partyIdScheme="http://www.fpml.org/coding-scheme/external/iso17442">5493001KJTIIGC8Y1R12</partyId>
    <partyName>Alpha Bank</partyName>
  </party>
  <party id="P2">
    <partyId partyIdScheme="http://www.fpml.org/coding-scheme/external/iso17442">54930083892890123456</partyId>
    <partyName>Beta Bank</partyName>
  </party>
</dataDocument>"##;

#[test]
fn parses_and_streams_fpml_514_swap_preserving_exact_decimals() {
    let limits = FpmlLimits::default();
    let msg = FpmlEnvelopeReader::parse(VALID_FPML_514_IRS, &limits);
    assert!(msg.is_ok(), "{msg:?}");
    let Ok(msg) = msg else { return };
    assert_eq!(msg.version, FpmlVersion::V514);
    assert_eq!(msg.parties.len(), 2);
    assert_eq!(msg.trades.len(), 1);
    let notional = msg.trades.first().and_then(|t| t.notional.as_ref());
    assert_eq!(notional.map(|n| n.raw_amount.as_str()), Some("10000000.25"));
    assert_eq!(
        notional.and_then(|n| n.as_exact_scaled_i128()),
        Some((1_000_000_025, 2))
    );

    let mut streamed = 0usize;
    let hdr_res = FpmlEnvelopeReader::stream_trades(VALID_FPML_514_IRS, &limits, |_| {
        streamed = streamed.saturating_add(1);
    });
    assert!(hdr_res.is_ok());
    assert_eq!(streamed, 1);

    let bad_dec = br#"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation" fpmlVersion="5-14">
      <trade><swap><swapStream><notionalStepSchedule><initialValue>NaN</initialValue></notionalStepSchedule></swapStream></swap></trade>
    </dataDocument>"#;
    assert_eq!(
        FpmlEnvelopeReader::parse(bad_dec, &limits)
            .err()
            .map(|e| e.kind),
        Some(FpmlFailureKind::InvalidDecimal)
    );

    let dtd = br#"<!DOCTYPE dataDocument [<!ENTITY x "y">]><dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation"/>"#;
    assert_eq!(
        FpmlEnvelopeReader::parse(dtd, &limits)
            .err()
            .map(|e| e.kind),
        Some(FpmlFailureKind::DtdProhibited)
    );
}

#[test]
fn reference_graph_enforces_ids_ssrf_cycles_and_diamond_limits() {
    let limits = FpmlLimits::default();
    let doc = XmlDocument::parse(VALID_FPML_514_IRS, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Ok(doc) = doc else { return };
    let graph = FpmlReferenceGraph::build(&doc, &limits);
    assert!(graph.is_ok(), "{graph:?}");
    let Ok(graph) = graph else { return };
    assert!(graph.resolve(&doc, "#P1").is_ok());

    let dup_xml = br#"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation"><party id="P1"/><party id="P1"/></dataDocument>"#;
    if let Ok(d) = XmlDocument::parse(dup_xml, XmlDocumentOptions::default()) {
        assert_eq!(
            FpmlReferenceGraph::build(&d, &limits).err().map(|e| e.kind),
            Some(FpmlFailureKind::DuplicateId)
        );
    }

    let ssrf_xml = br##"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation"><party id="P1"/><ref href="https://evil.invalid/x"/></dataDocument>"##;
    if let Ok(d) = XmlDocument::parse(ssrf_xml, XmlDocumentOptions::default()) {
        assert_eq!(
            FpmlReferenceGraph::build(&d, &limits).err().map(|e| e.kind),
            Some(FpmlFailureKind::ExternalReferenceProhibited)
        );
    }

    let cycle_xml = br##"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation">
      <a id="A"><r href="#B"/></a><b id="B"><r href="#A"/></b>
    </dataDocument>"##;
    if let Ok(d) = XmlDocument::parse(cycle_xml, XmlDocumentOptions::default()) {
        assert_eq!(
            FpmlReferenceGraph::build(&d, &limits).err().map(|e| e.kind),
            Some(FpmlFailureKind::ReferenceCycle)
        );
    }

    let diamond_xml = br##"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation">
      <n id="N0"><r href="#N1"/><r href="#N1"/></n>
      <n id="N1"><r href="#N2"/><r href="#N2"/></n>
      <n id="N2"><r href="#N3"/><r href="#N3"/></n>
      <n id="N3"><r href="#LEAF"/></n>
      <n id="LEAF"/>
    </dataDocument>"##;
    let tight = FpmlLimits {
        max_expanded_references: 4,
        ..FpmlLimits::default()
    };
    if let Ok(d) = XmlDocument::parse(diamond_xml, XmlDocumentOptions::default()) {
        assert_eq!(
            FpmlReferenceGraph::build(&d, &tight).err().map(|e| e.kind),
            Some(FpmlFailureKind::DiamondDagLimitExceeded)
        );
    }
}

#[test]
fn xpath2_rule_packs_validate_513_and_514_including_lei() {
    let limits = FpmlLimits::default();
    let pack514 = FpmlRulePack::core_514(FPML_CONFIRMATION_NS);
    let ok_res = pack514.validate_utf8(VALID_FPML_514_IRS, &limits, None);
    assert!(ok_res.is_ok(), "{ok_res:?}");
    let Ok(ok_res) = ok_res else { return };
    assert!(ok_res.is_valid, "{:?}", ok_res.violations);

    let bad_lei_str = std::str::from_utf8(VALID_FPML_514_IRS)
        .unwrap_or("")
        .replace("5493001KJTIIGC8Y1R12", "BAD-LEI");
    let bad_res = pack514.validate_utf8(bad_lei_str.as_bytes(), &limits, None);
    assert!(bad_res.is_ok(), "{bad_res:?}");
    if let Ok(r) = bad_res {
        assert!(!r.is_valid);
        assert!(r.violations.iter().any(|v| v.rule_id == "FPML-514-LEI-1"));
    }

    let v513_str = std::str::from_utf8(VALID_FPML_514_IRS)
        .unwrap_or("")
        .replace(r#"fpmlVersion="5-14""#, r#"fpmlVersion="5-13""#);
    let pack513 = FpmlRulePack::core_513(FPML_CONFIRMATION_NS);
    let r513 = pack513.validate_utf8(v513_str.as_bytes(), &limits, None);
    assert!(r513.is_ok(), "{r513:?}");
    assert!(r513.is_ok_and(|r| r.is_valid));
}

#[test]
fn validates_offline_catalog_xsd_schema() {
    let cat_xml = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <uri name="urn:fpml:test:mini.xsd" uri="mini.xsd"/>
    </catalog>"#;
    let catalog = XmlCatalog::parse(cat_xml, &XmlCatalogOptions::default(), None);
    assert!(catalog.is_ok());
    let Ok(catalog) = catalog else { return };

    let xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="http://www.fpml.org/FpML-5/confirmation" elementFormDefault="qualified">
      <xs:element name="ping" type="xs:string"/>
    </xs:schema>"#;

    let res = FpmlRulePack::validate_with_virtual_catalog_schema(
        br#"<ping xmlns="http://www.fpml.org/FpML-5/confirmation">ok</ping>"#,
        catalog,
        move |k| {
            if k.ends_with("mini.xsd") {
                let mut b = ScrubbedBuf::with_capacity(xsd.len());
                b.extend_from_slice(xsd);
                Some(b)
            } else {
                None
            }
        },
        "urn:fpml:test:mini.xsd",
        &FpmlLimits::default(),
    );
    assert_eq!(res, Ok(true));
}
