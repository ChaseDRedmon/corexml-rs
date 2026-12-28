//! Integration tests for `corexml-codelists`.

use std::collections::HashMap;

use corexml_codelists::{
    CodeListOptions, CodeListsFailureKind, CvaCompiler, CvaOptions, CvaValidationOptions,
    CvaValidator, CvaXPathVersion, GenericodeReader,
};

fn currency_gc() -> &'static [u8] {
    br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
  <Identification>
    <ShortName>ISO4217</ShortName>
    <Version>2026</Version>
    <CanonicalUri>urn:example:currency</CanonicalUri>
  </Identification>
  <ColumnSet>
    <Column Id="code" Use="required">
      <ShortName>Code</ShortName>
      <Data Type="normalizedString"/>
    </Column>
    <Column Id="name" Use="optional">
      <ShortName>Name</ShortName>
    </Column>
    <Key Id="codeKey"><ColumnRef Ref="code"/></Key>
  </ColumnSet>
  <SimpleCodeList>
    <Row>
      <Value ColumnRef="code"><SimpleValue>USD</SimpleValue></Value>
      <Value ColumnRef="name"><SimpleValue>US Dollar</SimpleValue></Value>
    </Row>
    <Row>
      <Value ColumnRef="code"><SimpleValue>EUR</SimpleValue></Value>
      <Value ColumnRef="name"><SimpleValue>Euro</SimpleValue></Value>
    </Row>
  </SimpleCodeList>
</gc:CodeList>"#
}

fn legacy_currency_gc() -> &'static [u8] {
    br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
  <ColumnSet>
    <Column Id="code" Use="required"/>
    <Key Id="codeKey"><ColumnRef Ref="code"/></Key>
  </ColumnSet>
  <SimpleCodeList>
    <Row><Value ColumnRef="code"><SimpleValue>FRF</SimpleValue></Value></Row>
  </SimpleCodeList>
</gc:CodeList>"#
}

#[test]
fn parses_genericode_and_enforces_keys_required_cols_and_dtd() {
    let parsed = GenericodeReader::parse_utf8(currency_gc(), &CodeListOptions::default());
    assert!(parsed.is_ok(), "{parsed:?}");
    let Ok(table) = parsed else { return };
    assert_eq!(
        table.identification().short_name.as_deref(),
        Some("ISO4217")
    );
    assert_eq!(table.row_count(), 2);
    assert!(table.contains_code("USD"));
    assert!(!table.contains_code("GBP"));
    if let Some(row) = table.get_row("EUR") {
        assert_eq!(table.row_value(row, "name"), Some("Euro"));
    } else {
        assert!(table.get_row("EUR").is_some());
    }

    // Duplicate key rejected.
    let dup = br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
      <ColumnSet><Column Id="code" Use="required"/><Key Id="k"><ColumnRef Ref="code"/></Key></ColumnSet>
      <SimpleCodeList>
        <Row><Value ColumnRef="code"><SimpleValue>USD</SimpleValue></Value></Row>
        <Row><Value ColumnRef="code"><SimpleValue>USD</SimpleValue></Value></Row>
      </SimpleCodeList>
    </gc:CodeList>"#;
    let dup_res = GenericodeReader::parse_utf8(dup, &CodeListOptions::default());
    assert!(dup_res.is_err());

    // Missing required column rejected.
    let missing =
        br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
      <ColumnSet><Column Id="code" Use="required"/><Column Id="name" Use="optional"/></ColumnSet>
      <SimpleCodeList>
        <Row><Value ColumnRef="name"><SimpleValue>No Code</SimpleValue></Value></Row>
      </SimpleCodeList>
    </gc:CodeList>"#;
    let miss_res = GenericodeReader::parse_utf8(missing, &CodeListOptions::default());
    assert!(miss_res.is_err());

    // DTD rejected.
    let dtd = b"<!DOCTYPE gc:CodeList><gc:CodeList xmlns:gc='http://docs.oasis-open.org/codelist/ns/genericode/1.0/'/>";
    let dtd_res = GenericodeReader::parse_utf8(dtd, &CodeListOptions::default());
    assert_eq!(
        dtd_res.err().map(|e| e.kind),
        Some(CodeListsFailureKind::DtdProhibited)
    );
}

#[test]
fn compiles_and_validates_cva_xpath1_xpath2_union_and_rejects_xslt_and_cycles() {
    let Ok(cur) = GenericodeReader::parse_utf8(currency_gc(), &CodeListOptions::default()) else {
        assert!(GenericodeReader::parse_utf8(currency_gc(), &CodeListOptions::default()).is_ok());
        return;
    };
    let Ok(leg) = GenericodeReader::parse_utf8(legacy_currency_gc(), &CodeListOptions::default())
    else {
        return;
    };

    let mut lists = HashMap::new();
    lists.insert("iso.gc".to_owned(), cur);
    lists.insert("legacy.gc".to_owned(), leg);

    let cva1 = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/" xmlns:inv="urn:example:inv">
      <Title>Invoice Currencies</Title>
      <ValueLists>
        <ValueList xml:id="iso" uri="iso.gc"/>
        <ValueList xml:id="legacy" uri="legacy.gc"/>
      </ValueLists>
      <Contexts>
        <Context scope="inv:Amount" item="@currencyID" values="iso legacy" mark="error">
          <Message>Unsupported currency code.</Message>
        </Context>
      </Contexts>
    </cva:ContextValueAssociation>"#;

    let compiled1 = CvaCompiler::compile_with_map(cva1, &lists, &CvaOptions::standard());
    assert!(compiled1.is_ok(), "{compiled1:?}");
    let Ok(compiled1) = compiled1 else { return };
    assert_eq!(compiled1.xpath_version(), CvaXPathVersion::XPath10);

    let validator1 = CvaValidator::new(&compiled1);
    let ok_xml = br#"<inv:Doc xmlns:inv="urn:example:inv"><inv:Amount currencyID="USD">10</inv:Amount><inv:Amount currencyID="FRF">5</inv:Amount></inv:Doc>"#;
    let r_ok = validator1.validate_utf8(ok_xml, &CvaValidationOptions::default());
    assert!(r_ok.is_ok(), "{r_ok:?}");
    if let Ok(r) = r_ok {
        assert!(r.is_valid, "{r:?}");
        assert_eq!(r.nodes_checked, 2);
    }

    let bad_xml = br#"<inv:Doc xmlns:inv="urn:example:inv"><inv:Amount currencyID="ZZZ">10</inv:Amount></inv:Doc>"#;
    let r_bad = validator1.validate_utf8(bad_xml, &CvaValidationOptions::default());
    assert!(r_bad.is_ok());
    if let Ok(r) = r_bad {
        assert!(!r.is_valid);
        assert_eq!(r.violations.len(), 1);
        if let Some(v) = r.violations.first() {
            assert_eq!(v.code_value, "ZZZ");
            assert_eq!(v.mark.as_deref(), Some("error"));
            assert_eq!(v.message, "Unsupported currency code.");
        }
    }

    // XPath 2.0 mode via queryBinding="xpath2".
    let cva2 = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/" xmlns:inv="urn:example:inv" queryBinding="xpath2">
      <ValueLists><ValueList xml:id="iso" uri="iso.gc"/></ValueLists>
      <Contexts><Context item="inv:Amount/@currencyID" values="iso"/></Contexts>
    </cva:ContextValueAssociation>"#;
    let compiled2 = CvaCompiler::compile_with_map(cva2, &lists, &CvaOptions::standard());
    assert!(compiled2.is_ok(), "{compiled2:?}");
    if let Ok(c2) = compiled2 {
        assert_eq!(c2.xpath_version(), CvaXPathVersion::XPath20);
        let v2 = CvaValidator::new(&c2);
        let res2 = v2.validate_utf8(
            br#"<inv:Doc xmlns:inv="urn:example:inv"><inv:Amount currencyID="EUR">1</inv:Amount></inv:Doc>"#,
            &CvaValidationOptions::default(),
        );
        assert!(res2.is_ok(), "{res2:?}");
        if let Ok(r) = res2 {
            assert!(r.is_valid, "{r:?}");
        }
    }

    // XSLT queryBinding rejected.
    let xslt_cva = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/" queryBinding="xslt2"/>"#;
    assert_eq!(
        CvaCompiler::compile_with_map(xslt_cva, &lists, &CvaOptions::standard())
            .err()
            .map(|e| e.kind),
        Some(CodeListsFailureKind::UnsupportedFeature)
    );

    // Cyclic <Include> rejected.
    let cycle_xml = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/"><Include uri="loop.cva"/></cva:ContextValueAssociation>"#;
    let resolver = |u: &str| (u == "loop.cva").then(|| cycle_xml.to_vec());
    let mut opts = CvaOptions::standard();
    opts.include_resolver = Some(&resolver);
    assert_eq!(
        CvaCompiler::compile_with_map(cycle_xml, &lists, &opts)
            .err()
            .map(|e| e.kind),
        Some(CodeListsFailureKind::CompilationError)
    );
}
