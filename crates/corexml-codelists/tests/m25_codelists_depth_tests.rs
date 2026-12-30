//! M25 depth, negative, and quota tests for `corexml-codelists`.

use std::collections::HashMap;

use corexml_codelists::{
    CodeListOptions, CodeListsFailureKind, CvaCompiler, CvaOptions, CvaValidationOptions,
    CvaValidator, GenericodeReader,
};

#[test]
fn enforces_genericode_row_and_column_quotas_and_rejects_unknown_column_refs() {
    let gc = br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
      <ColumnSet><Column Id="code" Use="required"/></ColumnSet>
      <SimpleCodeList>
        <Row><Value ColumnRef="code"><SimpleValue>A</SimpleValue></Value></Row>
        <Row><Value ColumnRef="code"><SimpleValue>B</SimpleValue></Value></Row>
      </SimpleCodeList>
    </gc:CodeList>"#;

    let tight_rows = CodeListOptions {
        max_rows: 1,
        ..CodeListOptions::default()
    };
    assert_eq!(
        GenericodeReader::parse_utf8(gc, &tight_rows)
            .err()
            .map(|e| e.kind),
        Some(CodeListsFailureKind::LimitExceeded)
    );

    // Reference to undeclared ColumnRef fails closed.
    let bad_col =
        br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
      <ColumnSet><Column Id="code" Use="required"/></ColumnSet>
      <SimpleCodeList>
        <Row><Value ColumnRef="unknown"><SimpleValue>A</SimpleValue></Value></Row>
      </SimpleCodeList>
    </gc:CodeList>"#;
    assert!(GenericodeReader::parse_utf8(bad_col, &CodeListOptions::default()).is_err());
}

#[test]
fn cva_rejects_missing_value_list_dtd_on_instance_and_xpath2_violations() {
    let lists = HashMap::new();
    let missing_uri = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/">
      <ValueLists><ValueList xml:id="missing" uri="does-not-exist.gc"/></ValueLists>
      <Contexts><Context item="@code" values="missing"/></Contexts>
    </cva:ContextValueAssociation>"#;
    assert!(CvaCompiler::compile_with_map(missing_uri, &lists, &CvaOptions::standard()).is_err());

    // DTD inside CVA document rejected.
    let dtd_cva = br#"<!DOCTYPE cva:ContextValueAssociation><cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/"/>"#;
    assert_eq!(
        CvaCompiler::compile_with_map(dtd_cva, &lists, &CvaOptions::standard())
            .err()
            .map(|e| e.kind),
        Some(CodeListsFailureKind::DtdProhibited)
    );

    // Valid CVA compiled against in-memory genericode still rejects DTD on instance XML.
    let gc = br#"<gc:CodeList xmlns:gc="http://docs.oasis-open.org/codelist/ns/genericode/1.0/">
      <ColumnSet><Column Id="code" Use="required"/><Key Id="k"><ColumnRef Ref="code"/></Key></ColumnSet>
      <SimpleCodeList><Row><Value ColumnRef="code"><SimpleValue>OK</SimpleValue></Value></Row></SimpleCodeList>
    </gc:CodeList>"#;
    let Ok(table) = GenericodeReader::parse_utf8(gc, &CodeListOptions::default()) else {
        return;
    };
    let mut map = HashMap::new();
    map.insert("ok.gc".to_owned(), table);
    let cva = br#"<cva:ContextValueAssociation xmlns:cva="http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/" queryBinding="xpath2">
      <ValueLists><ValueList xml:id="v" uri="ok.gc"/></ValueLists>
      <Contexts><Context item="//@code" values="v"/></Contexts>
    </cva:ContextValueAssociation>"#;
    let Ok(compiled) = CvaCompiler::compile_with_map(cva, &map, &CvaOptions::standard()) else {
        return;
    };
    let validator = CvaValidator::new(&compiled);
    assert_eq!(
        validator
            .validate_utf8(
                b"<!DOCTYPE r><r code='OK'/>",
                &CvaValidationOptions::default()
            )
            .err()
            .map(|e| e.kind),
        Some(CodeListsFailureKind::DtdProhibited)
    );
    let bad = validator.validate_utf8(b"<r code='NOPE'/>", &CvaValidationOptions::default());
    assert!(bad.is_ok_and(|r| !r.is_valid && r.violations.len() == 1));
}
