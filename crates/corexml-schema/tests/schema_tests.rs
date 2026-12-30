//! Comprehensive integration tests for `corexml-schema` and `CatalogSchemaResolver`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_schema::{
    CatalogSchemaResolver, InMemorySchemaResolver, XmlCompiledSchema, XmlSchemaCompilationOptions,
    XmlSchemaErrorCode, XmlSchemaSet, XmlSchemaValidationOptions,
};

fn default_compile<'a>() -> XmlSchemaCompilationOptions<'a> {
    XmlSchemaCompilationOptions::default()
}

fn default_validate() -> XmlSchemaValidationOptions {
    XmlSchemaValidationOptions::default()
}

#[test]
fn validates_builtin_datatypes_list_and_union() {
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:simpleType name="IntList">
        <xs:list itemType="xs:positiveInteger"/>
      </xs:simpleType>
      <xs:simpleType name="DateOrAuto">
        <xs:union memberTypes="xs:date">
          <xs:simpleType>
            <xs:restriction base="xs:token">
              <xs:enumeration value="auto"/>
            </xs:restriction>
          </xs:simpleType>
        </xs:union>
      </xs:simpleType>
      <xs:element name="doc">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="pos" type="xs:positiveInteger"/>
            <xs:element name="int" type="xs:integer"/>
            <xs:element name="dec" type="xs:decimal"/>
            <xs:element name="flag" type="xs:boolean"/>
            <xs:element name="dt" type="xs:dateTime"/>
            <xs:element name="d" type="xs:date"/>
            <xs:element name="t" type="xs:time"/>
            <xs:element name="dur" type="xs:duration"/>
            <xs:element name="b64" type="xs:base64Binary"/>
            <xs:element name="hex" type="xs:hexBinary"/>
            <xs:element name="nc" type="xs:NCName"/>
            <xs:element name="nums" type="IntList"/>
            <xs:element name="when" type="DateOrAuto"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;

    let schema = XmlCompiledSchema::compile(xsd, &default_compile()).unwrap();

    let valid = r#"<doc>
      <pos>42</pos>
      <int>-17</int>
      <dec>3.14159</dec>
      <flag>true</flag>
      <dt>2026-12-28T10:20:30Z</dt>
      <d>2026-12-28</d>
      <t>10:20:30.5+02:00</t>
      <dur>P1Y2M3DT4H5M6S</dur>
      <b64>AAEC</b64>
      <hex>0A1bFf</hex>
      <nc>Valid_Name-1</nc>
      <nums>1 2 30</nums>
      <when>auto</when>
    </doc>"#;
    let res = schema.validate_str(valid, &default_validate());
    assert!(
        res.is_valid(),
        "unexpected diagnostics: {:?}",
        res.diagnostics
    );

    let valid_union_date = valid.replace("<when>auto</when>", "<when>2026-01-01</when>");
    assert!(
        schema
            .validate_str(&valid_union_date, &default_validate())
            .is_valid()
    );

    let invalid = valid
        .replace("<pos>42</pos>", "<pos>0</pos>")
        .replace("<dec>3.14159</dec>", "<dec>NaN</dec>")
        .replace("<hex>0A1bFf</hex>", "<hex>ABC</hex>")
        .replace("<nc>Valid_Name-1</nc>", "<nc>bad:name</nc>")
        .replace("<nums>1 2 30</nums>", "<nums>1 -2 3</nums>")
        .replace("<when>auto</when>", "<when>nope</when>");
    let bad = schema.validate_str(&invalid, &default_validate());
    assert!(!bad.is_valid());
    assert!(
        bad.diagnostics.len() >= 6,
        "diagnostics: {:?}",
        bad.diagnostics
    );
}

#[test]
fn validates_complex_models_extension_restriction_wildcards_xsi_type_nil_and_fixed() {
    let xsd = r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                           targetNamespace="urn:test"
                           xmlns:t="urn:test"
                           elementFormDefault="qualified">
      <xs:complexType name="Base">
        <xs:sequence>
          <xs:element name="id" type="xs:string"/>
        </xs:sequence>
        <xs:attribute name="version" type="xs:string" fixed="2.1"/>
      </xs:complexType>
      <xs:complexType name="Derived">
        <xs:complexContent>
          <xs:extension base="t:Base">
            <xs:sequence>
              <xs:element name="note" type="xs:string" nillable="true" minOccurs="0"/>
            </xs:sequence>
          </xs:extension>
        </xs:complexContent>
      </xs:complexType>
      <xs:complexType name="ChoiceBox">
        <xs:choice minOccurs="1" maxOccurs="2">
          <xs:element name="a" type="xs:int"/>
          <xs:element name="b" type="xs:string"/>
        </xs:choice>
      </xs:complexType>
      <xs:complexType name="AllBox">
        <xs:all>
          <xs:element name="x" type="xs:int"/>
          <xs:element name="y" type="xs:int" minOccurs="0"/>
        </xs:all>
      </xs:complexType>
      <xs:complexType name="MixedBox" mixed="true">
        <xs:sequence>
          <xs:element name="em" type="xs:string" minOccurs="0" maxOccurs="unbounded"/>
          <xs:any namespace="##other" processContents="skip" minOccurs="0" maxOccurs="unbounded"/>
        </xs:sequence>
        <xs:anyAttribute namespace="##other" processContents="skip"/>
      </xs:complexType>
      <xs:element name="head" type="xs:string"/>
      <xs:element name="alias" type="xs:string" substitutionGroup="t:head"/>
      <xs:element name="root">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="item" type="t:Base"/>
            <xs:element name="c" type="t:ChoiceBox"/>
            <xs:element name="all" type="t:AllBox"/>
            <xs:element name="m" type="t:MixedBox"/>
            <xs:element ref="t:head"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"###;

    let schema = XmlCompiledSchema::compile(xsd, &default_compile()).unwrap();

    let valid = r#"<t:root xmlns:t="urn:test" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ext="urn:ext">
      <t:item xsi:type="t:Derived" version="2.1">
        <t:id>1</t:id>
        <t:note xsi:nil="true"/>
      </t:item>
      <t:c><t:b>hi</t:b><t:a>7</t:a></t:c>
      <t:all><t:x>1</t:x></t:all>
      <t:m ext:tag="ok">hello <t:em>world</t:em><ext:extra/></t:m>
      <t:alias>substituted</t:alias>
    </t:root>"#;
    let res = schema.validate_str(valid, &default_validate());
    assert!(
        res.is_valid(),
        "unexpected diagnostics: {:?}",
        res.diagnostics
    );

    let bad_fixed_and_nil = r#"<t:root xmlns:t="urn:test" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <t:item xsi:type="t:Derived" version="9.9">
        <t:id>1</t:id>
        <t:note xsi:nil="true">illegal content</t:note>
      </t:item>
      <t:c><t:a>1</t:a><t:a>2</t:a><t:a>3</t:a></t:c>
      <t:all><t:y>2</t:y></t:all>
      <t:m>ok</t:m>
      <t:head>ok</t:head>
    </t:root>"#;
    let bad = schema.validate_str(bad_fixed_and_nil, &default_validate());
    assert!(!bad.is_valid());
    let codes: Vec<_> = bad.diagnostics.iter().map(|d| d.error_code).collect();
    assert!(
        codes.contains(&XmlSchemaErrorCode::FixedValueMismatch),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::NilViolation),
        "{codes:?}"
    );
}

#[test]
fn validates_facets_on_strings_and_numbers() {
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:simpleType name="Code">
        <xs:restriction base="xs:token">
          <xs:minLength value="3"/>
          <xs:maxLength value="6"/>
          <xs:pattern value="[A-Z]{2}-[0-9]+"/>
        </xs:restriction>
      </xs:simpleType>
      <xs:simpleType name="Exact">
        <xs:restriction base="xs:string">
          <xs:length value="4"/>
          <xs:enumeration value="ABCD"/>
          <xs:enumeration value="WXYZ"/>
        </xs:restriction>
      </xs:simpleType>
      <xs:simpleType name="Price">
        <xs:restriction base="xs:decimal">
          <xs:minInclusive value="0.00"/>
          <xs:maxInclusive value="999.99"/>
          <xs:totalDigits value="5"/>
          <xs:fractionDigits value="2"/>
        </xs:restriction>
      </xs:simpleType>
      <xs:element name="order">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="code" type="Code"/>
            <xs:element name="tag" type="Exact"/>
            <xs:element name="price" type="Price"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;

    let schema = XmlCompiledSchema::compile(xsd, &default_compile()).unwrap();
    let ok = "<order><code>  AB-12  </code><tag>ABCD</tag><price>123.45</price></order>";
    let res = schema.validate_str(ok, &default_validate());
    assert!(
        res.is_valid(),
        "unexpected diagnostics: {:?}",
        res.diagnostics
    );

    let bad_pat = "<order><code>ab-12</code><tag>NOPE</tag><price>1000.00</price></order>";
    let bad = schema.validate_str(bad_pat, &default_validate());
    assert!(!bad.is_valid());
    let codes: Vec<_> = bad.diagnostics.iter().map(|d| d.error_code).collect();
    assert!(
        codes.contains(&XmlSchemaErrorCode::PatternMismatch),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::EnumerationMismatch),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::FacetViolation),
        "{codes:?}"
    );
}

#[test]
fn validates_identity_constraints_and_id_idref() {
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="catalog">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="item" maxOccurs="unbounded">
              <xs:complexType>
                <xs:attribute name="id" type="xs:ID" use="required"/>
                <xs:attribute name="sku" type="xs:string" use="required"/>
                <xs:attribute name="code" type="xs:string" use="required"/>
              </xs:complexType>
            </xs:element>
            <xs:element name="ref" minOccurs="0" maxOccurs="unbounded">
              <xs:complexType>
                <xs:attribute name="target" type="xs:IDREF"/>
                <xs:attribute name="skuRef" type="xs:string" use="required"/>
              </xs:complexType>
            </xs:element>
          </xs:sequence>
        </xs:complexType>
        <xs:key name="ItemKey">
          <xs:selector xpath="item"/>
          <xs:field xpath="@sku"/>
        </xs:key>
        <xs:unique name="UniqueCode">
          <xs:selector xpath="item"/>
          <xs:field xpath="@code"/>
        </xs:unique>
        <xs:keyref name="ItemKeyRef" refer="ItemKey">
          <xs:selector xpath="ref"/>
          <xs:field xpath="@skuRef"/>
        </xs:keyref>
      </xs:element>
    </xs:schema>"#;

    let schema = XmlCompiledSchema::compile(xsd, &default_compile()).unwrap();
    let valid = r#"<catalog>
      <item id="i1" sku="S1" code="C1"/>
      <item id="i2" sku="S2" code="C2"/>
      <ref target="i1" skuRef="S2"/>
    </catalog>"#;
    let res = schema.validate_str(valid, &default_validate());
    assert!(
        res.is_valid(),
        "unexpected diagnostics: {:?}",
        res.diagnostics
    );

    let invalid = r#"<catalog>
      <item id="i1" sku="S1" code="C1"/>
      <item id="i1" sku="S1" code="C1"/>
      <ref target="missing" skuRef="S999"/>
    </catalog>"#;
    let bad = schema.validate_str(invalid, &default_validate());
    assert!(!bad.is_valid());
    let codes: Vec<_> = bad.diagnostics.iter().map(|d| d.error_code).collect();
    assert!(
        codes.contains(&XmlSchemaErrorCode::DuplicateId),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::UnresolvedIdRef),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::KeyConstraintViolation),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::UniqueConstraintViolation),
        "{codes:?}"
    );
    assert!(
        codes.contains(&XmlSchemaErrorCode::KeyRefConstraintViolation),
        "{codes:?}"
    );
}

#[test]
fn resolves_include_and_import_offline_via_catalog_schema_resolver() {
    let common_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                                  targetNamespace="urn:common"
                                  elementFormDefault="qualified">
      <xs:simpleType name="NonEmpty">
        <xs:restriction base="xs:string">
          <xs:minLength value="1"/>
        </xs:restriction>
      </xs:simpleType>
    </xs:schema>"#;

    let include_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                                   xmlns:c="urn:common"
                                   targetNamespace="urn:main"
                                   elementFormDefault="qualified">
      <xs:import namespace="urn:common" schemaLocation="http://blocked.invalid/common.xsd"/>
      <xs:complexType name="PayloadType">
        <xs:sequence>
          <xs:element name="label" type="c:NonEmpty"/>
        </xs:sequence>
      </xs:complexType>
    </xs:schema>"#;

    let main_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                                targetNamespace="urn:main"
                                xmlns:m="urn:main"
                                elementFormDefault="qualified">
      <xs:include schemaLocation="http://blocked.invalid/types.xsd"/>
      <xs:element name="envelope" type="m:PayloadType"/>
    </xs:schema>"#;

    let catalog_xml = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <uri name="http://blocked.invalid/common.xsd" uri="common.xsd"/>
      <uri name="http://blocked.invalid/types.xsd" uri="types.xsd"/>
    </catalog>"#;

    let catalog = XmlCatalog::parse(catalog_xml, &XmlCatalogOptions::default(), None).unwrap();
    let common_bytes = common_xsd.as_bytes().to_vec();
    let include_bytes = include_xsd.as_bytes().to_vec();
    let restricted = CatalogRestrictedResolver::from_provider(
        catalog,
        move |rel| {
            let src = match rel {
                "common.xsd" => common_bytes.as_slice(),
                "types.xsd" => include_bytes.as_slice(),
                _ => return None,
            };
            let mut buf = ScrubbedBuf::with_capacity(src.len());
            buf.extend_from_slice(src);
            Some(buf)
        },
        XmlCatalogOptions::default(),
    );
    let schema_resolver = CatalogSchemaResolver::new(&restricted);
    let opts = XmlSchemaCompilationOptions {
        resolver: Some(&schema_resolver),
        ..XmlSchemaCompilationOptions::default()
    };

    let mut set = XmlSchemaSet::new();
    set.add_str(Some("urn:main"), Some("main.xsd"), main_xsd);
    let compiled = set.compile(&opts).unwrap();

    let ok = r#"<m:envelope xmlns:m="urn:main"><m:label>hello</m:label></m:envelope>"#;
    assert!(compiled.validate_str(ok, &default_validate()).is_valid());

    let bad = r#"<m:envelope xmlns:m="urn:main"><m:label></m:label></m:envelope>"#;
    assert!(!compiled.validate_str(bad, &default_validate()).is_valid());

    // Sanity check InMemorySchemaResolver as well.
    let mut mem = InMemorySchemaResolver::new();
    mem.add(
        Some("http://blocked.invalid/common.xsd"),
        common_xsd.as_bytes(),
        Some("urn:common"),
    )
    .add(
        Some("http://blocked.invalid/types.xsd"),
        include_xsd.as_bytes(),
        None,
    );
    let mem_opts = XmlSchemaCompilationOptions {
        resolver: Some(&mem),
        ..XmlSchemaCompilationOptions::default()
    };
    assert!(set.compile(&mem_opts).is_ok());
}

#[test]
fn rejects_redefine_dtd_upa_unresolved_include_and_enforces_quotas() {
    // 1. xs:redefine rejected fail-closed.
    let redefine = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:redefine schemaLocation="base.xsd"/>
    </xs:schema>"#;
    let err = XmlCompiledSchema::compile(redefine, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::SchemaCompileError);

    // 2. Unresolved xs:include rejected.
    let include = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:include schemaLocation="http://example.invalid/missing.xsd"/>
    </xs:schema>"#;
    let err = XmlCompiledSchema::compile(include, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::SchemaCompileError);

    // 3. DTD inside schema rejected.
    let dtd_xsd = r#"<!DOCTYPE xs:schema><xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"/>"#;
    let err = XmlCompiledSchema::compile(dtd_xsd, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::SchemaCompileError);

    // 4. UPA violation rejected.
    let upa_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="r">
        <xs:complexType>
          <xs:choice>
            <xs:element name="a" type="xs:string"/>
            <xs:element name="a" type="xs:int"/>
          </xs:choice>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let err = XmlCompiledSchema::compile(upa_xsd, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::SchemaCompileError);

    // 5. Huge maxOccurs rejected with LimitExceeded.
    let huge_occurs = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="r">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="a" type="xs:string" maxOccurs="9999999"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let err = XmlCompiledSchema::compile(huge_occurs, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::LimitExceeded);

    // 6. Huge regex quantifier rejected with LimitExceeded.
    let huge_regex = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:simpleType name="Bomb">
        <xs:restriction base="xs:string">
          <xs:pattern value="a{1000000}"/>
        </xs:restriction>
      </xs:simpleType>
    </xs:schema>"#;
    let err = XmlCompiledSchema::compile(huge_regex, &default_compile()).unwrap_err();
    assert_eq!(err.code, XmlSchemaErrorCode::LimitExceeded);

    // 7. xsi:schemaLocation is ignored (never fetches) and DTD in instance is rejected.
    let simple = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="ok" type="xs:int"/>
    </xs:schema>"#;
    let schema = XmlCompiledSchema::compile(simple, &default_compile()).unwrap();
    let with_loc = r#"<ok xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                          xsi:noNamespaceSchemaLocation="http://attacker.invalid/evil.xsd">7</ok>"#;
    assert!(
        schema
            .validate_str(with_loc, &default_validate())
            .is_valid()
    );

    let dtd_instance = r#"<!DOCTYPE ok><ok>7</ok>"#;
    let dtd_res = schema.validate_str(dtd_instance, &default_validate());
    assert!(!dtd_res.is_valid());
    assert_eq!(
        dtd_res.diagnostics.first().map(|d| d.error_code),
        Some(XmlSchemaErrorCode::XmlSyntaxError)
    );

    // 8. Validation depth & diagnostic truncation caps enforced.
    let deep_opts = XmlSchemaValidationOptions {
        max_depth: 3,
        ..XmlSchemaValidationOptions::default()
    };
    let deep_xml = "<ok><a><b><c><d/></c></b></a></ok>";
    let deep_res = schema.validate_str(deep_xml, &deep_opts);
    assert!(!deep_res.is_valid());
    assert!(
        deep_res
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::LimitExceeded),
        "diagnostics: {:?}",
        deep_res.diagnostics
    );

    let trunc_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="list">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="n" type="xs:int" maxOccurs="unbounded"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let trunc_schema = XmlCompiledSchema::compile(trunc_xsd, &default_compile()).unwrap();
    let trunc_opts = XmlSchemaValidationOptions {
        max_diagnostics: 2,
        ..XmlSchemaValidationOptions::default()
    };
    let trunc_res =
        trunc_schema.validate_str("<list><n>a</n><n>b</n><n>c</n><n>d</n></list>", &trunc_opts);
    assert!(!trunc_res.is_valid());
    assert!(trunc_res.truncated);
    assert_eq!(trunc_res.diagnostics.len(), 2);
}

#[test]
fn schema_projection_output_compiles_and_validates_instances() {
    use corexml_core::{
        XmlSchemaProjection, XmlSchemaProjectionContract, XmlSchemaProjectionMember,
        XmlSchemaProjectionOptions, XmlSchemaProjectionType,
    };

    let contract = XmlSchemaProjectionContract::new("Record")
        .with_member(XmlSchemaProjectionMember::element(
            "Title",
            XmlSchemaProjectionType::String,
        ))
        .with_member(
            XmlSchemaProjectionMember::element("Count", XmlSchemaProjectionType::Int)
                .with_required(false)
                .with_conditional(true),
        )
        .with_member(
            XmlSchemaProjectionMember::attribute("id", XmlSchemaProjectionType::String)
                .with_required(true),
        );

    let projected = XmlSchemaProjection::export(&contract, &XmlSchemaProjectionOptions::default());
    assert!(projected.is_ok(), "{projected:?}");
    let Ok(xsd) = projected else { return };

    let compiled = XmlCompiledSchema::compile(xsd.as_str(), &default_compile());
    assert!(compiled.is_ok(), "{compiled:?}");
    let Ok(schema) = compiled else { return };

    assert!(
        schema
            .validate_str(
                r#"<Record id="r1"><Title>Hello</Title><Count>42</Count></Record>"#,
                &default_validate()
            )
            .is_valid()
    );
    assert!(
        !schema
            .validate_str(
                r#"<Record id="r1"><Title>Hello</Title><Count>not-an-int</Count></Record>"#,
                &default_validate()
            )
            .is_valid()
    );
}
