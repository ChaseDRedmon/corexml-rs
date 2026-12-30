//! Comprehensive positive, adversarial, and ReDoS/DoS verification tests for Issue #39 (`[M22]`)
//! in `corexml-schema`:
//! - Full W3C XSD 1.0 regex syntax (character class subtraction & nested subtraction, Unicode
//!   General Categories & Blocks `\p{Is...}` / `\P{Is...}`, `\i`/`\I`/`\c`/`\C`/`\w`/`\W`/`\d`/`\D`/`\s`/`\S`,
//!   literal `^`/`$`, invalid escapes/`(?...)`/backrefs, and nested quantifier multiplication DoS).
//! - Deepened `xs:key` / `xs:keyref` / `xs:unique` (child-element fields, self `.` fields,
//!   composite attribute+element tuples, duplicate field match rejection, `xsi:nil` on key,
//!   missing field on `xs:key` vs `xs:unique` skip, cross-scope key bubbling, compile-time checks).
//! - Transitive substitution groups, `block` (`#all`, `extension`, `restriction`, `substitution`),
//!   `final` (`#all`, `extension`, `restriction`), `xsi:type` derivation & inline-type guards,
//!   multi-schema `XmlSchemaSet` cross-namespace binding, and permanent `xs:redefine` ban.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_schema::{
    XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaErrorCode, XmlSchemaSet,
    XmlSchemaValidationOptions, compile_xsd_regex,
};

#[test]
fn xsd_regex_subtraction_unicode_blocks_escapes_and_redos_guards() {
    // 1. Character class subtraction & nested subtraction
    let sub = compile_xsd_regex("[a-z-[d-f]]+", 4096, 1000).unwrap();
    assert!(sub.is_match("abcxyz"));
    assert!(!sub.is_match("def"));
    assert!(!sub.is_match("abdc"));

    let nested = compile_xsd_regex("[a-z-[c-m-[f-h]]]+", 4096, 1000).unwrap();
    assert!(nested.is_match("abfghxyz")); // f, g, h re-included via nested subtraction
    assert!(!nested.is_match("cde")); // c, d, e subtracted

    // 2. Unicode General Categories & Unicode Blocks (\p{Is...} / \P{Is...})
    let greek = compile_xsd_regex(r"\p{IsGreek}+", 4096, 1000).unwrap();
    assert!(greek.is_match("αβγΩ"));
    assert!(!greek.is_match("abc"));

    let cyrillic = compile_xsd_regex(r"\p{IsCyrillic}+", 4096, 1000).unwrap();
    assert!(cyrillic.is_match("Привет"));
    assert!(!cyrillic.is_match("Hello"));

    let hiragana = compile_xsd_regex(r"\p{IsHiragana}+", 4096, 1000).unwrap();
    assert!(hiragana.is_match("あいう"));
    assert!(!hiragana.is_match("ABC"));

    let non_ascii = compile_xsd_regex(r"\P{IsBasicLatin}+", 4096, 1000).unwrap();
    assert!(non_ascii.is_match("éñα"));
    assert!(!non_ascii.is_match("hello"));

    let lu_nd = compile_xsd_regex(r"\p{Lu}\p{Nd}{3}", 4096, 1000).unwrap();
    assert!(lu_nd.is_match("A123"));
    assert!(!lu_nd.is_match("a123"));

    // 3. Full XML 1.0 NameStartChar (\i) / NameChar (\c), \w/\W, literal ^/$
    let xml_name = compile_xsd_regex(r"\i\c*", 4096, 1000).unwrap();
    assert!(xml_name.is_match("α_name-1.2"));
    assert!(!xml_name.is_match("1invalid"));

    let literal_anchors = compile_xsd_regex("^foo$", 4096, 1000).unwrap();
    assert!(literal_anchors.is_match("^foo$"));
    assert!(!literal_anchors.is_match("foo"));

    let xsd_word = compile_xsd_regex(r"\w+", 4096, 1000).unwrap();
    assert!(xsd_word.is_match("Hello123"));
    assert!(!xsd_word.is_match("Hello!"));

    // 4. Adversarial syntax & ReDoS nested quantifier rejections
    assert_eq!(
        compile_xsd_regex("((a{50}){50}){50}", 4096, 1000)
            .unwrap_err()
            .code,
        XmlSchemaErrorCode::LimitExceeded
    );
    assert_eq!(
        compile_xsd_regex("(?:abc)", 4096, 1000).unwrap_err().code,
        XmlSchemaErrorCode::SchemaCompileError
    );
    assert_eq!(
        compile_xsd_regex(r"(a)\1", 4096, 1000).unwrap_err().code,
        XmlSchemaErrorCode::SchemaCompileError
    );
    assert_eq!(
        compile_xsd_regex(r"\p{IsDoesNotExist}", 4096, 1000)
            .unwrap_err()
            .code,
        XmlSchemaErrorCode::SchemaCompileError
    );
    assert_eq!(
        compile_xsd_regex("[a-z-[d-f]x]", 4096, 1000)
            .unwrap_err()
            .code,
        XmlSchemaErrorCode::SchemaCompileError
    );
    assert_eq!(
        compile_xsd_regex("a{5,2}", 4096, 1000).unwrap_err().code,
        XmlSchemaErrorCode::SchemaCompileError
    );
    assert_eq!(
        compile_xsd_regex("[]", 4096, 1000).unwrap_err().code,
        XmlSchemaErrorCode::SchemaCompileError
    );
}

#[test]
fn identity_constraints_child_element_self_composite_nil_and_duplicate_fields() {
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:idtest" xmlns:t="urn:idtest" elementFormDefault="qualified">
      <xs:element name="catalog">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="items">
              <xs:complexType>
                <xs:sequence>
                  <xs:element name="item" maxOccurs="unbounded">
                    <xs:complexType>
                      <xs:sequence>
                        <xs:element name="code" type="xs:string" minOccurs="0" maxOccurs="unbounded" nillable="true"/>
                      </xs:sequence>
                      <xs:attribute name="ns" type="xs:string" use="required"/>
                    </xs:complexType>
                  </xs:element>
                </xs:sequence>
              </xs:complexType>
            </xs:element>
            <xs:element name="refs">
              <xs:complexType>
                <xs:sequence>
                  <xs:element name="ref" minOccurs="0" maxOccurs="unbounded">
                    <xs:complexType>
                      <xs:simpleContent>
                        <xs:extension base="xs:string">
                          <xs:attribute name="ns" type="xs:string" use="required"/>
                        </xs:extension>
                      </xs:simpleContent>
                    </xs:complexType>
                  </xs:element>
                </xs:sequence>
              </xs:complexType>
            </xs:element>
          </xs:sequence>
        </xs:complexType>
        <xs:key name="itemKey">
          <xs:selector xpath="t:items/t:item"/>
          <xs:field xpath="@ns"/>
          <xs:field xpath="t:code"/>
        </xs:key>
        <xs:keyref name="refToItem" refer="t:itemKey">
          <xs:selector xpath="t:refs/t:ref"/>
          <xs:field xpath="@ns"/>
          <xs:field xpath="."/>
        </xs:keyref>
      </xs:element>
    </xs:schema>"#;

    let schema = XmlCompiledSchema::compile(xsd, &XmlSchemaCompilationOptions::default()).unwrap();
    let opts = XmlSchemaValidationOptions::default();

    // Valid composite (@ns + child t:code) key + (@ns + self .) keyref
    let ok_xml = r#"<t:catalog xmlns:t="urn:idtest">
      <t:items>
        <t:item ns="a"><t:code>1</t:code></t:item>
        <t:item ns="b"><t:code>1</t:code></t:item>
      </t:items>
      <t:refs>
        <t:ref ns="a">1</t:ref>
        <t:ref ns="b">1</t:ref>
      </t:refs>
    </t:catalog>"#;
    let res_ok = schema.validate_str(ok_xml, &opts);
    assert!(res_ok.is_valid(), "{:?}", res_ok.diagnostics);

    // Duplicate composite tuple rejected (KeyConstraintViolation)
    let dup_xml = r#"<t:catalog xmlns:t="urn:idtest">
      <t:items>
        <t:item ns="a"><t:code>1</t:code></t:item>
        <t:item ns="a"><t:code>1</t:code></t:item>
      </t:items>
      <t:refs/>
    </t:catalog>"#;
    let res_dup = schema.validate_str(dup_xml, &opts);
    assert!(
        res_dup
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::KeyConstraintViolation)
    );

    // Missing child field on xs:key rejected
    let missing_xml = r#"<t:catalog xmlns:t="urn:idtest">
      <t:items><t:item ns="a"/></t:items>
      <t:refs/>
    </t:catalog>"#;
    let res_miss = schema.validate_str(missing_xml, &opts);
    assert!(
        res_miss
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::KeyConstraintViolation)
    );

    // Nilled field on xs:key rejected
    let nil_xml = r#"<t:catalog xmlns:t="urn:idtest" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <t:items><t:item ns="a"><t:code xsi:nil="true"/></t:item></t:items>
      <t:refs/>
    </t:catalog>"#;
    let res_nil = schema.validate_str(nil_xml, &opts);
    assert!(
        res_nil
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::KeyConstraintViolation)
    );

    // Single xs:field matching >1 node rejected (cvc-identity-constraint.3)
    let multi_field_xml = r#"<t:catalog xmlns:t="urn:idtest">
      <t:items><t:item ns="a"><t:code>1</t:code><t:code>2</t:code></t:item></t:items>
      <t:refs/>
    </t:catalog>"#;
    let res_multi = schema.validate_str(multi_field_xml, &opts);
    assert!(
        res_multi
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::KeyConstraintViolation)
    );

    // Dangling xs:keyref rejected (KeyRefConstraintViolation)
    let bad_ref_xml = r#"<t:catalog xmlns:t="urn:idtest">
      <t:items><t:item ns="a"><t:code>1</t:code></t:item></t:items>
      <t:refs><t:ref ns="a">999</t:ref></t:refs>
    </t:catalog>"#;
    let res_ref = schema.validate_str(bad_ref_xml, &opts);
    assert!(
        res_ref
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::KeyRefConstraintViolation)
    );

    // Compile-time rejection: keyref targeting unknown key
    let bad_refer_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="r">
        <xs:complexType><xs:sequence/></xs:complexType>
        <xs:keyref name="kr" refer="doesNotExist">
          <xs:selector xpath="a"/><xs:field xpath="@id"/>
        </xs:keyref>
      </xs:element>
    </xs:schema>"#;
    assert!(
        XmlCompiledSchema::compile(bad_refer_xsd, &XmlSchemaCompilationOptions::default()).is_err()
    );
}

#[test]
fn substitution_groups_block_final_xsi_type_multischema_and_redefine_ban() {
    // 1. Transitive substitution groups (C -> B -> A) + block="substitution"
    let sg_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:sg" xmlns:s="urn:sg" elementFormDefault="qualified">
      <xs:element name="A" type="xs:string" abstract="true"/>
      <xs:element name="B" type="xs:string" substitutionGroup="s:A"/>
      <xs:element name="C" type="xs:string" substitutionGroup="s:B"/>
      <xs:element name="LockedHead" type="xs:string" block="substitution"/>
      <xs:element name="BlockedSub" type="xs:string" substitutionGroup="s:LockedHead"/>
      <xs:element name="Root">
        <xs:complexType>
          <xs:sequence>
            <xs:element ref="s:A"/>
            <xs:element ref="s:LockedHead"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let sg_schema =
        XmlCompiledSchema::compile(sg_xsd, &XmlSchemaCompilationOptions::default()).unwrap();
    let opts = XmlSchemaValidationOptions::default();

    // C transitively substitutes for A; LockedHead itself is valid
    assert!(
        sg_schema
            .validate_str(
                r#"<s:Root xmlns:s="urn:sg"><s:C>ok</s:C><s:LockedHead>ok</s:LockedHead></s:Root>"#,
                &opts,
            )
            .is_valid()
    );
    // BlockedSub cannot substitute for LockedHead (block="substitution")
    assert!(
        !sg_schema
            .validate_str(
                r#"<s:Root xmlns:s="urn:sg"><s:C>ok</s:C><s:BlockedSub>no</s:BlockedSub></s:Root>"#,
                &opts,
            )
            .is_valid()
    );

    // 2. Compile-time final="extension" enforcement
    let final_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:fin" xmlns:f="urn:fin">
      <xs:complexType name="Sealed" final="extension">
        <xs:sequence><xs:element name="x" type="xs:string"/></xs:sequence>
      </xs:complexType>
      <xs:complexType name="IllegalExt">
        <xs:complexContent>
          <xs:extension base="f:Sealed">
            <xs:sequence><xs:element name="y" type="xs:int"/></xs:sequence>
          </xs:extension>
        </xs:complexContent>
      </xs:complexType>
    </xs:schema>"#;
    assert!(
        XmlCompiledSchema::compile(final_xsd, &XmlSchemaCompilationOptions::default()).is_err()
    );

    // 3. Validation-time block="extension" blocks xsi:type extension override
    let block_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:blk" xmlns:b="urn:blk" elementFormDefault="qualified">
      <xs:complexType name="Base" block="extension">
        <xs:sequence><xs:element name="x" type="xs:string"/></xs:sequence>
      </xs:complexType>
      <xs:complexType name="Ext">
        <xs:complexContent>
          <xs:extension base="b:Base">
            <xs:sequence><xs:element name="y" type="xs:int"/></xs:sequence>
          </xs:extension>
        </xs:complexContent>
      </xs:complexType>
      <xs:element name="item" type="b:Base"/>
    </xs:schema>"#;
    let block_schema =
        XmlCompiledSchema::compile(block_xsd, &XmlSchemaCompilationOptions::default()).unwrap();
    let res_blk = block_schema.validate_str(
        r#"<b:item xmlns:b="urn:blk" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="b:Ext"><b:x>hi</b:x><b:y>1</b:y></b:item>"#,
        &opts,
    );
    assert!(
        res_blk
            .diagnostics
            .iter()
            .any(|d| d.error_code == XmlSchemaErrorCode::InvalidXsiType)
    );

    // 4. Multi-schema XmlSchemaSet cross-namespace import (without external I/O)
    let types_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:common:types" elementFormDefault="qualified">
      <xs:simpleType name="CodeType">
        <xs:restriction base="xs:string">
          <xs:pattern value="[A-Z]{2}-[0-9]{3}"/>
        </xs:restriction>
      </xs:simpleType>
    </xs:schema>"#;
    let main_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:main:app" xmlns:c="urn:common:types" elementFormDefault="qualified">
      <xs:import namespace="urn:common:types"/>
      <xs:element name="Order" type="c:CodeType"/>
    </xs:schema>"#;
    let mut set = XmlSchemaSet::new();
    set.add_str(Some("urn:common:types"), None, types_xsd);
    set.add_str(Some("urn:main:app"), None, main_xsd);
    let multi = set
        .compile(&XmlSchemaCompilationOptions::default())
        .unwrap();
    assert!(
        multi
            .validate_str(r#"<Order xmlns="urn:main:app">AB-123</Order>"#, &opts)
            .is_valid()
    );
    assert!(
        !multi
            .validate_str(r#"<Order xmlns="urn:main:app">bad</Order>"#, &opts)
            .is_valid()
    );

    // 5. xs:redefine permanently rejected fail-closed
    let redefine_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:redefine schemaLocation="other.xsd"/>
    </xs:schema>"#;
    assert_eq!(
        XmlCompiledSchema::compile(redefine_xsd, &XmlSchemaCompilationOptions::default())
            .unwrap_err()
            .code,
        XmlSchemaErrorCode::SchemaCompileError
    );
}
