//! Comprehensive integration, §7 restriction, security, and NVDL tests for `corexml-relaxng`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_relaxng::{
    CatalogRelaxNgResolver, InMemoryRelaxNgResolver, NVDL_NS_URI, NvdlCompilationOptions,
    NvdlDispatcher, NvdlSchema, NvdlValidationOptions, RELAXNG_COMPAT_ANNOTATIONS_NS_URI,
    RELAXNG_NS_URI, RelaxNgCompilationOptions, RelaxNgErrorCode, RelaxNgSchema, RelaxNgSeverity,
    RelaxNgSyntax, RelaxNgValidationOptions, XSD_DATATYPES_NS_URI,
};

#[test]
fn rng_xml_and_rnc_compact_parity_datatypes_mixed_list_and_annotations() {
    let rng = format!(
        r#"<grammar xmlns="{RELAXNG_NS_URI}"
                    xmlns:a="{RELAXNG_COMPAT_ANNOTATIONS_NS_URI}"
                    datatypeLibrary="{XSD_DATATYPES_NS_URI}">
          <start><ref name="topic"/></start>
          <define name="topic">
            <element name="topic">
              <optional>
                <attribute name="class" a:defaultValue="- topic/topic ">
                  <data type="string"/>
                </attribute>
              </optional>
              <attribute name="id"><data type="ID"/></attribute>
              <attribute name="version">
                <data type="token">
                  <param name="pattern">[0-9]+\.[0-9]+</param>
                </data>
              </attribute>
              <interleave>
                <element name="title"><text/></element>
                <optional>
                  <element name="tags">
                    <list>
                      <oneOrMore>
                        <data type="token">
                          <except><value>banned</value></except>
                        </data>
                      </oneOrMore>
                    </list>
                  </element>
                </optional>
              </interleave>
              <zeroOrMore>
                <element name="p"><mixed><zeroOrMore><element name="b"><text/></element></zeroOrMore></mixed></element>
              </zeroOrMore>
            </element>
          </define>
        </grammar>"#
    );

    let rnc = r#"
      datatypes xsd = "http://www.w3.org/2001/XMLSchema-datatypes"
      namespace a = "http://relaxng.org/ns/compatibility/annotations/1.0"
      start = topic
      topic = element topic {
        [ a:defaultValue = "- topic/topic " ]
        attribute class { xsd:string }?,
        attribute id { xsd:ID },
        attribute version { xsd:token { pattern = "[0-9]+\.[0-9]+" } },
        (element title { text } & element tags { list { (xsd:token - "banned")+ } }?),
        element p { mixed { element b { text }* } }*
      }
    "#;

    let opts = RelaxNgCompilationOptions::default();
    let s_xml = RelaxNgSchema::compile_str(&rng, RelaxNgSyntax::Auto, &opts).unwrap();
    let s_rnc = RelaxNgSchema::compile_str(rnc, RelaxNgSyntax::Auto, &opts).unwrap();

    let good = r#"<topic id="t1" version="2.1">
      <tags>alpha beta</tags>
      <title>Hello</title>
      <p>Lead <b>bold</b> tail</p>
    </topic>"#;

    let v_opts = RelaxNgValidationOptions {
        collect_infoset_annotations: true,
        ..RelaxNgValidationOptions::default()
    };
    for schema in [&s_xml, &s_rnc] {
        let res = schema.validate_str(good, &v_opts);
        assert!(res.is_valid, "{:?}", res.diagnostics);
        assert_eq!(res.defaulted_attributes.len(), 1);
        assert_eq!(
            res.defaulted_attributes.first().unwrap().local_name,
            "class"
        );
        assert_eq!(
            res.defaulted_attributes.first().unwrap().value,
            "- topic/topic "
        );
    }

    let bad_attr = r#"<topic id="t1" version="bad"><title>Hello</title></topic>"#;
    assert!(!s_xml.validate_str(bad_attr, &v_opts).is_valid);
    assert!(!s_rnc.validate_str(bad_attr, &v_opts).is_valid);

    let bad_tag =
        r#"<topic id="t1" version="1.0"><title>Hello</title><tags>ok banned</tags></topic>"#;
    assert!(!s_xml.validate_str(bad_tag, &v_opts).is_valid);
    assert!(!s_rnc.validate_str(bad_tag, &v_opts).is_valid);

    // Explicit @class must NOT show up in defaulted_attributes.
    let with_class = r#"<topic id="t1" version="1.0" class="custom"><title>Ok</title></topic>"#;
    let r2 = s_xml.validate_str(with_class, &v_opts);
    assert!(r2.is_valid, "{:?}", r2.diagnostics);
    assert!(r2.defaulted_attributes.is_empty());
}

#[test]
fn rng_includes_external_ref_recursive_grammar_and_catalog_security() {
    let mut resolver = InMemoryRelaxNgResolver::new();
    resolver.add_str(
        "base.rng",
        &format!(
            r#"<grammar xmlns="{RELAXNG_NS_URI}">
              <start><ref name="root"/></start>
              <define name="root"><element name="root"><ref name="body"/></element></define>
              <define name="body"><empty/></define>
            </grammar>"#
        ),
    );
    resolver.add_str(
        "node.rnc",
        r#"start = node
           node = element node { attribute name { text }, node* }"#,
    );

    let main_rng = format!(
        r#"<grammar xmlns="{RELAXNG_NS_URI}">
          <include href="base.rng">
            <define name="body"><externalRef href="node.rnc"/></define>
          </include>
        </grammar>"#
    );

    // Fail closed when resource_resolver is None.
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&main_rng, &RelaxNgCompilationOptions::default())
            .unwrap_err()
            .code,
        RelaxNgErrorCode::UnresolvedResource
    );

    let opts = RelaxNgCompilationOptions {
        resource_resolver: Some(Arc::new(resolver)),
        ..RelaxNgCompilationOptions::default()
    };
    let schema = RelaxNgSchema::compile_xml_str(&main_rng, &opts).unwrap();
    let ok = schema.validate_str(
        r#"<root><node name="a"><node name="b"/></node></root>"#,
        &RelaxNgValidationOptions::default(),
    );
    assert!(ok.is_valid, "{:?}", ok.diagnostics);

    let bad = schema.validate_str(
        r#"<root><node><node name="b"/></node></root>"#,
        &RelaxNgValidationOptions::default(),
    );
    assert!(!bad.is_valid);

    // Catalog-backed resolver rejects unmapped network scheme.
    let cat = XmlCatalog::parse(
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
              <uri name="urn:ok" uri="ok.rng"/>
            </catalog>"#,
        &XmlCatalogOptions::default(),
        None,
    )
    .unwrap();
    let ok_rng = format!(r#"<element xmlns="{RELAXNG_NS_URI}" name="ok"><empty/></element>"#);
    let restricted = CatalogRestrictedResolver::from_provider(
        cat,
        move |k| {
            if k == "ok.rng" {
                let mut b = ScrubbedBuf::with_capacity(ok_rng.len());
                b.extend_from_slice(ok_rng.as_bytes());
                Some(b)
            } else {
                None
            }
        },
        XmlCatalogOptions::default(),
    );
    let cat_opts = RelaxNgCompilationOptions {
        resource_resolver: Some(Arc::new(CatalogRelaxNgResolver::new(Arc::new(restricted)))),
        ..RelaxNgCompilationOptions::default()
    };
    let ext_net = format!(
        r#"<externalRef xmlns="{RELAXNG_NS_URI}" href="https://evil.example/schema.rng"/>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&ext_net, &cat_opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::UnresolvedResource
    );
    let ext_ok = format!(r#"<externalRef xmlns="{RELAXNG_NS_URI}" href="urn:ok"/>"#);
    assert!(
        RelaxNgSchema::compile_xml_str(&ext_ok, &cat_opts)
            .unwrap()
            .validate_str("<ok/>", &RelaxNgValidationOptions::default())
            .is_valid
    );
}

#[test]
fn rng_section7_restrictions_ambiguity_and_runtime_limits() {
    let opts = RelaxNgCompilationOptions::default();

    // Direct unguarded cycle.
    let cyclic = format!(
        r#"<grammar xmlns="{RELAXNG_NS_URI}">
          <start><ref name="a"/></start>
          <define name="a"><ref name="b"/></define>
          <define name="b"><ref name="a"/></define>
        </grammar>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&cyclic, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::CyclicReference
    );

    // Element inside attribute.
    let elem_in_attr = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <attribute name="a"><element name="x"><empty/></element></attribute>
        </element>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&elem_in_attr, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // Attribute inside attribute.
    let attr_in_attr = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <attribute name="a"><attribute name="b"><text/></attribute></attribute>
        </element>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&attr_in_attr, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // List inside list.
    let list_in_list = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <list><list><text/></list></list>
        </element>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&list_in_list, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // Finite attribute inside oneOrMore.
    let rep_attr = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <oneOrMore><attribute name="id"><text/></attribute></oneOrMore>
        </element>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&rep_attr, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // Duplicate attribute in group.
    let dup_attr = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <attribute name="id"><text/></attribute>
          <attribute name="id"><text/></attribute>
        </element>"#
    );
    assert_eq!(
        RelaxNgSchema::compile_xml_str(&dup_attr, &opts)
            .unwrap_err()
            .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // Ambiguity detection emits Warning.
    let ambig = format!(
        r#"<element xmlns="{RELAXNG_NS_URI}" name="r">
          <choice>
            <element name="x"><element name="a"><empty/></element></element>
            <element name="x"><element name="b"><empty/></element></element>
          </choice>
        </element>"#
    );
    let ambig_opts = RelaxNgCompilationOptions {
        detect_ambiguity: true,
        ..RelaxNgCompilationOptions::default()
    };
    let s = RelaxNgSchema::compile_xml_str(&ambig, &ambig_opts).unwrap();
    assert!(s.compile_diagnostics().iter().any(|d| {
        d.severity == RelaxNgSeverity::Warning && d.error_code == RelaxNgErrorCode::AmbiguousGrammar
    }));
    // Nondeterministic choice still validates properly via After(c, r).
    assert!(
        s.validate_str("<r><x><b/></x></r>", &RelaxNgValidationOptions::default())
            .is_valid
    );
    assert!(
        !s.validate_str("<r><x><c/></x></r>", &RelaxNgValidationOptions::default())
            .is_valid
    );

    // DTD prohibited on instance validation.
    let dtd_res = s.validate_str(
        "<!DOCTYPE r><r><x><a/></x></r>",
        &RelaxNgValidationOptions::default(),
    );
    assert!(!dtd_res.is_valid);

    // Derivative step limit enforced.
    let tiny = RelaxNgValidationOptions {
        max_derivative_steps: 2,
        ..RelaxNgValidationOptions::default()
    };
    let lim_res = s.validate_str("<r><x><a/></x></r>", &tiny);
    assert!(!lim_res.is_valid);
    assert_eq!(
        lim_res.diagnostics.first().unwrap().error_code,
        RelaxNgErrorCode::LimitExceeded
    );
}

#[test]
fn nvdl_dispatches_rng_rnc_xsd_schematron_allow_and_reject() {
    let mut resolver = InMemoryRelaxNgResolver::new();
    resolver.add_str(
        "doc.rnc",
        r#"default namespace = "urn:doc"
           start = element doc { element title { text } }"#,
    );
    resolver.add_str(
        "meta.xsd",
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                      targetNamespace="urn:meta"
                      xmlns:m="urn:meta"
                      elementFormDefault="qualified">
             <xs:element name="meta">
               <xs:complexType>
                 <xs:attribute name="version" type="xs:integer" use="required"/>
               </xs:complexType>
             </xs:element>
           </xs:schema>"#,
    );
    resolver.add_str(
        "rules.sch",
        r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron">
             <ns prefix="d" uri="urn:doc"/>
             <pattern>
               <rule context="d:title">
                 <assert test="string-length(normalize-space(.)) > 0">Title must be non-empty</assert>
               </rule>
             </pattern>
           </schema>"#,
    );

    let nvdl_xml = format!(
        r#"<rules xmlns="{NVDL_NS_URI}">
          <namespace ns="urn:doc">
            <validate schema="doc.rnc" schemaType="application/relax-ng-compact-syntax"/>
            <validate schema="rules.sch" schemaType="http://purl.oclc.org/dsdl/schematron"/>
          </namespace>
          <namespace ns="urn:meta">
            <validate schema="meta.xsd" schemaType="http://www.w3.org/2001/XMLSchema"/>
          </namespace>
          <namespace ns="urn:notes">
            <allow/>
          </namespace>
          <namespace ns="urn:banned">
            <reject message="Banned namespace encountered."/>
          </namespace>
        </rules>"#
    );

    // Fail closed with no resolver.
    assert_eq!(
        NvdlSchema::compile_str(&nvdl_xml, &NvdlCompilationOptions::default())
            .unwrap_err()
            .code,
        RelaxNgErrorCode::UnresolvedResource
    );

    let comp = NvdlCompilationOptions {
        resource_resolver: Some(Arc::new(resolver)),
        ..NvdlCompilationOptions::default()
    };
    let nvdl = NvdlSchema::compile_str(&nvdl_xml, &comp).unwrap();

    let good = r#"<doc xmlns="urn:doc">
      <title>Compound Doc</title>
      <meta xmlns="urn:meta" version="3"/>
      <note xmlns="urn:notes">ignored extension</note>
    </doc>"#;
    let ok = NvdlDispatcher::validate_str(&nvdl, good, &NvdlValidationOptions::default());
    assert!(ok.is_valid, "{:?}", ok.diagnostics);
    assert!(ok.sections_validated >= 3);

    let bad = r#"<doc xmlns="urn:doc">
      <title>   </title>
      <meta xmlns="urn:meta" version="nope"/>
      <x xmlns="urn:banned"/>
    </doc>"#;
    let fail = NvdlDispatcher::validate_str(&nvdl, bad, &NvdlValidationOptions::default());
    assert!(!fail.is_valid);
    assert!(fail.diagnostics.len() >= 3, "{:?}", fail.diagnostics);
}
