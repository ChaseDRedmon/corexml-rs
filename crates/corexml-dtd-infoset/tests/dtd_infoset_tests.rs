//! Integration, catalog-jail, MathML/JATS, and security tests for `corexml-dtd-infoset`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use corexml_catalogs::XmlCatalogOptions;
use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dtd_infoset::DtdInfosetFailureKind;
use corexml_dtd_infoset::{
    CatalogJailedDtdResolver, DtdInfosetOptions, DtdInfosetReader, DtdNamedEntityTable,
    ExternalDtdLimits,
};

#[test]
fn dita_catalog_jailed_external_dtd_defaults_notations_and_unparsed_entities() {
    let catalog = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <public publicId="-//OASIS//DTD DITA Topic//EN" uri="dita/topic.dtd"/>
    </catalog>"#;
    let mut resources = HashMap::new();
    resources.insert(
        "dita/topic.dtd".to_owned(),
        br#"<!ELEMENT topic (title)>
            <!ATTLIST topic
              id ID #REQUIRED
              class CDATA #FIXED "- topic/topic "
              domains CDATA "(topic hi-d)">
            <!NOTATION png SYSTEM "image/png">
            <!ENTITY fig1 SYSTEM "fig1.png" NDATA png>
            <!ENTITY product "CoreXml Rust">"#
            .to_vec(),
    );

    let resolver = CatalogJailedDtdResolver::from_in_memory_catalog(
        catalog,
        resources,
        XmlCatalogOptions::default(),
    )
    .unwrap();
    let opts = DtdInfosetOptions {
        external_dtd_resolver: Some(Arc::new(resolver)),
        ..DtdInfosetOptions::default()
    };

    let xml = r#"<!DOCTYPE topic PUBLIC "-//OASIS//DTD DITA Topic//EN" "topic.dtd">
      <topic id="t1"><title>&product;</title></topic>"#;
    let doc = DtdInfosetReader::parse_str(xml, &opts).unwrap();

    // Output bytes must be clean DTD-free XML.
    let out_str = std::str::from_utf8(doc.utf8_bytes()).unwrap();
    assert!(!out_str.contains("<!DOCTYPE"));
    assert!(out_str.contains("CoreXml Rust"));

    let root = doc.document().root();
    assert_eq!(root.attribute("class", ""), Some("- topic/topic "));
    assert_eq!(root.attribute("domains", ""), Some("(topic hi-d)"));
    assert_eq!(doc.defaulted_attributes().len(), 2);

    assert!(doc.get_notation("png").is_some());
    assert_eq!(
        doc.get_unparsed_entity("fig1").unwrap().notation_name,
        "png"
    );

    // Referencing an unparsed NDATA entity in content must be rejected.
    let bad_ndata = r#"<!DOCTYPE topic PUBLIC "-//OASIS//DTD DITA Topic//EN" "topic.dtd">
      <topic id="t1"><title>&fig1;</title></topic>"#;
    assert_eq!(
        DtdInfosetReader::parse_str(bad_ndata, &opts)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::UnknownEntityReference
    );
}

#[test]
fn mathml_jats_named_entities_precedence_standalone_and_untouched_sections() {
    let table = Arc::new(DtdNamedEntityTable::mathml_and_jats().clone());
    assert!(table.len() > 150);

    let opts = DtdInfosetOptions {
        named_entity_table: Some(table.clone()),
        ..DtdInfosetOptions::default()
    };

    // First-declaration-wins: internal <!ENTITY alpha "CUSTOM"> overrides table.
    let xml = r#"<!DOCTYPE article [<!ENTITY alpha "CUSTOM">]>
      <article>
        <!-- &mdash; untouched -->
        <?pi &beta; untouched?>
        <raw><![CDATA[&le; untouched]]></raw>
        <p>&alpha; &mdash; &le; &infin;</p>
      </article>"#;
    let doc = DtdInfosetReader::parse_str(xml, &opts).unwrap();
    let out = std::str::from_utf8(doc.utf8_bytes()).unwrap();
    assert!(out.contains("<!-- &mdash; untouched -->"));
    assert!(out.contains("<?pi &beta; untouched?>"));
    assert!(out.contains("<![CDATA[&le; untouched]]>"));
    assert!(out.contains("CUSTOM \u{2014} \u{2264} \u{221E}"));

    // standalone="yes" rejects entities resolved only from external/table source.
    let standalone = r#"<?xml version="1.0" standalone="yes"?>
      <article>&mdash;</article>"#;
    assert_eq!(
        DtdInfosetReader::parse_str(standalone, &opts)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::StandaloneViolation
    );

    // Named entity table rejects predefined XML entity shadowing.
    assert_eq!(
        DtdNamedEntityTable::create_default([("lt", "X")])
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::PredefinedEntityShadowing
    );
}

#[test]
fn security_guards_and_corexml_core_remains_dtd_prohibited() {
    // 1. Billion Laughs / exponential expansion rejected.
    let laughs = r#"<!DOCTYPE lolz [
      <!ENTITY lol "lol">
      <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
      <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
    ]><lolz>&lol4;</lolz>"#;
    let tight = DtdInfosetOptions {
        max_characters_from_entities: 500,
        ..DtdInfosetOptions::default()
    };
    assert_eq!(
        DtdInfosetReader::parse_str(laughs, &tight)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::EntityExpansionLimitExceeded
    );

    // 2. Cyclic entity reference rejected.
    let cyclic = r#"<!DOCTYPE r [
      <!ENTITY a "&b;">
      <!ENTITY b "&a;">
    ]><r>&a;</r>"#;
    assert_eq!(
        DtdInfosetReader::parse_str(cyclic, &DtdInfosetOptions::default())
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::CyclicEntityReference
    );

    // 3. Predefined entity shadowing rejected.
    let shadow = r#"<!DOCTYPE r [<!ENTITY lt "X">]><r/>"#;
    assert_eq!(
        DtdInfosetReader::parse_str(shadow, &DtdInfosetOptions::default())
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::PredefinedEntityShadowing
    );

    // 4. External DTD without resolver fails closed.
    let ext = r#"<!DOCTYPE r SYSTEM "https://evil.example/a.dtd"><r/>"#;
    assert_eq!(
        DtdInfosetReader::parse_str(ext, &DtdInfosetOptions::default())
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::ExternalResourceRejected
    );

    // 5. Catalog-jailed resolver rejects unmapped network scheme.
    let cat = CatalogJailedDtdResolver::from_in_memory_catalog(
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"/>"#,
        HashMap::new(),
        XmlCatalogOptions::default(),
    )
    .unwrap();
    let cat_opts = DtdInfosetOptions {
        external_dtd_resolver: Some(Arc::new(cat)),
        external_dtd_limits: ExternalDtdLimits::default(),
        ..DtdInfosetOptions::default()
    };
    assert_eq!(
        DtdInfosetReader::parse_str(ext, &cat_opts)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::ExternalResourceRejected
    );

    // 6. allow_internal_subset = false rejects internal subset.
    let no_int = DtdInfosetOptions {
        allow_internal_subset: false,
        ..DtdInfosetOptions::default()
    };
    assert_eq!(
        DtdInfosetReader::parse_str("<!DOCTYPE r [<!ENTITY x \"1\">]><r/>", &no_int)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::DtdNotAllowed
    );

    // 7. max_output_bytes enforced.
    let small_out = DtdInfosetOptions {
        max_output_bytes: 16,
        ..DtdInfosetOptions::default()
    };
    assert_eq!(
        DtdInfosetReader::parse_str("<root>01234567890123456789</root>", &small_out)
            .unwrap_err()
            .kind,
        DtdInfosetFailureKind::OutputLimitExceeded
    );

    // 8. Core invariant: corexml-core default reader still prohibits DOCTYPE.
    let mut core_reader =
        Utf8XmlReader::new(b"<!DOCTYPE r><r/>", Utf8XmlReaderOptions::default()).unwrap();
    assert_eq!(
        core_reader.read_event().unwrap_err().kind,
        XmlProcessingFailureKind::DtdProhibited
    );
}

#[test]
fn internal_subset_preserves_notations_and_processing_instructions_together() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE sample [
  <!NOTATION sample_fmt SYSTEM "sample.fmt">
  <?sample-pi mode="strict"?>
]>
<sample><item>ok</item></sample>"#;

    let doc = DtdInfosetReader::parse_str(xml, &DtdInfosetOptions::default());
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };

    assert!(doc.get_notation("sample_fmt").is_some());
    assert_eq!(
        doc.get_notation("sample_fmt")
            .and_then(|n| n.system_id.as_deref()),
        Some("sample.fmt")
    );
    assert_eq!(doc.internal_subset_pis().len(), 1);
    assert_eq!(
        doc.internal_subset_pis().first().map(|p| p.target.as_str()),
        Some("sample-pi")
    );
    assert_eq!(
        doc.internal_subset_pis().first().map(|p| p.data.as_str()),
        Some("mode=\"strict\"")
    );
}
