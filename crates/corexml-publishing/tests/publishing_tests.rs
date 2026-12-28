//! Integration tests for `corexml-publishing`.

use corexml_publishing::{
    DitaMapOptions, DitaMapResolver, DitavalFilter, DocBookAssemblyProcessor,
    DocBookProcessOptions, OnixFeedReader, OnixFeedReaderOptions, PublishingFailureKind,
    PublishingProfileKind, PublishingProfileValidator,
};

#[test]
fn streams_onix_reference_and_short_tags_with_list196_and_rejects_dup_header() {
    let onix = br#"<ONIXMessage release="3.1">
  <Header><Sender><SenderName>Acme Press</SenderName></Sender></Header>
  <Product>
    <RecordReference>ref-1</RecordReference>
    <ProductIdentifier><ProductIDType>15</ProductIDType><IDValue>9780000000002</IDValue></ProductIdentifier>
    <DescriptiveDetail>
      <ProductForm>EA</ProductForm>
      <ProductFormFeature>
        <ProductFormFeatureType>09</ProductFormFeatureType>
        <ProductFormFeatureValue>04</ProductFormFeatureValue>
      </ProductFormFeature>
      <ProductFormFeature>
        <ProductFormFeatureType>09</ProductFormFeatureType>
        <ProductFormFeatureValue>00</ProductFormFeatureValue>
        <ProductFormFeatureDescription>Full WCAG 2.1 AA.</ProductFormFeatureDescription>
      </ProductFormFeature>
      <TitleDetail><TitleElement><TitleText>Rust XML</TitleText></TitleElement></TitleDetail>
    </DescriptiveDetail>
  </Product>
  <product>
    <a001>ref-2</a001>
    <b012>BC</b012>
    <b203>Short Tag Title</b203>
  </product>
</ONIXMessage>"#;
    let res = OnixFeedReader::read_all(onix, &OnixFeedReaderOptions::default());
    assert!(res.is_ok(), "{res:?}");
    let Ok(summary) = res else { return };
    assert_eq!(summary.release.as_deref(), Some("3.1"));
    assert_eq!(summary.products.len(), 2);
    if let Some(p1) = summary.products.first() {
        assert_eq!(p1.title.as_deref(), Some("Rust XML"));
        assert!(
            p1.accessibility
                .as_ref()
                .is_some_and(|a| a.meets_eaa_baseline && a.has_accessibility_summary)
        );
    }
    if let Some(p2) = summary.products.get(1) {
        assert_eq!(p2.record_reference, "ref-2");
        assert_eq!(p2.title.as_deref(), Some("Short Tag Title"));
    }

    let dup_hdr = br#"<ONIXMessage><Header/><Header/></ONIXMessage>"#;
    assert_eq!(
        OnixFeedReader::read_all(dup_hdr, &OnixFeedReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(PublishingFailureKind::DuplicateDefinition)
    );
    let dtd = b"<!DOCTYPE ONIXMessage><ONIXMessage/>";
    assert_eq!(
        OnixFeedReader::read_all(dtd, &OnixFeedReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(PublishingFailureKind::DtdProhibited)
    );
}

#[test]
fn resolves_dita_map_keyscopes_conref_and_ditaval() {
    let map = br#"<map class="- map/map ">
  <title>Guide</title>
  <topicgroup keyscope="s1">
    <keydef keys="prod"><topicmeta><keywords><keyword>CoreXml</keyword></keywords></topicmeta></keydef>
    <keydef keys="shared" href="shared.dita"/>
    <topicref href="t1.dita" audience="admin"/>
  </topicgroup>
</map>"#;
    let t1 = br#"<topic id="t1"><title>Intro</title><body><p>Product: <ph keyref="prod"/></p><p conkeyref="shared/note1"/></body></topic>"#;
    let shared = br#"<topic id="sh"><title>Shared</title><body><p id="note1">Shared Note</p></body></topic>"#;

    let ditaval = DitavalFilter::parse(
        br#"<val><prop att="audience" val="admin" action="exclude"/></val>"#,
        64 * 1024,
    );
    assert!(ditaval.is_ok(), "{ditaval:?}");
    let opts = DitaMapOptions {
        ditaval_filter: ditaval.ok(),
        ..DitaMapOptions::default()
    };
    let resolver = DitaMapResolver::from_provider(
        |uri| match uri {
            "guide.ditamap" => Some(map.to_vec()),
            "t1.dita" => Some(t1.to_vec()),
            "shared.dita" => Some(shared.to_vec()),
            _ => None,
        },
        opts,
    );
    let resolved = resolver.resolve("guide.ditamap");
    assert!(resolved.is_ok(), "{resolved:?}");
    let Ok(r) = resolved else { return };
    assert_eq!(r.topics.len(), 1);
    assert!(r.keys.contains_key("s1.prod"));
    if let Some(topic) = r.topics.first() {
        assert!(topic.excluded_by_ditaval);
        assert!(
            topic.resolved_text.contains("CoreXml"),
            "{}",
            topic.resolved_text
        );
        assert!(
            topic.resolved_text.contains("Shared Note"),
            "{}",
            topic.resolved_text
        );
    }
}

#[test]
fn processes_docbook_xinclude_assembly_and_relaxng() {
    let book = br#"<book xmlns="http://docbook.org/ns/docbook" xmlns:xi="http://www.w3.org/2001/XInclude" version="5.1">
  <title>Manual</title>
  <xi:include href="ch1.xml"/>
</book>"#;
    let ch1 = br#"<chapter xmlns="http://docbook.org/ns/docbook"><title>Start</title><para>Text.</para></chapter>"#;
    let res = DocBookAssemblyProcessor::process(
        book,
        |u| (u == "ch1.xml").then(|| ch1.to_vec()),
        &DocBookProcessOptions::default(),
    );
    assert!(res.is_ok(), "{res:?}");
    if let Ok(r) = res {
        assert!(r.is_valid, "{:?} {:?}", r.diagnostics, r.relaxng_result);
    }

    let bad_asm = br#"<assembly xmlns="http://docbook.org/ns/docbook">
  <resources><resource xml:id="r1">a.xml</resource></resources>
  <structure><module resourceref="missing"/></structure>
</assembly>"#;
    let asm_res =
        DocBookAssemblyProcessor::process(bad_asm, |_| None, &DocBookProcessOptions::default());
    assert!(asm_res.is_ok(), "{asm_res:?}");
    if let Ok(r) = asm_res {
        assert!(!r.is_valid);
    }
}

#[test]
fn validates_jats_bits_crossref_and_datacite_profiles() {
    let jats = br#"<!DOCTYPE article [<!ENTITY copy "&#xA9;">]>
<article dtd-version="1.4"><front><article-meta>
  <article-id pub-id-type="doi">10.1234/example.1</article-id>
  <title-group><article-title>Study &copy; 2026</article-title></title-group>
</article-meta></front><body><p>Body.</p></body></article>"#;
    let jr = PublishingProfileValidator::validate_jats_with_catalog_dtd(
        jats,
        None,
        None,
        1024 * 1024,
        64 * 1024,
    );
    assert!(jr.is_ok(), "{jr:?}");
    if let Ok(r) = jr {
        assert!(r.is_valid, "{:?}", r.diagnostics);
    }

    let bits = br#"<book dtd-version="2.2"><book-meta><book-title-group><book-title>Book</book-title></book-title-group></book-meta><book-body/></book>"#;
    assert!(
        PublishingProfileValidator::validate(
            bits,
            PublishingProfileKind::Bits22,
            None,
            1024 * 1024
        )
        .is_ok_and(|r| r.is_valid)
    );

    let cr = br#"<doi_batch xmlns="http://www.crossref.org/schema/5.5.0" version="5.5.0">
  <head><doi_batch_id>b1</doi_batch_id><timestamp>202601010000</timestamp><depositor><depositor_name>D</depositor_name><email_address>d@example.org</email_address></depositor></head>
  <body><doi>10.5555/test</doi></body>
</doi_batch>"#;
    assert!(
        PublishingProfileValidator::validate(
            cr,
            PublishingProfileKind::Crossref550,
            None,
            1024 * 1024
        )
        .is_ok_and(|r| r.is_valid)
    );

    let dc = br#"<resource xmlns="http://datacite.org/schema/kernel-4">
  <identifier identifierType="DOI">10.5555/ds1</identifier>
  <creators><creator><creatorName>Alice</creatorName></creator></creators>
  <titles><title>Dataset</title></titles>
  <publisher>Lab</publisher>
  <publicationYear>2026</publicationYear>
  <resourceType resourceTypeGeneral="Dataset">Tabular</resourceType>
</resource>"#;
    assert!(
        PublishingProfileValidator::validate(
            dc,
            PublishingProfileKind::DataCite46,
            None,
            1024 * 1024
        )
        .is_ok_and(|r| r.is_valid)
    );
}
