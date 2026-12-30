//! Depth & adversarial parity tests for `corexml-publishing` (Issue #42 Wave B1.3).

use corexml_publishing::{
    DitaElementClassifier, DitaMapOptions, DitaMapResolver, DitavalFilter,
    DocBookAssemblyProcessor, DocBookProcessOptions, OnixFeedReader, OnixFeedReaderOptions,
    PublishingFailureKind, PublishingProfileKind, PublishingProfileValidator,
};

#[test]
fn onix_short_tags_dates_duplicates_extensions_and_inaccessible_list196() {
    let opts = OnixFeedReaderOptions::default();

    let short_ok = br#"<ONIXmessage release="3.1">
      <header>
        <sender><x298>Short Press</x298></sender>
        <x307>20260315T1430Z</x307>
      </header>
      <product>
        <a001>short-1</a001>
        <descriptivedetail>
          <b333>00</b333>
          <b012>EA</b012>
          <productformfeature><b334>09</b334><b335>09</b335></productformfeature>
          <titledetail><titleelement><b203>Real Title</b203></titleelement></titledetail>
        </descriptivedetail>
        <RelatedProduct>
          <ProductForm>CORRUPTED</ProductForm>
          <ProductIdentifier><ProductIDType>15</ProductIDType><IDValue>999</IDValue></ProductIdentifier>
        </RelatedProduct>
      </product>
    </ONIXmessage>"#;
    let ok = OnixFeedReader::read_reader(&short_ok[..], &opts);
    assert!(ok.is_ok(), "{ok:?}");
    let Ok(summary) = ok else { return };
    assert_eq!(
        summary
            .header
            .as_ref()
            .and_then(|h| h.sent_date_time.as_deref()),
        Some("20260315T1430Z")
    );
    let Some(p) = summary.products.first() else {
        return;
    };
    assert_eq!(p.product_composition.as_deref(), Some("00"));
    assert_eq!(p.product_form.as_deref(), Some("EA"));
    assert_eq!(p.title.as_deref(), Some("Real Title"));
    assert!(p.identifiers.is_empty());
    // Codelist 196 code '09' marks book inaccessible -> MUST NOT meet EAA baseline.
    assert!(
        p.accessibility
            .as_ref()
            .is_some_and(|a| a.is_marked_inaccessible && !a.meets_eaa_baseline)
    );

    // Unsupported release, invalid calendar SentDateTime, duplicate RecordReference.
    assert_eq!(
        OnixFeedReader::read_str(r#"<ONIXMessage release="2.1"/>"#, &opts)
            .err()
            .map(|e| e.kind),
        Some(PublishingFailureKind::InvalidProfile)
    );
    assert_eq!(
        OnixFeedReader::read_str(
            r#"<ONIXMessage release="3.0"><Header><SentDateTime>2026-02-30</SentDateTime></Header></ONIXMessage>"#,
            &opts
        )
        .err()
        .map(|e| e.kind),
        Some(PublishingFailureKind::InvalidProfile)
    );
    assert_eq!(
        OnixFeedReader::read_str(
            r#"<ONIXMessage release="3.0"><Product><RecordReference>a</RecordReference><RecordReference>b</RecordReference></Product></ONIXMessage>"#,
            &opts
        )
        .err()
        .map(|e| e.kind),
        Some(PublishingFailureKind::DuplicateDefinition)
    );
}

#[test]
fn dita_parent_wins_keyscopes_submaps_cycles_two_part_conref_and_ditaval() {
    assert_eq!(
        DitaElementClassifier::get_class_tokens(Some("- map/map bookmap/bookmap ")),
        vec!["map/map", "bookmap/bookmap"]
    );

    // DITAVAL strict parsing: wrong root, bad action, duplicate rule, custom attribute.
    assert!(DitavalFilter::parse_str("<notval/>", 4096).is_err());
    assert!(
        DitavalFilter::parse_str(r#"<val><prop att="a" val="1" action="bogus"/></val>"#, 4096)
            .is_err()
    );
    assert_eq!(
        DitavalFilter::parse_str(
            r#"<val><prop att="a" val="1" action="exclude"/><prop att="a" val="1" action="include"/></val>"#,
            4096
        )
        .err()
        .map(|e| e.kind),
        Some(PublishingFailureKind::DuplicateDefinition)
    );
    let Ok(custom_dv) = DitavalFilter::parse_str(
        r#"<val><prop att="tier" val="internal" action="exclude"/></val>"#,
        4096,
    ) else {
        return;
    };

    // Parent scope overrides child scope for unqualified key 'prod', while child exposes 'child.prod'.
    let root_map = br#"<map title="Root Guide">
      <keydef keys="prod"><topicmeta><keywords><keyword>ParentProd</keyword></keywords></topicmeta></keydef>
      <topicref href="sub.ditamap" format="ditamap"/>
    </map>"#;
    let sub_map = br#"<map>
      <topicgroup keyscope="child">
        <keydef keys="prod"><topicmeta><keywords><keyword>ChildProd</keyword></keywords></topicmeta></keydef>
        <topicref href="topic.dita"/>
      </topicgroup>
    </map>"#;
    let topic = br##"<topic id="main">
      <title>Topic</title>
      <body>
        <p>Unqualified: <ph keyref="prod"/></p>
        <p>Qualified: <ph keyref="child.prod"/></p>
        <p conref="reuse.dita#t2/note"/>
        <p tier="internal">SECRET</p>
      </body>
    </topic>"##;
    let reuse = br#"<dita>
      <topic id="t1"><body><p id="note">Wrong Topic Note</p></body></topic>
      <topic id="t2"><body><p id="note">Exact Topic2 Note</p></body></topic>
    </dita>"#;

    let resolver = DitaMapResolver::from_provider(
        |u| match u {
            "root.ditamap" => Some(root_map.to_vec()),
            "sub.ditamap" => Some(sub_map.to_vec()),
            "topic.dita" => Some(topic.to_vec()),
            "reuse.dita" => Some(reuse.to_vec()),
            _ => None,
        },
        DitaMapOptions {
            ditaval_filter: Some(custom_dv),
            ..DitaMapOptions::default()
        },
    );
    let resolved = resolver.resolve("root.ditamap");
    assert!(resolved.is_ok(), "{resolved:?}");
    let Ok(r) = resolved else { return };
    assert_eq!(r.title.as_deref(), Some("Root Guide"));
    assert_eq!(r.topics.len(), 1);
    if let Some(t) = r.topics.first() {
        assert!(
            t.resolved_text.contains("ParentProd"),
            "{}",
            t.resolved_text
        );
        assert!(t.resolved_text.contains("ChildProd"), "{}", t.resolved_text);
        assert!(
            t.resolved_text.contains("Exact Topic2 Note"),
            "{}",
            t.resolved_text
        );
        assert!(!t.resolved_text.contains("Wrong Topic Note"));
        assert!(!t.resolved_text.contains("SECRET"));
    }

    // Cyclic submaps fail closed.
    let cyc_a = br#"<map><topicref href="b.ditamap" format="ditamap"/></map>"#;
    let cyc_b = br#"<map><topicref href="a.ditamap" format="ditamap"/></map>"#;
    let cyc_res = DitaMapResolver::from_provider(
        |u| match u {
            "a.ditamap" => Some(cyc_a.to_vec()),
            "b.ditamap" => Some(cyc_b.to_vec()),
            _ => None,
        },
        DitaMapOptions::default(),
    )
    .resolve("a.ditamap");
    assert_eq!(
        cyc_res.err().map(|e| e.kind),
        Some(PublishingFailureKind::CycleDetected)
    );

    // Offline path guard blocks network, protocol-relative, query strings, encoded traversal.
    for bad_uri in [
        "https://evil.invalid/m.ditamap",
        "//evil.invalid/m.ditamap",
        "m.ditamap?x=1",
        "%2e%2e/m.ditamap",
    ] {
        let r =
            DitaMapResolver::from_provider(|_| None, DitaMapOptions::default()).resolve(bad_uri);
        assert!(r.is_err(), "expected failure for {bad_uri}");
    }
}

#[test]
fn docbook_assembly_cycles_missing_ids_fileref_and_rng_diagnostics() {
    let asm = br#"<assembly xmlns="http://docbook.org/ns/docbook">
      <resources>
        <resource>missing-id.xml</resource>
        <resource xml:id="r1" fileref="missing.xml"/>
      </resources>
      <structure resourceref="r1">
        <module resourceref="r1"/>
      </structure>
    </assembly>"#;
    let res = DocBookAssemblyProcessor::process(asm, |_| None, &DocBookProcessOptions::default());
    assert!(res.is_ok(), "{res:?}");
    let Ok(r) = res else { return };
    assert!(!r.is_valid);
    let codes: Vec<&str> = r.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"DOCBOOK_ASSEMBLY_MISSING_ID"), "{codes:?}");
    assert!(
        codes.contains(&"DOCBOOK_ASSEMBLY_MISSING_RESOURCE"),
        "{codes:?}"
    );
    assert!(codes.contains(&"DOCBOOK_ASSEMBLY_CYCLE"), "{codes:?}");

    // Invalid DocBook root propagates RNG diagnostic into result.diagnostics.
    let bad_book = br#"<unknown xmlns="http://docbook.org/ns/docbook"/>"#;
    let br =
        DocBookAssemblyProcessor::process(bad_book, |_| None, &DocBookProcessOptions::default());
    assert!(br.is_ok(), "{br:?}");
    if let Ok(r2) = br {
        assert!(!r2.is_valid);
        assert!(
            r2.diagnostics
                .iter()
                .any(|d| d.code.starts_with("DOCBOOK_RNG_"))
        );
    }
}

#[test]
fn scholarly_profiles_reject_wrong_roots_duplicate_ids_duplicate_dois_and_zero_year() {
    for (profile, expected_code) in [
        (PublishingProfileKind::Jats14, "PUB_JATS_INVALID_ROOT"),
        (PublishingProfileKind::Bits22, "PUB_BITS_INVALID_ROOT"),
        (
            PublishingProfileKind::Crossref550,
            "PUB_CROSSREF_INVALID_ROOT",
        ),
        (
            PublishingProfileKind::DataCite46,
            "PUB_DATACITE_INVALID_ROOT",
        ),
    ] {
        let res = PublishingProfileValidator::validate(b"<wrong/>", profile, None, 64 * 1024);
        assert!(res.is_ok(), "{res:?}");
        if let Ok(r) = res {
            assert!(!r.is_valid, "wrong root must fail for {profile:?}");
            assert!(
                r.diagnostics.iter().any(|d| d.code == expected_code),
                "{:?}",
                r.diagnostics
            );
        }
    }

    let dup_jats = br#"<article dtd-version="1.4">
      <front><article-meta><title-group><article-title>T</article-title></title-group></article-meta></front>
      <body><p id="x">1</p><p id="x">2</p></body>
    </article>"#;
    let jr = PublishingProfileValidator::validate(
        dup_jats,
        PublishingProfileKind::Jats14,
        None,
        64 * 1024,
    );
    assert!(jr.is_ok());
    if let Ok(r) = jr {
        assert!(!r.is_valid);
        assert!(r.diagnostics.iter().any(|d| d.code == "PUB_DUPLICATE_ID"));
    }

    let dup_cr = br#"<doi_batch xmlns="http://www.crossref.org/schema/5.5.0" version="5.5.0">
      <head><doi_batch_id>b1</doi_batch_id><timestamp>202601010000</timestamp><depositor><depositor_name>D</depositor_name><email_address>d@example.org</email_address></depositor></head>
      <body><doi>10.5555/ABC</doi><doi>10.5555/abc</doi></body>
    </doi_batch>"#;
    let cr = PublishingProfileValidator::validate(
        dup_cr,
        PublishingProfileKind::Crossref550,
        None,
        64 * 1024,
    );
    assert!(cr.is_ok());
    if let Ok(r) = cr {
        assert!(!r.is_valid);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "PUB_CROSSREF_DUPLICATE_DOI")
        );
    }

    let zero_dc = br#"<resource xmlns="http://datacite.org/schema/kernel-4">
      <identifier identifierType="DOI">10.5555/ds1</identifier>
      <creators><creator><creatorName>Alice</creatorName></creator></creators>
      <titles><title>Dataset</title></titles>
      <publisher>Lab</publisher>
      <publicationYear>0000</publicationYear>
      <resourceType resourceTypeGeneral="Dataset">Tabular</resourceType>
    </resource>"#;
    let dr = PublishingProfileValidator::validate(
        zero_dc,
        PublishingProfileKind::DataCite46,
        None,
        64 * 1024,
    );
    assert!(dr.is_ok());
    if let Ok(r) = dr {
        assert!(!r.is_valid, "publicationYear 0000 must fail");
    }
}
