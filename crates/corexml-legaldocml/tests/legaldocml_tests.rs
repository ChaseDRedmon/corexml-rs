//! Integration tests for `corexml-legaldocml`.

use corexml_legaldocml::{
    AkomaNtosoAmendmentEdit, AkomaNtosoDocument, AkomaNtosoOptions, AkomaNtosoRedliner, FrbrLevel,
    FrbrUri, TemporalAmendmentKind,
};

#[test]
fn parses_and_validates_frbr_uris_and_rejects_traversal() {
    let work = FrbrUri::parse("/akn/us/act/2026/42");
    assert!(work.is_ok(), "{work:?}");
    if let Ok(u) = work {
        assert_eq!(u.level, FrbrLevel::Work);
        assert_eq!(u.format_uri(), "/akn/us/act/2026/42");
    }

    let man = FrbrUri::parse("/akn/eu/act/directive/ep/2024-05-01/12/eng@2026-01-15.xml~sec_1");
    assert!(man.is_ok(), "{man:?}");
    if let Ok(u) = man {
        assert_eq!(u.level, FrbrLevel::Manifestation);
        assert_eq!(u.language.as_deref(), Some("eng"));
        assert_eq!(u.format.as_deref(), Some("xml"));
        assert_eq!(u.fragment.as_deref(), Some("sec_1"));
        assert_eq!(
            u.to_work_uri().format_uri(),
            "/akn/eu/act/directive/ep/2024-05-01/12"
        );
    }

    assert!(FrbrUri::parse("https://evil.invalid/akn/us/act/2026/1").is_err());
    assert!(FrbrUri::parse("/akn/us/act/2026/../1").is_err());
    assert!(FrbrUri::parse("/akn/us/act/2026-02-30/1").is_err());
}

#[test]
fn parses_akoma_ntoso_consolidates_as_of_and_redlines_with_minimal_diff() {
    let xml = br##"<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0">
  <!-- preserve this comment verbatim -->
  <act name="statute">
    <meta>
      <identification source="#s">
        <FRBRWork><FRBRuri value="/akn/us/act/2026/10"/></FRBRWork>
      </identification>
      <lifecycle source="#s">
        <eventRef eId="e1" date="2026-06-01" type="amendment"/>
      </lifecycle>
      <temporalData source="#s">
        <temporalGroup eId="t1"><timeInterval eId="ti1" start="#e1"/></temporalGroup>
      </temporalData>
    </meta>
    <body>
      <section eId="sec_1">
        <num>1.</num>
        <heading>Scope</heading>
        <content>
          <p eId="p_1">The limit is <del eId="d1" period="#ti1">100</del><ins eId="i1" period="#ti1">250</ins> units.</p>
        </content>
      </section>
    </body>
  </act>
</akomaNtoso>"##;

    let opts = AkomaNtosoOptions::default();
    let doc = AkomaNtosoDocument::parse(xml, &opts);
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };
    assert_eq!(doc.document_kind, "act");
    assert_eq!(doc.frbr_uris.len(), 1);
    let sec = doc.provisions.first();
    assert!(sec.is_some());
    if let Some(s) = sec {
        assert_eq!(
            s.render_as_of("2026-05-01", &doc.period_dates),
            "The limit is 100 units."
        );
        assert_eq!(
            s.render_as_of("2026-06-01", &doc.period_dates),
            "The limit is 250 units."
        );
    }

    let patched = AkomaNtosoRedliner::apply_amendments(
        xml,
        &[AkomaNtosoAmendmentEdit {
            target_eid: "p_1".to_owned(),
            change_id: "chg1".to_owned(),
            kind: TemporalAmendmentKind::Substitution,
            old_text: Some("250".to_owned()),
            new_text: Some("500".to_owned()),
            effective_date: Some("2027-01-01".to_owned()),
        }],
        &opts,
    );
    assert!(patched.is_ok(), "{patched:?}");
    if let Ok(buf) = patched {
        let s = std::str::from_utf8(buf.as_slice()).unwrap_or("");
        assert!(s.contains("<!-- preserve this comment verbatim -->"));
        assert!(s.contains(r#"status="amended""#));
        assert!(s.contains(r##"<del eId="chg1_del" period="#2027-01-01">250</del>"##));
        assert!(s.contains(r##"<ins eId="chg1_ins" period="#2027-01-01">500</ins>"##));
    }

    assert!(AkomaNtosoDocument::parse(b"<!DOCTYPE akomaNtoso><akomaNtoso/>", &opts).is_err());
}
