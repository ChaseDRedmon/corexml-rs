//! M25 depth, FRBR URI edge-case, and redliner failure tests for `corexml-legaldocml`.

use corexml_legaldocml::{
    AkomaNtosoAmendmentEdit, AkomaNtosoDocument, AkomaNtosoOptions, AkomaNtosoRedliner, FrbrUri,
    TemporalAmendmentKind,
};

#[test]
fn rejects_malformed_frbr_uris_and_missing_redline_target_eids() {
    for bad_uri in [
        "",
        "akn/us/act/2026/1",
        "/akn/us/act/2026-13-01/1",
        "/akn/us/act/2026-04-31/1",
        "/akn/us/act/2026/1\\evil",
        "/akn/us/act/2026/1\0null",
    ] {
        assert!(
            FrbrUri::parse(bad_uri).is_err(),
            "expected invalid FRBR URI for `{bad_uri}`"
        );
    }

    let xml = br##"<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0">
      <act name="statute">
        <body>
          <section eId="sec_1"><content><p eId="p_1">Original clause.</p></content></section>
        </body>
      </act>
    </akomaNtoso>"##;
    let opts = AkomaNtosoOptions::default();

    // Missing target eId fails closed instead of silently dropping amendment.
    let missing_target = AkomaNtosoRedliner::apply_amendments(
        xml,
        &[AkomaNtosoAmendmentEdit {
            target_eid: "does_not_exist".to_owned(),
            change_id: "c1".to_owned(),
            kind: TemporalAmendmentKind::Insertion,
            old_text: None,
            new_text: Some("Added.".to_owned()),
            effective_date: Some("2027-01-01".to_owned()),
        }],
        &opts,
    );
    assert!(missing_target.is_err());

    // Wrong root element and oversized document rejected.
    assert!(AkomaNtosoDocument::parse(b"<notAkn/>", &opts).is_err());
    let tight = AkomaNtosoOptions {
        max_input_bytes: 16,
        ..AkomaNtosoOptions::default()
    };
    assert!(AkomaNtosoDocument::parse(xml, &tight).is_err());
}
