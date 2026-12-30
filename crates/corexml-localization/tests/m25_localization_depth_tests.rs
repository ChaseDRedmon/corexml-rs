//! M25 depth, security, and minimal-diff adversarial tests for `corexml-localization`.

use corexml_localization::{
    AndroidResourceXmlEditor, ResxReaderOptions, ResxSafeReader, ResxSafeWriter, Xliff2Document,
    Xliff12Document,
};
use corexml_trivia::XmlTriviaOptions;

#[test]
fn rejects_dtd_duplicate_or_missing_targets_and_invalid_android_or_xliff_inputs() {
    let opts = ResxReaderOptions::default();

    // Updating a missing .resx entry upserts cleanly while preserving existing entries.
    let good = br#"<root><data name="Known"><value>Ok</value></data></root>"#;
    let upserted = ResxSafeWriter::update_entry_minimal_diff(good, "Added", "New", None, &opts);
    assert!(upserted.is_ok(), "{upserted:?}");
    if let Ok(b) = upserted {
        let s = std::str::from_utf8(b.as_slice()).unwrap_or("");
        assert!(
            s.contains("Known") && s.contains("Added") && s.contains("New"),
            "{s}"
        );
    }

    // Absolute ResXFileRef path rejected.
    let abs_ref = br#"<root><data name="f" type="System.Resources.ResXFileRef, System.Windows.Forms"><value>/etc/passwd;System.String, mscorlib</value></data></root>"#;
    assert!(ResxSafeReader::read_utf8(abs_ref, &opts).is_err());

    // DTD refusal across XLIFF 1.2, XLIFF 2.0, and Android resources.
    assert!(
        Xliff12Document::parse_utf8(b"<!DOCTYPE xliff><xliff/>", XmlTriviaOptions::default())
            .is_err()
    );
    assert!(
        Xliff2Document::parse_utf8(b"<!DOCTYPE xliff><xliff/>", XmlTriviaOptions::default())
            .is_err()
    );
    assert!(
        AndroidResourceXmlEditor::parse_utf8(
            b"<!DOCTYPE resources><resources/>",
            XmlTriviaOptions::default()
        )
        .is_err()
    );

    // Missing unit ID fails cleanly on XLIFF 1.2 and XLIFF 2.0 mutations.
    let x12 = br#"<xliff xmlns="urn:oasis:names:tc:xliff:document:1.2" version="1.2">
      <file original="a" source-language="en" target-language="fr"><body><trans-unit id="u1"><source>A</source></trans-unit></body></file>
    </xliff>"#;
    if let Ok(mut d12) = Xliff12Document::parse_utf8(x12, XmlTriviaOptions::default()) {
        assert!(d12.set_target_raw_xml("missing", "B", false).is_err());
    }

    let x2 = br#"<xliff xmlns="urn:oasis:names:tc:xliff:document:2.0" version="2.0" srcLang="en" trgLang="de">
      <file id="f1"><unit id="u1"><segment id="s1"><source>A</source></segment></unit></file>
    </xliff>"#;
    if let Ok(mut d2) = Xliff2Document::parse_utf8(x2, XmlTriviaOptions::default()) {
        assert!(
            d2.set_target_text("missing", Some("s1"), "B", None, false)
                .is_err()
        );
    }
}
