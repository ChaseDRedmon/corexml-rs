//! Suite 2C: Writer delimiter breakouts, illegal XML 1.0 control character rejection, and
//! `proptest!` containment invariants for `Utf8XmlWriter` round-tripped through `Utf8XmlReader`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
    XmlProcessingFailureKind,
};
use proptest::prelude::*;

fn normalize_xml_eol(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn writer_rejects_comment_pi_cdata_text_and_attribute_breakouts_and_controls() {
    for bad in [
        "a--b",
        "trailing-",
        "--><Injected/><!--",
        "nul\0byte",
        "ctrl\x07byte",
    ] {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        w.write_start_element("Payload").unwrap();
        assert!(
            w.write_comment(bad).is_err(),
            "comment payload '{bad:?}' must be rejected"
        );
    }

    for bad_target in ["xml", "XML", "Xml", "bad target", "ns:local", ""] {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        w.write_start_element("Payload").unwrap();
        assert!(
            w.write_processing_instruction(bad_target, "ok").is_err(),
            "PI target '{bad_target:?}' must be rejected"
        );
    }

    for bad_data in ["a?>b", "?><Injected/>", "nul\0byte", "ctrl\x01byte"] {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        w.write_start_element("Payload").unwrap();
        assert!(
            w.write_processing_instruction("target", bad_data).is_err(),
            "PI data '{bad_data:?}' must be rejected"
        );
    }

    for bad_cdata in ["nul\0byte", "ctrl\x01byte", "nonchar\u{FFFE}"] {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        w.write_start_element("Payload").unwrap();
        assert_eq!(
            w.write_cdata(bad_cdata).err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::IllegalCharacter)
        );
    }

    // With `prevent_breakouts: false`, embedded `]]>` in CDATA must fail closed.
    let mut strict_w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        prevent_breakouts: false,
        ..Utf8XmlWriterOptions::default()
    });
    strict_w.write_start_element("Payload").unwrap();
    assert_eq!(
        strict_w.write_cdata("a]]>b").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );

    // Illegal XML 1.0 characters in text and attributes must fail closed.
    for bad_ctrl in ["\0", "\x01", "\x08", "\u{FFFF}"] {
        let mut tw = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        tw.write_start_element("Payload").unwrap();
        assert_eq!(
            tw.write_text(bad_ctrl).err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::IllegalCharacter)
        );

        let mut aw = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        aw.write_start_element("Payload").unwrap();
        assert_eq!(
            aw.write_attribute("v", bad_ctrl).err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::IllegalCharacter)
        );
    }
}

proptest! {
    /// Any arbitrary XML-1.0-legal string written inside `<Payload>` (whether containing `]]>`,
    /// `</Payload><Evil/>`, `&lt;`, quotes, `--`, `?>`, or multi-byte UTF-8) must NEVER inject
    /// an extra element or corrupt round-trip containment across text, CDATA, and attribute paths.
    #[test]
    fn arbitrary_untrusted_text_cannot_break_out_of_element_attribute_or_cdata(
        raw in "[\\x09\\x0A\\x0D\\x20-\\x7E\\u{00E9}\\u{4E2D}\\u{1F9EC}]{0,128}"
    ) {
        // 1. Escaped element text round-trip (`\r` is escaped as `&#xD;` so text round-trips verbatim).
        let mut text_writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        text_writer.write_start_element("Payload").unwrap();
        text_writer.write_text(&raw).unwrap();
        text_writer.write_end_element().unwrap();
        let text_xml = text_writer.finish().unwrap();

        let mut text_reader = Utf8XmlReader::new(text_xml.as_slice(), Utf8XmlReaderOptions::default())
            .expect("serialized text XML must be well-formed");
        let mut text_starts = 0usize;
        let mut recovered_text = String::new();
        while let Some(ev) = text_reader.read_event().expect("valid text events") {
            match ev {
                XmlEvent::StartElement { .. } => text_starts += 1,
                XmlEvent::Text(t) => recovered_text.push_str(t.as_str()),
                _ => {}
            }
        }
        prop_assert_eq!(text_starts, 1, "text payload injected an extra XML element");
        prop_assert_eq!(recovered_text, raw.clone());

        // 2. CDATA section round-trip with explicit `]]><Evil/>` breakout attempt.
        let cdata_payload = format!("{raw}]]><Evil/>");
        let mut cdata_writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        cdata_writer.write_start_element("Payload").unwrap();
        cdata_writer.write_cdata(&cdata_payload).unwrap();
        cdata_writer.write_end_element().unwrap();
        let cdata_xml = cdata_writer.finish().unwrap();

        let mut cdata_reader =
            Utf8XmlReader::new(cdata_xml.as_slice(), Utf8XmlReaderOptions::default())
                .expect("split CDATA XML must be well-formed");
        let mut cdata_starts = 0usize;
        let mut recovered_cdata = String::new();
        while let Some(ev) = cdata_reader.read_event().expect("valid CDATA events") {
            match ev {
                XmlEvent::StartElement { .. } => cdata_starts += 1,
                XmlEvent::Text(t) | XmlEvent::CData(t) => recovered_cdata.push_str(t.as_str()),
                _ => {}
            }
        }
        prop_assert_eq!(cdata_starts, 1, "CDATA payload broke out and injected an element");
        prop_assert_eq!(recovered_cdata, normalize_xml_eol(&cdata_payload));

        // 3. Attribute value round-trip (`\t`, `\n`, `\r`, `"` are escaped so value round-trips verbatim).
        let mut attr_writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        attr_writer.write_start_element("Payload").unwrap();
        attr_writer.write_attribute("v", &raw).unwrap();
        attr_writer.write_end_element().unwrap();
        let attr_xml = attr_writer.finish().unwrap();

        let mut attr_reader = Utf8XmlReader::new(attr_xml.as_slice(), Utf8XmlReaderOptions::default())
            .expect("serialized attribute XML must be well-formed");
        let mut attr_starts = 0usize;
        let mut recovered_attr: Option<String> = None;
        while let Some(ev) = attr_reader.read_event().expect("valid attr events") {
            if let XmlEvent::StartElement { attributes, .. } = ev {
                attr_starts += 1;
                prop_assert_eq!(attributes.len(), 1);
                recovered_attr = Some(attributes[0].value.as_str().to_owned());
            }
        }
        prop_assert_eq!(attr_starts, 1, "attribute payload injected an extra XML element");
        prop_assert_eq!(recovered_attr.as_deref(), Some(raw.as_str()));
    }
}
