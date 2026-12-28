//! Explicit regression proofs for CoreXml intentional security divergences (`DIV-01`–`DIV-08`).

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
    XmlProcessingFailureKind, decode_xml_bytes, parse_xsi_nil,
};

fn read_all(
    bytes: &[u8],
    opts: Utf8XmlReaderOptions,
) -> Result<Vec<XmlEvent>, XmlProcessingFailureKind> {
    let mut reader = Utf8XmlReader::new(bytes, opts).map_err(|e| e.kind)?;
    let mut events = Vec::new();
    while let Some(ev) = reader.read_event().map_err(|e| e.kind)? {
        events.push(ev);
    }
    Ok(events)
}

#[test]
fn div01_dtd_prohibited_by_default() {
    let dtd_xml = b"<!DOCTYPE String [<!ENTITY e \"hello\">]><String>&e;</String>";
    let opts = Utf8XmlReaderOptions::default();
    assert!(!opts.allow_dtd);
    assert_eq!(
        read_all(dtd_xml, opts),
        Err(XmlProcessingFailureKind::DtdProhibited)
    );
}

#[test]
fn div02_external_dtd_and_external_entity_refused_even_when_allow_dtd_true() {
    let xxe_xml = b"<!DOCTYPE String SYSTEM \"file:///etc/passwd\" [<!ENTITY xxe SYSTEM \"file:///etc/hostname\">]><String>&xxe;</String>";
    let opts = Utf8XmlReaderOptions {
        allow_dtd: true,
        ..Utf8XmlReaderOptions::default()
    };
    assert_eq!(
        read_all(xxe_xml, opts),
        Err(XmlProcessingFailureKind::DtdProhibited)
    );
}

#[test]
fn div03_wide_bom_decl_conflict_rejected() {
    let mut witness = Vec::new();
    witness.extend_from_slice(&[0xFF, 0xFE]);
    for unit in "<?xml version='1.0' encoding='utf-8'?>".encode_utf16() {
        witness.extend_from_slice(&unit.to_le_bytes());
    }
    witness.extend_from_slice(b"<String>witness</String>");

    assert_eq!(
        decode_xml_bytes(&witness, 1024).err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::InvalidEncoding)
    );
}

#[test]
fn div04_bounded_default_quotas_reject_deep_nesting() {
    let mut deep = String::new();
    for _ in 0..80 {
        deep.push_str("<a>");
    }
    deep.push('x');
    for _ in 0..80 {
        deep.push_str("</a>");
    }
    assert_eq!(
        read_all(deep.as_bytes(), Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::MaxDepthExceeded)
    );
}

#[test]
fn div05_illegal_xml10_control_chars_and_surrogates_always_rejected() {
    assert_eq!(
        read_all(b"<String>&#x1;</String>", Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::IllegalCharacter)
    );
    assert_eq!(
        read_all(
            b"<String>&#xD800;</String>",
            Utf8XmlReaderOptions::default()
        ),
        Err(XmlProcessingFailureKind::IllegalCharacter)
    );
    assert_eq!(
        read_all(b"<String>a\x01b</String>", Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::IllegalCharacter)
    );

    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    assert!(writer.write_start_element("String").is_ok());
    assert_eq!(
        writer.write_text("a\x01b").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::IllegalCharacter)
    );
}

#[test]
fn div06_utf8_xml_reader_rejects_utf16_and_utf32_bom_explicitly() {
    let mut utf16_le = vec![0xFF, 0xFE];
    for unit in "<r/>".encode_utf16() {
        utf16_le.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(
        Utf8XmlReader::new(&utf16_le, Utf8XmlReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::InvalidEncoding)
    );

    let mut utf32_le = vec![0xFF, 0xFE, 0x00, 0x00];
    for ch in "<r/>".chars() {
        utf32_le.extend_from_slice(&(ch as u32).to_le_bytes());
    }
    assert_eq!(
        Utf8XmlReader::new(&utf32_le, Utf8XmlReaderOptions::default())
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::InvalidEncoding)
    );
}

#[test]
fn div07_pure_whitespace_element_content_preserved_verbatim() {
    let xml = b"<ScalarsDoc><WhitespaceString>   \t  </WhitespaceString></ScalarsDoc>";
    let events = read_all(xml, Utf8XmlReaderOptions::default());
    assert!(events.is_ok(), "expected valid whitespace XML");
    let events = events.unwrap_or_default();
    let text_events: Vec<&str> = events
        .iter()
        .filter_map(|ev| match ev {
            XmlEvent::Text(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text_events, vec!["   \t  "]);
}

#[test]
fn div08_parse_xsi_nil_strictness() {
    assert_eq!(parse_xsi_nil("true"), Ok(true));
    assert_eq!(parse_xsi_nil(" 1\t"), Ok(true));
    assert_eq!(parse_xsi_nil("false"), Ok(false));
    assert_eq!(parse_xsi_nil("0"), Ok(false));
    assert_eq!(
        parse_xsi_nil("TRUE").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        parse_xsi_nil("yes").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        parse_xsi_nil("").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
}
