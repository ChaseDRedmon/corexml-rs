//! Suite 2B: Adversarial UTF-8, BOM, overlong encoding, surrogate, interior-BOM, and NCR
//! rejection tests verifying fail-closed behavior with zero lossy `U+FFFD` substitution.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Xml10Edition, XmlEvent, XmlProcessingFailureKind,
    decode_xml_bytes,
};

fn read_all_events(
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
fn adversarial_utf8_bom_overlong_surrogate_and_ncr_vectors_fail_closed() {
    let reader_vectors: &[(&str, &[u8])] = &[
        (
            "utf32_le_bom_collision",
            &[0xFF, 0xFE, 0x00, 0x00, b'<', 0, 0, 0],
        ),
        ("utf32_be_bom", &[0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, b'<']),
        ("double_utf8_bom", b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>"),
        ("overlong_lt", b"\xC0\xBCa/>"),
        ("overlong_nul", b"<a>\xC0\x80</a>"),
        ("utf8_surrogate_half", b"<a>\xED\xA0\x80</a>"),
        ("above_u10ffff", b"<a>\xF4\x90\x80\x80</a>"),
        ("invalid_continuation", b"<a>\x80</a>"),
        ("doctype_smuggle", b"<!DOCTYPE x><a/>"),
        ("ncr_surrogate", b"<a>&#xD800;</a>"),
        ("ncr_overflow", b"<a>&#x110000;</a>"),
        ("ncr_nul", b"<a>&#0;</a>"),
    ];

    for (name, bytes) in reader_vectors {
        let res = read_all_events(bytes, Utf8XmlReaderOptions::default());
        assert!(
            res.is_err(),
            "Utf8XmlReader must fail closed on adversarial vector '{name}'"
        );
    }

    // `decode_xml_bytes` must never succeed with lossy U+FFFD replacement on invalid UTF-8 / BOMs.
    let decode_vectors: &[(&str, &[u8])] = &[
        ("double_utf8_bom", b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>"),
        ("overlong_lt", b"\xC0\xBCa/>"),
        ("overlong_nul", b"<a>\xC0\x80</a>"),
        ("utf8_surrogate_half", b"<a>\xED\xA0\x80</a>"),
        ("above_u10ffff", b"<a>\xF4\x90\x80\x80</a>"),
        ("invalid_continuation", b"<a>\x80</a>"),
    ];
    for (name, bytes) in decode_vectors {
        let decoded = decode_xml_bytes(bytes, 1024);
        assert!(
            decoded.is_err(),
            "decode_xml_bytes must reject invalid vector '{name}' without lossy U+FFFD"
        );
    }

    // Edition-specific `U+FEFF` inside element names:
    // - XML 1.0 Fourth Edition forbids `U+FEFF` in `NameStartChar` / `NameChar`.
    let fourth_opts = Utf8XmlReaderOptions {
        edition: Xml10Edition::Fourth,
        ..Utf8XmlReaderOptions::default()
    };
    assert_eq!(
        read_all_events(b"<a\xEF\xBB\xBFb/>", fourth_opts),
        Err(XmlProcessingFailureKind::MalformedXml)
    );

    // - XML 1.0 Fifth Edition §2.3 [4] permits `[#xFDF0-#xFFFD]` (which includes `U+FEFF`):
    //   it must be preserved literally in the local name (never stripped as a BOM or replaced
    //   with `U+FFFD`), while a duplicate leading BOM still fails closed as `InvalidEncoding`.
    let fifth_events = read_all_events(b"<a\xEF\xBB\xBFb/>", Utf8XmlReaderOptions::default());
    assert!(fifth_events.is_ok(), "XML 1.0 5e must parse U+FEFF in name");
    let start_names: Vec<String> = fifth_events
        .unwrap_or_default()
        .into_iter()
        .filter_map(|ev| match ev {
            XmlEvent::StartElement { local_name, .. } => Some(local_name),
            _ => None,
        })
        .collect();
    assert_eq!(start_names, vec!["a\u{FEFF}b".to_owned()]);
    assert!(!start_names.iter().any(|n| n.contains('\u{FFFD}')));

    assert_eq!(
        read_all_events(
            b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>",
            Utf8XmlReaderOptions::default()
        ),
        Err(XmlProcessingFailureKind::InvalidEncoding)
    );
}
