//! Comprehensive reader/writer round-trip, namespace, edition, retry-backoff, and XSD scalar tests.

use corexml_core::{
    MIN_BACKOFF_BYTES, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    Xml10Edition, XmlDetectedEncoding, XmlEvent, XmlIncompleteWaitKind, XmlProcessingFailureKind,
    XmlStreamingRetryState, XmlVersion, XsdDateTime, XsdDuration, decode_xml_bytes,
    decode_xsd_base64, detect_encoding, encode_xsd_base64, parse_xsd_bool, parse_xsd_datetime,
    parse_xsd_duration,
};

fn collect_events(
    xml: &str,
    opts: Utf8XmlReaderOptions,
) -> Result<Vec<XmlEvent>, XmlProcessingFailureKind> {
    let mut reader = Utf8XmlReader::from_str(xml, opts).map_err(|e| e.kind)?;
    let mut out = Vec::new();
    while let Some(ev) = reader.read_event().map_err(|e| e.kind)? {
        out.push(ev);
    }
    Ok(out)
}

#[test]
fn xml10_4e_vs_5e_supplementary_names() {
    let xml = "<\u{10000}/>";
    assert_eq!(
        collect_events(
            xml,
            Utf8XmlReaderOptions {
                edition: Xml10Edition::Fourth,
                ..Utf8XmlReaderOptions::default()
            }
        ),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
    assert!(
        collect_events(
            xml,
            Utf8XmlReaderOptions {
                edition: Xml10Edition::Fifth,
                ..Utf8XmlReaderOptions::default()
            }
        )
        .is_ok()
    );
}

#[test]
fn xml11_allows_prefix_undeclaration_and_restricted_char_ref() {
    let xml = "<?xml version=\"1.1\"?><a xmlns:p=\"urn:x\"><p:b><c xmlns:p=\"\">&#x1;\u{0085}</c></p:b></a>";
    let xml11 = Utf8XmlReaderOptions {
        version: XmlVersion::Xml11,
        ..Utf8XmlReaderOptions::default()
    };
    let events = collect_events(xml, xml11);
    assert!(
        events.is_ok(),
        "expected valid XML 1.1 document: {events:?}"
    );
    let events = events.unwrap_or_default();
    let text: String = events
        .iter()
        .filter_map(|e| match e {
            XmlEvent::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text, "\x01\n");

    // Prefix `p` cannot be used on the same element that undeclares it.
    assert_eq!(
        collect_events(
            "<?xml version=\"1.1\"?><a xmlns:p=\"urn:x\"><p:b xmlns:p=\"\"/></a>",
            xml11
        ),
        Err(XmlProcessingFailureKind::MalformedXml)
    );

    // XML 1.0 rejects prefix undeclaration and &#x1;
    assert_eq!(
        collect_events(
            "<a xmlns:p=\"urn:x\"><c xmlns:p=\"\"/></a>",
            Utf8XmlReaderOptions::default()
        ),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
}

#[test]
fn namespaces_reserved_prefixes_and_expanded_duplicate_attrs() {
    let dup = r#"<r xmlns:a="urn:same" xmlns:b="urn:same" a:id="1" b:id="2"/>"#;
    assert_eq!(
        collect_events(dup, Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::DuplicateAttribute)
    );

    // Unprefixed attribute never inherits default namespace, so attr `id` != `a:id`.
    let distinct = r#"<r xmlns="urn:same" xmlns:a="urn:same" id="1" a:id="2"/>"#;
    assert!(collect_events(distinct, Utf8XmlReaderOptions::default()).is_ok());

    // Wrong binding for reserved `xml` prefix.
    assert_eq!(
        collect_events(
            r#"<r xmlns:xml="urn:wrong"/>"#,
            Utf8XmlReaderOptions::default()
        ),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
    // Binding `xmlns` prefix is forbidden.
    assert_eq!(
        collect_events(
            r#"<r xmlns:xmlns="http://www.w3.org/2000/xmlns/"/>"#,
            Utf8XmlReaderOptions::default()
        ),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
    // Unbound attribute prefix is forbidden.
    assert_eq!(
        collect_events(r#"<r p:x="1"/>"#, Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
}

#[test]
fn writer_roundtrip_breakout_guards_and_scrub_reset() {
    let mut w = Utf8XmlWriter::with_capacity(128, Utf8XmlWriterOptions::default());
    assert!(w.write_xml_declaration(Some("UTF-8"), Some(true)).is_ok());
    assert!(
        w.write_start_element_ns(Some("p"), "Root", Some("urn:test"))
            .is_ok()
    );
    assert!(
        w.write_attribute_ns(Some("a"), "attr", Some("urn:attr"), "1 & \"2\" <3>\n4")
            .is_ok()
    );
    assert!(w.write_text("hello ]]> & <world>\r\n").is_ok());
    assert!(w.write_cdata("safe]]>split").is_ok());
    assert!(w.write_comment("ok comment").is_ok());
    assert!(w.write_processing_instruction("target", "k=v").is_ok());
    assert!(w.write_end_element().is_ok());
    let out = w.finish();
    assert!(out.is_ok(), "expected valid finished XML");
    let out = out.unwrap_or_default();
    let xml = std::str::from_utf8(out.as_slice());
    assert!(xml.is_ok(), "expected UTF-8 output");
    let xml = xml.unwrap_or_default();
    assert!(xml.contains("]]]]><![CDATA[>"));
    let parsed = collect_events(xml, Utf8XmlReaderOptions::default());
    assert!(parsed.is_ok());

    // Writer rejects comment/PI breakouts and expanded duplicate attributes.
    let mut w2 = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    assert!(w2.write_start_element("r").is_ok());
    assert_eq!(
        w2.write_comment("bad--dash").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        w2.write_comment("trailing-").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        w2.write_processing_instruction("xml", "x")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        w2.write_processing_instruction("pi", "a?>b")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    w2.scrub_reset();

    assert!(w2.write_start_element("r").is_ok());
    assert!(w2.write_namespace_decl(Some("a"), "urn:dup").is_ok());
    assert!(w2.write_namespace_decl(Some("b"), "urn:dup").is_ok());
    assert!(w2.write_attribute("a:id", "1").is_ok());
    assert!(w2.write_attribute("b:id", "2").is_ok());
    assert_eq!(
        w2.write_end_element().err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::DuplicateAttribute)
    );
}

#[test]
fn encoding_detection_and_transcoding() {
    let mut utf16_be = vec![0xFE, 0xFF];
    for unit in "<?xml version=\"1.0\" encoding=\"UTF-16\"?><r>ok</r>".encode_utf16() {
        utf16_be.extend_from_slice(&unit.to_be_bytes());
    }
    assert_eq!(
        detect_encoding(&utf16_be),
        XmlDetectedEncoding::Utf16BigEndianWithBom
    );
    let decoded = decode_xml_bytes(&utf16_be, 4096);
    assert!(decoded.is_ok(), "expected valid UTF-16BE XML");
    let decoded = decoded.unwrap_or_default();
    let reader =
        Utf8XmlReader::from_decoded_utf8(decoded.as_str(), Utf8XmlReaderOptions::default());
    assert!(reader.is_ok(), "expected reader over decoded UTF-8");
    if let Ok(mut reader) = reader {
        while let Ok(Some(_)) = reader.read_event() {}
    }

    // ISO-8859-1 transcoding
    let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>caf\xE9</r>";
    let decoded_l1 = decode_xml_bytes(latin1, 4096);
    assert!(decoded_l1.is_ok(), "expected valid ISO-8859-1 XML");
    let decoded_l1 = decoded_l1.unwrap_or_default();
    assert!(decoded_l1.as_str().contains("café"));
}

#[test]
fn streaming_retry_state_defers_until_delimiter_or_backoff_doubling() {
    let mut state = XmlStreamingRetryState::new();
    let mut buf = b"<!--".to_vec();
    buf.resize(MIN_BACKOFF_BYTES + 16, b'a');
    state.update_after_pass(&buf, false, false, 1024 * 1024);
    assert_eq!(state.wait_kind(), XmlIncompleteWaitKind::CommentDoubleDash);

    buf.extend_from_slice(b"bbbb");
    assert!(state.should_defer(&buf, false));

    buf.extend_from_slice(b"-->");
    assert!(!state.should_defer(&buf, false));
}

#[test]
fn scalar_codecs_enforce_strict_xsd_rules() {
    assert_eq!(parse_xsd_bool("true"), Ok(true));
    assert_eq!(parse_xsd_bool("0"), Ok(false));
    assert!(parse_xsd_bool("True").is_err());

    assert_eq!(
        parse_xsd_datetime("2024-02-29T24:00:00.000Z"),
        Ok(XsdDateTime {
            year: 2024,
            month: 3,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            nanoseconds: 0,
            offset_minutes: Some(0),
        })
    );
    assert!(parse_xsd_datetime("2023-02-29T00:00:00Z").is_err());
    assert!(parse_xsd_datetime("2024-01-01t00:00:00Z").is_err());
    assert!(parse_xsd_datetime("2024-01-01T00:00:00.").is_err());
    assert!(parse_xsd_datetime("2024-01-01T00:00:00+14:01").is_err());

    assert_eq!(
        parse_xsd_duration("-P1Y2M3DT4H5M6.5S"),
        Ok(XsdDuration {
            negative: true,
            years: 1,
            months: 2,
            days: 3,
            hours: 4,
            minutes: 5,
            seconds: 6,
            nanoseconds: 500_000_000,
        })
    );
    assert!(parse_xsd_duration("P1YT").is_err());
    assert!(parse_xsd_duration("P").is_err());

    let raw = b"tefca-qhin-phi";
    let b64 = encode_xsd_base64(raw);
    let dec = decode_xsd_base64(&format!(" {b64}\n"), raw.len());
    assert_eq!(
        dec.as_ref().ok().map(|b| b.as_slice()),
        Some(raw.as_slice())
    );
    // Non-canonical trailing padding bits ("AB==" has low bits set) rejected.
    assert!(decode_xsd_base64("AB==", 16).is_err());
    // Byte cap enforced.
    assert_eq!(
        decode_xsd_base64(&b64, raw.len() - 1).err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );
}

#[test]
fn writer_write_raw_xml_validates_position_and_chars() {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    assert_eq!(
        w.write_raw_xml("<a/>").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    // Fault latch prevents post-error writes until scrub_reset() is called.
    assert!(w.is_faulted());
    assert_eq!(
        w.write_start_element("Root").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    w.scrub_reset();
    assert!(!w.is_faulted());

    assert!(w.write_start_element("Root").is_ok());
    assert_eq!(
        w.write_raw_xml("<bad\0/>").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::IllegalCharacter)
    );
    assert!(w.is_faulted());
    // Must stay latched until scrub_reset() clears and scrubs the buffer.
    assert!(w.write_raw_xml(r#"<Child k="1">ok</Child>"#).is_err());

    w.scrub_reset();
    assert!(!w.is_faulted());
    assert!(w.write_start_element("Root").is_ok());
    assert!(w.write_raw_xml(r#"<Child k="1">ok</Child>"#).is_ok());
    assert!(w.write_end_element().is_ok());
    let out = w.finish();
    assert!(out.is_ok());
    let out = out.unwrap_or_default();
    assert_eq!(
        std::str::from_utf8(out.as_slice()),
        Ok(r#"<Root><Child k="1">ok</Child></Root>"#)
    );
}

#[test]
fn writer_latches_fault_and_scrubs_on_error_until_reset() {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: 1,
        zero_buffers_on_drop: true,
        ..Utf8XmlWriterOptions::default()
    });
    assert!(w.write_start_element("Root").is_ok());
    assert!(w.write_text("SECRET_PHI_DATA").is_ok());
    assert_eq!(
        w.write_start_element("TooDeep").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxDepthExceeded)
    );
    assert!(w.is_faulted());
    assert_eq!(w.written_len(), 0);
    assert!(w.finish().is_err());
}

#[test]
fn reader_lookup_namespace_and_max_char_ref_length() {
    let xml = r#"<r xmlns="urn:def" xmlns:p="urn:outer"><p:c xmlns:p="urn:inner"/></r>"#;
    let reader_res = Utf8XmlReader::from_str(xml, Utf8XmlReaderOptions::default());
    assert!(reader_res.is_ok());
    if let Ok(mut reader) = reader_res {
        let _ = reader.read_event(); // <r>
        assert_eq!(reader.lookup_namespace(None), Some("urn:def"));
        assert_eq!(reader.lookup_namespace(Some("p")), Some("urn:outer"));
        assert_eq!(
            reader.lookup_namespace(Some("xml")),
            Some("http://www.w3.org/XML/1998/namespace")
        );
        assert_eq!(reader.lookup_namespace(Some("missing")), None);
        let _ = reader.read_event(); // <p:c>
        assert_eq!(reader.lookup_namespace(Some("p")), Some("urn:inner"));
        let _ = reader.read_event(); // </p:c>
        assert_eq!(reader.lookup_namespace(Some("p")), Some("urn:outer"));
    }

    let padded_text = "<r>&#00000000000065;</r>";
    let padded_attr = r#"<r a="&#00000000000065;"/>"#;
    assert!(collect_events(padded_text, Utf8XmlReaderOptions::default()).is_ok());
    assert!(collect_events(padded_attr, Utf8XmlReaderOptions::default()).is_ok());

    let capped = Utf8XmlReaderOptions {
        max_char_ref_length: Some(10),
        ..Utf8XmlReaderOptions::default()
    };
    assert_eq!(
        collect_events(padded_text, capped),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        collect_events(padded_attr, capped),
        Err(XmlProcessingFailureKind::MalformedXml)
    );
    assert!(collect_events("<r>&#65;&#x41;</r>", capped).is_ok());
}

#[test]
fn reader_classifies_unknown_named_entities() {
    assert_eq!(
        collect_events("<r>&evil;</r>", Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::UnknownEntity)
    );
    assert_eq!(
        collect_events(r#"<r a="&evil;"/>"#, Utf8XmlReaderOptions::default()),
        Err(XmlProcessingFailureKind::UnknownEntity)
    );
}

#[test]
fn xml11_nel_ls_whitespace_decl_requirement_and_char_ref_roundtrip() {
    let xml11 = Utf8XmlReaderOptions {
        version: XmlVersion::Xml11,
        ..Utf8XmlReaderOptions::default()
    };

    for eol in ["\u{0085}", "\u{2028}", "\r\u{0085}", "\r\n", "\r"] {
        let doc = format!(
            "<?xml version=\"1.1\"?><r{eol}a=\"x{eol}y\">x{eol}y<![CDATA[x{eol}y]]><?p x{eol}y?><!--x{eol}y--></r{eol}>"
        );
        let events = collect_events(&doc, xml11);
        assert!(
            events.is_ok(),
            "expected XML 1.1 EOL acceptance: {events:?}"
        );
        let events = events.unwrap_or_default();
        let attr_val = events.iter().find_map(|e| match e {
            XmlEvent::StartElement { attributes, .. } => {
                attributes.first().map(|a| a.value.as_str())
            }
            _ => None,
        });
        assert_eq!(attr_val, Some("x y"));

        let text_val = events.iter().find_map(|e| match e {
            XmlEvent::Text(t) => Some(t.as_str()),
            _ => None,
        });
        assert_eq!(text_val, Some("x\ny"));

        let cdata_val = events.iter().find_map(|e| match e {
            XmlEvent::CData(c) => Some(c.as_str()),
            _ => None,
        });
        assert_eq!(cdata_val, Some("x\ny"));

        let pi_val = events.iter().find_map(|e| match e {
            XmlEvent::ProcessingInstruction { data, .. } => Some(data.as_str()),
            _ => None,
        });
        assert_eq!(pi_val, Some("x\ny"));

        let comment_val = events.iter().find_map(|e| match e {
            XmlEvent::Comment(c) => Some(c.as_str()),
            _ => None,
        });
        assert_eq!(comment_val, Some("x\ny"));
    }

    // CR + LS is two separate line endings, unlike CR + NEL.
    let cr_ls = collect_events("<?xml version=\"1.1\"?><r>x\r\u{2028}y</r>", xml11);
    assert!(cr_ls.is_ok());
    let cr_ls_text = cr_ls.unwrap_or_default().into_iter().find_map(|e| match e {
        XmlEvent::Text(t) => Some(t.as_str().to_owned()),
        _ => None,
    });
    assert_eq!(cr_ls_text.as_deref(), Some("x\n\ny"));

    assert_eq!(
        collect_events("<?xml version=\"1.0\"?><r/>", xml11),
        Err(XmlProcessingFailureKind::UnsupportedXmlVersion),
        "expected XML 1.1 UnsupportedXmlVersion for version=\"1.0\""
    );

    // XML 1.1 requires an initial XML 1.1 declaration and rejects NEL/LS inside XMLDecl.
    for rejected in [
        "<r/>",
        " <?xml version=\"1.1\"?><r/>",
        "<!--c--><?xml version=\"1.1\"?><r/>",
        "<?xml\u{0085}version=\"1.1\"?><r/>",
        "<?xml\u{2028}version=\"1.1\"?><r/>",
        "<?xml version\u{0085}=\"1.1\"?><r/>",
        "<?xml version=\"1.1\"\u{0085}encoding=\"utf-8\"?><r/>",
        "<?xml version=\"1.1\"\u{2028}encoding=\"utf-8\"?><r/>",
    ] {
        assert_eq!(
            collect_events(rejected, xml11),
            Err(XmlProcessingFailureKind::MalformedXml),
            "expected XML 1.1 rejection for {rejected:?}"
        );
    }

    // Character-referenced NEL and LS survive writer round-trip intact.
    let refs = "<?xml version=\"1.1\"?><r a=\"&#x85;&#x2028;\">&#x85;&#x2028;</r>";
    let parsed = collect_events(refs, xml11);
    assert!(parsed.is_ok());
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        version: XmlVersion::Xml11,
        ..Utf8XmlWriterOptions::default()
    });
    assert!(w.write_xml_declaration(None, None).is_ok());
    assert!(w.write_start_element("r").is_ok());
    assert!(w.write_attribute("a", "\u{0085}\u{2028}").is_ok());
    assert!(w.write_text("\u{0085}\u{2028}").is_ok());
    assert!(w.write_end_element().is_ok());
    let out = w.finish();
    assert!(out.is_ok());
    let out = out.unwrap_or_default();
    let out_str = std::str::from_utf8(out.as_slice());
    assert_eq!(
        out_str,
        Ok("<?xml version=\"1.1\"?><r a=\"&#x85;&#x2028;\">&#x85;&#x2028;</r>")
    );
    let reparsed = collect_events(out_str.unwrap_or(""), xml11);
    assert!(reparsed.is_ok());
    let reparsed_events = reparsed.unwrap_or_default();
    let rt_attr = reparsed_events.iter().find_map(|e| match e {
        XmlEvent::StartElement { attributes, .. } => attributes.first().map(|a| a.value.as_str()),
        _ => None,
    });
    let rt_text = reparsed_events.iter().find_map(|e| match e {
        XmlEvent::Text(t) => Some(t.as_str()),
        _ => None,
    });
    assert_eq!(rt_attr, Some("\u{0085}\u{2028}"));
    assert_eq!(rt_text, Some("\u{0085}\u{2028}"));
}
