//! M25 adversarial, boundary, and quota tests for `corexml-json`.

use corexml_json::{
    XmlJsonErrorKind, XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json, json_to_xml,
    parse_json, xml_to_json,
};

#[test]
fn rejects_trailing_garbage_deep_json_and_oversized_documents() {
    let opts = XmlJsonTranscodeOptions::default();

    // Trailing JSON tokens rejected.
    assert!(parse_json(br#"{"a":1} {"b":2}"#, &opts).is_err());

    // Deeply nested JSON arrays exceed max_depth (JSON parser scales XML depth by 4x + 4).
    let deep_json = format!("{}{}", "[".repeat(25), "]".repeat(25));
    let tight_depth = XmlJsonTranscodeOptions {
        max_depth: 4,
        ..XmlJsonTranscodeOptions::default()
    };
    assert_eq!(
        parse_json(deep_json.as_bytes(), &tight_depth)
            .err()
            .map(|e| e.kind),
        Some(XmlJsonErrorKind::LimitExceeded)
    );

    // Oversized XML input rejected against max_document_bytes.
    let tight_bytes = XmlJsonTranscodeOptions {
        max_document_bytes: 16,
        ..XmlJsonTranscodeOptions::default()
    };
    assert_eq!(
        xml_to_json(
            b"<Root><Child>01234567890123456789</Child></Root>",
            &tight_bytes
        )
        .err()
        .map(|e| e.kind),
        Some(XmlJsonErrorKind::LimitExceeded)
    );

    // Unpaired low UTF-16 surrogate rejected.
    assert_eq!(
        parse_json(br#"{"a":"\uDC00"}"#, &opts)
            .err()
            .map(|e| e.kind),
        Some(XmlJsonErrorKind::IllegalCharacter)
    );

    // Invalid XML element name produced from JSON key fails closed.
    assert!(json_to_xml(br#"{"123invalid":"v"}"#, &opts).is_err());
}

#[test]
fn fhir_json_to_xml_rejects_missing_resource_type_and_preserves_xhtml_narrative() {
    let opts = XmlJsonTranscodeOptions::default();

    // Missing resourceType in FHIR JSON rejected.
    assert_eq!(
        fhir_json_to_xml(br#"{"id":"org-1"}"#, &opts)
            .err()
            .map(|e| e.kind),
        Some(XmlJsonErrorKind::FhirViolation)
    );

    // FHIR R4 Organization with XHTML narrative round-trips cleanly.
    let xml = br#"<Organization xmlns="http://hl7.org/fhir">
      <id value="org-9"/>
      <text>
        <status value="generated"/>
        <div xmlns="http://www.w3.org/1999/xhtml"><p>Care &amp; Trust</p></div>
      </text>
      <name value="Clinic 9"/>
    </Organization>"#;
    let json = fhir_xml_to_json(xml, &opts);
    assert!(json.is_ok(), "{json:?}");
    let Ok(json) = json else { return };
    let back_xml = fhir_json_to_xml(json.as_slice(), &opts);
    assert!(back_xml.is_ok(), "{back_xml:?}");
    let Ok(back_xml) = back_xml else { return };
    let s = std::str::from_utf8(back_xml.as_slice()).unwrap_or("");
    assert!(s.contains("Care &amp; Trust"), "{s}");
    assert!(s.contains("Clinic 9"), "{s}");
}
