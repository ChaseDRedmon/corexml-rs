//! Integration tests for standalone W3C XInclude 1.0 / 1.1 (`corexml_core::xinclude`).

use corexml_core::{
    DenyAllIncludeResolver, InMemoryIncludeResolver, XINCLUDE_CYCLE_MESSAGE,
    XINCLUDE_EXTERNAL_DISABLED_MESSAGE, XINCLUDE_URI_POLICY_MESSAGE, XmlIncludeOptions,
    XmlIncludeProcessor, XmlIncludeResource, XmlProcessingFailureKind,
};

#[test]
fn fail_closed_default_rejects_external_href_even_with_fallback() {
    let xml = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude">
  <xi:include href="chapter.xml"><xi:fallback><p>Fallback</p></xi:fallback></xi:include>
</doc>"#;
    let err = XmlIncludeProcessor::process_bytes(xml, &XmlIncludeOptions::default());
    assert_eq!(
        err.err().map(|e| e.message),
        Some(XINCLUDE_EXTERNAL_DISABLED_MESSAGE)
    );
}

#[test]
fn expands_nested_xml_with_base_and_lang_fixup() {
    let mut resolver = InMemoryIncludeResolver::new();
    resolver.insert_bytes(
        "sections/ch1.xml",
        br#"<chapter xmlns:xi="http://www.w3.org/2001/XInclude" xml:lang="fr"><xi:include href="sub/p1.xml"/></chapter>"#,
    );
    resolver.insert_bytes("sections/sub/p1.xml", br#"<para>Bonjour</para>"#);

    let root = br#"<book xmlns:xi="http://www.w3.org/2001/XInclude" xml:lang="en">
  <xi:include href="sections/ch1.xml"/>
</book>"#;

    let opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        base_uri: "book.xml".to_owned(),
        ..XmlIncludeOptions::default()
    };
    let out = XmlIncludeProcessor::process_bytes(root, &opts);
    assert!(out.is_ok(), "{out:?}");
    let Ok(buf) = out else { return };
    let text = std::str::from_utf8(buf.as_slice()).unwrap_or("");
    assert!(text.contains("Bonjour"), "{text}");
    assert!(text.contains(r#"xml:base="sections/ch1.xml""#), "{text}");
    assert!(text.contains(r#"xml:base="sections/sub/p1.xml""#), "{text}");
    assert!(text.contains(r#"xml:lang="fr""#), "{text}");
    assert!(text.contains(r#"xml:lang="""#), "{text}");
}

#[test]
fn expands_text_inclusion_with_escaping_and_rejects_illegal_chars() {
    let mut resolver = InMemoryIncludeResolver::new();
    resolver.insert_text("snippet.txt", "a < b & c > d\r\nline2");
    resolver.insert_bytes("bad.txt", b"hello\x07world");

    let ok_xml = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="snippet.txt" parse="text"/></doc>"#;
    let opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        ..XmlIncludeOptions::default()
    };
    let res = XmlIncludeProcessor::process_bytes(ok_xml, &opts);
    assert!(res.is_ok(), "{res:?}");
    if let Ok(buf) = res {
        let s = std::str::from_utf8(buf.as_slice()).unwrap_or("");
        assert!(s.contains("a &lt; b &amp; c &gt; d\nline2"), "{s}");
    }

    let bad_xml = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="bad.txt" parse="text"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(bad_xml, &opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::IllegalCharacter)
    );
}

#[test]
fn activates_fallback_on_missing_resource_and_rejects_invalid_fallbacks() {
    let deny = DenyAllIncludeResolver;
    let opts = XmlIncludeOptions {
        resolver: Some(&deny),
        ..XmlIncludeOptions::default()
    };

    let with_fb = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="missing.xml"><xi:fallback><note>Used fallback</note></xi:fallback></xi:include></doc>"#;
    let res = XmlIncludeProcessor::process_bytes(with_fb, &opts);
    assert!(res.is_ok(), "{res:?}");
    if let Ok(buf) = res {
        let s = std::str::from_utf8(buf.as_slice()).unwrap_or("");
        assert!(s.contains("<note>Used fallback</note>"), "{s}");
    }

    let stray_fb =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:fallback><a/></xi:fallback></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(stray_fb, &opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );

    let dup_fb = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="x.xml"><xi:fallback/><xi:fallback/></xi:include></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(dup_fb, &opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
}

#[test]
fn resolves_xpointer_same_document_and_external_and_xinclude_11_attribute_copying() {
    let mut resolver = InMemoryIncludeResolver::new();
    resolver.insert_bytes(
        "defs.xml",
        br#"<defs><item xml:id="orig">Alpha</item><item xml:id="second">Beta</item></defs>"#,
    );

    let xml = br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"
        xmlns:xila="http://www.w3.org/2001/XInclude/local-attributes"
        xmlns:app="urn:example:app">
  <source><p xml:id="local1">Local</p></source>
  <copy><xi:include xpointer="local1" set-xml-id="copied1"/></copy>
  <ext1><xi:include href="defs.xml" fragid="element(/1/2)" set-xml-id="" xila:role="featured" app:tag="v1"/></ext1>
</doc>"#;

    let opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        ..XmlIncludeOptions::default()
    };
    let out = XmlIncludeProcessor::process_str(std::str::from_utf8(xml).unwrap_or(""), &opts);
    assert!(out.is_ok(), "{out:?}");
    let Ok(s) = out else { return };
    let text = s.as_str();
    assert!(text.contains(r#"xml:id="copied1""#), "{text}");
    assert!(text.contains("Beta"), "{text}");
    assert!(text.contains(r#"role="featured""#), "{text}");
    assert!(text.contains(r#"app:tag="v1""#), "{text}");
    assert!(!text.contains(r#"xml:id="second""#), "{text}");
}

#[test]
fn rejects_ssrf_schemes_path_traversal_cycles_dtds_and_quota_exhaustion() {
    let mut resolver = InMemoryIncludeResolver::new();
    resolver.insert_bytes(
        "a.xml",
        br#"<a xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="b.xml"/></a>"#,
    );
    resolver.insert_bytes(
        "b.xml",
        br#"<b xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="a.xml"/></b>"#,
    );
    resolver.insert_bytes("dtd.xml", b"<!DOCTYPE x><x/>");
    resolver.insert(
        "big.xml",
        XmlIncludeResource::from_bytes(b"<x>01234567890123456789</x>"),
    );

    let opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        base_uri: "dir/root.xml".to_owned(),
        ..XmlIncludeOptions::default()
    };

    // SSRF scheme rejected by default.
    let ssrf =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="http://169.254.169.254/latest"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(ssrf, &opts)
            .err()
            .map(|e| e.message),
        Some(XINCLUDE_URI_POLICY_MESSAGE)
    );
    let file_ssrf =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(file_ssrf, &opts)
            .err()
            .map(|e| e.message),
        Some(XINCLUDE_URI_POLICY_MESSAGE)
    );

    // Path traversal escaping root rejected.
    let trav =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="../../etc/passwd"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(trav, &opts)
            .err()
            .map(|e| e.message),
        Some(XINCLUDE_URI_POLICY_MESSAGE)
    );

    // Cycle detected.
    let cycle_opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        ..XmlIncludeOptions::default()
    };
    let cyc =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="a.xml"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(cyc, &cycle_opts)
            .err()
            .map(|e| e.message),
        Some(XINCLUDE_CYCLE_MESSAGE)
    );

    // DTD prohibited inside included resource.
    let dtd_doc =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="dtd.xml"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(dtd_doc, &cycle_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DtdProhibited)
    );

    // max_resource_bytes enforced.
    let small_opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        max_resource_bytes: 10,
        ..XmlIncludeOptions::default()
    };
    let big_doc =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="big.xml"/></doc>"#;
    assert_eq!(
        XmlIncludeProcessor::process_bytes(big_doc, &small_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );
}
