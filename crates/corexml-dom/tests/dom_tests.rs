//! Comprehensive tests for `corexml-dom`: navigation, raw slices, quotas, `xml:id`,
//! cross-prefix security ID duplicate detection, subtree replay, owned mutation, and deep nesting.

use corexml_core::{
    Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, Xml10Edition,
    XmlProcessingFailureKind,
};
use corexml_dom::{
    WSU_NS_URI, XmlChildNode, XmlDocument, XmlDocumentOptions, XmlDomNodeKind, XmlElementNode,
    XmlIdAttributeRule, XmlIdErrorKind, XmlIdProcessingMode,
};

#[test]
fn navigation_namespaces_and_inner_text() {
    let xml = r#"<?xml version="1.0"?><!--prolog--><?app data="1"?><p:Root xmlns:p="urn:root" xmlns:a="urn:a" a:k="v1" bare="b1"><Child xmlns="urn:default">hi<![CDATA[<raw>]]>   </Child><Empty/><p:Leaf>end</p:Leaf></p:Root><!--epilog-->"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok(), "parse failed: {:?}", doc.err());
    let Some(doc) = doc.ok() else {
        return;
    };

    assert!(doc.xml_declaration().is_some());
    let top_kinds: Vec<XmlDomNodeKind> = doc.document_nodes().map(|n| n.kind()).collect();
    assert_eq!(
        top_kinds,
        vec![
            XmlDomNodeKind::Comment,
            XmlDomNodeKind::ProcessingInstruction,
            XmlDomNodeKind::Element,
            XmlDomNodeKind::Comment,
        ]
    );

    let root = doc.root();
    assert_eq!(root.prefix(), "p");
    assert_eq!(root.local_name(), "Root");
    assert_eq!(root.qname(), "p:Root");
    assert_eq!(root.namespace_uri(), "urn:root");
    assert!(root.parent().is_none());
    assert!(root.has_attributes());
    assert_eq!(root.attribute("k", "urn:a"), Some("v1"));
    assert_eq!(root.attribute("bare", ""), Some("b1"));
    assert_eq!(root.attribute("bare", "urn:root"), None);

    let child_names: Vec<&str> = root.child_elements().map(|e| e.local_name()).collect();
    assert_eq!(child_names, vec!["Child", "Empty", "Leaf"]);

    let desc_names: Vec<&str> = root.descendants(false).map(|e| e.local_name()).collect();
    assert_eq!(desc_names, vec!["Child", "Empty", "Leaf"]);

    let child_opt = root.first_child_element("Child", "urn:default");
    assert!(child_opt.is_some(), "missing Child element");
    let Some(child) = child_opt else {
        return;
    };
    assert_eq!(child.parent(), Some(root));
    assert_eq!(child.inner_text().as_str(), "hi<raw>   ");

    let in_scope = child.in_scope_namespaces();
    assert!(in_scope.contains(&("p", "urn:root")));
    assert!(in_scope.contains(&("a", "urn:a")));
    assert!(in_scope.contains(&("", "urn:default")));
    assert!(in_scope.iter().any(|(p, _)| *p == "xml"));
}

#[test]
fn raw_utf8_slice_and_quote_aware_start_tag_end_offset() {
    let xml = r#"<Root attr="a>b'c"><Self close="x>y"/></Root>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };

    let root = doc.root();
    assert_eq!(root.raw_utf8_slice(), xml.as_bytes());
    let start_end = root.start_tag_end_offset();
    assert_eq!(
        doc.raw_utf8().get(..start_end),
        Some(b"<Root attr=\"a>b'c\">".as_slice())
    );

    let self_opt = root.first_child_element("Self", "");
    assert!(self_opt.is_some(), "missing Self element");
    let Some(self_el) = self_opt else {
        return;
    };
    assert_eq!(self_el.raw_utf8_slice(), br#"<Self close="x>y"/>"#);
    assert_eq!(
        self_el.start_tag_end_offset(),
        self_el.raw_utf8_start_offset() + self_el.raw_utf8_length()
    );
}

#[test]
fn quotas_and_dtd_ban_enforced() {
    let dtd = "<!DOCTYPE r [<!ELEMENT r ANY>]><r/>";
    assert_eq!(
        XmlDocument::parse_str(dtd, XmlDocumentOptions::default())
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DtdProhibited)
    );

    let tiny_bytes = XmlDocumentOptions {
        max_document_bytes: 5,
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str("<Root/>", tiny_bytes)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );

    let tiny_rows = XmlDocumentOptions {
        max_rows: 2,
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str("<r><a/><b/></r>", tiny_rows)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );

    let tiny_depth = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: 1,
            ..Utf8XmlReaderOptions::default()
        },
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str("<a><b/></a>", tiny_depth)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxDepthExceeded)
    );

    let tiny_attrs = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_attributes_per_element: 1,
            ..Utf8XmlReaderOptions::default()
        },
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str(r#"<r a="1" b="2"/>"#, tiny_attrs)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxAttributesExceeded)
    );

    let tiny_ns = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_namespace_declarations: 1,
            ..Utf8XmlReaderOptions::default()
        },
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str(r#"<r xmlns:a="urn:1" xmlns:b="urn:2"/>"#, tiny_ns)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded)
    );
}

#[test]
fn xml_id_modes_normalization_and_edition_rules() {
    let valid_xml = r#"<Root><A xml:id="  id-1  "/><B xml:id="id-2"/></Root>"#;
    let strict_opts = XmlDocumentOptions {
        xml_id_mode: XmlIdProcessingMode::Strict,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse_str(valid_xml, strict_opts);
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    assert!(doc.validate_xml_ids().is_valid());
    assert_eq!(
        doc.element_by_xml_id("id-1").map(|e| e.local_name()),
        Some("A")
    );
    assert_eq!(
        doc.element_by_xml_id("id-2").map(|e| e.local_name()),
        Some("B")
    );

    let dup_xml = r#"<Root><A xml:id="same"/><B xml:id=" same "/></Root>"#;
    assert_eq!(
        XmlDocument::parse_str(dup_xml, strict_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DuplicateAttribute)
    );

    let index_opts = XmlDocumentOptions {
        xml_id_mode: XmlIdProcessingMode::Index,
        ..XmlDocumentOptions::default()
    };
    let idx_doc = XmlDocument::parse_str(
        r#"<Root><A xml:id="bad id"/><B xml:id="ok"/><C xml:id="ok"/></Root>"#,
        index_opts,
    );
    assert!(idx_doc.is_ok());
    let Some(idx_doc) = idx_doc.ok() else {
        return;
    };
    let validation = idx_doc.validate_xml_ids();
    assert!(!validation.is_valid());
    let kinds: Vec<XmlIdErrorKind> = validation.errors.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![XmlIdErrorKind::InvalidNcName, XmlIdErrorKind::DuplicateId]
    );
    assert_eq!(
        idx_doc.element_by_xml_id("ok").map(|e| e.local_name()),
        Some("B")
    );

    // Supplementary Unicode NCName allowed in 5e, rejected in 4e.
    let supp_xml = "<Root xml:id=\"\u{10000}\"/>";
    let strict_4e = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            edition: Xml10Edition::Fourth,
            ..Utf8XmlReaderOptions::default()
        },
        xml_id_mode: XmlIdProcessingMode::Strict,
        ..XmlDocumentOptions::default()
    };
    assert_eq!(
        XmlDocument::parse_str(supp_xml, strict_4e)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert!(XmlDocument::parse_str(supp_xml, strict_opts).is_ok());
}

#[test]
fn cross_prefix_security_id_duplicate_rejection_and_max_ids_cap() {
    let opts = XmlDocumentOptions {
        reject_duplicate_security_ids: true,
        ..XmlDocumentOptions::default()
    };

    let cross_elem =
        format!(r#"<Env xmlns:wsu="{WSU_NS_URI}"><A Id="target"/><B wsu:Id="target"/></Env>"#);
    assert_eq!(
        XmlDocument::parse_str(&cross_elem, opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DuplicateAttribute)
    );

    let same_elem = r#"<Assertion ID="tok" AssertionID="tok"/>"#;
    assert_eq!(
        XmlDocument::parse_str(same_elem, opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DuplicateAttribute)
    );

    let mix_xml_id = r#"<Doc><A id="x1"/><B xml:id="x1"/></Doc>"#;
    assert_eq!(
        XmlDocument::parse_str(mix_xml_id, opts)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DuplicateAttribute)
    );

    let unique =
        format!(r#"<Env xmlns:wsu="{WSU_NS_URI}"><A Id="a1"/><B ID="b2"/><C wsu:Id="c3"/></Env>"#);
    let doc = XmlDocument::parse_str(&unique, opts);
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    assert_eq!(
        doc.resolve_unique_id("c3", XmlIdAttributeRule::ALL_SECURITY_ID_RULES, 10)
            .ok()
            .flatten()
            .map(|e| e.local_name()),
        Some("C")
    );
    assert_eq!(
        doc.validate_unique_ids(XmlIdAttributeRule::ALL_SECURITY_ID_RULES, 2)
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );
}

#[test]
fn subtree_write_to_preserves_inherited_namespaces_and_roundtrips() {
    let xml =
        r#"<Outer xmlns:p="urn:p" xmlns:q="urn:q"><p:Inner q:attr="val">hello</p:Inner></Outer>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let inner_opt = doc.root().first_child_element("Inner", "urn:p");
    assert!(inner_opt.is_some(), "missing Inner element");
    let Some(inner) = inner_opt else {
        return;
    };

    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    assert!(inner.write_to(&mut writer).is_ok());
    let buf = writer.finish();
    assert!(buf.is_ok());
    let Some(buf) = buf.ok() else {
        return;
    };

    let reparsed = XmlDocument::parse(buf.as_slice(), XmlDocumentOptions::default());
    assert!(reparsed.is_ok(), "reparse failed: {:?}", reparsed.err());
    let Some(reparsed) = reparsed.ok() else {
        return;
    };
    assert_eq!(reparsed.root().namespace_uri(), "urn:p");
    assert_eq!(reparsed.root().attribute("attr", "urn:q"), Some("val"));
    assert_eq!(reparsed.root().inner_text().as_str(), "hello");
}

#[test]
fn owned_element_node_mutation_and_deep_nesting_iterative() {
    let doc = XmlDocument::parse_str(
        r#"<Root xmlns:x="urn:x"><x:Item id="1">old</x:Item></Root>"#,
        XmlDocumentOptions::default(),
    );
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let owned = doc.root().to_element_node(64);
    assert!(owned.is_ok());
    let Some(mut owned) = owned.ok() else {
        return;
    };
    owned.set_attribute(None, "added", None, "yes");
    owned.add_child(XmlChildNode::Element(
        XmlElementNode::new(None, "Extra".to_owned(), None).with_namespace(None, "urn:e"),
    ));
    let out = owned.to_utf8_xml(Utf8XmlWriterOptions::default());
    assert!(out.is_ok(), "serialize failed: {:?}", out.err());
    let Some(out) = out.ok() else {
        return;
    };
    let reparsed = XmlDocument::parse(out.as_slice(), XmlDocumentOptions::default());
    assert!(reparsed.is_ok());
    let Some(reparsed) = reparsed.ok() else {
        return;
    };
    assert_eq!(reparsed.root().attribute("added", ""), Some("yes"));
    assert!(
        reparsed
            .root()
            .first_child_element("Extra", "urn:e")
            .is_some()
    );

    // Depth 200 parsed, navigated, serialized, and materialized strictly iteratively.
    let mut deep = String::new();
    for _ in 0..200 {
        deep.push_str("<a>");
    }
    deep.push('z');
    for _ in 0..200 {
        deep.push_str("</a>");
    }
    let deep_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: 256,
            ..Utf8XmlReaderOptions::default()
        },
        ..XmlDocumentOptions::default()
    };
    let deep_doc = XmlDocument::parse_str(&deep, deep_opts);
    assert!(deep_doc.is_ok());
    let Some(deep_doc) = deep_doc.ok() else {
        return;
    };
    assert_eq!(deep_doc.root().descendants(true).count(), 200);
    assert_eq!(deep_doc.root().inner_text().as_str(), "z");
    assert!(deep_doc.root().to_element_node(256).is_ok());
}

#[test]
fn has_processing_instructions_detects_prolog_nested_and_epilog_pis() {
    let clean = XmlDocument::parse_str(
        r#"<?xml version="1.0" encoding="UTF-8"?><Root><Child>ok</Child></Root>"#,
        XmlDocumentOptions::default(),
    );
    assert!(clean.is_ok());
    assert!(!clean.is_ok_and(|d| d.has_processing_instructions()));

    for pi_xml in [
        "<?pi-prolog a=1?><Root/>",
        "<Root><?pi-nested a=1?></Root>",
        "<Root/><?pi-epilog a=1?>",
    ] {
        let doc = XmlDocument::parse_str(pi_xml, XmlDocumentOptions::default());
        assert!(doc.is_ok(), "failed to parse {pi_xml}: {:?}", doc.err());
        assert!(
            doc.is_ok_and(|d| d.has_processing_instructions()),
            "expected PI detection for {pi_xml}"
        );
    }
}
