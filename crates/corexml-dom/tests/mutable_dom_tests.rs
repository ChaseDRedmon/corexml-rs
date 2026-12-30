//! Integration tests for mutable DOM (`XmlDocumentNode`, `XmlElementNode`, `deep_equals`) and
//! `XmlDocument::parse_with_xinclude`.

use corexml_core::{
    InMemoryIncludeResolver, Utf8XmlWriterOptions, XmlIncludeOptions, XmlProcessingFailureKind,
};
use corexml_dom::{
    XmlChildNode, XmlDeclarationNode, XmlDocument, XmlDocumentChild, XmlDocumentNode,
    XmlDocumentOptions, XmlElementNode,
};

#[test]
fn document_node_roundtrips_declaration_prolog_root_and_epilog() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><!--prolog--><?app start?><root a="1"><child>hi</child></root><!--epilog--><?app end?>"#;
    let doc_node = XmlDocumentNode::parse(xml, XmlDocumentOptions::default());
    assert!(doc_node.is_ok(), "{doc_node:?}");
    let Ok(mut doc_node) = doc_node else { return };

    assert_eq!(
        doc_node.declaration,
        Some(XmlDeclarationNode {
            version: "1.0".to_owned(),
            encoding: Some("UTF-8".to_owned()),
            standalone: Some("yes".to_owned()),
        })
    );
    assert_eq!(doc_node.prolog.len(), 2);
    assert_eq!(doc_node.epilog.len(), 2);

    // Edit root via query/editing APIs.
    if let Some(root) = doc_node.root.as_mut() {
        assert_eq!(root.attribute("a", None), Some("1"));
        assert!(root.try_set_attribute(None, "b", None, "2").is_ok());
        assert_eq!(root.child_elements().count(), 1);
        assert_eq!(root.text_content().as_str(), "hi");

        let added = XmlElementNode::try_new(None, "extra", None);
        assert!(added.is_ok(), "{added:?}");
        if let Ok(mut extra) = added {
            assert!(extra.set_text("world").is_ok());
            assert!(root.insert_child(1, XmlChildNode::Element(extra)).is_ok());
        }
        assert_eq!(root.descendants().len(), 2);
        assert_eq!(root.text_content().as_str(), "hiworld");
    }

    let serialized = doc_node.to_utf8_xml(Utf8XmlWriterOptions::default());
    assert!(serialized.is_ok(), "{serialized:?}");
    let Ok(buf) = serialized else { return };
    let reparsed = XmlDocumentNode::parse(buf.as_slice(), XmlDocumentOptions::default());
    assert!(reparsed.is_ok(), "{reparsed:?}");
    if let Ok(again) = reparsed {
        assert!(doc_node.deep_equals(&again));
    }
}

#[test]
fn validated_constructors_reject_breakouts_and_illegal_bindings() {
    assert_eq!(
        XmlChildNode::try_cdata("bad]]>cdata").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlChildNode::try_comment("bad--comment")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlChildNode::try_comment("trailing-").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlChildNode::try_processing_instruction("XML", "a=1")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlChildNode::try_processing_instruction("app", "bad?>")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlDocumentChild::try_processing_instruction("app", " leading-ws")
            .err()
            .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MalformedXml)
    );
    assert_eq!(
        XmlChildNode::try_text("ctrl\x07").err().map(|e| e.kind),
        Some(XmlProcessingFailureKind::IllegalCharacter)
    );
    assert!(XmlDeclarationNode::try_new("2.0", None, None).is_err());
    assert!(XmlDeclarationNode::try_new("1.0", None, Some("maybe")).is_err());

    let mut elem = XmlElementNode::new(None, "item".to_owned(), None);
    // Qualified attribute without prefix rejected.
    assert!(
        elem.try_set_attribute(None, "id", Some("urn:example"), "1")
            .is_err()
    );
    // xmlns attribute local name rejected.
    assert!(
        elem.try_set_attribute(None, "xmlns", None, "urn:x")
            .is_err()
    );
    // Out-of-bounds insert/replace rejected without panic.
    assert!(
        elem.insert_child(5, XmlChildNode::Element(elem.clone()))
            .is_err()
    );
    assert!(
        elem.replace_child(0, XmlChildNode::Element(elem.clone()))
            .is_err()
    );
    assert!(elem.remove_child(0).is_none());
}

#[test]
fn deep_equals_ignores_prefixes_and_attr_order_and_coalesces_text() {
    let xml_a = r#"<p:root xmlns:p="urn:ns" a="1" b="2"><p:child>hello world</p:child></p:root>"#;
    let xml_b = r#"<q:root xmlns:q="urn:ns" b="2" a="1"><q:child>hello world</q:child></q:root>"#;
    let xml_c = r#"<q:root xmlns:q="urn:ns" b="2" a="9"><q:child>hello world</q:child></q:root>"#;

    let doc_a = XmlDocument::parse_str(xml_a, XmlDocumentOptions::default());
    let doc_b = XmlDocument::parse_str(xml_b, XmlDocumentOptions::default());
    let doc_c = XmlDocument::parse_str(xml_c, XmlDocumentOptions::default());
    assert!(doc_a.is_ok() && doc_b.is_ok() && doc_c.is_ok());
    let (Ok(doc_a), Ok(doc_b), Ok(doc_c)) = (doc_a, doc_b, doc_c) else {
        return;
    };

    assert!(doc_a.root().deep_equals(doc_b.root()));
    assert!(!doc_a.root().deep_equals(doc_c.root()));

    let node_a = doc_a.to_document_node(64);
    assert!(node_a.is_ok(), "{node_a:?}");
    let Ok(mut node_a) = node_a else { return };
    if let Some(root_a) = node_a.root.as_mut() {
        assert!(root_a.deep_equals_view(doc_b.root()));
        // Split child text into two adjacent Text nodes — deep_equals must still coalesce them!
        if let Some(XmlChildNode::Element(child)) = root_a.children.first_mut() {
            child.clear_children();
            if let Ok(t1) = XmlChildNode::try_text("hello ") {
                child.add_child(t1);
            }
            if let Ok(t2) = XmlChildNode::try_text("world") {
                child.add_child(t2);
            }
        }
        assert!(root_a.deep_equals_view(doc_b.root()));
        if let Ok(node_b) = doc_b.root().to_element_node(64) {
            assert!(root_a.deep_equals(&node_b));
        }
    }
}

#[test]
fn parse_with_xinclude_builds_row_arena_document() {
    let mut resolver = InMemoryIncludeResolver::new();
    resolver.insert_bytes("part.xml", br#"<item id="p1">Included</item>"#);

    let root =
        br#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="part.xml"/></doc>"#;
    let inc_opts = XmlIncludeOptions {
        resolver: Some(&resolver),
        ..XmlIncludeOptions::default()
    };
    let doc = XmlDocument::parse_with_xinclude(root, &inc_opts, XmlDocumentOptions::default());
    assert!(doc.is_ok(), "{doc:?}");
    if let Ok(doc) = doc {
        assert_eq!(doc.root().local_name(), "doc");
        assert_eq!(
            doc.root()
                .first_child_element("item", "")
                .map(|e| e.inner_text().as_str().to_owned())
                .as_deref(),
            Some("Included")
        );
    }
}
