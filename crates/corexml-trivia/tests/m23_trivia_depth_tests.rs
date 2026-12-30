//! M23 depth parity tests for `corexml-trivia`: full contiguous syntax tree partitioning,
//! declaration/CDATA/comment/PI/whitespace spans, namespace & indent helpers, FIFO multi-insert,
//! empty-span conflict rejection, structured writer insertions, and strict XML 1.0 escaping.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_trivia::{
    TriviaFailureKind, XmlSpanPatcher, XmlTriviaDocument, XmlTriviaNodeKind, XmlTriviaOptions,
};

#[test]
fn contiguous_lossless_trivia_nodes_and_helpers() {
    let src = b"\xEF\xBB\xBF<?xml version='1.0' encoding=\"utf-8\" standalone='yes'?>\r\n<!-- prolog -->\n<?target data?>\n<ns:Root xmlns:ns=\"urn:test:ns\" a = 'x &amp; &#xA;y'  >\n  <Child>hello <![CDATA[<raw>]]> world</Child>\n  <Empty  />\n</ns:Root><!-- epilog -->\n";
    let doc = XmlTriviaDocument::parse(src, XmlTriviaOptions::default()).unwrap();
    assert!(doc.has_utf8_bom());
    assert_eq!(doc.raw_bytes(), src);
    assert!(doc.to_xml_string().unwrap().starts_with("<?xml "));

    let decl = doc.declaration().unwrap();
    assert_eq!(doc.slice(decl.version_span).unwrap(), b"1.0");
    assert_eq!(decl.version_quote_byte, b'\'');
    assert_eq!(doc.slice(decl.encoding_span.unwrap()).unwrap(), b"utf-8");
    assert_eq!(decl.encoding_quote_byte, Some(b'"'));
    assert_eq!(doc.slice(decl.standalone_span.unwrap()).unwrap(), b"yes");

    // Verify 100% contiguous byte coverage of document_nodes() after BOM.
    let mut cursor = 3usize;
    for node in doc.document_nodes() {
        assert_eq!(node.full_span.start, cursor);
        cursor = node.full_span.end();
    }
    assert_eq!(cursor, src.len());

    let root = doc.root().unwrap();
    assert_eq!(doc.element_depth(root.index), Some(1));
    assert_eq!(
        doc.element_namespace_uri(root.index).unwrap().as_deref(),
        Some("urn:test:ns")
    );
    assert_eq!(
        doc.decoded_attr_value(root.index, "a").unwrap().as_deref(),
        Some("x & \ny")
    );
    let attr_det = doc.attr_detail(root.index, "a").unwrap();
    assert_eq!(doc.slice(attr_det.equals_trivia_span).unwrap(), b" = ");
    assert_eq!(
        doc.slice(doc.open_tag_closing_trivia_span(root.index).unwrap())
            .unwrap(),
        b"  "
    );

    let child = doc.find_child(root.index, "Child").unwrap();
    assert_eq!(doc.detect_leading_indent(child.index, "", true), "  ");
    assert_eq!(doc.inner_text(child.index).unwrap(), "hello <raw> world");
    assert!(
        doc.child_nodes(child.index)
            .iter()
            .any(|n| n.kind == XmlTriviaNodeKind::CData)
    );

    let empty = doc.find_child(root.index, "Empty").unwrap();
    assert_eq!(
        doc.slice(doc.open_tag_closing_trivia_span(empty.index).unwrap())
            .unwrap(),
        b"  "
    );
}

#[test]
fn multi_insert_fifo_empty_span_conflict_and_structured_writer() {
    let src = b"<R><A></A><B  /></R>";
    let doc = XmlTriviaDocument::parse(src, XmlTriviaOptions::default()).unwrap();
    let root = doc.root().unwrap();
    let a = doc.find_child(root.index, "A").unwrap();
    let b = doc.find_child(root.index, "B").unwrap();

    // Two replacements on the same empty span (<A></A>) MUST fail with OverlappingEdit.
    let mut conflict = XmlSpanPatcher::new(&doc);
    conflict.replace_element_text(a.index, "first").unwrap();
    conflict.replace_element_text(a.index, "second").unwrap();
    assert_eq!(
        conflict.apply().unwrap_err().kind,
        TriviaFailureKind::OverlappingEdit
    );

    // FIFO multi-insert + structured writer + attribute insertion preserving closing trivia.
    let mut patcher = XmlSpanPatcher::new(&doc);
    patcher
        .insert_before_element(b.index, "<Pre1/>")
        .unwrap()
        .insert_before_element_with(b.index, |w| {
            w.write_start_element("Pre2")?;
            w.write_attribute("k", "v&1")?;
            w.write_text("ok")?;
            w.write_end_element()
        })
        .unwrap()
        .set_attribute(b.index, "first", "1")
        .unwrap()
        .set_attribute(b.index, "second", "2\t\n")
        .unwrap()
        .replace_element_text(a.index, "val\r")
        .unwrap();

    let patched = patcher.to_xml_string().unwrap();
    assert_eq!(
        patched,
        "<R><A>val&#xD;</A><Pre1/><Pre2 k=\"v&amp;1\">ok</Pre2><B first=\"1\" second=\"2&#x9;&#xA;\"  /></R>"
    );

    // Invalid XML 1.0 NUL char rejected; duplicate added attribute rejected; depth limit enforced.
    let mut bad = XmlSpanPatcher::new(&doc);
    assert_eq!(
        bad.replace_element_text(a.index, "bad\0char")
            .unwrap_err()
            .kind,
        TriviaFailureKind::InvalidFragment
    );
    bad.set_attribute(b.index, "dup", "1").unwrap();
    assert_eq!(
        bad.set_attribute(b.index, "dup", "2").unwrap_err().kind,
        TriviaFailureKind::OverlappingEdit
    );

    let tight_doc = XmlTriviaDocument::parse(
        b"<R><A/></R>",
        XmlTriviaOptions {
            max_depth: 2,
            ..XmlTriviaOptions::default()
        },
    )
    .unwrap();
    let tight_a = tight_doc
        .find_child(tight_doc.root().unwrap().index, "A")
        .unwrap();
    let mut depth_patcher = XmlSpanPatcher::new(&tight_doc);
    assert_eq!(
        depth_patcher
            .insert_child_xml(tight_a.index, "<TooDeep/>")
            .unwrap_err()
            .kind,
        TriviaFailureKind::LimitExceeded
    );
}
