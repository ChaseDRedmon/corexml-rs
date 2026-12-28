//! Integration tests for `corexml-trivia`: lossless round-trip and minimal-diff span patching.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_trivia::{TriviaFailureKind, XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};

#[test]
fn lossless_roundtrip_and_minimal_diff_patching() {
    let src = b"\xEF\xBB\xBF<?xml version='1.0'  encoding=\"UTF-8\"?>\r\n<!-- keep me -->\n<Project Sdk='Microsoft.NET.Sdk'><?pi data?><PropertyGroup><Version>1.0.0</Version><Note>a &#38; b</Note><Empty/></PropertyGroup></Project>\r\n";
    let doc = XmlTriviaDocument::parse(src, XmlTriviaOptions::default()).unwrap();
    assert_eq!(doc.raw_bytes(), src);

    let root = doc.root().unwrap();
    let pg = doc.find_child(root.index, "PropertyGroup").unwrap();
    let ver = doc.find_child(pg.index, "Version").unwrap();
    let empty = doc.find_child(pg.index, "Empty").unwrap();

    let mut patcher = XmlSpanPatcher::new(&doc);
    patcher
        .set_attribute(root.index, "Sdk", "Custom.Sdk")
        .unwrap()
        .replace_element_text(ver.index, "2.0.0 <rc>")
        .unwrap()
        .replace_element_text(empty.index, "filled")
        .unwrap()
        .insert_child_xml(pg.index, "<Added>1</Added>")
        .unwrap();
    let out = patcher.apply().unwrap();
    let out_bytes = out.as_slice();
    assert!(out_bytes.starts_with(
        b"\xEF\xBB\xBF<?xml version='1.0'  encoding=\"UTF-8\"?>\r\n<!-- keep me -->\n"
    ));
    let s = std::str::from_utf8(out_bytes).unwrap();
    assert!(s.contains("Sdk='Custom.Sdk'")); // single quotes preserved!
    assert!(s.contains("<Version>2.0.0 &lt;rc&gt;</Version>"));
    assert!(s.contains("<Note>a &#38; b</Note>")); // untouched entity spelling preserved!
    assert!(s.contains("<Empty>filled</Empty>"));
    assert!(s.contains("<Added>1</Added>"));
}

#[test]
fn rejects_overlapping_edits_and_dtd_fragments() {
    let doc = XmlTriviaDocument::parse(b"<R><A>1</A></R>", XmlTriviaOptions::default()).unwrap();
    let root = doc.root().unwrap();
    let a = doc.find_child(root.index, "A").unwrap();
    let mut patcher = XmlSpanPatcher::new(&doc);
    patcher.replace_element_raw_xml(root.index, "<R/>").unwrap();
    patcher.replace_element_text(a.index, "2").unwrap();
    assert_eq!(
        patcher.apply().unwrap_err().kind,
        TriviaFailureKind::OverlappingEdit
    );

    let mut p2 = XmlSpanPatcher::new(&doc);
    assert_eq!(
        p2.insert_child_xml(root.index, "<!DOCTYPE x><x/>")
            .unwrap_err()
            .kind,
        TriviaFailureKind::DtdProhibited
    );
    assert_eq!(
        p2.insert_child_xml(root.index, "<unclosed>")
            .unwrap_err()
            .kind,
        TriviaFailureKind::InvalidFragment
    );
}
