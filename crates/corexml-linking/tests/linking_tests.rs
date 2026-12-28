//! Integration tests for `corexml-linking`: ID indexing, XPointer `element()`, XLink DAG
//! traversal/cycle/bomb guards, and SSRF policy checks including IPv4-mapped IPv6.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_linking::{
    AllowlistedLinkPolicy, DenyAllLinkPolicy, ExternalLinkPolicy, LinkingFailureKind, XLinkGraph,
    XLinkGraphOptions, XmlFragmentIndex, XmlIdAttrSpec,
};

#[test]
fn id_index_and_xpointer_element_resolution() {
    let xml = br#"<Root xmlns:gml="http://www.opengis.net/gml/3.2"><Item xml:id="i1"><Sub/><Target gml:id="g1"/></Item></Root>"#;
    let doc = XmlDocument::parse(xml, XmlDocumentOptions::default()).unwrap();
    let idx = XmlFragmentIndex::build(
        &doc,
        &[XmlIdAttrSpec {
            namespace_uri: "http://www.opengis.net/gml/3.2".to_owned(),
            local_name: "id".to_owned(),
        }],
    )
    .unwrap();
    assert_eq!(idx.len(), 2);
    assert!(idx.resolve_fragment(&doc, "#i1").unwrap().is_some());
    assert!(idx.resolve_fragment(&doc, "element(g1)").unwrap().is_some());
    let via_path = idx
        .resolve_fragment(&doc, "element(i1/2)")
        .unwrap()
        .unwrap();
    assert_eq!(doc.element(via_path).unwrap().local_name(), "Target");
    assert_eq!(
        idx.resolve_fragment(&doc, "element(/1/1/2)").unwrap(),
        Some(via_path)
    );

    // Duplicate ID rejected fail-closed.
    let dup = br#"<R><A xml:id="x"/><B xml:id="x"/></R>"#;
    let dup_doc = XmlDocument::parse(dup, XmlDocumentOptions::default()).unwrap();
    assert_eq!(
        XmlFragmentIndex::build(&dup_doc, &[]).unwrap_err().kind,
        LinkingFailureKind::DuplicateId
    );
}

#[test]
fn xlink_graph_traversal_cycle_and_diamond_bomb_guards() {
    let ok_xml = br##"<R xmlns:xl="http://www.w3.org/1999/xlink"><L xl:type="locator" xl:label="a" xl:href="#1"/><A xl:type="arc" xl:from="a" xl:to="b"/><A xl:type="arc" xl:from="b" xl:to="c"/></R>"##;
    let doc = XmlDocument::parse(ok_xml, XmlDocumentOptions::default()).unwrap();
    let g = XLinkGraph::parse(&doc, XLinkGraphOptions::default()).unwrap();
    assert_eq!(
        g.traverse_from("a", XLinkGraphOptions::default()).unwrap(),
        vec!["a", "b", "c"]
    );

    let cyc_xml = br#"<R xmlns:xl="http://www.w3.org/1999/xlink"><A xl:type="arc" xl:from="a" xl:to="b"/><A xl:type="arc" xl:from="b" xl:to="a"/></R>"#;
    let cyc_doc = XmlDocument::parse(cyc_xml, XmlDocumentOptions::default()).unwrap();
    let cyc_g = XLinkGraph::parse(&cyc_doc, XLinkGraphOptions::default()).unwrap();
    assert_eq!(
        cyc_g
            .traverse_from("a", XLinkGraphOptions::default())
            .unwrap_err()
            .kind,
        LinkingFailureKind::CycleDetected
    );

    // Diamond DAG explosion capped by max_visited_paths.
    let diamond = br#"<R xmlns:xl="http://www.w3.org/1999/xlink">
        <A xl:type="arc" xl:from="n0" xl:to="n1a"/><A xl:type="arc" xl:from="n0" xl:to="n1b"/>
        <A xl:type="arc" xl:from="n1a" xl:to="n2"/><A xl:type="arc" xl:from="n1b" xl:to="n2"/>
        <A xl:type="arc" xl:from="n2" xl:to="n3a"/><A xl:type="arc" xl:from="n2" xl:to="n3b"/>
    </R>"#;
    let ddoc = XmlDocument::parse(diamond, XmlDocumentOptions::default()).unwrap();
    let dg = XLinkGraph::parse(&ddoc, XLinkGraphOptions::default()).unwrap();
    let tight = XLinkGraphOptions {
        max_visited_paths: 4,
        ..XLinkGraphOptions::default()
    };
    assert_eq!(
        dg.traverse_from("n0", tight).unwrap_err().kind,
        LinkingFailureKind::LimitExceeded
    );
}

#[test]
fn ssrf_link_policy_blocks_private_metadata_and_mapped_ipv6() {
    assert_eq!(
        DenyAllLinkPolicy
            .check_link("https://example.org", None)
            .unwrap_err()
            .kind,
        LinkingFailureKind::ExternalLinkDenied
    );
    let policy = AllowlistedLinkPolicy::default().allow_host("api.example.org");
    assert!(
        policy
            .check_link(
                "https://api.example.org/resource",
                Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            )
            .is_ok()
    );
    assert_eq!(
        policy
            .check_link("javascript:alert(1)", None)
            .unwrap_err()
            .kind,
        LinkingFailureKind::ExternalLinkDenied
    );
    assert_eq!(
        policy
            .check_link(
                "https://api.example.org/r",
                Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            )
            .unwrap_err()
            .kind,
        LinkingFailureKind::SsrfBlocked
    );
    let mapped_meta = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe);
    assert_eq!(
        policy
            .check_link("https://api.example.org/r", Some(IpAddr::V6(mapped_meta)))
            .unwrap_err()
            .kind,
        LinkingFailureKind::SsrfBlocked
    );
    assert_eq!(
        policy
            .check_link(
                "https://api.example.org/r",
                Some(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))),
            )
            .unwrap_err()
            .kind,
        LinkingFailureKind::SsrfBlocked
    );
}
