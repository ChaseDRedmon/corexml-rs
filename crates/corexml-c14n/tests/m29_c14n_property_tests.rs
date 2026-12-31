//! M29 (#53) 8-group C14N property & relocation test suite across all 6 W3C C14N algorithms:
//! 1. Strict idempotency (`C14N(C14N(x)) == C14N(x)`)
//! 2. Streaming (`canonicalize_utf8`) vs DOM (`canonicalize_document`) parity
//! 3. Subtree relocation invariance under Exc-C14N 1.0 vs Inclusive C14N inheritance
//! 4. Large XML declaration (`> 256` bytes) parity
//! 5. BMP (`> U+DFFF`) vs Supplementary (`> U+FFFF`) Unicode code-point sorting
//! 6. C14N 1.1 `xml:base` URI join & dot-segment normalization (`xml:id` non-inheritance)
//! 7. CRLF/CR, attribute value normalization, and canonical entity escaping
//! 8. Comments, PIs, and enveloped `<ds:Signature>` exclusion

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_document,
    canonicalize_element, canonicalize_filtered_document, canonicalize_utf8, join_c14n11_uri,
};
use corexml_core::Utf8XmlReaderOptions;
use corexml_dom::{XmlDocument, XmlDocumentOptions};

const ALL_SIX_ALGS: [XmlCanonicalizationAlgorithm; 6] = [
    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments,
];

#[test]
fn group1_and_group2_idempotency_and_streaming_dom_parity_across_all_6_algorithms() {
    let docs = [
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<!-- leading comment -->\r\n",
            "<?target pi-before?>\n",
            "<a:Root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" xmlns=\"urn:def\" b:k=\"2\" a:k=\"1\" z=\"0\">",
            "<b:Child xmlns=\"\" xmlns:a=\"urn:a2\">",
            "<a:Leaf><![CDATA[x < y & z > w]]></a:Leaf>",
            "<!-- inner comment -->",
            "</b:Child>",
            "</a:Root>\n",
            "<?target pi-after?>",
            "<!-- trailing comment -->"
        ),
        concat!(
            "<Env xmlns:p=\"urn:p\" xmlns:q=\"urn:q\" xml:lang=\"en\" xml:space=\"preserve\">",
            "<p:Body xmlns:p=\"urn:p\" q:attr=\"val\twith\r\nws\">",
            "<Sub xmlns:unused=\"urn:unused\">hello &#xD;&#xA; world</Sub>",
            "</p:Body>",
            "</Env>"
        ),
    ];

    for xml in docs {
        let dom = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default()).unwrap();
        for alg in ALL_SIX_ALGS {
            let mut opts = XmlCanonicalizationOptions::new(alg);
            if alg.is_exclusive() {
                opts = opts
                    .with_inclusive_namespace_prefixes(["#default", "a"])
                    .unwrap();
            }

            let stream_1 =
                canonicalize_utf8(xml.as_bytes(), &opts, Utf8XmlReaderOptions::default()).unwrap();
            let dom_1 = canonicalize_document(&dom, &opts).unwrap();
            assert_eq!(
                stream_1.as_slice(),
                dom_1.as_slice(),
                "streaming vs DOM mismatch for {alg:?}"
            );

            // Idempotency: C14N(C14N(x)) == C14N(x)
            let stream_2 =
                canonicalize_utf8(stream_1.as_slice(), &opts, Utf8XmlReaderOptions::default())
                    .unwrap();
            assert_eq!(
                stream_2.as_slice(),
                stream_1.as_slice(),
                "idempotency failed for {alg:?}"
            );
        }
    }
}

#[test]
fn group3_exc_c14n_subtree_relocation_invariance_vs_inclusive_inheritance() {
    let payload = r#"<p:Payload xmlns:p="urn:pay" id="target"><p:Item>42</p:Item></p:Payload>"#;
    let env_a = format!(
        r#"<a:WrapA xmlns:a="urn:a" xmlns:unused1="urn:u1" xmlns="urn:def-a">{payload}</a:WrapA>"#
    );
    let env_b = format!(
        r#"<b:WrapB xmlns:b="urn:b" xmlns:unused2="urn:u2" xmlns:unused3="urn:u3">{payload}</b:WrapB>"#
    );

    let dom_a = XmlDocument::parse(env_a.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let dom_b = XmlDocument::parse(env_b.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let el_a = dom_a
        .root()
        .first_child_element("Payload", "urn:pay")
        .unwrap();
    let el_b = dom_b
        .root()
        .first_child_element("Payload", "urn:pay")
        .unwrap();

    // Exclusive C14N 1.0 MUST produce byte-for-byte identical canonical form regardless of wrapper.
    for alg in [
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments,
    ] {
        let opts = XmlCanonicalizationOptions::new(alg);
        let ca = canonicalize_element(el_a, &opts).unwrap();
        let cb = canonicalize_element(el_b, &opts).unwrap();
        assert_eq!(ca.as_slice(), cb.as_slice());
        assert!(
            !std::str::from_utf8(ca.as_slice())
                .unwrap()
                .contains("unused1")
        );
        assert!(
            !std::str::from_utf8(ca.as_slice())
                .unwrap()
                .contains("unused2")
        );
    }

    // Inclusive C14N 1.0 & 1.1 MUST inherit ancestor namespace declarations.
    for alg in [
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    ] {
        let opts = XmlCanonicalizationOptions::new(alg);
        let ca = canonicalize_element(el_a, &opts).unwrap();
        let cb = canonicalize_element(el_b, &opts).unwrap();
        assert_ne!(ca.as_slice(), cb.as_slice());
        assert!(
            std::str::from_utf8(ca.as_slice())
                .unwrap()
                .contains("xmlns:unused1=\"urn:u1\"")
        );
        assert!(
            std::str::from_utf8(cb.as_slice())
                .unwrap()
                .contains("xmlns:unused2=\"urn:u2\"")
        );
    }
}

#[test]
fn group4_large_xml_declaration_over_256_bytes_canonicalizes_identically() {
    let pad = " ".repeat(320);
    let large_decl_xml = format!(
        "<?xml{pad}version=\"1.0\"{pad}encoding=\"UTF-8\"{pad}standalone=\"yes\"?><Doc xmlns:x=\"urn:x\"><x:V>ok</x:V></Doc>"
    );
    let small_decl_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Doc xmlns:x=\"urn:x\"><x:V>ok</x:V></Doc>";

    assert!(large_decl_xml.find("?>").unwrap() > 256);

    let dom_large =
        XmlDocument::parse(large_decl_xml.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let dom_small =
        XmlDocument::parse(small_decl_xml.as_bytes(), XmlDocumentOptions::default()).unwrap();

    for alg in ALL_SIX_ALGS {
        let opts = XmlCanonicalizationOptions::new(alg);
        let s_large = canonicalize_utf8(
            large_decl_xml.as_bytes(),
            &opts,
            Utf8XmlReaderOptions::default(),
        )
        .unwrap();
        let s_small = canonicalize_utf8(
            small_decl_xml.as_bytes(),
            &opts,
            Utf8XmlReaderOptions::default(),
        )
        .unwrap();
        let d_large = canonicalize_document(&dom_large, &opts).unwrap();
        let d_small = canonicalize_document(&dom_small, &opts).unwrap();
        assert_eq!(s_large.as_slice(), s_small.as_slice());
        assert_eq!(d_large.as_slice(), d_small.as_slice());
        assert_eq!(s_large.as_slice(), d_large.as_slice());
    }
}

#[test]
fn group5_bmp_above_dfff_sorts_before_supplementary_code_points() {
    // Under UTF-16 code-unit sorting, U+10000 (surrogate 0xD800 0xDC00) wrongly sorts BEFORE
    // U+E000 / U+FF21. Under W3C C14N (Unicode code-point / UTF-8 byte order), BMP > U+DFFF
    // MUST sort strictly BEFORE supplementary U+10000 / U+1F600!
    let xml = concat!(
        "<Root ",
        "xmlns:s=\"urn:\u{1F600}\" ",
        "xmlns:b=\"urn:\u{FF21}\" ",
        "xmlns:p=\"urn:\u{E000}\" ",
        "s:a=\"sup\" ",
        "b:a=\"bmp-ff21\" ",
        "p:a=\"bmp-e000\"/>"
    );

    let dom = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default()).unwrap();
    for alg in ALL_SIX_ALGS {
        let opts = XmlCanonicalizationOptions::new(alg);
        let stream_out =
            canonicalize_utf8(xml.as_bytes(), &opts, Utf8XmlReaderOptions::default()).unwrap();
        let dom_out = canonicalize_document(&dom, &opts).unwrap();
        assert_eq!(stream_out.as_slice(), dom_out.as_slice());

        let text = std::str::from_utf8(stream_out.as_slice()).unwrap();
        let pos_p = text.find("p:a=\"bmp-e000\"").unwrap();
        let pos_b = text.find("b:a=\"bmp-ff21\"").unwrap();
        let pos_s = text.find("s:a=\"sup\"").unwrap();
        assert!(
            pos_p < pos_b && pos_b < pos_s,
            "wrong code-point attribute order for {alg:?}: {text}"
        );
    }
}

#[test]
fn group6_c14n11_xml_base_join_and_xml_id_non_inheritance() {
    assert_eq!(
        join_c14n11_uri("http://example.org/a/b/c", "../d/./e").as_str(),
        "http://example.org/a/d/e"
    );

    let xml = concat!(
        "<Root xml:base=\"http://example.org/a/b/\" xml:lang=\"en\" xml:id=\"root-id\">",
        "<Mid xml:base=\"sub/dir/\">",
        "<Leaf xml:base=\"../leaf.xml\">ok</Leaf>",
        "</Mid>",
        "</Root>"
    );
    let dom = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let leaf = dom
        .root()
        .first_child_element("Mid", "")
        .unwrap()
        .first_child_element("Leaf", "")
        .unwrap();

    // Subset containing ONLY <Leaf> omits <Root> and <Mid>.
    let mut visible = HashSet::new();
    visible.insert(leaf.node_id());

    let c14n11 = canonicalize_filtered_document(
        &dom,
        &visible,
        false,
        &XmlCanonicalizationOptions::new(
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
        ),
    )
    .unwrap();
    let c14n11_str = std::str::from_utf8(c14n11.as_slice()).unwrap();
    // C14N 1.1 MUST join ancestor xml:base and inherit xml:lang, while NOT inheriting xml:id!
    assert!(
        c14n11_str.contains("xml:base=\"http://example.org/a/b/sub/leaf.xml\""),
        "expected joined xml:base in C14N 1.1 output: {c14n11_str}"
    );
    assert!(c14n11_str.contains("xml:lang=\"en\""));
    assert!(
        !c14n11_str.contains("xml:id=\"root-id\""),
        "xml:id MUST NOT be inherited in C14N 1.1: {c14n11_str}"
    );
}

#[test]
fn group7_and_group8_normalization_comments_and_enveloped_signature_exclusion() {
    let xml = concat!(
        "<Doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" a=\"1\t2\r\n3&quot;&lt;&amp;\">",
        "<!-- keep-or-drop -->",
        "<Body>line1\r\nline2\rline3 &lt;&gt;&amp; &#xD;</Body>",
        "<ds:Signature><ds:SignedInfo/></ds:Signature>",
        "</Doc>"
    );

    let without_comments = canonicalize_utf8(
        xml.as_bytes(),
        &XmlCanonicalizationOptions::new(
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        )
        .with_exclude_enveloped_signature(true),
        Utf8XmlReaderOptions::default(),
    )
    .unwrap();
    let s_no = std::str::from_utf8(without_comments.as_slice()).unwrap();
    assert!(!s_no.contains("keep-or-drop"));
    assert!(!s_no.contains("Signature"));
    assert!(s_no.contains("a=\"1 2 3&quot;&lt;&amp;\""));
    assert!(s_no.contains("line1\nline2\nline3 &lt;&gt;&amp; &#xD;"));

    let with_comments = canonicalize_utf8(
        xml.as_bytes(),
        &XmlCanonicalizationOptions::new(XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments)
            .with_exclude_enveloped_signature(true),
        Utf8XmlReaderOptions::default(),
    )
    .unwrap();
    let s_yes = std::str::from_utf8(with_comments.as_slice()).unwrap();
    assert!(s_yes.contains("<!-- keep-or-drop -->"));
    assert!(!s_yes.contains("Signature"));
}
