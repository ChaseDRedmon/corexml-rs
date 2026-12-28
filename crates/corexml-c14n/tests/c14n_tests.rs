//! Conformance, security, streaming/DOM parity, and `proptest` idempotency tests for `corexml-c14n`.

use std::collections::HashSet;

use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_document,
    canonicalize_element, canonicalize_element_excluding_to_sink, canonicalize_filtered_document,
    canonicalize_utf8,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind, XmlVersion};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use proptest::prelude::*;

const ALL_ALGORITHMS: &[XmlCanonicalizationAlgorithm] = &[
    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments,
];

fn c14n_str(xml: &str, opts: &XmlCanonicalizationOptions) -> String {
    let out = canonicalize_utf8(xml.as_bytes(), opts, Utf8XmlReaderOptions::default());
    assert!(out.is_ok(), "canonicalize_utf8 failed: {:?}", out.err());
    let out = out.unwrap_or_default();
    std::str::from_utf8(out.as_slice()).unwrap_or("").to_owned()
}

#[test]
fn w3c_c14n10_escaping_sorting_empty_elements_and_prolog_epilog() {
    let xml = "<?xml version=\"1.0\"?>\n<!-- c1 -->\n<?pi-target  data?>\n<doc xmlns:b=\"urn:b\" xmlns:a=\"urn:a\" b:z=\"&apos;>&quot;&#x9;&#xA;&#xD;\" a:y=\"1\" bare=\"2\"><empty/><t><![CDATA[a<b&c>d]]>x\r\ny</t></doc>\n<?end?>\n<!-- c2 -->";
    let no_comments = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
    );
    let with_comments =
        XmlCanonicalizationOptions::new(XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments);

    let expected_no_comments = "<?pi-target data?>\n<doc xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" bare=\"2\" a:y=\"1\" b:z=\"'>&quot;&#x9;&#xA;&#xD;\"><empty></empty><t>a&lt;b&amp;c&gt;dx\ny</t></doc>\n<?end?>";
    assert_eq!(c14n_str(xml, &no_comments), expected_no_comments);

    let expected_with_comments = "<!-- c1 -->\n<?pi-target data?>\n<doc xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" bare=\"2\" a:y=\"1\" b:z=\"'>&quot;&#x9;&#xA;&#xD;\"><empty></empty><t>a&lt;b&amp;c&gt;dx\ny</t></doc>\n<?end?>\n<!-- c2 -->";
    assert_eq!(c14n_str(xml, &with_comments), expected_with_comments);

    // Streaming and DOM outputs match identically across all 6 algorithms.
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    if let Ok(doc) = doc {
        for &alg in ALL_ALGORITHMS {
            let opts = XmlCanonicalizationOptions::new(alg);
            let stream = canonicalize_utf8(xml.as_bytes(), &opts, Utf8XmlReaderOptions::default());
            let dom = canonicalize_document(&doc, &opts);
            assert!(stream.is_ok() && dom.is_ok());
            assert_eq!(
                stream.ok().as_ref().map(ScrubbedBuf::as_slice),
                dom.ok().as_ref().map(ScrubbedBuf::as_slice),
                "streaming/DOM mismatch for {alg:?}"
            );
        }
    }
}

#[test]
fn exc_c14n10_visibly_utilized_and_prefix_list() {
    let xml = r#"<n0:pdu xmlns:n0="urn:n0" xmlns:n1="urn:n1" xmlns="urn:default"><n1:elem1><n0:elem2 xmlns:n2="urn:n2" a="1">ok</n0:elem2></n1:elem1></n0:pdu>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let elem2_opt = doc
        .root()
        .first_child_element("elem1", "urn:n1")
        .and_then(|e| e.first_child_element("elem2", "urn:n0"));
    assert!(elem2_opt.is_some());
    let Some(elem2) = elem2_opt else {
        return;
    };

    // Without PrefixList: only n0 is visibly utilized (n1, n2, default omitted).
    let exc_plain = XmlCanonicalizationOptions::default();
    let out_plain = canonicalize_element(elem2, &exc_plain);
    assert_eq!(
        out_plain
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(r#"<n0:elem2 xmlns:n0="urn:n0" a="1">ok</n0:elem2>"#)
    );

    // With PrefixList ["#default", "n1"]: default and n1 emitted alongside n0, n2 still omitted.
    let exc_pref =
        XmlCanonicalizationOptions::default().with_inclusive_namespace_prefixes(["n1", "#default"]);
    assert!(exc_pref.is_ok());
    let Some(exc_pref) = exc_pref.ok() else {
        return;
    };
    let out_pref = canonicalize_element(elem2, &exc_pref);
    assert_eq!(
        out_pref
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(
            r#"<n0:elem2 xmlns="urn:default" xmlns:n0="urn:n0" xmlns:n1="urn:n1" a="1">ok</n0:elem2>"#
        )
    );
}

#[test]
fn c14n10_vs_c14n11_subtree_xml_attribute_inheritance_and_base_fixup() {
    let xml = r#"<doc xml:id="root-id" xml:lang="en" xml:space="preserve" xml:base="http://example.org/a/b/c/"><mid xml:base="../d/"><target xml:base="e.xml#frag">hi</target></mid></doc>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let target_opt = doc
        .root()
        .first_child_element("mid", "")
        .and_then(|m| m.first_child_element("target", ""));
    assert!(target_opt.is_some());
    let Some(target) = target_opt else {
        return;
    };

    // C14N 1.0 inherits xml:id AND copies nearest xml:base raw without joining.
    let opts10 = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
    );
    let out10 = canonicalize_element(target, &opts10);
    assert_eq!(
        out10
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(
            r#"<target xml:base="e.xml#frag" xml:id="root-id" xml:lang="en" xml:space="preserve">hi</target>"#
        )
    );

    // C14N 1.1 omits xml:id, inherits xml:lang + xml:space, and joins xml:base per Appendix A.
    let opts11 = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    );
    let out11 = canonicalize_element(target, &opts11);
    assert_eq!(
        out11
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(
            r#"<target xml:base="http://example.org/a/b/d/e.xml" xml:lang="en" xml:space="preserve">hi</target>"#
        )
    );
}

#[test]
fn enveloped_signature_and_excluded_node_omission() {
    let xml = r#"<Root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><Data><Skip>secret</Skip></Data><ds:Signature><ds:Value>sig</ds:Value></ds:Signature><Signature>keep</Signature></Root>"#;
    let opts = XmlCanonicalizationOptions::default().with_exclude_enveloped_signature(true);
    let canon = c14n_str(xml, &opts);
    assert!(!canon.contains("ds:Signature"));
    assert!(canon.contains("<Signature>keep</Signature>"));

    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let skip_id = doc
        .root()
        .first_child_element("Data", "")
        .and_then(|d| d.first_child_element("Skip", ""))
        .map(|s| s.node_id());
    assert!(skip_id.is_some());
    let mut out = ScrubbedBuf::new();
    let res = canonicalize_element_excluding_to_sink(doc.root(), skip_id, &opts, &mut out);
    assert!(res.is_ok());
    let text = std::str::from_utf8(out.as_slice()).unwrap_or("");
    assert!(!text.contains("secret"));
    assert!(!text.contains("ds:Signature"));
    assert!(text.contains("<Signature>keep</Signature>"));
}

#[test]
fn filtered_document_canonicalization_handles_omitted_wrappers_and_xml_inheritance() {
    let xml = r#"<!--top--><Outer xmlns:p="urn:p" xml:lang="en" xml:base="http://example.org/a/b"><Mid xml:base="c/d.xml"><p:Keep>yes</p:Keep><Drop>no</Drop></Mid></Outer>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(doc.is_ok());
    let Some(doc) = doc.ok() else {
        return;
    };
    let keep = doc
        .root()
        .first_child_element("Mid", "")
        .and_then(|m| m.first_child_element("Keep", "urn:p"));
    assert!(keep.is_some());
    let Some(keep) = keep else {
        return;
    };
    let mut included = HashSet::new();
    included.insert(keep.node_id());

    // Exc-C14N 1.0 without top-level misc
    let exc = canonicalize_filtered_document(
        &doc,
        &included,
        false,
        &XmlCanonicalizationOptions::default(),
    );
    assert_eq!(
        exc.ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(r#"<p:Keep xmlns:p="urn:p">yes</p:Keep>"#)
    );

    // Inclusive C14N 1.0 with top-level comment and xml:lang/xml:base inheritance
    let inc10_opts =
        XmlCanonicalizationOptions::new(XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments);
    let inc10 = canonicalize_filtered_document(&doc, &included, true, &inc10_opts);
    assert_eq!(
        inc10
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(
            "<!--top-->\n<p:Keep xmlns:p=\"urn:p\" xml:base=\"c/d.xml\" xml:lang=\"en\">yes</p:Keep>"
        )
    );

    // Inclusive C14N 1.1 resolves xml:base across omitted ancestors
    let inc11_opts = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    );
    let inc11 = canonicalize_filtered_document(&doc, &included, false, &inc11_opts);
    assert_eq!(
        inc11
            .ok()
            .as_ref()
            .and_then(|b| std::str::from_utf8(b.as_slice()).ok()),
        Some(
            r#"<p:Keep xmlns:p="urn:p" xml:base="http://example.org/a/c/d.xml" xml:lang="en">yes</p:Keep>"#
        )
    );
}

#[test]
fn limits_dtd_and_xml11_fail_closed() {
    let opts = XmlCanonicalizationOptions::default().with_max_expanded_canonical_bytes(16);
    assert_eq!(
        canonicalize_utf8(
            b"<Root><Child>payload</Child></Root>",
            &opts,
            Utf8XmlReaderOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );

    assert_eq!(
        canonicalize_utf8(
            b"<!DOCTYPE r [<!ELEMENT r ANY>]><r/>",
            &XmlCanonicalizationOptions::default(),
            Utf8XmlReaderOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(XmlProcessingFailureKind::DtdProhibited)
    );

    assert_eq!(
        canonicalize_utf8(
            b"<?xml version=\"1.1\"?><r/>",
            &XmlCanonicalizationOptions::default(),
            Utf8XmlReaderOptions {
                version: XmlVersion::Xml11,
                ..Utf8XmlReaderOptions::default()
            }
        )
        .err()
        .map(|e| e.kind),
        Some(XmlProcessingFailureKind::Unspecified)
    );
}

proptest! {
    #[test]
    fn c14n_is_idempotent_across_namespaces_prefix_lists_and_all_algorithms(
        alg_idx in 0usize..6usize,
        use_default_ns in any::<bool>(),
        unbind_child_default in any::<bool>(),
        include_a_attr in any::<bool>(),
        include_b_attr in any::<bool>(),
        include_comment in any::<bool>(),
        prefix_mask in 0u8..8u8,
        text_val in "[a-zA-Z0-9 <>&]{0,16}",
    ) {
        let Some(&alg) = ALL_ALGORITHMS.get(alg_idx) else {
            prop_assert!(false, "invalid alg_idx");
            return Ok(());
        };
        let mut opts = XmlCanonicalizationOptions::new(alg);
        if alg.is_exclusive() {
            let mut tokens: Vec<&str> = Vec::new();
            if (prefix_mask & 1) != 0 {
                tokens.push("#default");
            }
            if (prefix_mask & 2) != 0 {
                tokens.push("p");
            }
            if (prefix_mask & 4) != 0 {
                tokens.push("q");
            }
            if let Ok(with_prefs) = opts.clone().with_inclusive_namespace_prefixes(tokens) {
                opts = with_prefs;
            }
        }

        let escaped = text_val
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let root_default = if use_default_ns {
            " xmlns=\"urn:d\""
        } else {
            ""
        };
        let child_default = if unbind_child_default {
            " xmlns=\"\""
        } else {
            ""
        };
        let attr_a = if include_a_attr { " p:a=\"1\"" } else { "" };
        let attr_b = if include_b_attr { " q:b=\"2\"" } else { "" };
        let comment = if include_comment { "<!--note-->" } else { "" };

        let xml = format!(
            "<p:Root{root_default} xmlns:p=\"urn:p\" xmlns:q=\"urn:q\" xmlns:unused=\"urn:u\">{comment}<Mid{child_default}{attr_a}><q:Leaf xmlns:p=\"urn:p2\"{attr_b}>{escaped}</q:Leaf></Mid></p:Root>"
        );

        let once = canonicalize_utf8(xml.as_bytes(), &opts, Utf8XmlReaderOptions::default());
        prop_assert!(once.is_ok(), "first pass failed: {:?}", once.err());
        let once = once.unwrap_or_default();

        let twice = canonicalize_utf8(once.as_slice(), &opts, Utf8XmlReaderOptions::default());
        prop_assert!(twice.is_ok(), "second pass failed: {:?}", twice.err());
        let twice = twice.unwrap_or_default();
        prop_assert_eq!(once.as_slice(), twice.as_slice());

        // Verify DOM canonicalization produces identical bytes to streaming on pass 1 and pass 2.
        let doc = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default());
        prop_assert!(doc.is_ok());
        if let Ok(doc) = doc {
            let dom_once = canonicalize_document(&doc, &opts);
            prop_assert!(dom_once.is_ok());
            let dom_once = dom_once.unwrap_or_default();
            prop_assert_eq!(dom_once.as_slice(), once.as_slice());
        }
    }
}
