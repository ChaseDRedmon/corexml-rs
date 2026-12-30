//! M25 explicit Exc-C14N and C14N 1.1 idempotency tests covering nested namespace
//! redeclarations, `InclusiveNamespaces PrefixList`, and `xml:base`/`xml:lang` inheritance.

use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_document,
    canonicalize_utf8,
};
use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

#[test]
fn explicit_exc_c14n_and_c14n11_idempotency_with_nested_redeclarations_and_prefix_list() {
    let cases = [
        // Nested default + prefixed namespace redeclarations & shadowing.
        r#"<a:Env xmlns:a="urn:a" xmlns:b="urn:b" xmlns="urn:def1">
          <b:Mid xmlns="urn:def2" xmlns:a="urn:a2" b:k="v" a:z="1">
            <Leaf xmlns="" xmlns:a="urn:a"><a:End>text &amp; &lt;ok&gt;</a:End></Leaf>
          </b:Mid>
        </a:Env>"#,
        // Mixed comments, PIs, CDATA, and xml:base/xml:lang/xml:space.
        r#"<!--head--><Root xmlns:x="urn:x" xml:lang="en" xml:base="http://example.org/a/b/">
          <Sub xml:base="../c/" xml:space="preserve"><![CDATA[  a < b & c  ]]></Sub>
          <!--inner-->
          <?pi data?>
        </Root>"#,
    ];

    let alg_sets = [
        (
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            vec!["#default", "a", "b"],
        ),
        (
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments,
            vec!["a"],
        ),
        (
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            Vec::new(),
        ),
        (
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments,
            Vec::new(),
        ),
    ];

    for xml in cases {
        for (alg, prefixes) in &alg_sets {
            let mut opts = XmlCanonicalizationOptions::new(*alg);
            if !prefixes.is_empty()
                && let Ok(with_pref) = opts
                    .clone()
                    .with_inclusive_namespace_prefixes(prefixes.iter().copied())
            {
                opts = with_pref;
            }
            let once = canonicalize_utf8(xml.as_bytes(), &opts, Utf8XmlReaderOptions::default());
            assert!(once.is_ok(), "pass 1 failed for {alg:?}: {once:?}");
            let Ok(once) = once else { continue };

            let twice = canonicalize_utf8(once.as_slice(), &opts, Utf8XmlReaderOptions::default());
            assert!(twice.is_ok(), "pass 2 failed for {alg:?}: {twice:?}");
            let Ok(twice) = twice else { continue };
            assert_eq!(
                once.as_slice(),
                twice.as_slice(),
                "C14N(C14N(x)) != C14N(x) for {alg:?}"
            );

            // DOM canonicalization matches streaming canonicalization byte-for-byte.
            let dom = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default());
            assert!(dom.is_ok(), "{dom:?}");
            if let Ok(dom) = dom {
                let dom_out = canonicalize_document(&dom, &opts);
                assert!(dom_out.is_ok(), "{dom_out:?}");
                if let Ok(dom_out) = dom_out {
                    assert_eq!(dom_out.as_slice(), once.as_slice());
                }
            }
        }
    }

    // Tight max_expanded_canonical_bytes fails closed on expansion.
    let tight = XmlCanonicalizationOptions::default().with_max_expanded_canonical_bytes(8);
    assert_eq!(
        canonicalize_utf8(
            b"<Root><Child>exceeds</Child></Root>",
            &tight,
            Utf8XmlReaderOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(XmlProcessingFailureKind::MaxSizeExceeded)
    );
}
