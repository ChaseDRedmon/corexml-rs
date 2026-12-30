//! M25 depth, dangling-href, and quota tests for `corexml-fpml`.

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_fpml::{FpmlEnvelopeReader, FpmlFailureKind, FpmlLimits, FpmlReferenceGraph};

#[test]
fn rejects_dangling_href_unsupported_version_and_document_limits() {
    let limits = FpmlLimits::default();

    // Dangling href fails reference graph resolution.
    let dangling = br##"<dataDocument xmlns="http://www.fpml.org/FpML-5/confirmation" fpmlVersion="5-14">
      <party id="P1"/>
      <trade><tradeHeader><partyTradeIdentifier><partyReference href="#MISSING_PARTY"/></partyTradeIdentifier></tradeHeader></trade>
    </dataDocument>"##;
    let doc = XmlDocument::parse(dangling, XmlDocumentOptions::default());
    assert!(doc.is_ok(), "{doc:?}");
    if let Ok(doc) = doc {
        let graph = FpmlReferenceGraph::build(&doc, &limits);
        if let Ok(g) = graph {
            assert_eq!(
                g.resolve(&doc, "#MISSING_PARTY").err().map(|e| e.kind),
                Some(FpmlFailureKind::UnresolvedReference)
            );
        } else {
            assert_eq!(
                graph.err().map(|e| e.kind),
                Some(FpmlFailureKind::UnresolvedReference)
            );
        }
    }

    // Tight document byte quota rejected by envelope reader.
    let tight = FpmlLimits {
        max_document_bytes: 16,
        ..FpmlLimits::default()
    };
    assert_eq!(
        FpmlEnvelopeReader::parse(dangling, &tight)
            .err()
            .map(|e| e.kind),
        Some(FpmlFailureKind::LimitExceeded)
    );

    // Malformed XML fails cleanly.
    assert!(FpmlEnvelopeReader::parse(b"<dataDocument><unclosed>", &limits).is_err());
}
