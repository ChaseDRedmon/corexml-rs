//! Read-only flat 28-byte preorder row-arena XML document model (`CoreXml.Dom.XmlDocument` port).

#![forbid(unsafe_code)]

pub mod document;
pub mod node;
mod row;
pub mod view;
pub mod xml_id;

pub use document::{DEFAULT_MAX_ROWS, XmlDocument, XmlDocumentOptions};
pub use node::{
    XmlAttributeNode, XmlChildNode, XmlDeclarationNode, XmlDocumentChild, XmlDocumentNode,
    XmlElementNode, XmlNamespaceDeclNode,
};
pub use view::{
    AttributeIter, DescendantIter, DocumentNodeIter, ElementIter, NamespaceDeclIter, NodeIter,
    XmlAttributeView, XmlDomNodeKind, XmlElementView, XmlNamespaceDeclView, XmlNodeView,
};
pub use xml_id::{
    WSU_NS_URI, XML_NS_URI, XMLNS_NS_URI, XmlIdAttributeRule, XmlIdErrorKind, XmlIdProcessingMode,
    XmlIdValidationError, XmlIdValidationResult, is_valid_xml_id, normalize_xml_id,
    normalize_xml_id_post_cdata,
};

/// Opaque index handle identifying a node inside a read-only DOM arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_options_match_corexml_defaults() {
        let opts = XmlDocumentOptions::default();
        assert_eq!(opts.max_document_bytes, 16 * 1024 * 1024);
        assert_eq!(opts.max_rows, 1_048_576);
        assert_eq!(opts.xml_id_mode, XmlIdProcessingMode::None);
        assert!(!opts.reject_duplicate_security_ids);
        assert!(!opts.reader_options.allow_dtd);
        assert_eq!(NodeId(0), NodeId(0));
    }
}
