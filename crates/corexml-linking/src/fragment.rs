//! O(N) ID indexing (`xml:id` + custom ID attrs) and W3C XPointer `element()` fragment resolver.

use std::collections::HashMap;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{NodeId, XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{LinkingError, LinkingFailureKind};

/// Specification for an additional ID attribute (e.g., `gml:id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XmlIdAttrSpec {
    /// Namespace URI (empty for unprefixed attribute).
    pub namespace_uri: String,
    /// Local attribute name.
    pub local_name: String,
}

/// O(N) ID index over a read-only [`XmlDocument`], rejecting duplicate IDs fail-closed.
#[derive(Debug, Clone, Default)]
pub struct XmlFragmentIndex {
    by_id: HashMap<String, NodeId>,
}

impl XmlFragmentIndex {
    /// Indexes all `xml:id` attributes plus any caller-specified `custom_id_attrs`.
    pub fn build(
        doc: &XmlDocument,
        custom_id_attrs: &[XmlIdAttrSpec],
    ) -> Result<Self, LinkingError> {
        let mut by_id = HashMap::new();
        for el in doc.root().descendants(true) {
            if let Some(val) = el.attribute("id", XML_NS_URI) {
                insert_unique(&mut by_id, val, el.node_id())?;
            }
            for spec in custom_id_attrs {
                if let Some(val) = el.attribute(&spec.local_name, &spec.namespace_uri) {
                    insert_unique(&mut by_id, val, el.node_id())?;
                }
            }
        }
        Ok(Self { by_id })
    }

    /// Parses UTF-8 XML (DTD prohibited) and builds an [`XmlFragmentIndex`] over the parsed DOM.
    pub fn build_from_utf8(
        utf8_xml: &[u8],
        custom_id_attrs: &[XmlIdAttrSpec],
    ) -> Result<(XmlDocument, Self), LinkingError> {
        let doc = XmlDocument::parse(
            utf8_xml,
            XmlDocumentOptions {
                reader_options: Utf8XmlReaderOptions {
                    allow_dtd: false,
                    zero_buffers_on_drop: true,
                    ..Utf8XmlReaderOptions::default()
                },
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|e| match e.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                LinkingError::new(LinkingFailureKind::DtdProhibited, "CXML_LINK_DTD")
            }
            XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded => {
                LinkingError::new(LinkingFailureKind::LimitExceeded, "CXML_LINK_LIMIT")
            }
            _ => LinkingError::new(LinkingFailureKind::InvalidXml, "CXML_LINK_INVALID_XML"),
        })?;
        let idx = Self::build(&doc, custom_id_attrs)?;
        Ok((doc, idx))
    }

    /// Directly looks up a bare ID value without XPointer parsing.
    #[must_use]
    pub fn resolve_id(&self, id: &str) -> Option<NodeId> {
        self.by_id.get(id.trim()).copied()
    }

    /// Returns the number of indexed IDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` when no IDs were indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Resolves a shorthand `#id`, `element(id)`, `element(id/1/2)`, or `element(/1/2)` fragment.
    pub fn resolve_fragment(
        &self,
        doc: &XmlDocument,
        fragment: &str,
    ) -> Result<Option<NodeId>, LinkingError> {
        let frag = fragment.strip_prefix('#').unwrap_or(fragment).trim();
        if frag.is_empty() {
            return Err(LinkingError::new(
                LinkingFailureKind::InvalidXPointer,
                "CXML_LINK_EMPTY_FRAG",
            ));
        }
        if let Some(rest) = frag.strip_prefix("element(") {
            let Some(expr) = rest.strip_suffix(')') else {
                return Err(LinkingError::new(
                    LinkingFailureKind::InvalidXPointer,
                    "CXML_LINK_BAD_XPOINTER",
                ));
            };
            return self.resolve_element_scheme(doc, expr);
        }
        if frag.contains('(') || frag.contains(')') {
            return Err(LinkingError::new(
                LinkingFailureKind::InvalidXPointer,
                "CXML_LINK_UNSUPPORTED_SCHEME",
            ));
        }
        Ok(self.by_id.get(frag).copied())
    }

    fn resolve_element_scheme(
        &self,
        doc: &XmlDocument,
        expr: &str,
    ) -> Result<Option<NodeId>, LinkingError> {
        if expr.is_empty() {
            return Err(LinkingError::new(
                LinkingFailureKind::InvalidXPointer,
                "CXML_LINK_BAD_XPOINTER",
            ));
        }
        if let Some(path) = expr.strip_prefix('/') {
            let mut segs = path.split('/');
            let first = segs.next().unwrap_or("");
            let first_idx = parse_one_based_index(first)?;
            if first_idx != 1 {
                return Ok(None);
            }
            let mut cur = doc.root();
            for s in segs {
                let idx = parse_one_based_index(s)?;
                match nth_child_element(cur, idx) {
                    Some(next) => cur = next,
                    None => return Ok(None),
                }
            }
            return Ok(Some(cur.node_id()));
        }
        let mut parts = expr.split('/');
        let base_id = parts.next().unwrap_or("");
        if base_id.is_empty() {
            return Err(LinkingError::new(
                LinkingFailureKind::InvalidXPointer,
                "CXML_LINK_BAD_XPOINTER",
            ));
        }
        let Some(&start_node) = self.by_id.get(base_id) else {
            return Ok(None);
        };
        let Some(mut cur) = doc.element(start_node) else {
            return Ok(None);
        };
        for s in parts {
            let idx = parse_one_based_index(s)?;
            match nth_child_element(cur, idx) {
                Some(next) => cur = next,
                None => return Ok(None),
            }
        }
        Ok(Some(cur.node_id()))
    }
}

fn insert_unique(
    map: &mut HashMap<String, NodeId>,
    id: &str,
    node: NodeId,
) -> Result<(), LinkingError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if map.contains_key(trimmed) {
        return Err(LinkingError::new(
            LinkingFailureKind::DuplicateId,
            "CXML_LINK_DUP_ID",
        ));
    }
    map.insert(trimmed.to_owned(), node);
    Ok(())
}

fn parse_one_based_index(s: &str) -> Result<usize, LinkingError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LinkingError::new(
            LinkingFailureKind::InvalidXPointer,
            "CXML_LINK_BAD_XPOINTER_INDEX",
        ));
    }
    let val = s.parse::<usize>().map_err(|_| {
        LinkingError::new(
            LinkingFailureKind::InvalidXPointer,
            "CXML_LINK_BAD_XPOINTER_INDEX",
        )
    })?;
    if val == 0 {
        return Err(LinkingError::new(
            LinkingFailureKind::InvalidXPointer,
            "CXML_LINK_ZERO_INDEX",
        ));
    }
    Ok(val)
}

fn nth_child_element<'a>(el: XmlElementView<'a>, one_based: usize) -> Option<XmlElementView<'a>> {
    el.child_elements().nth(one_based.saturating_sub(1))
}
