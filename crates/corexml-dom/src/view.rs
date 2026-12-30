//! Lifetime-bound read-only views and zero-recursion iterators over [`XmlDocument`].

use std::collections::HashSet;

use corexml_core::{ScrubbedString, Utf8XmlWriter, XmlProcessingError, XmlProcessingFailureKind};

use crate::NodeId;
use crate::document::XmlDocument;
use crate::node::{XmlAttributeNode, XmlChildNode, XmlElementNode, XmlNamespaceDeclNode};
use crate::row::{NO_NODE, RowKind};
use crate::xml_id::{XML_NS_URI, XmlIdAttributeRule, normalize_xml_id_post_cdata};

/// Kind of child or top-level DOM node represented by an [`XmlNodeView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlDomNodeKind {
    /// XML element.
    Element,
    /// Character data text.
    Text,
    /// Unescaped CDATA section.
    CData,
    /// XML comment.
    Comment,
    /// Processing instruction.
    ProcessingInstruction,
    /// Pure XML whitespace character data.
    Whitespace,
}

/// Non-owning read-only view of an attribute inside an [`XmlDocument`].
#[derive(Debug, Clone, Copy)]
pub struct XmlAttributeView<'doc> {
    doc: &'doc XmlDocument,
    index: usize,
}

impl PartialEq for XmlAttributeView<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.doc, other.doc) && self.index == other.index
    }
}

impl Eq for XmlAttributeView<'_> {}

impl<'doc> XmlAttributeView<'doc> {
    /// Returns the attribute's full QName (e.g. `"wsu:Id"` or `"id"`).
    #[must_use]
    pub fn qname(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        self.doc
            .row_name_str(row, row.offset as usize, row.name_len as usize)
    }

    /// Returns the attribute's namespace prefix, or `""` if unprefixed.
    #[must_use]
    pub fn prefix(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let prefix_len = row.prefix_byte_len();
        if prefix_len == 0 {
            return "";
        }
        self.doc.row_name_str(row, row.offset as usize, prefix_len)
    }

    /// Returns the attribute's local name.
    #[must_use]
    pub fn local_name(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let prefix_len = row.prefix_byte_len();
        if prefix_len == 0 {
            return self
                .doc
                .row_name_str(row, row.offset as usize, row.name_len as usize);
        }
        let local_start = (row.offset as usize)
            .saturating_add(prefix_len)
            .saturating_add(1);
        let local_len = (row.name_len as usize).saturating_sub(prefix_len.saturating_add(1));
        self.doc.row_name_str(row, local_start, local_len)
    }

    /// Returns the resolved attribute namespace URI, or `""` for unprefixed attributes.
    #[must_use]
    pub fn namespace_uri(&self) -> &'doc str {
        self.doc
            .row(self.index)
            .map_or("", |r| self.doc.namespace_str(r.namespace_id))
    }

    /// Returns the normalized attribute value.
    #[must_use]
    pub fn value(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        self.doc
            .row_value_str(row, row.aux as usize, row.length as usize)
    }
}

/// Non-owning read-only view of an `xmlns` / `xmlns:prefix` declaration.
#[derive(Debug, Clone, Copy)]
pub struct XmlNamespaceDeclView<'doc> {
    doc: &'doc XmlDocument,
    index: usize,
}

impl PartialEq for XmlNamespaceDeclView<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.doc, other.doc) && self.index == other.index
    }
}

impl Eq for XmlNamespaceDeclView<'_> {}

impl<'doc> XmlNamespaceDeclView<'doc> {
    /// Returns the declared prefix, or `""` for the default namespace (`xmlns="..."`).
    #[must_use]
    pub fn prefix(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let name = self
            .doc
            .row_name_str(row, row.offset as usize, row.name_len as usize);
        name.strip_prefix("xmlns:").unwrap_or("")
    }

    /// Returns the declared namespace URI (`""` indicates unbinding).
    #[must_use]
    pub fn uri(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        self.doc
            .row_value_str(row, row.aux as usize, row.length as usize)
    }
}

/// Non-owning read-only view of a child or top-level node inside an [`XmlDocument`].
#[derive(Debug, Clone, Copy)]
pub struct XmlNodeView<'doc> {
    doc: &'doc XmlDocument,
    index: usize,
}

impl PartialEq for XmlNodeView<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.doc, other.doc) && self.index == other.index
    }
}

impl Eq for XmlNodeView<'_> {}

impl<'doc> XmlNodeView<'doc> {
    /// Returns this node's opaque [`NodeId`].
    #[must_use]
    pub fn node_id(&self) -> NodeId {
        NodeId(u32::try_from(self.index).unwrap_or(NO_NODE))
    }

    /// Returns the [`XmlDomNodeKind`] of this node.
    #[must_use]
    pub fn kind(&self) -> XmlDomNodeKind {
        match self.doc.row(self.index).and_then(|r| r.kind()) {
            Some(RowKind::Element) => XmlDomNodeKind::Element,
            Some(RowKind::Text) => XmlDomNodeKind::Text,
            Some(RowKind::CData) => XmlDomNodeKind::CData,
            Some(RowKind::Comment) => XmlDomNodeKind::Comment,
            Some(RowKind::ProcessingInstruction) => XmlDomNodeKind::ProcessingInstruction,
            _ => XmlDomNodeKind::Whitespace,
        }
    }

    /// Returns the [`XmlElementView`] if this node is an element.
    #[must_use]
    pub fn as_element(&self) -> Option<XmlElementView<'doc>> {
        (self.kind() == XmlDomNodeKind::Element).then(|| XmlElementView::new(self.doc, self.index))
    }

    /// Returns text/CDATA/comment/whitespace/PI-data content for non-element nodes.
    #[must_use]
    pub fn text(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        match row.kind() {
            Some(RowKind::Text | RowKind::CData | RowKind::Comment | RowKind::Whitespace) => self
                .doc
                .row_value_str(row, row.offset as usize, row.length as usize),
            Some(RowKind::ProcessingInstruction) => {
                self.doc
                    .row_value_str(row, row.aux as usize, row.length as usize)
            }
            _ => "",
        }
    }

    /// Returns the target name for processing-instruction nodes, or `""` otherwise.
    #[must_use]
    pub fn pi_target(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        if row.kind() == Some(RowKind::ProcessingInstruction) {
            self.doc
                .row_name_str(row, row.offset as usize, row.name_len as usize)
        } else {
            ""
        }
    }
}

/// Lifetime-bound non-owning read-only view of an element inside an [`XmlDocument`].
///
/// The `'doc` lifetime prevents use-after-free/escape past the owning document (CWE-416).
#[derive(Debug, Clone, Copy)]
pub struct XmlElementView<'doc> {
    doc: &'doc XmlDocument,
    index: usize,
}

impl PartialEq for XmlElementView<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.doc, other.doc) && self.index == other.index
    }
}

impl Eq for XmlElementView<'_> {}

impl<'doc> XmlElementView<'doc> {
    #[must_use]
    pub(crate) const fn new(doc: &'doc XmlDocument, index: usize) -> Self {
        Self { doc, index }
    }

    /// Returns this element's opaque [`NodeId`].
    #[must_use]
    pub fn node_id(&self) -> NodeId {
        NodeId(u32::try_from(self.index).unwrap_or(NO_NODE))
    }

    /// Returns the zero-based preorder row index of this element.
    #[must_use]
    pub const fn document_order(&self) -> usize {
        self.index
    }

    /// Returns the exclusive preorder row index immediately past this element's subtree.
    #[must_use]
    pub fn subtree_end_order(&self) -> usize {
        self.doc
            .row(self.index)
            .map_or(self.index.saturating_add(1), |r| r.next as usize)
    }

    /// Returns the element's full QName (e.g. `"saml:Assertion"` or `"Patient"`).
    #[must_use]
    pub fn qname(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let name_start = (row.offset as usize).saturating_add(1);
        self.doc.raw_str(name_start, row.name_len as usize)
    }

    /// Returns the element's namespace prefix, or `""` if unprefixed.
    #[must_use]
    pub fn prefix(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let prefix_len = row.prefix_byte_len();
        if prefix_len == 0 {
            return "";
        }
        let name_start = (row.offset as usize).saturating_add(1);
        self.doc.raw_str(name_start, prefix_len)
    }

    /// Returns the element's local name.
    #[must_use]
    pub fn local_name(&self) -> &'doc str {
        let Some(row) = self.doc.row(self.index) else {
            return "";
        };
        let prefix_len = row.prefix_byte_len();
        let name_start = (row.offset as usize).saturating_add(1);
        if prefix_len == 0 {
            return self.doc.raw_str(name_start, row.name_len as usize);
        }
        let local_start = name_start.saturating_add(prefix_len).saturating_add(1);
        let local_len = (row.name_len as usize).saturating_sub(prefix_len.saturating_add(1));
        self.doc.raw_str(local_start, local_len)
    }

    /// Returns the resolved namespace URI in scope on this element, or `""`.
    #[must_use]
    pub fn namespace_uri(&self) -> &'doc str {
        self.doc
            .row(self.index)
            .map_or("", |r| self.doc.namespace_str(r.namespace_id))
    }

    /// Returns `true` if this element carries at least one non-declaration attribute.
    #[must_use]
    pub fn has_attributes(&self) -> bool {
        self.doc
            .row(self.index)
            .is_some_and(|r| r.has_ordinary_attrs())
    }

    /// Returns `true` if this element was parsed from a self-closing tag (`<elem/>`).
    #[must_use]
    pub fn is_empty_element(&self) -> bool {
        self.doc
            .row(self.index)
            .is_some_and(|r| r.is_empty_element())
    }

    /// Returns the parent element view, or `None` for the root element.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let parent_idx = self.doc.row(self.index)?.aux;
        if parent_idx == NO_NODE {
            None
        } else {
            Some(Self::new(self.doc, parent_idx as usize))
        }
    }

    /// Looks up a non-declaration attribute by expanded `(local_name, namespace_uri)`.
    ///
    /// Pass `""` for unqualified attributes (default namespaces never qualify attributes).
    #[must_use]
    pub fn attribute(&self, local_name: &str, namespace_uri: &str) -> Option<&'doc str> {
        self.attributes()
            .find(|a| a.local_name() == local_name && a.namespace_uri() == namespace_uri)
            .map(|a| a.value())
    }

    /// Iterates this element's non-declaration attributes in document order.
    #[must_use]
    pub fn attributes(&self) -> AttributeIter<'doc> {
        AttributeIter {
            doc: self.doc,
            cursor: self.index.saturating_add(1),
            end: self.subtree_end_order(),
        }
    }

    /// Iterates namespace declarations (`xmlns` / `xmlns:prefix`) declared directly on this element.
    #[must_use]
    pub fn namespace_decls(&self) -> NamespaceDeclIter<'doc> {
        NamespaceDeclIter {
            doc: self.doc,
            cursor: self.index.saturating_add(1),
            end: self.subtree_end_order(),
        }
    }

    /// Returns all active in-scope namespace `(prefix, uri)` bindings on this element (including
    /// the implicit `("xml", XML_NS_URI)` binding and excluding unbound empty URIs).
    #[must_use]
    pub fn in_scope_namespaces(&self) -> Vec<(&'doc str, &'doc str)> {
        let mut chain: Vec<Self> = Vec::new();
        let mut current = Some(*self);
        while let Some(el) = current {
            chain.push(el);
            current = el.parent();
        }
        let mut resolved: Vec<(&'doc str, &'doc str)> = vec![("xml", XML_NS_URI)];
        for el in chain.iter().rev() {
            for ns in el.namespace_decls() {
                let prefix = ns.prefix();
                let uri = ns.uri();
                if prefix == "xml" {
                    continue;
                }
                if let Some(slot) = resolved.iter_mut().find(|(p, _)| *p == prefix) {
                    slot.1 = uri;
                } else {
                    resolved.push((prefix, uri));
                }
            }
        }
        resolved.retain(|(_, uri)| !uri.is_empty());
        resolved
    }

    /// Iterates immediate child elements in document order using O(1) subtree skips.
    #[must_use]
    pub fn child_elements(&self) -> ElementIter<'doc> {
        ElementIter {
            doc: self.doc,
            cursor: self.index.saturating_add(1),
            end: self.subtree_end_order(),
        }
    }

    /// Returns the first immediate child element matching `(local_name, namespace_uri)`.
    #[must_use]
    pub fn first_child_element(&self, local_name: &str, namespace_uri: &str) -> Option<Self> {
        self.child_elements()
            .find(|el| el.local_name() == local_name && el.namespace_uri() == namespace_uri)
    }

    /// Iterates all immediate child nodes (elements, text, CDATA, comments, PIs, whitespace).
    #[must_use]
    pub fn child_nodes(&self) -> NodeIter<'doc> {
        NodeIter {
            doc: self.doc,
            cursor: self.index.saturating_add(1),
            end: self.subtree_end_order(),
        }
    }

    /// Iterates descendant elements (and optionally `self`) in flat preorder order.
    #[must_use]
    pub fn descendants(&self, include_self: bool) -> DescendantIter<'doc> {
        DescendantIter {
            doc: self.doc,
            cursor: if include_self {
                self.index
            } else {
                self.index.saturating_add(1)
            },
            end: self.subtree_end_order(),
        }
    }

    /// Concatenates decoded descendant text, CDATA, and whitespace in document order.
    #[must_use]
    pub fn inner_text(&self) -> ScrubbedString {
        let start = self.index.saturating_add(1);
        let end = self.subtree_end_order();
        let mut total_len = 0usize;
        for idx in start..end {
            let Some(row) = self.doc.row(idx) else {
                break;
            };
            if matches!(
                row.kind(),
                Some(RowKind::Text | RowKind::CData | RowKind::Whitespace)
            ) {
                total_len = total_len.saturating_add(row.length as usize);
            }
        }
        let mut out = ScrubbedString::with_capacity(total_len);
        for idx in start..end {
            let Some(row) = self.doc.row(idx) else {
                break;
            };
            if matches!(
                row.kind(),
                Some(RowKind::Text | RowKind::CData | RowKind::Whitespace)
            ) {
                out.push_str(
                    self.doc
                        .row_value_str(row, row.offset as usize, row.length as usize),
                );
            }
        }
        out
    }

    /// Returns this element's post-CDATA-normalized W3C `xml:id` value, if present.
    #[must_use]
    pub fn xml_id(&self) -> Option<ScrubbedString> {
        self.attribute(
            XmlIdAttributeRule::XML_ID.local_name,
            XmlIdAttributeRule::XML_ID.namespace_uri,
        )
        .map(normalize_xml_id_post_cdata)
    }

    /// Returns the starting byte offset of this element's raw UTF-8 slice inside [`XmlDocument::raw_utf8`].
    #[must_use]
    pub fn raw_utf8_start_offset(&self) -> usize {
        self.doc.row(self.index).map_or(0, |r| r.offset as usize)
    }

    /// Returns the byte length of this element's raw UTF-8 slice including markup.
    #[must_use]
    pub fn raw_utf8_length(&self) -> usize {
        self.doc.row(self.index).map_or(0, |r| r.length as usize)
    }

    /// Returns the zero-copy raw UTF-8 byte slice covering this element and its descendants.
    #[must_use]
    pub fn raw_utf8_slice(&self) -> &'doc [u8] {
        let Some(row) = self.doc.row(self.index) else {
            return &[];
        };
        self.doc.raw_slice(row.offset as usize, row.length as usize)
    }

    /// Returns the byte offset immediately after the closing `>` of this element's start tag
    /// (or after `/>` for a self-closing element), ignoring `>` inside quoted attribute values.
    #[must_use]
    pub fn start_tag_end_offset(&self) -> usize {
        let Some(row) = self.doc.row(self.index) else {
            return 0;
        };
        let raw = self.doc.raw_utf8();
        let start = (row.offset as usize)
            .saturating_add(1)
            .saturating_add(row.name_len as usize);
        let limit = (row.offset as usize).saturating_add(row.length as usize);
        let slice = raw.get(start..limit).unwrap_or(&[]);
        let mut quote: Option<u8> = None;
        for (rel, &b) in slice.iter().enumerate() {
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => return start.saturating_add(rel).saturating_add(1),
                None => {}
            }
        }
        limit
    }

    /// Iteratively replays this element subtree (emitting inherited in-scope namespace bindings
    /// on the replayed root) into `writer`.
    pub fn write_to(&self, writer: &mut Utf8XmlWriter) -> Result<(), XmlProcessingError> {
        enum Frame<'d> {
            Enter(XmlElementView<'d>, bool),
            Exit,
            Node(XmlNodeView<'d>),
        }

        let mut stack: Vec<Frame<'doc>> = vec![Frame::Enter(*self, true)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(elem, is_subtree_root) => {
                    writer.write_start_element(elem.qname())?;
                    let mut declared: HashSet<&'doc str> = HashSet::new();
                    for ns in elem.namespace_decls() {
                        let prefix_opt = (!ns.prefix().is_empty()).then_some(ns.prefix());
                        writer.write_namespace_decl(prefix_opt, ns.uri())?;
                        let _ = declared.insert(ns.prefix());
                    }
                    if is_subtree_root {
                        for (prefix, uri) in elem.in_scope_namespaces() {
                            if prefix == "xml" || declared.contains(prefix) {
                                continue;
                            }
                            let prefix_opt = (!prefix.is_empty()).then_some(prefix);
                            writer.write_namespace_decl(prefix_opt, uri)?;
                        }
                    }
                    for attr in elem.attributes() {
                        writer.write_attribute(attr.qname(), attr.value())?;
                    }
                    stack.push(Frame::Exit);
                    let children: Vec<XmlNodeView<'doc>> = elem.child_nodes().collect();
                    for child in children.into_iter().rev() {
                        stack.push(Frame::Node(child));
                    }
                }
                Frame::Exit => {
                    writer.write_end_element()?;
                }
                Frame::Node(node) => match node.kind() {
                    XmlDomNodeKind::Element => {
                        if let Some(child_el) = node.as_element() {
                            stack.push(Frame::Enter(child_el, false));
                        }
                    }
                    XmlDomNodeKind::Text | XmlDomNodeKind::Whitespace => {
                        writer.write_text(node.text())?;
                    }
                    XmlDomNodeKind::CData => writer.write_cdata(node.text())?,
                    XmlDomNodeKind::Comment => writer.write_comment(node.text())?,
                    XmlDomNodeKind::ProcessingInstruction => {
                        writer.write_processing_instruction(node.pi_target(), node.text())?;
                    }
                },
            }
        }
        Ok(())
    }

    /// Iteratively compares two [`XmlElementView`] subtrees for structural equality (expanded
    /// `(local_name, namespace_uri)` ignoring prefixes, order-independent ordinary attributes
    /// ignoring `xmlns` declarations, coalesced adjacent text/whitespace nodes, and exact CDATA,
    /// comment, and PI values).
    #[must_use]
    pub fn deep_equals(&self, other: XmlElementView<'_>) -> bool {
        crate::node::deep_equals_views(*self, other)
    }

    /// Iteratively materializes this subtree into an owned mutable [`XmlElementNode`].
    pub fn to_element_node(&self, max_depth: usize) -> Result<XmlElementNode, XmlProcessingError> {
        enum Frame<'d> {
            Enter(XmlElementView<'d>),
            Exit,
            Leaf(XmlNodeView<'d>),
        }

        let mut node_stack: Vec<XmlElementNode> = Vec::new();
        let mut work: Vec<Frame<'doc>> = vec![Frame::Enter(*self)];

        while let Some(frame) = work.pop() {
            match frame {
                Frame::Enter(elem) => {
                    if node_stack.len() >= max_depth {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MaxDepthExceeded,
                        ));
                    }
                    let prefix = (!elem.prefix().is_empty()).then(|| elem.prefix().to_owned());
                    let ns_uri =
                        (!elem.namespace_uri().is_empty()).then(|| elem.namespace_uri().to_owned());
                    let mut owned =
                        XmlElementNode::new(prefix, elem.local_name().to_owned(), ns_uri);
                    for ns in elem.namespace_decls() {
                        let mut uri = ScrubbedString::with_capacity(ns.uri().len());
                        uri.push_str(ns.uri());
                        owned.namespaces.push(XmlNamespaceDeclNode {
                            prefix: (!ns.prefix().is_empty()).then(|| ns.prefix().to_owned()),
                            uri,
                        });
                    }
                    for attr in elem.attributes() {
                        let mut val = ScrubbedString::with_capacity(attr.value().len());
                        val.push_str(attr.value());
                        owned.attributes.push(XmlAttributeNode {
                            prefix: (!attr.prefix().is_empty()).then(|| attr.prefix().to_owned()),
                            local_name: attr.local_name().to_owned(),
                            namespace_uri: (!attr.namespace_uri().is_empty())
                                .then(|| attr.namespace_uri().to_owned()),
                            value: val,
                        });
                    }
                    node_stack.push(owned);
                    work.push(Frame::Exit);
                    let children: Vec<XmlNodeView<'doc>> = elem.child_nodes().collect();
                    for child in children.into_iter().rev() {
                        if let Some(child_el) = child.as_element() {
                            work.push(Frame::Enter(child_el));
                        } else {
                            work.push(Frame::Leaf(child));
                        }
                    }
                }
                Frame::Leaf(node) => {
                    let Some(parent) = node_stack.last_mut() else {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    };
                    let mut txt = ScrubbedString::with_capacity(node.text().len());
                    txt.push_str(node.text());
                    let child = match node.kind() {
                        XmlDomNodeKind::Text => XmlChildNode::Text(txt),
                        XmlDomNodeKind::CData => XmlChildNode::CData(txt),
                        XmlDomNodeKind::Comment => XmlChildNode::Comment(txt),
                        XmlDomNodeKind::ProcessingInstruction => {
                            XmlChildNode::ProcessingInstruction {
                                target: node.pi_target().to_owned(),
                                data: txt,
                            }
                        }
                        XmlDomNodeKind::Whitespace => XmlChildNode::Whitespace(txt),
                        XmlDomNodeKind::Element => continue,
                    };
                    parent.children.push(child);
                }
                Frame::Exit => {
                    let Some(finished) = node_stack.pop() else {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    };
                    if let Some(parent) = node_stack.last_mut() {
                        parent.children.push(XmlChildNode::Element(finished));
                    } else {
                        return Ok(finished);
                    }
                }
            }
        }

        Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ))
    }
}

/// Iterator over an element's non-declaration attributes.
#[derive(Debug, Clone)]
pub struct AttributeIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
    end: usize,
}

impl<'doc> Iterator for AttributeIter<'doc> {
    type Item = XmlAttributeView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.end {
            let row = self.doc.row(self.cursor)?;
            match row.kind()? {
                RowKind::NamespaceDecl => {
                    self.cursor = self.cursor.saturating_add(1);
                }
                RowKind::Attribute => {
                    let view = XmlAttributeView {
                        doc: self.doc,
                        index: self.cursor,
                    };
                    self.cursor = self.cursor.saturating_add(1);
                    return Some(view);
                }
                _ => {
                    self.cursor = self.end;
                    return None;
                }
            }
        }
        None
    }
}

/// Iterator over an element's explicit namespace declarations.
#[derive(Debug, Clone)]
pub struct NamespaceDeclIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
    end: usize,
}

impl<'doc> Iterator for NamespaceDeclIter<'doc> {
    type Item = XmlNamespaceDeclView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.end {
            let row = self.doc.row(self.cursor)?;
            match row.kind()? {
                RowKind::NamespaceDecl => {
                    let view = XmlNamespaceDeclView {
                        doc: self.doc,
                        index: self.cursor,
                    };
                    self.cursor = self.cursor.saturating_add(1);
                    return Some(view);
                }
                RowKind::Attribute => {
                    self.cursor = self.cursor.saturating_add(1);
                }
                _ => {
                    self.cursor = self.end;
                    return None;
                }
            }
        }
        None
    }
}

/// Iterator over immediate child elements using O(1) subtree skips via `Row::next`.
#[derive(Debug, Clone)]
pub struct ElementIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
    end: usize,
}

impl<'doc> Iterator for ElementIter<'doc> {
    type Item = XmlElementView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.end {
            let row = self.doc.row(self.cursor)?;
            if row.kind() == Some(RowKind::Element) {
                let view = XmlElementView::new(self.doc, self.cursor);
                self.cursor = row.next as usize;
                return Some(view);
            }
            self.cursor = self.cursor.saturating_add(1);
        }
        None
    }
}

/// Iterator over all immediate child nodes (skipping attribute and namespace rows).
#[derive(Debug, Clone)]
pub struct NodeIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
    end: usize,
}

impl<'doc> Iterator for NodeIter<'doc> {
    type Item = XmlNodeView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.end {
            let row = self.doc.row(self.cursor)?;
            match row.kind()? {
                RowKind::Attribute | RowKind::NamespaceDecl => {
                    self.cursor = self.cursor.saturating_add(1);
                }
                RowKind::Element => {
                    let view = XmlNodeView {
                        doc: self.doc,
                        index: self.cursor,
                    };
                    self.cursor = row.next as usize;
                    return Some(view);
                }
                _ => {
                    let view = XmlNodeView {
                        doc: self.doc,
                        index: self.cursor,
                    };
                    self.cursor = self.cursor.saturating_add(1);
                    return Some(view);
                }
            }
        }
        None
    }
}

/// Flat linear iterator over descendant elements in preorder document order.
#[derive(Debug, Clone)]
pub struct DescendantIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
    end: usize,
}

impl<'doc> Iterator for DescendantIter<'doc> {
    type Item = XmlElementView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.end {
            let row = self.doc.row(self.cursor)?;
            let idx = self.cursor;
            self.cursor = self.cursor.saturating_add(1);
            if row.kind() == Some(RowKind::Element) {
                return Some(XmlElementView::new(self.doc, idx));
            }
        }
        None
    }
}

/// Iterator over top-level document nodes (prolog comments/PIs, root element, epilog comments/PIs).
#[derive(Debug, Clone)]
pub struct DocumentNodeIter<'doc> {
    doc: &'doc XmlDocument,
    cursor: usize,
}

impl<'doc> DocumentNodeIter<'doc> {
    #[must_use]
    pub(crate) const fn new(doc: &'doc XmlDocument) -> Self {
        Self { doc, cursor: 0 }
    }
}

impl<'doc> Iterator for DocumentNodeIter<'doc> {
    type Item = XmlNodeView<'doc>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.doc.row_count() {
            let row = self.doc.row(self.cursor)?;
            if row.kind() == Some(RowKind::Element) {
                let view = XmlNodeView {
                    doc: self.doc,
                    index: self.cursor,
                };
                self.cursor = row.next as usize;
                return Some(view);
            }
            if row.next == NO_NODE {
                let view = XmlNodeView {
                    doc: self.doc,
                    index: self.cursor,
                };
                self.cursor = self.cursor.saturating_add(1);
                return Some(view);
            }
            self.cursor = self.cursor.saturating_add(1);
        }
        None
    }
}
