//! Single-pass iterative XPath 1.0 data model projection over [`XmlDocument`].

use std::cmp::Ordering;
use std::collections::HashMap;

use corexml_core::ScrubbedString;
use corexml_dom::{
    NodeId, XML_NS_URI, XmlDocument, XmlDomNodeKind, XmlElementView, normalize_xml_id_post_cdata,
};

use crate::error::{XmlXPathError, XmlXPathFailureKind};
use crate::options::XmlXPathExecutionBudget;

/// Identifies one of the seven W3C XPath 1.0 data model node kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlXPathNodeKind {
    /// Synthetic document root node (`/`).
    Root,
    /// XML element node.
    Element,
    /// Ordinary (non-`xmlns`) XML attribute node.
    Attribute,
    /// In-scope namespace node on an element.
    Namespace,
    /// Coalesced text/CDATA/whitespace node.
    Text,
    /// XML comment node.
    Comment,
    /// XML processing-instruction node.
    ProcessingInstruction,
}

/// Opaque document-order handle to a node inside an [`XmlXPathDocument`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlXPathNodeRef {
    /// Root, element, attribute, text, comment, or PI node at strict preorder index `0..node_count`.
    Node(u32),
    /// In-scope namespace node owned by element `owner_order` at offset `ns_index`.
    Namespace {
        /// Preorder document-order index of the owning element.
        owner_order: u32,
        /// Zero-based index within the owning element's namespace slice.
        ns_index: u32,
    },
}

impl XmlXPathNodeRef {
    #[inline]
    const fn order_key(self) -> (u32, u8, u32) {
        match self {
            Self::Node(order) => (order, 0, 0),
            Self::Namespace {
                owner_order,
                ns_index,
            } => (owner_order, 1, ns_index),
        }
    }

    /// Returns the raw preorder document-order index (for `Namespace`, the owning element's index).
    #[must_use]
    pub const fn document_order(self) -> u32 {
        match self {
            Self::Node(order) => order,
            Self::Namespace { owner_order, .. } => owner_order,
        }
    }
}

impl PartialOrd for XmlXPathNodeRef {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for XmlXPathNodeRef {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order_key().cmp(&other.order_key())
    }
}

#[derive(Debug)]
enum NodePayload {
    Root,
    Element {
        node_id: NodeId,
        first_ns: u32,
        ns_count: u32,
    },
    Attribute {
        prefix: String,
        local_name: String,
        namespace_uri: String,
        value: ScrubbedString,
    },
    Text(ScrubbedString),
    Comment(ScrubbedString),
    ProcessingInstruction {
        target: String,
        data: ScrubbedString,
    },
}

#[derive(Debug)]
struct NodeRecord {
    kind: XmlXPathNodeKind,
    parent: Option<u32>,
    first_child: Option<u32>,
    next_sibling: Option<u32>,
    prev_sibling: Option<u32>,
    first_attr: u32,
    attr_count: u32,
    subtree_end: u32,
    payload: NodePayload,
}

#[derive(Debug)]
struct NsNodeEntry {
    prefix: String,
    uri: String,
}

/// Indexed, read-only XPath 1.0 data model built iteratively in O(N) time over an [`XmlDocument`].
#[derive(Debug)]
pub struct XmlXPathDocument<'doc> {
    source: &'doc XmlDocument,
    nodes: Vec<NodeRecord>,
    ns_pool: Vec<NsNodeEntry>,
    root_element_order: Option<u32>,
    element_index: Vec<(u32, u32)>,
    id_index: HashMap<String, u32>,
}

impl<'doc> XmlXPathDocument<'doc> {
    /// Builds a reusable XPath 1.0 projection over `document` using zero recursion.
    #[must_use]
    pub fn from_document(document: &'doc XmlDocument) -> Self {
        let mut nodes: Vec<NodeRecord> = Vec::with_capacity(document.row_count().max(8));
        let mut ns_pool: Vec<NsNodeEntry> = Vec::new();
        let mut element_index: Vec<(u32, u32)> = Vec::new();
        let mut id_index: HashMap<String, u32> = HashMap::new();

        // Index 0: Synthetic XPath Root node ('/').
        nodes.push(NodeRecord {
            kind: XmlXPathNodeKind::Root,
            parent: None,
            first_child: None,
            next_sibling: None,
            prev_sibling: None,
            first_attr: 0,
            attr_count: 0,
            subtree_end: 1,
            payload: NodePayload::Root,
        });

        let mut root_element_order: Option<u32> = None;
        let mut prev_top_child: Option<u32> = None;

        for top_node in document.document_nodes() {
            match top_node.kind() {
                XmlDomNodeKind::Element => {
                    if let Some(root_elem) = top_node.as_element() {
                        let added = append_element_iterative(
                            root_elem,
                            0,
                            &mut nodes,
                            &mut ns_pool,
                            &mut element_index,
                            &mut id_index,
                        );
                        root_element_order = Some(added);
                        link_child(&mut nodes, 0, added, &mut prev_top_child);
                    }
                }
                XmlDomNodeKind::Comment => {
                    let mut body = ScrubbedString::with_capacity(top_node.text().len());
                    body.push_str(top_node.text());
                    let idx = push_leaf(
                        &mut nodes,
                        XmlXPathNodeKind::Comment,
                        0,
                        NodePayload::Comment(body),
                    );
                    link_child(&mut nodes, 0, idx, &mut prev_top_child);
                }
                XmlDomNodeKind::ProcessingInstruction => {
                    let mut data = ScrubbedString::with_capacity(top_node.text().len());
                    data.push_str(top_node.text());
                    let idx = push_leaf(
                        &mut nodes,
                        XmlXPathNodeKind::ProcessingInstruction,
                        0,
                        NodePayload::ProcessingInstruction {
                            target: top_node.pi_target().to_owned(),
                            data,
                        },
                    );
                    link_child(&mut nodes, 0, idx, &mut prev_top_child);
                }
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {}
            }
        }

        let total_nodes = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        if let Some(root_rec) = nodes.get_mut(0) {
            root_rec.subtree_end = total_nodes;
        }

        Self {
            source: document,
            nodes,
            ns_pool,
            root_element_order,
            element_index,
            id_index,
        }
    }

    /// Returns the underlying [`XmlDocument`].
    #[must_use]
    pub const fn source_document(&self) -> &'doc XmlDocument {
        self.source
    }

    /// Returns the synthetic document root node (`/`).
    #[must_use]
    pub const fn root_node(&self) -> XmlXPathNodeRef {
        XmlXPathNodeRef::Node(0)
    }

    /// Returns the document's root element node, if present.
    #[must_use]
    pub fn root_element_node(&self) -> Option<XmlXPathNodeRef> {
        self.root_element_order.map(XmlXPathNodeRef::Node)
    }

    /// Returns the total count of indexed non-namespace nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the [`XmlXPathNodeKind`] of `node`.
    #[must_use]
    pub fn node_kind(&self, node: XmlXPathNodeRef) -> XmlXPathNodeKind {
        match node {
            XmlXPathNodeRef::Namespace { .. } => XmlXPathNodeKind::Namespace,
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .map_or(XmlXPathNodeKind::Root, |r| r.kind),
        }
    }

    /// Returns the parent node of `node`, or `None` for the root node.
    #[must_use]
    pub fn parent(&self, node: XmlXPathNodeRef) -> Option<XmlXPathNodeRef> {
        match node {
            XmlXPathNodeRef::Namespace { owner_order, .. } => {
                Some(XmlXPathNodeRef::Node(owner_order))
            }
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .and_then(|r| r.parent)
                .map(XmlXPathNodeRef::Node),
        }
    }

    /// Returns the first child node of `node` (always `None` for attributes/namespaces/leaves).
    #[must_use]
    pub fn first_child(&self, node: XmlXPathNodeRef) -> Option<XmlXPathNodeRef> {
        match node {
            XmlXPathNodeRef::Namespace { .. } => None,
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .and_then(|r| r.first_child)
                .map(XmlXPathNodeRef::Node),
        }
    }

    /// Returns the next sibling node of `node`.
    #[must_use]
    pub fn next_sibling(&self, node: XmlXPathNodeRef) -> Option<XmlXPathNodeRef> {
        match node {
            XmlXPathNodeRef::Namespace { .. } => None,
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .and_then(|r| r.next_sibling)
                .map(XmlXPathNodeRef::Node),
        }
    }

    /// Returns the previous sibling node of `node`.
    #[must_use]
    pub fn prev_sibling(&self, node: XmlXPathNodeRef) -> Option<XmlXPathNodeRef> {
        match node {
            XmlXPathNodeRef::Namespace { .. } => None,
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .and_then(|r| r.prev_sibling)
                .map(XmlXPathNodeRef::Node),
        }
    }

    /// Returns the exclusive preorder index immediately past `node`'s subtree.
    #[must_use]
    pub fn subtree_end(&self, node: XmlXPathNodeRef) -> u32 {
        match node {
            XmlXPathNodeRef::Namespace { owner_order, .. } => owner_order.saturating_add(1),
            XmlXPathNodeRef::Node(order) => self
                .nodes
                .get(order as usize)
                .map_or(order.saturating_add(1), |r| r.subtree_end),
        }
    }

    /// Returns the attribute nodes owned by `node` (empty for non-elements).
    #[must_use]
    pub fn attribute_range(&self, node: XmlXPathNodeRef) -> (u32, u32) {
        let XmlXPathNodeRef::Node(order) = node else {
            return (0, 0);
        };
        self.nodes
            .get(order as usize)
            .filter(|r| r.kind == XmlXPathNodeKind::Element)
            .map_or((0, 0), |r| (r.first_attr, r.attr_count))
    }

    /// Returns the namespace node count owned by `node` (0 for non-elements).
    #[must_use]
    pub fn namespace_count(&self, node: XmlXPathNodeRef) -> u32 {
        let XmlXPathNodeRef::Node(order) = node else {
            return 0;
        };
        match self.nodes.get(order as usize).map(|r| &r.payload) {
            Some(NodePayload::Element { ns_count, .. }) => *ns_count,
            _ => 0,
        }
    }

    /// Returns the underlying DOM [`NodeId`] for element nodes.
    #[must_use]
    pub fn dom_node_id(&self, node: XmlXPathNodeRef) -> Option<NodeId> {
        let XmlXPathNodeRef::Node(order) = node else {
            return None;
        };
        match self.nodes.get(order as usize).map(|r| &r.payload) {
            Some(NodePayload::Element { node_id, .. }) => Some(*node_id),
            _ => None,
        }
    }

    /// Returns the [`XmlElementView`] for element nodes.
    #[must_use]
    pub fn element_view(&self, node: XmlXPathNodeRef) -> Option<XmlElementView<'doc>> {
        let node_id = self.dom_node_id(node)?;
        self.source.element(node_id)
    }

    /// Resolves an element's DOM [`NodeId`] to its [`XmlXPathNodeRef`] in O(log N) time.
    #[must_use]
    pub fn node_for_element(&self, node_id: NodeId) -> Option<XmlXPathNodeRef> {
        let target = node_id.0;
        let idx = self
            .element_index
            .binary_search_by_key(&target, |(dom_id, _)| *dom_id)
            .ok()?;
        self.element_index
            .get(idx)
            .map(|(_, order)| XmlXPathNodeRef::Node(*order))
    }

    /// Looks up the element carrying the given normalized `xml:id` value.
    #[must_use]
    pub fn element_by_id(&self, id: &str) -> Option<XmlXPathNodeRef> {
        self.id_index.get(id).copied().map(XmlXPathNodeRef::Node)
    }

    /// Returns the expanded local name of `node` (empty string for root/text/comment).
    #[must_use]
    pub fn local_name(&self, node: XmlXPathNodeRef) -> &str {
        match node {
            XmlXPathNodeRef::Namespace {
                owner_order,
                ns_index,
            } => self
                .ns_entry(owner_order, ns_index)
                .map_or("", |e| e.prefix.as_str()),
            XmlXPathNodeRef::Node(order) => {
                match self.nodes.get(order as usize).map(|r| &r.payload) {
                    Some(NodePayload::Element { node_id, .. }) => {
                        self.source.element(*node_id).map_or("", |e| e.local_name())
                    }
                    Some(NodePayload::Attribute { local_name, .. }) => local_name.as_str(),
                    Some(NodePayload::ProcessingInstruction { target, .. }) => target.as_str(),
                    _ => "",
                }
            }
        }
    }

    /// Returns the namespace URI of `node` (empty string for non-namespaced or leaf nodes).
    #[must_use]
    pub fn namespace_uri(&self, node: XmlXPathNodeRef) -> &str {
        let XmlXPathNodeRef::Node(order) = node else {
            return "";
        };
        match self.nodes.get(order as usize).map(|r| &r.payload) {
            Some(NodePayload::Element { node_id, .. }) => self
                .source
                .element(*node_id)
                .map_or("", |e| e.namespace_uri()),
            Some(NodePayload::Attribute { namespace_uri, .. }) => namespace_uri.as_str(),
            _ => "",
        }
    }

    /// Returns the namespace prefix of `node` (empty string if unprefixed).
    #[must_use]
    pub fn prefix(&self, node: XmlXPathNodeRef) -> &str {
        let XmlXPathNodeRef::Node(order) = node else {
            return "";
        };
        match self.nodes.get(order as usize).map(|r| &r.payload) {
            Some(NodePayload::Element { node_id, .. }) => {
                self.source.element(*node_id).map_or("", |e| e.prefix())
            }
            Some(NodePayload::Attribute { prefix, .. }) => prefix.as_str(),
            _ => "",
        }
    }

    /// Returns the W3C XPath `name()` string for `node`.
    #[must_use]
    pub fn qname(&self, node: XmlXPathNodeRef) -> String {
        match node {
            XmlXPathNodeRef::Namespace {
                owner_order,
                ns_index,
            } => self
                .ns_entry(owner_order, ns_index)
                .map_or_else(String::new, |e| e.prefix.clone()),
            XmlXPathNodeRef::Node(order) => {
                match self.nodes.get(order as usize).map(|r| &r.payload) {
                    Some(NodePayload::Element { node_id, .. }) => self
                        .source
                        .element(*node_id)
                        .map_or_else(String::new, |e| e.qname().to_owned()),
                    Some(NodePayload::Attribute {
                        prefix, local_name, ..
                    }) => {
                        if prefix.is_empty() {
                            local_name.clone()
                        } else {
                            format!("{prefix}:{local_name}")
                        }
                    }
                    Some(NodePayload::ProcessingInstruction { target, .. }) => target.clone(),
                    _ => String::new(),
                }
            }
        }
    }

    /// Looks up an attribute value on an element node by `(namespace_uri, local_name)`.
    #[must_use]
    pub fn element_attribute(
        &self,
        node: XmlXPathNodeRef,
        namespace_uri: &str,
        local_name: &str,
    ) -> Option<&str> {
        let (first, count) = self.attribute_range(node);
        for offset in 0..count {
            let idx = first.saturating_add(offset) as usize;
            if let Some(NodePayload::Attribute {
                namespace_uri: a_ns,
                local_name: a_local,
                value,
                ..
            }) = self.nodes.get(idx).map(|r| &r.payload)
                && a_ns == namespace_uri
                && a_local == local_name
            {
                return Some(value.as_str());
            }
        }
        None
    }

    /// Computes the exact W3C XPath 1.0 §5 string-value of `node`, enforcing string quotas.
    pub fn string_value(
        &self,
        node: XmlXPathNodeRef,
        budget: &XmlXPathExecutionBudget,
        max_string_length: usize,
    ) -> Result<ScrubbedString, XmlXPathError> {
        match node {
            XmlXPathNodeRef::Namespace {
                owner_order,
                ns_index,
            } => {
                let s = self
                    .ns_entry(owner_order, ns_index)
                    .map_or("", |e| e.uri.as_str());
                checked_scrubbed_copy(s, budget, max_string_length)
            }
            XmlXPathNodeRef::Node(order) => {
                let Some(rec) = self.nodes.get(order as usize) else {
                    return Ok(ScrubbedString::new());
                };
                match &rec.payload {
                    NodePayload::Root | NodePayload::Element { .. } => {
                        let start = (order as usize).saturating_add(1);
                        let end = (rec.subtree_end as usize).min(self.nodes.len());
                        let mut out = ScrubbedString::new();
                        let Some(slice) = self.nodes.get(start..end) else {
                            return Ok(out);
                        };
                        for desc in slice {
                            if let NodePayload::Text(ref t) = desc.payload {
                                let next_len = out.len().saturating_add(t.len());
                                if next_len > max_string_length {
                                    return Err(XmlXPathError::new(
                                        XmlXPathFailureKind::LimitExceeded,
                                        "CXML_XPATH_LIMIT_STRING_LENGTH",
                                        "Materialized XPath string exceeded max_string_length.",
                                    ));
                                }
                                budget.charge_string_chars(t.len() as u64)?;
                                out.push_str(t.as_str());
                            }
                        }
                        Ok(out)
                    }
                    NodePayload::Attribute { value, .. } => {
                        checked_scrubbed_copy(value.as_str(), budget, max_string_length)
                    }
                    NodePayload::Text(t) | NodePayload::Comment(t) => {
                        checked_scrubbed_copy(t.as_str(), budget, max_string_length)
                    }
                    NodePayload::ProcessingInstruction { data, .. } => {
                        checked_scrubbed_copy(data.as_str(), budget, max_string_length)
                    }
                }
            }
        }
    }

    fn ns_entry(&self, owner_order: u32, ns_index: u32) -> Option<&NsNodeEntry> {
        let Some(NodePayload::Element {
            first_ns, ns_count, ..
        }) = self.nodes.get(owner_order as usize).map(|r| &r.payload)
        else {
            return None;
        };
        if ns_index >= *ns_count {
            return None;
        }
        self.ns_pool.get(first_ns.saturating_add(ns_index) as usize)
    }
}

fn checked_scrubbed_copy(
    s: &str,
    budget: &XmlXPathExecutionBudget,
    max_string_length: usize,
) -> Result<ScrubbedString, XmlXPathError> {
    if s.len() > max_string_length {
        return Err(XmlXPathError::new(
            XmlXPathFailureKind::LimitExceeded,
            "CXML_XPATH_LIMIT_STRING_LENGTH",
            "Materialized XPath string exceeded max_string_length.",
        ));
    }
    budget.charge_string_chars(s.len() as u64)?;
    let mut out = ScrubbedString::with_capacity(s.len());
    out.push_str(s);
    Ok(out)
}

fn push_leaf(
    nodes: &mut Vec<NodeRecord>,
    kind: XmlXPathNodeKind,
    parent: u32,
    payload: NodePayload,
) -> u32 {
    let idx = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
    nodes.push(NodeRecord {
        kind,
        parent: Some(parent),
        first_child: None,
        next_sibling: None,
        prev_sibling: None,
        first_attr: 0,
        attr_count: 0,
        subtree_end: idx.saturating_add(1),
        payload,
    });
    idx
}

fn link_child(nodes: &mut [NodeRecord], parent: u32, child: u32, prev_child: &mut Option<u32>) {
    if let Some(child_rec) = nodes.get_mut(child as usize) {
        child_rec.prev_sibling = *prev_child;
    }
    if let Some(prev) = *prev_child {
        if let Some(prev_rec) = nodes.get_mut(prev as usize) {
            prev_rec.next_sibling = Some(child);
        }
    } else if let Some(parent_rec) = nodes.get_mut(parent as usize) {
        parent_rec.first_child = Some(child);
    }
    *prev_child = Some(child);
}

fn append_element_iterative<'doc>(
    root_elem: XmlElementView<'doc>,
    root_parent: u32,
    nodes: &mut Vec<NodeRecord>,
    ns_pool: &mut Vec<NsNodeEntry>,
    element_index: &mut Vec<(u32, u32)>,
    id_index: &mut HashMap<String, u32>,
) -> u32 {
    enum WorkItem<'d> {
        Enter {
            elem: XmlElementView<'d>,
            parent: u32,
        },
        Exit {
            order: u32,
        },
        Comment {
            parent: u32,
            text: &'d str,
        },
        Pi {
            parent: u32,
            target: &'d str,
            data: &'d str,
        },
        Text {
            parent: u32,
            text: ScrubbedString,
        },
    }

    let mut stack: Vec<WorkItem<'doc>> = Vec::new();
    let mut prev_child_stack: Vec<Option<u32>> = Vec::new();
    let mut root_order: Option<u32> = None;

    stack.push(WorkItem::Enter {
        elem: root_elem,
        parent: root_parent,
    });

    while let Some(item) = stack.pop() {
        match item {
            WorkItem::Enter { elem, parent } => {
                let order = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
                if root_order.is_none() {
                    root_order = Some(order);
                }

                // Materialize active in-scope namespaces for this element.
                let first_ns = u32::try_from(ns_pool.len()).unwrap_or(u32::MAX);
                for (prefix, uri) in elem.in_scope_namespaces() {
                    ns_pool.push(NsNodeEntry {
                        prefix: prefix.to_owned(),
                        uri: uri.to_owned(),
                    });
                }
                let ns_count = u32::try_from(ns_pool.len())
                    .unwrap_or(u32::MAX)
                    .saturating_sub(first_ns);

                let first_attr = order.saturating_add(1);
                let node_id = elem.node_id();
                element_index.push((node_id.0, order));

                nodes.push(NodeRecord {
                    kind: XmlXPathNodeKind::Element,
                    parent: Some(parent),
                    first_child: None,
                    next_sibling: None,
                    prev_sibling: None,
                    first_attr,
                    attr_count: 0,
                    subtree_end: first_attr,
                    payload: NodePayload::Element {
                        node_id,
                        first_ns,
                        ns_count,
                    },
                });

                // Push ordinary attributes immediately after the owning element.
                let mut attr_count: u32 = 0;
                for attr in elem.attributes() {
                    let mut value = ScrubbedString::with_capacity(attr.value().len());
                    value.push_str(attr.value());
                    if attr.local_name() == "id" && attr.namespace_uri() == XML_NS_URI {
                        let normalized = normalize_xml_id_post_cdata(attr.value());
                        id_index
                            .entry(normalized.as_str().to_owned())
                            .or_insert(order);
                    }
                    let _ = push_leaf(
                        nodes,
                        XmlXPathNodeKind::Attribute,
                        order,
                        NodePayload::Attribute {
                            prefix: attr.prefix().to_owned(),
                            local_name: attr.local_name().to_owned(),
                            namespace_uri: attr.namespace_uri().to_owned(),
                            value,
                        },
                    );
                    attr_count = attr_count.saturating_add(1);
                }
                if let Some(elem_rec) = nodes.get_mut(order as usize) {
                    elem_rec.attr_count = attr_count;
                }

                // Link element into its parent's child list (if parent is already open on stack).
                if let Some(prev_slot) = prev_child_stack.last_mut() {
                    link_child(nodes, parent, order, prev_slot);
                }

                prev_child_stack.push(None);
                stack.push(WorkItem::Exit { order });

                // Collect child items, coalescing adjacent Text/CData/Whitespace nodes.
                let mut children: Vec<WorkItem<'doc>> = Vec::new();
                let mut pending_text: Option<ScrubbedString> = None;

                for child in elem.child_nodes() {
                    match child.kind() {
                        XmlDomNodeKind::Text
                        | XmlDomNodeKind::CData
                        | XmlDomNodeKind::Whitespace => {
                            let piece = child.text();
                            if !piece.is_empty() {
                                if let Some(ref mut acc) = pending_text {
                                    acc.push_str(piece);
                                } else {
                                    let mut buf = ScrubbedString::with_capacity(piece.len());
                                    buf.push_str(piece);
                                    pending_text = Some(buf);
                                }
                            }
                        }
                        XmlDomNodeKind::Element => {
                            if let Some(text) = pending_text.take() {
                                children.push(WorkItem::Text {
                                    parent: order,
                                    text,
                                });
                            }
                            if let Some(child_el) = child.as_element() {
                                children.push(WorkItem::Enter {
                                    elem: child_el,
                                    parent: order,
                                });
                            }
                        }
                        XmlDomNodeKind::Comment => {
                            if let Some(text) = pending_text.take() {
                                children.push(WorkItem::Text {
                                    parent: order,
                                    text,
                                });
                            }
                            children.push(WorkItem::Comment {
                                parent: order,
                                text: child.text(),
                            });
                        }
                        XmlDomNodeKind::ProcessingInstruction => {
                            if let Some(text) = pending_text.take() {
                                children.push(WorkItem::Text {
                                    parent: order,
                                    text,
                                });
                            }
                            children.push(WorkItem::Pi {
                                parent: order,
                                target: child.pi_target(),
                                data: child.text(),
                            });
                        }
                    }
                }
                if let Some(text) = pending_text.take() {
                    children.push(WorkItem::Text {
                        parent: order,
                        text,
                    });
                }

                // Push in reverse so children are visited in forward document order.
                for child_item in children.into_iter().rev() {
                    stack.push(child_item);
                }
            }
            WorkItem::Exit { order } => {
                let _ = prev_child_stack.pop();
                let end = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
                if let Some(elem_rec) = nodes.get_mut(order as usize) {
                    elem_rec.subtree_end = end;
                }
            }
            WorkItem::Text { parent, text } => {
                let idx = push_leaf(
                    nodes,
                    XmlXPathNodeKind::Text,
                    parent,
                    NodePayload::Text(text),
                );
                if let Some(prev_slot) = prev_child_stack.last_mut() {
                    link_child(nodes, parent, idx, prev_slot);
                }
            }
            WorkItem::Comment { parent, text } => {
                let mut body = ScrubbedString::with_capacity(text.len());
                body.push_str(text);
                let idx = push_leaf(
                    nodes,
                    XmlXPathNodeKind::Comment,
                    parent,
                    NodePayload::Comment(body),
                );
                if let Some(prev_slot) = prev_child_stack.last_mut() {
                    link_child(nodes, parent, idx, prev_slot);
                }
            }
            WorkItem::Pi {
                parent,
                target,
                data,
            } => {
                let mut body = ScrubbedString::with_capacity(data.len());
                body.push_str(data);
                let idx = push_leaf(
                    nodes,
                    XmlXPathNodeKind::ProcessingInstruction,
                    parent,
                    NodePayload::ProcessingInstruction {
                        target: target.to_owned(),
                        data: body,
                    },
                );
                if let Some(prev_slot) = prev_child_stack.last_mut() {
                    link_child(nodes, parent, idx, prev_slot);
                }
            }
        }
    }

    root_order.unwrap_or(0)
}
