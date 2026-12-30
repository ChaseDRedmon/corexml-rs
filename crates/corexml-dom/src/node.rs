//! Owned mutable XML document and element trees materialized from or serialized via
//! `corexml-core`, including structural `deep_equals` parity with C# `CoreXml.Nodes`.

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlWriter, Utf8XmlWriterOptions, XmlProcessingError,
    XmlProcessingFailureKind, XmlVersion, is_ncname_5e, is_valid_xml_10_char,
    is_valid_xml_enc_name, is_xml_whitespace,
};

use crate::document::{XmlDocument, XmlDocumentOptions};
use crate::view::{XmlDomNodeKind, XmlElementView};
use crate::xml_id::{XML_NS_URI, XMLNS_NS_URI};

/// Owned attribute node with zero-on-drop value storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttributeNode {
    /// Optional namespace prefix.
    pub prefix: Option<String>,
    /// Attribute local name.
    pub local_name: String,
    /// Optional namespace URI (must be `None` when `prefix` is `None`).
    pub namespace_uri: Option<String>,
    /// Attribute value held in a [`ScrubbedString`].
    pub value: ScrubbedString,
}

/// Owned namespace declaration node (`xmlns` or `xmlns:prefix`) with zero-on-drop URI storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlNamespaceDeclNode {
    /// Declared prefix (`None` for default namespace `xmlns`).
    pub prefix: Option<String>,
    /// Declared namespace URI (empty string indicates unbinding).
    pub uri: ScrubbedString,
}

/// Validated XML declaration (`<?xml version="..." encoding="..." standalone="..."?>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDeclarationNode {
    /// XML version (`"1.0"` or `"1.1"`).
    pub version: String,
    /// Optional declared character encoding name.
    pub encoding: Option<String>,
    /// Optional standalone flag (`"yes"` or `"no"`).
    pub standalone: Option<String>,
}

impl XmlDeclarationNode {
    /// Creates a validated [`XmlDeclarationNode`].
    pub fn try_new(
        version: &str,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> Result<Self, XmlProcessingError> {
        if version != "1.0" && version != "1.1" {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "Unsupported XML declaration version.",
            ));
        }
        if let Some(enc) = encoding
            && !is_valid_xml_enc_name(enc)
        {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        if let Some(st) = standalone
            && st != "yes"
            && st != "no"
        {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XML declaration standalone attribute must be 'yes' or 'no'.",
            ));
        }
        Ok(Self {
            version: version.to_owned(),
            encoding: encoding.map(str::to_owned),
            standalone: standalone.map(str::to_owned),
        })
    }
}

/// Document-level prolog or epilog node (`Comment` or `ProcessingInstruction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlDocumentChild {
    /// XML comment outside the root element.
    Comment(ScrubbedString),
    /// Processing instruction outside the root element.
    ProcessingInstruction {
        /// NCName target.
        target: String,
        /// Instruction data.
        data: ScrubbedString,
    },
}

impl XmlDocumentChild {
    /// Creates a validated comment node rejecting `--`, trailing `-`, `\r`, and illegal XML chars.
    pub fn try_comment(value: &str) -> Result<Self, XmlProcessingError> {
        validate_comment_value(value)?;
        Ok(Self::Comment(scrubbed(value)))
    }

    /// Creates a validated processing instruction node.
    pub fn try_processing_instruction(
        target: &str,
        data: &str,
    ) -> Result<Self, XmlProcessingError> {
        validate_pi(target, data)?;
        Ok(Self::ProcessingInstruction {
            target: target.to_owned(),
            data: scrubbed(data),
        })
    }
}

/// Owned, editable XML document preserving an optional [`XmlDeclarationNode`], prolog comments
/// and processing instructions, an optional root [`XmlElementNode`], and epilog comments/PIs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlDocumentNode {
    /// Optional XML declaration.
    pub declaration: Option<XmlDeclarationNode>,
    /// Prolog comments and processing instructions preceding the root element.
    pub prolog: Vec<XmlDocumentChild>,
    /// Document root element, if present.
    pub root: Option<XmlElementNode>,
    /// Epilog comments and processing instructions following the root element.
    pub epilog: Vec<XmlDocumentChild>,
}

impl XmlDocumentNode {
    /// Creates an empty [`XmlDocumentNode`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`XmlDocumentNode`] containing `root`.
    #[must_use]
    pub fn with_root(root: XmlElementNode) -> Self {
        Self {
            declaration: None,
            prolog: Vec::new(),
            root: Some(root),
            epilog: Vec::new(),
        }
    }

    /// Parses UTF-8 XML bytes into a mutable [`XmlDocumentNode`] preserving declaration, prolog,
    /// root element, and epilog.
    pub fn parse(utf8_xml: &[u8], options: XmlDocumentOptions) -> Result<Self, XmlProcessingError> {
        let doc = XmlDocument::parse(utf8_xml, options)?;
        Self::from_document(&doc, options.reader_options.max_depth)
    }

    /// Parses a UTF-8 XML string slice into a mutable [`XmlDocumentNode`].
    pub fn parse_str(xml: &str, options: XmlDocumentOptions) -> Result<Self, XmlProcessingError> {
        let doc = XmlDocument::parse_str(xml, options)?;
        Self::from_document(&doc, options.reader_options.max_depth)
    }

    /// Materializes a read-only [`XmlDocument`] into an owned mutable [`XmlDocumentNode`].
    pub fn from_document(doc: &XmlDocument, max_depth: usize) -> Result<Self, XmlProcessingError> {
        let declaration = match doc.xml_declaration() {
            Some(decl) => {
                let standalone = decl.standalone.map(|b| if b { "yes" } else { "no" });
                Some(XmlDeclarationNode::try_new(
                    &decl.version,
                    decl.encoding.as_deref(),
                    standalone,
                )?)
            }
            None => None,
        };

        let mut prolog = Vec::new();
        let mut epilog = Vec::new();
        let mut root = None;

        for node in doc.document_nodes() {
            match node.kind() {
                XmlDomNodeKind::Element => {
                    if let Some(el_view) = node.as_element() {
                        root = Some(el_view.to_element_node(max_depth)?);
                    }
                }
                XmlDomNodeKind::Comment => {
                    let item = XmlDocumentChild::Comment(scrubbed(node.text()));
                    if root.is_none() {
                        prolog.push(item);
                    } else {
                        epilog.push(item);
                    }
                }
                XmlDomNodeKind::ProcessingInstruction => {
                    let item = XmlDocumentChild::ProcessingInstruction {
                        target: node.pi_target().to_owned(),
                        data: scrubbed(node.text()),
                    };
                    if root.is_none() {
                        prolog.push(item);
                    } else {
                        epilog.push(item);
                    }
                }
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {}
            }
        }

        Ok(Self {
            declaration,
            prolog,
            root,
            epilog,
        })
    }

    /// Iteratively serializes this document (declaration, prolog, root, and epilog) into a
    /// zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_xml(
        &self,
        mut options: Utf8XmlWriterOptions,
    ) -> Result<ScrubbedBuf, XmlProcessingError> {
        if let Some(decl) = &self.declaration {
            options.version = if decl.version == "1.1" {
                XmlVersion::Xml11
            } else {
                XmlVersion::Xml10
            };
        }
        let mut writer = Utf8XmlWriter::new(options);

        if let Some(decl) = &self.declaration {
            let standalone = match decl.standalone.as_deref() {
                Some("yes") => Some(true),
                Some("no") => Some(false),
                Some(_) => {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::MalformedXml,
                        "XML declaration standalone attribute must be 'yes' or 'no'.",
                    ));
                }
                None => None,
            };
            writer.write_xml_declaration(decl.encoding.as_deref(), standalone)?;
        }

        for item in &self.prolog {
            write_doc_child(&mut writer, item)?;
        }

        let Some(root) = &self.root else {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XmlDocumentNode has no root element.",
            ));
        };
        write_element_into(&mut writer, root, options.max_depth)?;

        for item in &self.epilog {
            write_doc_child(&mut writer, item)?;
        }

        writer.finish()
    }

    /// Compares two [`XmlDocumentNode`] trees for structural equality.
    #[must_use]
    pub fn deep_equals(&self, other: &Self) -> bool {
        if self.declaration != other.declaration
            || self.prolog != other.prolog
            || self.epilog != other.epilog
        {
            return false;
        }
        match (&self.root, &other.root) {
            (Some(l), Some(r)) => l.deep_equals(r),
            (None, None) => true,
            _ => false,
        }
    }
}

/// Child node inside an [`XmlElementNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlChildNode {
    /// Nested element.
    Element(XmlElementNode),
    /// Text character data.
    Text(ScrubbedString),
    /// CDATA section text.
    CData(ScrubbedString),
    /// XML comment body.
    Comment(ScrubbedString),
    /// Processing instruction.
    ProcessingInstruction {
        /// NCName target.
        target: String,
        /// Instruction data.
        data: ScrubbedString,
    },
    /// Pure XML whitespace text.
    Whitespace(ScrubbedString),
}

impl XmlChildNode {
    /// Creates a validated text node rejecting illegal XML 1.0 characters.
    pub fn try_text(value: &str) -> Result<Self, XmlProcessingError> {
        validate_xml10_chars(value)?;
        Ok(Self::Text(scrubbed(value)))
    }

    /// Creates a validated CDATA section node rejecting `]]>`, `\r`, and illegal XML characters.
    pub fn try_cdata(value: &str) -> Result<Self, XmlProcessingError> {
        validate_lexical_literal(value)?;
        if value.contains("]]>") {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "CDATA cannot contain ']]>'.",
            ));
        }
        Ok(Self::CData(scrubbed(value)))
    }

    /// Creates a validated comment node rejecting `--`, trailing `-`, `\r`, and illegal XML chars.
    pub fn try_comment(value: &str) -> Result<Self, XmlProcessingError> {
        validate_comment_value(value)?;
        Ok(Self::Comment(scrubbed(value)))
    }

    /// Creates a validated processing instruction node.
    pub fn try_processing_instruction(
        target: &str,
        data: &str,
    ) -> Result<Self, XmlProcessingError> {
        validate_pi(target, data)?;
        Ok(Self::ProcessingInstruction {
            target: target.to_owned(),
            data: scrubbed(data),
        })
    }
}

/// Owned mutable XML element node supporting iterative serialization through [`Utf8XmlWriter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElementNode {
    /// Optional namespace prefix.
    pub prefix: Option<String>,
    /// Element local name.
    pub local_name: String,
    /// Optional namespace URI.
    pub namespace_uri: Option<String>,
    /// Explicit namespace declarations emitted on this element.
    pub namespaces: Vec<XmlNamespaceDeclNode>,
    /// Non-declaration attributes on this element.
    pub attributes: Vec<XmlAttributeNode>,
    /// Ordered child nodes.
    pub children: Vec<XmlChildNode>,
}

impl XmlElementNode {
    /// Creates an empty element node with optional prefix and namespace URI.
    #[must_use]
    pub fn new(prefix: Option<String>, local_name: String, namespace_uri: Option<String>) -> Self {
        Self {
            prefix,
            local_name,
            namespace_uri,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Creates a validated element node checking XML NCName syntax and namespace binding rules.
    pub fn try_new(
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<Self, XmlProcessingError> {
        validate_name_binding(prefix, local_name, namespace_uri, false)?;
        Ok(Self::new(
            prefix.filter(|p| !p.is_empty()).map(str::to_owned),
            local_name.to_owned(),
            namespace_uri.filter(|u| !u.is_empty()).map(str::to_owned),
        ))
    }

    /// Adds an explicit namespace declaration and returns `self`.
    #[must_use]
    pub fn with_namespace(mut self, prefix: Option<&str>, uri: &str) -> Self {
        self.namespaces.push(XmlNamespaceDeclNode {
            prefix: prefix.map(str::to_owned),
            uri: scrubbed(uri),
        });
        self
    }

    /// Sets or replaces an attribute matching `(local_name, namespace_uri)`.
    pub fn set_attribute(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
        value: &str,
    ) {
        let val = scrubbed(value);
        let norm_ns = namespace_uri.filter(|u| !u.is_empty());
        let norm_prefix = prefix.filter(|p| !p.is_empty());
        if let Some(existing) = self
            .attributes
            .iter_mut()
            .find(|a| a.local_name == local_name && a.namespace_uri.as_deref() == norm_ns)
        {
            existing.prefix = norm_prefix.map(str::to_owned);
            existing.value = val;
        } else {
            self.attributes.push(XmlAttributeNode {
                prefix: norm_prefix.map(str::to_owned),
                local_name: local_name.to_owned(),
                namespace_uri: norm_ns.map(str::to_owned),
                value: val,
            });
        }
    }

    /// Validates attribute naming, namespace binding, and value characters, then sets or
    /// replaces the attribute matching `(local_name, namespace_uri)`.
    pub fn try_set_attribute(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
        value: &str,
    ) -> Result<(), XmlProcessingError> {
        validate_name_binding(prefix, local_name, namespace_uri, true)?;
        validate_xml10_chars(value)?;
        self.set_attribute(prefix, local_name, namespace_uri, value);
        Ok(())
    }

    /// Returns the value of the attribute matching `(local_name, namespace_uri)`, if present.
    #[must_use]
    pub fn attribute(&self, local_name: &str, namespace_uri: Option<&str>) -> Option<&str> {
        let norm_ns = namespace_uri.filter(|u| !u.is_empty());
        self.attributes
            .iter()
            .find(|a| a.local_name == local_name && a.namespace_uri.as_deref() == norm_ns)
            .map(|a| a.value.as_str())
    }

    /// Removes any attribute matching `(local_name, namespace_uri)`.
    pub fn remove_attribute(&mut self, local_name: &str, namespace_uri: Option<&str>) -> bool {
        let norm_ns = namespace_uri.filter(|u| !u.is_empty());
        let before = self.attributes.len();
        self.attributes
            .retain(|a| !(a.local_name == local_name && a.namespace_uri.as_deref() == norm_ns));
        self.attributes.len() != before
    }

    /// Appends a child node.
    pub fn add_child(&mut self, child: XmlChildNode) {
        self.children.push(child);
    }

    /// Inserts a child node at `index`, returning an error if `index > self.children.len()`.
    pub fn insert_child(
        &mut self,
        index: usize,
        child: XmlChildNode,
    ) -> Result<(), XmlProcessingError> {
        if index > self.children.len() {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                "Child insertion index out of bounds.",
            ));
        }
        self.children.insert(index, child);
        Ok(())
    }

    /// Removes and returns the child node at `index`, or `None` if out of bounds.
    pub fn remove_child(&mut self, index: usize) -> Option<XmlChildNode> {
        if index < self.children.len() {
            Some(self.children.remove(index))
        } else {
            None
        }
    }

    /// Replaces the child node at `index` and returns the previous node, or an error if out of
    /// bounds.
    pub fn replace_child(
        &mut self,
        index: usize,
        child: XmlChildNode,
    ) -> Result<XmlChildNode, XmlProcessingError> {
        let Some(slot) = self.children.get_mut(index) else {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                "Child replacement index out of bounds.",
            ));
        };
        Ok(std::mem::replace(slot, child))
    }

    /// Retains only child nodes satisfying predicate `f`.
    pub fn retain_children<F: FnMut(&XmlChildNode) -> bool>(&mut self, f: F) {
        self.children.retain(f);
    }

    /// Drops and zeroizes all child nodes.
    pub fn clear_children(&mut self) {
        self.children = Vec::new();
    }

    /// Replaces all children with a single validated text node.
    pub fn set_text(&mut self, value: &str) -> Result<(), XmlProcessingError> {
        let node = XmlChildNode::try_text(value)?;
        self.children = vec![node];
        Ok(())
    }

    /// Iterates over immediate child [`XmlElementNode`] references.
    pub fn child_elements(&self) -> impl Iterator<Item = &XmlElementNode> {
        self.children.iter().filter_map(|c| match c {
            XmlChildNode::Element(el) => Some(el),
            _ => None,
        })
    }

    /// Iterates over immediate child elements matching `(local_name, namespace_uri)`.
    pub fn child_elements_named<'a>(
        &'a self,
        local_name: &'a str,
        namespace_uri: Option<&'a str>,
    ) -> impl Iterator<Item = &'a XmlElementNode> {
        let norm_ns = namespace_uri.filter(|u| !u.is_empty());
        self.child_elements()
            .filter(move |el| el.local_name == local_name && el.namespace_uri.as_deref() == norm_ns)
    }

    /// Returns the first immediate child element matching `(local_name, namespace_uri)`.
    #[must_use]
    pub fn first_child_element(
        &self,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Option<&XmlElementNode> {
        let norm_ns = namespace_uri.filter(|u| !u.is_empty());
        self.child_elements()
            .find(|el| el.local_name == local_name && el.namespace_uri.as_deref() == norm_ns)
    }

    /// Returns all descendant elements in iterative preorder traversal order.
    #[must_use]
    pub fn descendants(&self) -> Vec<&XmlElementNode> {
        let mut out = Vec::new();
        let mut stack: Vec<&XmlElementNode> = Vec::new();
        for child in self.children.iter().rev() {
            if let XmlChildNode::Element(el) = child {
                stack.push(el);
            }
        }
        while let Some(el) = stack.pop() {
            out.push(el);
            for child in el.children.iter().rev() {
                if let XmlChildNode::Element(c) = child {
                    stack.push(c);
                }
            }
        }
        out
    }

    /// Iteratively concatenates all descendant `Text`, `CData`, and `Whitespace` content into a
    /// zero-on-drop [`ScrubbedString`].
    #[must_use]
    pub fn text_content(&self) -> ScrubbedString {
        let mut out = ScrubbedString::new();
        let mut stack: Vec<&XmlChildNode> = self.children.iter().rev().collect();
        while let Some(child) = stack.pop() {
            match child {
                XmlChildNode::Element(el) => {
                    for c in el.children.iter().rev() {
                        stack.push(c);
                    }
                }
                XmlChildNode::Text(t) | XmlChildNode::CData(t) | XmlChildNode::Whitespace(t) => {
                    out.push_str(t.as_str());
                }
                XmlChildNode::Comment(_) | XmlChildNode::ProcessingInstruction { .. } => {}
            }
        }
        out
    }

    /// Iteratively compares two [`XmlElementNode`] subtrees for structural equality (expanded
    /// `(local_name, namespace_uri)` ignoring prefixes, order-independent attributes ignoring
    /// `xmlns` declarations, coalesced adjacent text/whitespace nodes, and exact CDATA, comment,
    /// and PI values).
    #[must_use]
    pub fn deep_equals(&self, other: &XmlElementNode) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((l, r)) = stack.pop() {
            if l.local_name != r.local_name
                || l.namespace_uri.as_deref().unwrap_or("")
                    != r.namespace_uri.as_deref().unwrap_or("")
            {
                return false;
            }
            if !node_attrs_equal(l, r) {
                return false;
            }
            let lc = collect_coalesced_node_children(l);
            let rc = collect_coalesced_node_children(r);
            if lc.len() != rc.len() {
                return false;
            }
            for (l_child, r_child) in lc.into_iter().zip(rc).rev() {
                match (l_child, r_child) {
                    (CoalescedNodeChild::Element(le), CoalescedNodeChild::Element(re)) => {
                        stack.push((le, re));
                    }
                    (CoalescedNodeChild::Text(lt), CoalescedNodeChild::Text(rt))
                    | (CoalescedNodeChild::CData(lt), CoalescedNodeChild::CData(rt))
                    | (CoalescedNodeChild::Comment(lt), CoalescedNodeChild::Comment(rt)) => {
                        if lt.as_str() != rt.as_str() {
                            return false;
                        }
                    }
                    (
                        CoalescedNodeChild::Pi {
                            target: lt,
                            data: ld,
                        },
                        CoalescedNodeChild::Pi {
                            target: rt,
                            data: rd,
                        },
                    ) => {
                        if lt != rt || ld.as_str() != rd.as_str() {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    /// Iteratively compares this [`XmlElementNode`] against a read-only [`XmlElementView`] using
    /// the same structural equality semantics as [`XmlElementNode::deep_equals`].
    #[must_use]
    pub fn deep_equals_view(&self, view: XmlElementView<'_>) -> bool {
        let mut stack = vec![(self, view)];
        while let Some((ne, ve)) = stack.pop() {
            if ne.local_name != ve.local_name()
                || ne.namespace_uri.as_deref().unwrap_or("") != ve.namespace_uri()
            {
                return false;
            }
            if !node_and_view_attrs_equal(ne, ve) {
                return false;
            }
            let nc = collect_coalesced_node_children(ne);
            let vc = collect_coalesced_view_children(ve);
            if nc.len() != vc.len() {
                return false;
            }
            for (n_child, v_child) in nc.into_iter().zip(vc).rev() {
                match (n_child, v_child) {
                    (CoalescedNodeChild::Element(nel), CoalescedViewChild::Element(vel)) => {
                        stack.push((nel, vel));
                    }
                    (CoalescedNodeChild::Text(nt), CoalescedViewChild::Text(vt))
                    | (CoalescedNodeChild::CData(nt), CoalescedViewChild::CData(vt))
                    | (CoalescedNodeChild::Comment(nt), CoalescedViewChild::Comment(vt)) => {
                        if nt.as_str() != vt.as_str() {
                            return false;
                        }
                    }
                    (
                        CoalescedNodeChild::Pi {
                            target: nt,
                            data: nd,
                        },
                        CoalescedViewChild::Pi {
                            target: vt,
                            data: vd,
                        },
                    ) => {
                        if nt != vt || nd.as_str() != vd.as_str() {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    /// Iteratively serializes this element tree into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_xml(
        &self,
        options: Utf8XmlWriterOptions,
    ) -> Result<ScrubbedBuf, XmlProcessingError> {
        let mut writer = Utf8XmlWriter::new(options);
        write_element_into(&mut writer, self, options.max_depth)?;
        writer.finish()
    }
}

pub(crate) fn deep_equals_views(left: XmlElementView<'_>, right: XmlElementView<'_>) -> bool {
    let mut stack = vec![(left, right)];
    while let Some((le, re)) = stack.pop() {
        if le.local_name() != re.local_name() || le.namespace_uri() != re.namespace_uri() {
            return false;
        }
        if !view_attrs_equal(le, re) {
            return false;
        }
        let lc = collect_coalesced_view_children(le);
        let rc = collect_coalesced_view_children(re);
        if lc.len() != rc.len() {
            return false;
        }
        for (l_child, r_child) in lc.into_iter().zip(rc).rev() {
            match (l_child, r_child) {
                (CoalescedViewChild::Element(l_el), CoalescedViewChild::Element(r_el)) => {
                    stack.push((l_el, r_el));
                }
                (CoalescedViewChild::Text(lt), CoalescedViewChild::Text(rt))
                | (CoalescedViewChild::CData(lt), CoalescedViewChild::CData(rt))
                | (CoalescedViewChild::Comment(lt), CoalescedViewChild::Comment(rt)) => {
                    if lt.as_str() != rt.as_str() {
                        return false;
                    }
                }
                (
                    CoalescedViewChild::Pi {
                        target: lt,
                        data: ld,
                    },
                    CoalescedViewChild::Pi {
                        target: rt,
                        data: rd,
                    },
                ) => {
                    if lt != rt || ld.as_str() != rd.as_str() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

enum CoalescedNodeChild<'a> {
    Element(&'a XmlElementNode),
    Text(ScrubbedString),
    CData(ScrubbedString),
    Comment(ScrubbedString),
    Pi {
        target: &'a str,
        data: ScrubbedString,
    },
}

enum CoalescedViewChild<'doc> {
    Element(XmlElementView<'doc>),
    Text(ScrubbedString),
    CData(ScrubbedString),
    Comment(ScrubbedString),
    Pi {
        target: &'doc str,
        data: ScrubbedString,
    },
}

fn collect_coalesced_node_children(el: &XmlElementNode) -> Vec<CoalescedNodeChild<'_>> {
    let mut out: Vec<CoalescedNodeChild<'_>> = Vec::with_capacity(el.children.len());
    for child in &el.children {
        match child {
            XmlChildNode::Element(sub) => out.push(CoalescedNodeChild::Element(sub)),
            XmlChildNode::Text(t) | XmlChildNode::Whitespace(t) => {
                if let Some(CoalescedNodeChild::Text(prev)) = out.last_mut() {
                    prev.push_str(t.as_str());
                } else {
                    out.push(CoalescedNodeChild::Text(scrubbed(t.as_str())));
                }
            }
            XmlChildNode::CData(c) => out.push(CoalescedNodeChild::CData(scrubbed(c.as_str()))),
            XmlChildNode::Comment(c) => out.push(CoalescedNodeChild::Comment(scrubbed(c.as_str()))),
            XmlChildNode::ProcessingInstruction { target, data } => {
                out.push(CoalescedNodeChild::Pi {
                    target: target.as_str(),
                    data: scrubbed(data.as_str()),
                });
            }
        }
    }
    out
}

fn collect_coalesced_view_children<'doc>(
    el: XmlElementView<'doc>,
) -> Vec<CoalescedViewChild<'doc>> {
    let mut out: Vec<CoalescedViewChild<'doc>> = Vec::new();
    for child in el.child_nodes() {
        match child.kind() {
            XmlDomNodeKind::Element => {
                if let Some(sub) = child.as_element() {
                    out.push(CoalescedViewChild::Element(sub));
                }
            }
            XmlDomNodeKind::Text | XmlDomNodeKind::Whitespace => {
                if let Some(CoalescedViewChild::Text(prev)) = out.last_mut() {
                    prev.push_str(child.text());
                } else {
                    out.push(CoalescedViewChild::Text(scrubbed(child.text())));
                }
            }
            XmlDomNodeKind::CData => out.push(CoalescedViewChild::CData(scrubbed(child.text()))),
            XmlDomNodeKind::Comment => {
                out.push(CoalescedViewChild::Comment(scrubbed(child.text())))
            }
            XmlDomNodeKind::ProcessingInstruction => {
                out.push(CoalescedViewChild::Pi {
                    target: child.pi_target(),
                    data: scrubbed(child.text()),
                });
            }
        }
    }
    out
}

fn node_attrs_equal(left: &XmlElementNode, right: &XmlElementNode) -> bool {
    if left.attributes.len() != right.attributes.len() {
        return false;
    }
    for la in &left.attributes {
        let ns = la.namespace_uri.as_deref();
        if right.attribute(&la.local_name, ns) != Some(la.value.as_str()) {
            return false;
        }
    }
    true
}

fn node_and_view_attrs_equal(node: &XmlElementNode, view: XmlElementView<'_>) -> bool {
    let mut view_count = 0usize;
    for va in view.attributes() {
        view_count = view_count.saturating_add(1);
        let ns = (!va.namespace_uri().is_empty()).then_some(va.namespace_uri());
        if node.attribute(va.local_name(), ns) != Some(va.value()) {
            return false;
        }
    }
    view_count == node.attributes.len()
}

fn view_attrs_equal(left: XmlElementView<'_>, right: XmlElementView<'_>) -> bool {
    let mut left_count = 0usize;
    for la in left.attributes() {
        left_count = left_count.saturating_add(1);
        if right.attribute(la.local_name(), la.namespace_uri()) != Some(la.value()) {
            return false;
        }
    }
    let right_count = right.attributes().count();
    left_count == right_count
}

fn write_doc_child(
    writer: &mut Utf8XmlWriter,
    child: &XmlDocumentChild,
) -> Result<(), XmlProcessingError> {
    match child {
        XmlDocumentChild::Comment(c) => writer.write_comment(c.as_str()),
        XmlDocumentChild::ProcessingInstruction { target, data } => {
            writer.write_processing_instruction(target, data.as_str())
        }
    }
}

fn write_element_into(
    writer: &mut Utf8XmlWriter,
    root: &XmlElementNode,
    max_depth: usize,
) -> Result<(), XmlProcessingError> {
    enum Frame<'a> {
        Enter(&'a XmlElementNode),
        Exit,
        Child(&'a XmlChildNode),
    }

    let mut stack: Vec<Frame<'_>> = vec![Frame::Enter(root)];
    let mut depth = 0usize;

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(elem) => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxDepthExceeded,
                    ));
                }
                if elem.namespaces.is_empty() {
                    writer.write_start_element_ns(
                        elem.prefix.as_deref(),
                        &elem.local_name,
                        elem.namespace_uri.as_deref(),
                    )?;
                } else {
                    let qname = match elem.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", elem.local_name),
                        _ => elem.local_name.clone(),
                    };
                    writer.write_start_element(&qname)?;
                    for ns in &elem.namespaces {
                        writer.write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())?;
                    }
                }
                for attr in &elem.attributes {
                    writer.write_attribute_ns(
                        attr.prefix.as_deref(),
                        &attr.local_name,
                        attr.namespace_uri.as_deref(),
                        attr.value.as_str(),
                    )?;
                }
                stack.push(Frame::Exit);
                for child in elem.children.iter().rev() {
                    stack.push(Frame::Child(child));
                }
            }
            Frame::Exit => {
                writer.write_end_element()?;
                depth = depth.saturating_sub(1);
            }
            Frame::Child(child) => match child {
                XmlChildNode::Element(el) => stack.push(Frame::Enter(el)),
                XmlChildNode::Text(t) | XmlChildNode::Whitespace(t) => {
                    writer.write_text(t.as_str())?;
                }
                XmlChildNode::CData(c) => writer.write_cdata(c.as_str())?,
                XmlChildNode::Comment(c) => writer.write_comment(c.as_str())?,
                XmlChildNode::ProcessingInstruction { target, data } => {
                    writer.write_processing_instruction(target, data.as_str())?;
                }
            },
        }
    }

    Ok(())
}

fn scrubbed(s: &str) -> ScrubbedString {
    let mut out = ScrubbedString::with_capacity(s.len());
    out.push_str(s);
    out
}

fn validate_xml10_chars(value: &str) -> Result<(), XmlProcessingError> {
    if value.chars().all(is_valid_xml_10_char) {
        Ok(())
    } else {
        Err(XmlProcessingError::new(
            XmlProcessingFailureKind::IllegalCharacter,
        ))
    }
}

fn validate_lexical_literal(value: &str) -> Result<(), XmlProcessingError> {
    validate_xml10_chars(value)?;
    if value.contains('\r') {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Literal lexical data cannot contain carriage return (CR).",
        ));
    }
    Ok(())
}

fn validate_comment_value(value: &str) -> Result<(), XmlProcessingError> {
    validate_lexical_literal(value)?;
    if value.contains("--") || value.ends_with('-') {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "XML comments cannot contain '--' or end with '-'.",
        ));
    }
    Ok(())
}

fn validate_pi(target: &str, data: &str) -> Result<(), XmlProcessingError> {
    if !is_ncname_5e(target) || target.eq_ignore_ascii_case("xml") {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid XML processing instruction target.",
        ));
    }
    validate_lexical_literal(data)?;
    if data.contains("?>")
        || data
            .as_bytes()
            .first()
            .is_some_and(|&b| is_xml_whitespace(b))
    {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid XML processing instruction data.",
        ));
    }
    Ok(())
}

fn validate_name_binding(
    prefix: Option<&str>,
    local_name: &str,
    namespace_uri: Option<&str>,
    is_attribute: bool,
) -> Result<(), XmlProcessingError> {
    let p = prefix.unwrap_or("");
    let ns = namespace_uri.unwrap_or("");
    if !is_ncname_5e(local_name) || (!p.is_empty() && !is_ncname_5e(p)) {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Expected XML NCName without colons.",
        ));
    }
    validate_xml10_chars(ns)?;

    let invalid_binding = (!p.is_empty() && ns.is_empty())
        || p == "xmlns"
        || ns == XMLNS_NS_URI
        || (p == "xml" && ns != XML_NS_URI)
        || (ns == XML_NS_URI && p != "xml");

    if invalid_binding
        || (is_attribute && p.is_empty() && (!ns.is_empty() || local_name == "xmlns"))
    {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid XML namespace binding.",
        ));
    }
    Ok(())
}
