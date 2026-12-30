//! Lossless UTF-8 XML trivia document capturing exact byte spans for declarations, elements,
//! attributes, text, CDATA, comments, processing instructions, and whitespace.

use crate::codec::{decode_attribute_value, decode_text, split_qname};
use crate::error::{TriviaError, TriviaFailureKind};
use crate::nodes::{XmlTriviaAttrDetail, XmlTriviaDeclaration, XmlTriviaNode, XmlTriviaNodeKind};
use crate::options::XmlTriviaOptions;
use crate::scanner::{ElementMeta, XmlTriviaScanner};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

/// Half-open byte span `[start, start + len)` inside the original UTF-8 buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextSpan {
    /// Inclusive byte start offset.
    pub start: usize,
    /// Span length in bytes.
    pub len: usize,
}

impl TextSpan {
    /// Constructs a new [`TextSpan`].
    #[must_use]
    pub const fn new(start: usize, len: usize) -> Self {
        Self { start, len }
    }

    /// Exclusive byte end offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.start.saturating_add(self.len)
    }

    /// Returns `true` when `len == 0`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// Attribute span preserving original quoting character and surrounding leading whitespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaAttr {
    /// Qualified attribute name (e.g. `xml:lang`, `Sdk`).
    pub name: String,
    /// Full span covering leading whitespace + `name="value"`.
    pub raw_span: TextSpan,
    /// Span strictly inside the opening and closing quote characters.
    pub value_span: TextSpan,
    /// Opening/closing quote byte (`b'"'` or `b'\''`).
    pub quote_byte: u8,
}

/// Element node capturing exact byte spans for minimal-diff patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaElement {
    /// Dense index within [`XmlTriviaDocument`].
    pub index: usize,
    /// Qualified element name.
    pub qname: String,
    /// Element local name.
    pub local_name: String,
    /// Span from opening `<` through closing `>` or `/>`.
    pub full_span: TextSpan,
    /// Span of the opening tag (`<name ...>` or `<name .../>`).
    pub start_tag_span: TextSpan,
    /// Inner content span for non-self-closing elements (`None` for `<Tag/>`).
    pub content_span: Option<TextSpan>,
    /// True when written as a self-closing empty element (`<Tag/>`).
    pub is_empty_element: bool,
    /// Attributes in exact source order.
    pub attributes: Vec<XmlTriviaAttr>,
    /// Direct child element indices in source order.
    pub children: Vec<usize>,
}

/// Lossless trivia-preserving UTF-8 XML document retaining original wire bytes verbatim.
#[derive(Debug, Clone)]
pub struct XmlTriviaDocument {
    options: XmlTriviaOptions,
    raw: Vec<u8>,
    has_utf8_bom: bool,
    declaration: Option<XmlTriviaDeclaration>,
    document_nodes: Vec<XmlTriviaNode>,
    elements: Vec<XmlTriviaElement>,
    element_meta: Vec<ElementMeta>,
    root_index: usize,
}

impl PartialEq for XmlTriviaDocument {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
            && self.elements == other.elements
            && self.root_index == other.root_index
            && self.declaration == other.declaration
            && self.document_nodes == other.document_nodes
    }
}

impl Eq for XmlTriviaDocument {}

impl XmlTriviaDocument {
    /// Parses and validates `utf8_bytes` strictly (DTD prohibited), indexing exact raw spans
    /// without mutating BOM, whitespace, quotes, entity spellings, comments, or PIs.
    pub fn parse(utf8_bytes: &[u8], options: XmlTriviaOptions) -> Result<Self, TriviaError> {
        let scanned = XmlTriviaScanner::scan(utf8_bytes, options)?;
        Ok(Self {
            options,
            raw: utf8_bytes.to_vec(),
            has_utf8_bom: scanned.has_utf8_bom,
            declaration: scanned.declaration,
            document_nodes: scanned.document_nodes,
            elements: scanned.elements,
            element_meta: scanned.element_meta,
            root_index: scanned.root_index,
        })
    }

    /// Returns the options used to parse this document.
    #[must_use]
    pub const fn options(&self) -> XmlTriviaOptions {
        self.options
    }

    /// Returns `true` when the original document began with a 3-byte UTF-8 BOM (`EF BB BF`).
    #[must_use]
    pub const fn has_utf8_bom(&self) -> bool {
        self.has_utf8_bom
    }

    /// Returns the exact original UTF-8 byte slice (byte-for-byte lossless).
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the document decoded as a UTF-8 string (excluding any leading UTF-8 BOM).
    pub fn to_xml_string(&self) -> Result<String, TriviaError> {
        let slice = if self.has_utf8_bom {
            self.raw.get(3..).unwrap_or(&[])
        } else {
            &self.raw
        };
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_UTF8"))
    }

    /// Returns the optional parsed XML declaration spans.
    #[must_use]
    pub const fn declaration(&self) -> Option<&XmlTriviaDeclaration> {
        self.declaration.as_ref()
    }

    /// Returns all document-level trivia nodes (prolog, root element, epilog) in exact source order.
    #[must_use]
    pub fn document_nodes(&self) -> &[XmlTriviaNode] {
        &self.document_nodes
    }

    /// Returns all child trivia nodes (elements, text, CDATA, comments, PIs, whitespace) of `elem_idx`.
    #[must_use]
    pub fn child_nodes(&self, elem_idx: usize) -> &[XmlTriviaNode] {
        self.element_meta
            .get(elem_idx)
            .map_or(&[], |m| m.child_nodes.as_slice())
    }

    /// Returns the root element index.
    #[must_use]
    pub const fn root_index(&self) -> usize {
        self.root_index
    }

    /// Returns the root element.
    #[must_use]
    pub fn root(&self) -> Option<&XmlTriviaElement> {
        self.elements.get(self.root_index)
    }

    /// Returns the element at `index`.
    #[must_use]
    pub fn element(&self, index: usize) -> Option<&XmlTriviaElement> {
        self.elements.get(index)
    }

    /// Returns the parent element index of `elem_idx` (`None` for the root element).
    #[must_use]
    pub fn parent_index(&self, elem_idx: usize) -> Option<usize> {
        self.element_meta.get(elem_idx)?.parent_index
    }

    /// Returns the 1-based element nesting depth of `elem_idx`.
    #[must_use]
    pub fn element_depth(&self, elem_idx: usize) -> Option<usize> {
        self.element_meta.get(elem_idx).map(|m| m.depth)
    }

    /// Returns the opening-tag name span of `elem_idx`.
    #[must_use]
    pub fn element_name_span(&self, elem_idx: usize) -> Option<TextSpan> {
        self.element_meta.get(elem_idx).map(|m| m.name_span)
    }

    /// Returns the trailing whitespace span inside the opening tag right before `>` or `/>`.
    #[must_use]
    pub fn open_tag_closing_trivia_span(&self, elem_idx: usize) -> Option<TextSpan> {
        self.element_meta
            .get(elem_idx)
            .map(|m| m.open_tag_closing_trivia_span)
    }

    /// Returns the closing-tag span (`</Name ...>`), or `None` for self-closing elements.
    #[must_use]
    pub fn close_tag_span(&self, elem_idx: usize) -> Option<TextSpan> {
        self.element_meta.get(elem_idx)?.close_tag_span
    }

    /// Returns the element name span inside the closing tag, or `None` for self-closing elements.
    #[must_use]
    pub fn close_tag_name_span(&self, elem_idx: usize) -> Option<TextSpan> {
        self.element_meta.get(elem_idx)?.close_tag_name_span
    }

    /// Returns detailed trivia spans for all attributes of `elem_idx`.
    #[must_use]
    pub fn attr_details(&self, elem_idx: usize) -> &[XmlTriviaAttrDetail] {
        self.element_meta
            .get(elem_idx)
            .map_or(&[], |m| m.attr_details.as_slice())
    }

    /// Looks up detailed trivia spans for attribute `attr_name` on `elem_idx`.
    #[must_use]
    pub fn attr_detail(&self, elem_idx: usize, attr_name: &str) -> Option<&XmlTriviaAttrDetail> {
        self.attr_details(elem_idx)
            .iter()
            .find(|a| a.name == attr_name)
    }

    /// Returns the entity-decoded, XML-normalized attribute value for `attr_name` on `elem_idx`.
    pub fn decoded_attr_value(
        &self,
        elem_idx: usize,
        attr_name: &str,
    ) -> Result<Option<String>, TriviaError> {
        let Some(el) = self.elements.get(elem_idx) else {
            return Ok(None);
        };
        let Some(attr) = el.attributes.iter().find(|a| a.name == attr_name) else {
            return Ok(None);
        };
        let bytes = self.slice(attr.value_span).unwrap_or(&[]);
        decode_attribute_value(bytes).map(Some)
    }

    /// Concatenates decoded text, CDATA, and whitespace of all descendants of `elem_idx` in
    /// document order (iteratively without recursion).
    pub fn inner_text(&self, elem_idx: usize) -> Result<String, TriviaError> {
        let mut out = String::new();
        let children = self.child_nodes(elem_idx);
        let mut stack: Vec<XmlTriviaNode> = children.iter().rev().copied().collect();
        while let Some(node) = stack.pop() {
            match node.kind {
                XmlTriviaNodeKind::Text => {
                    let bytes = self.slice(node.full_span).unwrap_or(&[]);
                    out.push_str(&decode_text(bytes)?);
                }
                XmlTriviaNodeKind::Whitespace => {
                    let bytes = self.slice(node.full_span).unwrap_or(&[]);
                    out.push_str(&decode_text(bytes)?);
                }
                XmlTriviaNodeKind::CData => {
                    if let Some(ds) = node.data_span {
                        let bytes = self.slice(ds).unwrap_or(&[]);
                        let s = std::str::from_utf8(bytes).map_err(|_| {
                            TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_UTF8")
                        })?;
                        out.push_str(s);
                    }
                }
                XmlTriviaNodeKind::Element => {
                    if let Some(child_idx) = node.element_index {
                        for child in self.child_nodes(child_idx).iter().rev().copied() {
                            stack.push(child);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Resolves namespace `prefix` (`""` for default namespace) in `elem_idx`'s lexical scope by
    /// walking ancestor `xmlns` / `xmlns:prefix` declarations.
    pub fn lookup_namespace(
        &self,
        elem_idx: usize,
        prefix: &str,
    ) -> Result<Option<String>, TriviaError> {
        if prefix == "xml" {
            return Ok(Some(XML_NS_URI.to_owned()));
        }
        if prefix == "xmlns" {
            return Ok(Some(XMLNS_NS_URI.to_owned()));
        }
        let target_attr = if prefix.is_empty() {
            "xmlns".to_owned()
        } else {
            format!("xmlns:{prefix}")
        };
        let mut cur = Some(elem_idx);
        while let Some(idx) = cur {
            if let Some(val) = self.decoded_attr_value(idx, &target_attr)? {
                return Ok(if val.is_empty() { None } else { Some(val) });
            }
            cur = self.parent_index(idx);
        }
        Ok(None)
    }

    /// Returns the resolved namespace URI of `elem_idx` (or `None` if unnamespaced).
    pub fn element_namespace_uri(&self, elem_idx: usize) -> Result<Option<String>, TriviaError> {
        let Some(el) = self.element(elem_idx) else {
            return Ok(None);
        };
        let (prefix, _) = split_qname(&el.qname);
        self.lookup_namespace(elem_idx, prefix)
    }

    /// Detects the leading indentation immediately preceding `elem_idx` on its line.
    #[must_use]
    pub fn detect_leading_indent(
        &self,
        elem_idx: usize,
        default_indent: &str,
        require_line_break: bool,
    ) -> String {
        let Some(parent_idx) = self.parent_index(elem_idx) else {
            return default_indent.to_owned();
        };
        let siblings = self.child_nodes(parent_idx);
        for (i, node) in siblings.iter().enumerate() {
            if node.element_index == Some(elem_idx) {
                if i > 0
                    && let Some(prev) = siblings.get(i.saturating_sub(1))
                    && prev.kind == XmlTriviaNodeKind::Whitespace
                    && let Some(ws) = self.slice(prev.full_span)
                {
                    if let Some(last_nl) = ws.iter().rposition(|&b| b == b'\n') {
                        let tail = ws.get(last_nl.saturating_add(1)..).unwrap_or(&[]);
                        return std::str::from_utf8(tail).unwrap_or("").to_owned();
                    }
                    if !require_line_break {
                        return std::str::from_utf8(ws).unwrap_or("").to_owned();
                    }
                }
                break;
            }
        }
        default_indent.to_owned()
    }

    /// Returns all descendant element indices of `elem_idx` in document order (iteratively).
    #[must_use]
    pub fn descendants(&self, elem_idx: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let Some(start) = self.elements.get(elem_idx) else {
            return out;
        };
        let mut stack: Vec<usize> = start.children.iter().rev().copied().collect();
        while let Some(idx) = stack.pop() {
            out.push(idx);
            if let Some(el) = self.elements.get(idx) {
                for &c in el.children.iter().rev() {
                    stack.push(c);
                }
            }
        }
        out
    }

    /// Finds the first direct child element under `parent_index` matching `local_name`.
    #[must_use]
    pub fn find_child(&self, parent_index: usize, local_name: &str) -> Option<&XmlTriviaElement> {
        let parent = self.elements.get(parent_index)?;
        for &cid in &parent.children {
            if let Some(el) = self.elements.get(cid)
                && el.local_name == local_name
            {
                return Some(el);
            }
        }
        None
    }

    /// Returns all direct child elements under `parent_index` matching `local_name`.
    #[must_use]
    pub fn find_children(&self, parent_index: usize, local_name: &str) -> Vec<&XmlTriviaElement> {
        let Some(parent) = self.elements.get(parent_index) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &cid in &parent.children {
            if let Some(el) = self.elements.get(cid)
                && el.local_name == local_name
            {
                out.push(el);
            }
        }
        out
    }

    /// Slices the original raw bytes covered by `span`.
    #[must_use]
    pub fn slice(&self, span: TextSpan) -> Option<&[u8]> {
        self.raw.get(span.start..span.end())
    }
}
