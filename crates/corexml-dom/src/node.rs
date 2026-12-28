//! Owned mutable XML element tree materialized from or serialized via `corexml-core`.

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlWriter, Utf8XmlWriterOptions, XmlProcessingError,
    XmlProcessingFailureKind,
};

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

    /// Adds an explicit namespace declaration and returns `self`.
    #[must_use]
    pub fn with_namespace(mut self, prefix: Option<&str>, uri: &str) -> Self {
        let mut scrubbed = ScrubbedString::with_capacity(uri.len());
        scrubbed.push_str(uri);
        self.namespaces.push(XmlNamespaceDeclNode {
            prefix: prefix.map(str::to_owned),
            uri: scrubbed,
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
        let mut scrubbed = ScrubbedString::with_capacity(value.len());
        scrubbed.push_str(value);
        if let Some(existing) = self
            .attributes
            .iter_mut()
            .find(|a| a.local_name == local_name && a.namespace_uri.as_deref() == namespace_uri)
        {
            existing.prefix = prefix.map(str::to_owned);
            existing.value = scrubbed;
        } else {
            self.attributes.push(XmlAttributeNode {
                prefix: prefix.map(str::to_owned),
                local_name: local_name.to_owned(),
                namespace_uri: namespace_uri.map(str::to_owned),
                value: scrubbed,
            });
        }
    }

    /// Removes any attribute matching `(local_name, namespace_uri)`.
    pub fn remove_attribute(&mut self, local_name: &str, namespace_uri: Option<&str>) -> bool {
        let before = self.attributes.len();
        self.attributes.retain(|a| {
            !(a.local_name == local_name && a.namespace_uri.as_deref() == namespace_uri)
        });
        self.attributes.len() != before
    }

    /// Appends a child node.
    pub fn add_child(&mut self, child: XmlChildNode) {
        self.children.push(child);
    }

    /// Iteratively serializes this element tree into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_xml(
        &self,
        options: Utf8XmlWriterOptions,
    ) -> Result<ScrubbedBuf, XmlProcessingError> {
        enum Frame<'a> {
            Enter(&'a XmlElementNode),
            Exit,
            Child(&'a XmlChildNode),
        }

        let mut writer = Utf8XmlWriter::new(options);
        let mut stack: Vec<Frame<'_>> = vec![Frame::Enter(self)];
        let mut depth = 0usize;

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(elem) => {
                    depth = depth.saturating_add(1);
                    if depth > options.max_depth {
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
                            Some(p) => format!("{p}:{}", elem.local_name),
                            None => elem.local_name.clone(),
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

        writer.finish()
    }
}
