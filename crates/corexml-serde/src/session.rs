//! Streaming read/write session wrappers over `corexml-core::Utf8XmlReader` and `Utf8XmlWriter`.

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlWriter, XmlAttribute, XmlEvent,
    is_xml_whitespace, parse_xsi_nil,
};

use crate::error::{XmlSerdeError, XmlSerdeErrorKind};
use crate::options::XmlSerdeOptions;

/// W3C XML Schema Instance namespace URI.
pub const XSI_NS_URI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Returns `true` when every byte in `s` is XML 1.0 whitespace (`#x20`, `#x9`, `#xD`, `#xA`).
#[must_use]
pub fn is_only_xml_whitespace(s: &str) -> bool {
    s.bytes().all(is_xml_whitespace)
}

/// Helper copying `&str` into a zero-on-drop [`ScrubbedString`].
#[must_use]
pub fn scrubbed_string(value: &str) -> ScrubbedString {
    let mut out = ScrubbedString::with_capacity(value.len());
    out.push_str(value);
    out
}

/// Start-tag attribute metadata surfaced to derived deserializers.
#[derive(Debug, Clone)]
pub struct StartAttr {
    /// Optional namespace prefix.
    pub prefix: Option<String>,
    /// Local attribute name.
    pub local_name: String,
    /// Resolved namespace URI (`None` for unprefixed attributes).
    pub namespace_uri: Option<String>,
    /// Normalized attribute value held in a zero-on-drop buffer.
    pub value: ScrubbedString,
}

/// Start-tag header snapshot passed to `XmlDeserialize::deserialize_xml_element`.
#[derive(Debug, Clone)]
pub struct StartTagInfo {
    /// Optional element prefix.
    pub prefix: Option<String>,
    /// Element local name.
    pub local_name: String,
    /// Resolved namespace URI.
    pub namespace_uri: Option<String>,
    /// Non-`xmlns` attributes attached to this start tag.
    pub attributes: Vec<StartAttr>,
    /// `true` when `xsi:nil` was present and parsed to `true`/`1`.
    pub is_nil: bool,
}

/// Streaming event surfaced inside an element body by [`XmlReadSession::next_child_or_text`].
#[derive(Debug, Clone)]
pub enum ChildEvent {
    /// Nested child element start tag.
    StartElement(StartTagInfo),
    /// Character data (from text or CDATA section).
    Text(ScrubbedString),
    /// Matching closing tag for the current element.
    EndElement,
}

/// Bounded streaming XML read session backing `XmlDeserialize`.
#[derive(Debug)]
pub struct XmlReadSession<'a> {
    reader: Utf8XmlReader<'a>,
    options: XmlSerdeOptions,
    elements_seen: usize,
}

impl<'a> XmlReadSession<'a> {
    /// Opens a new bounded streaming read session over UTF-8 XML bytes.
    pub fn new(utf8_xml: &'a [u8], options: XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "XML input exceeds max_document_bytes.",
            ));
        }
        let reader = Utf8XmlReader::new(utf8_xml, options.reader_options())?;
        Ok(Self {
            reader,
            options,
            elements_seen: 0,
        })
    }

    /// Returns the active [`XmlSerdeOptions`].
    #[must_use]
    pub const fn options(&self) -> &XmlSerdeOptions {
        &self.options
    }

    /// Checks a prospective collection length against `max_collection_items`.
    pub fn check_collection_len(&self, len: usize) -> Result<(), XmlSerdeError> {
        if len > self.options.max_collection_items {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "XML collection exceeds max_collection_items.",
            ));
        }
        Ok(())
    }

    /// Reads the root element start tag, rejecting DTDs and (by default) processing instructions.
    pub fn read_root_start(&mut self) -> Result<StartTagInfo, XmlSerdeError> {
        loop {
            let Some(ev) = self.reader.read_event()? else {
                return Err(XmlSerdeError::new(
                    XmlSerdeErrorKind::MissingRequiredMember,
                    "Unexpected end of XML input before root element.",
                ));
            };
            match ev {
                XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
                XmlEvent::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    self.charge_element()?;
                    return build_start_tag(prefix, local_name, namespace_uri, attributes);
                }
                XmlEvent::Text(t) if is_only_xml_whitespace(t.as_str()) => {}
                _ => {
                    return Err(XmlSerdeError::new(
                        XmlSerdeErrorKind::XmlProcessing,
                        "Unexpected event before root XML element.",
                    ));
                }
            }
        }
    }

    /// Verifies that no disallowed trailing events follow the root element.
    pub fn finish(&mut self) -> Result<(), XmlSerdeError> {
        while let Some(ev) = self.reader.read_event()? {
            match ev {
                XmlEvent::Comment(_) => {}
                XmlEvent::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlEvent::Text(t) if is_only_xml_whitespace(t.as_str()) => {}
                _ => {
                    return Err(XmlSerdeError::new(
                        XmlSerdeErrorKind::XmlProcessing,
                        "Unexpected trailing data after root XML element.",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reads the next child element start, text chunk, or matching end tag.
    pub fn next_child_or_text(&mut self) -> Result<Option<ChildEvent>, XmlSerdeError> {
        loop {
            let Some(ev) = self.reader.read_event()? else {
                return Ok(None);
            };
            match ev {
                XmlEvent::Comment(_) | XmlEvent::XmlDeclaration(_) => {}
                XmlEvent::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    self.charge_element()?;
                    let info = build_start_tag(prefix, local_name, namespace_uri, attributes)?;
                    return Ok(Some(ChildEvent::StartElement(info)));
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if t.len() > self.options.max_text_bytes {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    return Ok(Some(ChildEvent::Text(t)));
                }
                XmlEvent::EndElement { .. } => return Ok(Some(ChildEvent::EndElement)),
            }
        }
    }

    /// Reads all character data inside the current element until its matching close tag.
    pub fn read_text_to_end(&mut self) -> Result<ScrubbedString, XmlSerdeError> {
        let mut out = ScrubbedString::new();
        while let Some(ev) = self.next_child_or_text()? {
            match ev {
                ChildEvent::Text(t) => {
                    let next_len = out.len().saturating_add(t.len());
                    if next_len > self.options.max_text_bytes {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    out.push_str(t.as_str());
                }
                ChildEvent::StartElement(_) => {
                    return Err(XmlSerdeError::new(
                        XmlSerdeErrorKind::InvalidScalar,
                        "Unexpected child element inside scalar XML element.",
                    ));
                }
                ChildEvent::EndElement => return Ok(out),
            }
        }
        Err(XmlSerdeError::new(
            XmlSerdeErrorKind::XmlProcessing,
            "Unexpected EOF while reading scalar XML element.",
        ))
    }

    /// Verifies that an element marked `xsi:nil="true"` contains no children or non-whitespace text.
    pub fn verify_nil_empty(&mut self) -> Result<(), XmlSerdeError> {
        while let Some(ev) = self.next_child_or_text()? {
            match ev {
                ChildEvent::Text(t) if is_only_xml_whitespace(t.as_str()) => {}
                ChildEvent::Text(_) | ChildEvent::StartElement(_) => {
                    return Err(XmlSerdeError::new(
                        XmlSerdeErrorKind::NilViolation,
                        "Nilled element (xsi:nil='true') must not contain child elements or non-whitespace text.",
                    ));
                }
                ChildEvent::EndElement => return Ok(()),
            }
        }
        Ok(())
    }

    /// Skips the body of the currently open element while still enforcing depth, element, and PI caps.
    pub fn skip_element(&mut self) -> Result<(), XmlSerdeError> {
        let mut depth = 1usize;
        while depth > 0 {
            let Some(ev) = self.next_child_or_text()? else {
                return Err(XmlSerdeError::new(
                    XmlSerdeErrorKind::XmlProcessing,
                    "Unexpected EOF while skipping unknown XML element.",
                ));
            };
            match ev {
                ChildEvent::StartElement(_) => {
                    depth = depth.saturating_add(1);
                    if depth > self.options.max_depth {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::LimitExceeded,
                            "XML nesting depth exceeds max_depth while skipping element.",
                        ));
                    }
                }
                ChildEvent::EndElement => {
                    depth = depth.saturating_sub(1);
                }
                ChildEvent::Text(_) => {}
            }
        }
        Ok(())
    }

    fn charge_element(&mut self) -> Result<(), XmlSerdeError> {
        let next = self.elements_seen.saturating_add(1);
        if next > self.options.max_elements {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "XML element count exceeds max_elements.",
            ));
        }
        self.elements_seen = next;
        Ok(())
    }
}

fn build_start_tag(
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    attributes: Vec<XmlAttribute>,
) -> Result<StartTagInfo, XmlSerdeError> {
    let mut is_nil = false;
    let mut out_attrs = Vec::with_capacity(attributes.len());
    for attr in attributes {
        if attr.namespace_uri.as_deref() == Some(XSI_NS_URI) && attr.local_name == "nil" {
            is_nil = parse_xsi_nil(attr.value.as_str()).map_err(|_| {
                XmlSerdeError::new(
                    XmlSerdeErrorKind::NilViolation,
                    "Invalid xsi:nil lexical value.",
                )
            })?;
        }
        out_attrs.push(StartAttr {
            prefix: attr.prefix,
            local_name: attr.local_name,
            namespace_uri: attr.namespace_uri,
            value: attr.value,
        });
    }
    Ok(StartTagInfo {
        prefix,
        local_name,
        namespace_uri,
        attributes: out_attrs,
        is_nil,
    })
}

/// Bounded breakout-safe streaming XML write session backing `XmlSerialize`.
#[derive(Debug)]
pub struct XmlWriteSession {
    writer: Utf8XmlWriter,
    options: XmlSerdeOptions,
}

impl XmlWriteSession {
    /// Creates a new write session configured from `options`.
    pub fn new(options: XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        let mut writer = Utf8XmlWriter::new(options.writer_options());
        if options.emit_xml_declaration {
            writer.write_xml_declaration(Some("UTF-8"), None)?;
        }
        Ok(Self { writer, options })
    }

    /// Returns the active [`XmlSerdeOptions`].
    #[must_use]
    pub const fn options(&self) -> &XmlSerdeOptions {
        &self.options
    }

    /// Checks a collection length against `max_collection_items`.
    pub fn check_collection_len(&self, len: usize) -> Result<(), XmlSerdeError> {
        if len > self.options.max_collection_items {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "XML collection exceeds max_collection_items.",
            ));
        }
        Ok(())
    }

    /// Opens an element start tag with optional prefix and namespace URI.
    pub fn write_start_element_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<(), XmlSerdeError> {
        self.writer
            .write_start_element_ns(prefix, local_name, namespace_uri)?;
        Ok(())
    }

    /// Writes an unprefixed attribute on the open start tag.
    pub fn write_attribute(&mut self, name: &str, value: &str) -> Result<(), XmlSerdeError> {
        self.writer.write_attribute(name, value)?;
        Ok(())
    }

    /// Writes a namespace-aware attribute on the open start tag.
    pub fn write_attribute_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
        value: &str,
    ) -> Result<(), XmlSerdeError> {
        self.writer
            .write_attribute_ns(prefix, local_name, namespace_uri, value)?;
        Ok(())
    }

    /// Writes a self-closing element marked `xsi:nil="true"`.
    pub fn write_nil_element(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<(), XmlSerdeError> {
        self.writer
            .write_start_element_ns(prefix, local_name, namespace_uri)?;
        self.writer
            .write_attribute_ns(Some("xsi"), "nil", Some(XSI_NS_URI), "true")?;
        self.writer.write_end_element()?;
        Ok(())
    }

    /// Writes escaped character data inside the open element.
    pub fn write_text(&mut self, text: &str) -> Result<(), XmlSerdeError> {
        if text.len() > self.options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        self.writer.write_text(text)?;
        Ok(())
    }

    /// Closes the currently open element.
    pub fn write_end_element(&mut self) -> Result<(), XmlSerdeError> {
        self.writer.write_end_element()?;
        Ok(())
    }

    /// Finalizes the document into a zero-on-drop [`ScrubbedBuf`], enforcing `max_document_bytes`.
    pub fn finish(self) -> Result<ScrubbedBuf, XmlSerdeError> {
        let out = self.writer.finish()?;
        if out.len() > self.options.max_document_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Serialized XML output exceeds max_document_bytes.",
            ));
        }
        Ok(out)
    }
}
