//! Streaming read/write session wrappers over `corexml-core::Utf8TokenReader` and `Utf8XmlWriter`.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use corexml_core::scan::is_all_xml_whitespace_bytes;
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8TokenReader, Utf8XmlWriter, XmlToken, normalize_eol_into,
    parse_xsi_nil, unescape_attr_into, unescape_text_into, unescape_text_to_string,
};

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::extensions::{RefLookup, XmlAnyAttribute, XmlAnyElement, XmlAnyNode, XmlNamespaceEntry};
use crate::options::XmlSerializerOptions;

/// W3C XML Schema Instance namespace URI.
pub const XSI_NS_URI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

/// Returns `true` when every byte in `s` is XML 1.0 whitespace (`#x20`, `#x9`, `#xD`, `#xA`).
#[must_use]
#[inline]
pub fn is_only_xml_whitespace(s: &str) -> bool {
    is_all_xml_whitespace_bytes(s.as_bytes())
}

/// Helper copying `&str` into a zero-on-drop [`ScrubbedString`].
#[must_use]
#[inline]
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
    /// Namespace declarations (`xmlns` / `xmlns:prefix`) explicitly declared on this start tag.
    pub namespaces: Vec<XmlNamespaceEntry>,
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

/// Borrowed start-tag header yielded by [`XmlReadSession::read_root_start_borrowed`] and
/// [`XmlReadSession::next_child_or_end_borrowed`].
#[derive(Debug, Clone, Copy)]
pub struct SessionStartHeader<'a> {
    /// Element local name slice borrowed directly from the input document.
    pub local_name: &'a str,
    /// `true` when `xsi:nil` was present and parsed to `true`/`1`.
    pub is_nil: bool,
}

/// Zero-allocation event yielded inside an element body by
/// [`XmlReadSession::next_child_or_end_borrowed`].
#[derive(Debug, Clone, Copy)]
pub enum SessionChildEvent<'a> {
    /// Nested child element start tag (attributes and namespace live on `session` until next read).
    StartElement(SessionStartHeader<'a>),
    /// Unescaped character data borrowed directly from the input document.
    TextBorrowed(&'a str),
    /// Normalized/unescaped character data stored in [`XmlReadSession::scratch_text`].
    TextInScratch,
    /// Matching closing tag for the current element.
    EndElement,
}

#[derive(Debug, Clone, Copy)]
enum SessionSlice<'a> {
    Borrowed(&'a str),
    Arena(usize, usize),
}

#[derive(Debug, Clone, Copy)]
struct SessionAttrSlot<'a> {
    prefix: Option<&'a str>,
    local_name: &'a str,
    ns_uri: Option<SessionSlice<'a>>,
    value: SessionSlice<'a>,
}

impl SessionAttrSlot<'_> {
    const EMPTY: Self = Self {
        prefix: None,
        local_name: "",
        ns_uri: None,
        value: SessionSlice::Borrowed(""),
    };
}

const SESSION_INLINE_ATTR_CAP: usize = 4;

/// Bounded streaming XML read session backing `XmlDeserialize` (Tier 2).
#[derive(Debug)]
pub struct XmlReadSession<'a> {
    reader: Utf8TokenReader<'a>,
    options: XmlSerializerOptions,
    elements_seen: usize,
    scratch: ScrubbedString,
    cur_prefix: Option<&'a str>,
    cur_ns_buf: ScrubbedString,
    cur_has_ns: bool,
    cur_attr_arena: ScrubbedString,
    cur_attrs_inline: [SessionAttrSlot<'a>; SESSION_INLINE_ATTR_CAP],
    cur_attrs_len: usize,
    cur_attrs_overflow: Vec<SessionAttrSlot<'a>>,
    cur_ns_decls: Vec<(Option<&'a str>, SessionSlice<'a>)>,
    ref_store: HashMap<String, Box<dyn Any>>,
}

impl<'a> XmlReadSession<'a> {
    /// Opens a new bounded streaming read session over UTF-8 XML bytes.
    pub fn new(
        utf8_xml: &'a [u8],
        options: XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML input exceeds max_document_bytes.",
            ));
        }
        let reader = Utf8TokenReader::new(utf8_xml, options.reader_options())?;
        Ok(Self::from_reader(reader, options))
    }

    pub(crate) fn from_validated_str(
        validated: &'a str,
        options: XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        let reader = Utf8TokenReader::from_str(validated, options.reader_options())?;
        Ok(Self::from_reader(reader, options))
    }

    /// Creates a streaming read session wrapping an existing [`Utf8TokenReader`] so callers can
    /// deserialize sub-elements directly without re-parsing the enclosing XML buffer.
    #[must_use]
    pub fn from_token_reader(reader: Utf8TokenReader<'a>, options: XmlSerializerOptions) -> Self {
        Self::from_reader(reader, options)
    }

    /// Consumes this read session and returns the underlying [`Utf8TokenReader`].
    #[must_use]
    pub fn into_token_reader(self) -> Utf8TokenReader<'a> {
        self.reader
    }

    fn from_reader(reader: Utf8TokenReader<'a>, options: XmlSerializerOptions) -> Self {
        Self {
            reader,
            options,
            elements_seen: 0,
            scratch: ScrubbedString::new(),
            cur_prefix: None,
            cur_ns_buf: ScrubbedString::new(),
            cur_has_ns: false,
            cur_attr_arena: ScrubbedString::new(),
            cur_attrs_inline: [SessionAttrSlot::EMPTY; SESSION_INLINE_ATTR_CAP],
            cur_attrs_len: 0,
            cur_attrs_overflow: Vec::new(),
            cur_ns_decls: Vec::new(),
            ref_store: HashMap::new(),
        }
    }

    /// Returns the active [`XmlSerializerOptions`].
    #[must_use]
    pub const fn options(&self) -> &XmlSerializerOptions {
        &self.options
    }

    /// Checks a prospective collection length against `max_collection_items`.
    pub fn check_collection_len(&self, len: usize) -> Result<(), XmlSerializerError> {
        if len > self.options.max_collection_items {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML collection exceeds max_collection_items.",
            ));
        }
        Ok(())
    }

    /// Reads the root element start tag, rejecting DTDs and (by default) processing instructions.
    pub fn read_root_start(&mut self) -> Result<StartTagInfo, XmlSerializerError> {
        loop {
            let Some(tok) = self.reader.read_token()? else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::MissingRequiredMember,
                    "Unexpected end of XML input before root element.",
                ));
            };
            match tok {
                XmlToken::XmlDeclaration { .. } | XmlToken::Comment { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::StartElement {
                    prefix, local_name, ..
                } => {
                    self.charge_element()?;
                    return self.build_start_tag(prefix, local_name);
                }
                XmlToken::Text { raw, is_escaped }
                    if !is_escaped && is_only_xml_whitespace(raw) => {}
                _ => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Unexpected event before root XML element.",
                    ));
                }
            }
        }
    }

    /// Verifies that no disallowed trailing events follow the root element.
    pub fn finish(&mut self) -> Result<(), XmlSerializerError> {
        while let Some(tok) = self.reader.read_token()? {
            match tok {
                XmlToken::Comment { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::Text { raw, is_escaped }
                    if !is_escaped && is_only_xml_whitespace(raw) => {}
                _ => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Unexpected trailing data after root XML element.",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reads the next child element start, text chunk, or matching end tag.
    pub fn next_child_or_text(&mut self) -> Result<Option<ChildEvent>, XmlSerializerError> {
        let version = self.reader.options().version;
        loop {
            let Some(tok) = self.reader.read_token()? else {
                return Ok(None);
            };
            match tok {
                XmlToken::Comment { .. } | XmlToken::XmlDeclaration { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::StartElement {
                    prefix, local_name, ..
                } => {
                    self.charge_element()?;
                    let info = self.build_start_tag(prefix, local_name)?;
                    return Ok(Some(ChildEvent::StartElement(info)));
                }
                XmlToken::Text { raw, is_escaped } => {
                    let mut out = ScrubbedString::with_capacity(raw.len());
                    if is_escaped {
                        unescape_text_into(raw, version, &mut out)?;
                    } else {
                        out.push_str(raw);
                    }
                    if out.len() > self.options.max_text_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    return Ok(Some(ChildEvent::Text(out)));
                }
                XmlToken::CData { raw, is_escaped } => {
                    let mut out = ScrubbedString::with_capacity(raw.len());
                    if is_escaped {
                        normalize_eol_into(raw, version, &mut out);
                    } else {
                        out.push_str(raw);
                    }
                    if out.len() > self.options.max_text_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    return Ok(Some(ChildEvent::Text(out)));
                }
                XmlToken::EndElement { .. } => return Ok(Some(ChildEvent::EndElement)),
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }
    }

    /// Reads all character data inside the current element until its matching close tag.
    pub fn read_text_to_end(&mut self) -> Result<ScrubbedString, XmlSerializerError> {
        let version = self.reader.options().version;
        let max_bytes = self.options.max_text_bytes;
        let mut out = ScrubbedString::new();
        while let Some(tok) = self.reader.read_token()? {
            match tok {
                XmlToken::Comment { .. } | XmlToken::XmlDeclaration { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::Text { raw, is_escaped } => {
                    if is_escaped {
                        self.scratch.scrub_clear();
                        unescape_text_into(raw, version, &mut self.scratch)?;
                        let next_len = out.len().saturating_add(self.scratch.len());
                        if next_len > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out.push_str(self.scratch.as_str());
                    } else {
                        let next_len = out.len().saturating_add(raw.len());
                        if next_len > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out.push_str(raw);
                    }
                }
                XmlToken::CData { raw, is_escaped } => {
                    if is_escaped {
                        self.scratch.scrub_clear();
                        normalize_eol_into(raw, version, &mut self.scratch);
                        let next_len = out.len().saturating_add(self.scratch.len());
                        if next_len > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out.push_str(self.scratch.as_str());
                    } else {
                        let next_len = out.len().saturating_add(raw.len());
                        if next_len > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out.push_str(raw);
                    }
                }
                XmlToken::StartElement { .. } => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::InvalidScalar,
                        "Unexpected child element inside scalar XML element.",
                    ));
                }
                XmlToken::EndElement { .. } => return Ok(out),
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected EOF while reading scalar XML element.",
        ))
    }

    /// Reads character data to the matching close tag and passes it to `parse` without heap
    /// allocation when a single unescaped text chunk is present.
    pub fn parse_text_to_end<T>(
        &mut self,
        parse: impl FnOnce(&str, &XmlSerializerOptions) -> Result<T, XmlSerializerError>,
    ) -> Result<T, XmlSerializerError> {
        let version = self.reader.options().version;
        let max_bytes = self.options.max_text_bytes;
        let mut first_borrowed: Option<&'a str> = None;
        let mut using_scratch = false;

        while let Some(tok) = self.reader.read_token()? {
            match tok {
                XmlToken::Comment { .. } | XmlToken::XmlDeclaration { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::Text { raw, is_escaped } => {
                    if !is_escaped && !using_scratch && first_borrowed.is_none() {
                        if raw.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        first_borrowed = Some(raw);
                        continue;
                    }
                    if !using_scratch {
                        self.scratch.scrub_clear();
                        if let Some(prev) = first_borrowed.take() {
                            self.scratch.push_str(prev);
                        }
                        using_scratch = true;
                    }
                    if is_escaped {
                        unescape_text_into(raw, version, &mut self.scratch)?;
                    } else {
                        self.scratch.push_str(raw);
                    }
                    if self.scratch.len() > max_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                }
                XmlToken::CData { raw, is_escaped } => {
                    if !is_escaped && !using_scratch && first_borrowed.is_none() {
                        if raw.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        first_borrowed = Some(raw);
                        continue;
                    }
                    if !using_scratch {
                        self.scratch.scrub_clear();
                        if let Some(prev) = first_borrowed.take() {
                            self.scratch.push_str(prev);
                        }
                        using_scratch = true;
                    }
                    if is_escaped {
                        normalize_eol_into(raw, version, &mut self.scratch);
                    } else {
                        self.scratch.push_str(raw);
                    }
                    if self.scratch.len() > max_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                }
                XmlToken::StartElement { .. } => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::InvalidScalar,
                        "Unexpected child element inside scalar XML element.",
                    ));
                }
                XmlToken::EndElement { .. } => {
                    let slice = if using_scratch {
                        self.scratch.as_str()
                    } else {
                        first_borrowed.unwrap_or("")
                    };
                    return parse(slice, &self.options);
                }
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected EOF while reading scalar XML element.",
        ))
    }

    /// Reads character data to the matching close tag directly into an owned `String` (single
    /// allocation for the common single-chunk case).
    pub fn read_string_to_end(&mut self) -> Result<String, XmlSerializerError> {
        let version = self.reader.options().version;
        let max_bytes = self.options.max_text_bytes;
        let mut out: Option<String> = None;

        while let Some(tok) = self.reader.read_token()? {
            match tok {
                XmlToken::Comment { .. } | XmlToken::XmlDeclaration { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::Text { raw, is_escaped } => {
                    if let Some(ref mut buf) = out {
                        if is_escaped {
                            unescape_text_to_string(raw, version, buf)?;
                        } else {
                            buf.push_str(raw);
                        }
                        if buf.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                    } else if is_escaped {
                        let mut buf = String::with_capacity(raw.len());
                        unescape_text_to_string(raw, version, &mut buf)?;
                        if buf.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out = Some(buf);
                    } else {
                        if raw.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        out = Some(raw.to_owned());
                    }
                }
                XmlToken::CData { raw, is_escaped } => {
                    let buf = out.get_or_insert_with(|| String::with_capacity(raw.len()));
                    if is_escaped {
                        self.scratch.scrub_clear();
                        normalize_eol_into(raw, version, &mut self.scratch);
                        buf.push_str(self.scratch.as_str());
                    } else {
                        buf.push_str(raw);
                    }
                    if buf.len() > max_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                }
                XmlToken::StartElement { .. } => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::InvalidScalar,
                        "Unexpected child element inside scalar XML element.",
                    ));
                }
                XmlToken::EndElement { .. } => return Ok(out.unwrap_or_default()),
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected EOF while reading scalar XML element.",
        ))
    }

    /// Reads the root element start tag into reusable session storage without heap-allocating
    /// element/attribute/namespace `String`s.
    pub fn read_root_start_borrowed(
        &mut self,
    ) -> Result<SessionStartHeader<'a>, XmlSerializerError> {
        loop {
            let Some(tok) = self.reader.read_token()? else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::MissingRequiredMember,
                    "Unexpected end of XML input before root element.",
                ));
            };
            match tok {
                XmlToken::XmlDeclaration { .. } | XmlToken::Comment { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::StartElement {
                    prefix, local_name, ..
                } => {
                    self.charge_element()?;
                    return self.build_start_tag_borrowed(prefix, local_name);
                }
                XmlToken::Text { raw, is_escaped }
                    if !is_escaped && is_only_xml_whitespace(raw) => {}
                _ => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Unexpected event before root XML element.",
                    ));
                }
            }
        }
    }

    /// Reads the next child element start tag, text slice, or matching end tag using reusable
    /// session storage.
    pub fn next_child_or_end_borrowed(
        &mut self,
    ) -> Result<Option<SessionChildEvent<'a>>, XmlSerializerError> {
        let version = self.reader.options().version;
        let max_bytes = self.options.max_text_bytes;
        loop {
            let Some(tok) = self.reader.read_token()? else {
                return Ok(None);
            };
            match tok {
                XmlToken::Comment { .. } | XmlToken::XmlDeclaration { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::StartElement {
                    prefix, local_name, ..
                } => {
                    self.charge_element()?;
                    let header = self.build_start_tag_borrowed(prefix, local_name)?;
                    return Ok(Some(SessionChildEvent::StartElement(header)));
                }
                XmlToken::Text { raw, is_escaped } => {
                    if !is_escaped {
                        if raw.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        return Ok(Some(SessionChildEvent::TextBorrowed(raw)));
                    }
                    self.scratch.scrub_clear();
                    unescape_text_into(raw, version, &mut self.scratch)?;
                    if self.scratch.len() > max_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    return Ok(Some(SessionChildEvent::TextInScratch));
                }
                XmlToken::CData { raw, is_escaped } => {
                    if !is_escaped {
                        if raw.len() > max_bytes {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::LimitExceeded,
                                "Element text exceeds max_text_bytes.",
                            ));
                        }
                        return Ok(Some(SessionChildEvent::TextBorrowed(raw)));
                    }
                    self.scratch.scrub_clear();
                    normalize_eol_into(raw, version, &mut self.scratch);
                    if self.scratch.len() > max_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    return Ok(Some(SessionChildEvent::TextInScratch));
                }
                XmlToken::EndElement { .. } => return Ok(Some(SessionChildEvent::EndElement)),
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }
    }

    /// Returns the resolved namespace URI of the most recently read borrowed start tag.
    #[must_use]
    #[inline]
    pub fn current_namespace_uri(&self) -> Option<&str> {
        self.cur_has_ns.then_some(self.cur_ns_buf.as_str())
    }

    /// Returns the attribute count of the most recently read borrowed start tag.
    #[must_use]
    #[inline]
    pub fn current_attr_count(&self) -> usize {
        self.cur_attrs_len
            .saturating_add(self.cur_attrs_overflow.len())
    }

    /// Returns `(local_name, namespace_uri, value)` for attribute `idx` on the most recently read
    /// borrowed start tag.
    #[must_use]
    #[inline]
    pub fn current_attr(&self, idx: usize) -> Option<(&str, Option<&str>, &str)> {
        let slot = if idx < self.cur_attrs_len {
            self.cur_attrs_inline.get(idx)?
        } else {
            self.cur_attrs_overflow
                .get(idx.saturating_sub(self.cur_attrs_len))?
        };
        let arena = self.cur_attr_arena.as_str();
        let ns = slot.ns_uri.map(|s| resolve_session_slice(s, arena));
        let val = resolve_session_slice(slot.value, arena);
        Some((slot.local_name, ns, val))
    }

    /// Returns the normalized text populated by [`SessionChildEvent::TextInScratch`].
    #[must_use]
    #[inline]
    pub fn scratch_text(&self) -> &str {
        self.scratch.as_str()
    }

    /// Materializes the most recently read borrowed start tag into an owned [`StartTagInfo`] when
    /// delegating to a nested type that implements only `deserialize_xml_element`.
    #[must_use]
    pub fn materialize_current_start_tag(&self, header: SessionStartHeader<'a>) -> StartTagInfo {
        let arena = self.cur_attr_arena.as_str();
        let mut attributes = Vec::with_capacity(self.current_attr_count());
        let iter = self
            .cur_attrs_inline
            .get(..self.cur_attrs_len)
            .unwrap_or(&[])
            .iter()
            .chain(self.cur_attrs_overflow.iter());
        for slot in iter {
            let ns_uri = slot
                .ns_uri
                .map(|s| resolve_session_slice(s, arena).to_owned());
            let val = resolve_session_slice(slot.value, arena);
            attributes.push(StartAttr {
                prefix: slot.prefix.map(str::to_owned),
                local_name: slot.local_name.to_owned(),
                namespace_uri: ns_uri,
                value: scrubbed_string(val),
            });
        }
        let mut namespaces = Vec::with_capacity(self.cur_ns_decls.len());
        for &(p, uri_slice) in &self.cur_ns_decls {
            let uri = resolve_session_slice(uri_slice, arena);
            namespaces.push(XmlNamespaceEntry::new(p, uri));
        }
        StartTagInfo {
            prefix: self.cur_prefix.map(str::to_owned),
            local_name: header.local_name.to_owned(),
            namespace_uri: self.current_namespace_uri().map(str::to_owned),
            namespaces,
            attributes,
            is_nil: header.is_nil,
        }
    }

    fn build_start_tag_borrowed(
        &mut self,
        prefix: Option<&'a str>,
        local_name: &'a str,
    ) -> Result<SessionStartHeader<'a>, XmlSerializerError> {
        let version = self.reader.options().version;
        self.cur_attrs_len = 0;
        if !self.cur_attrs_overflow.is_empty() {
            #[allow(clippy::disallowed_methods)]
            self.cur_attrs_overflow.clear();
        }
        if !self.cur_ns_decls.is_empty() {
            #[allow(clippy::disallowed_methods)]
            self.cur_ns_decls.clear();
        }
        if !self.cur_attr_arena.is_empty() {
            self.cur_attr_arena.scrub_clear();
        }
        if !self.cur_ns_buf.is_empty() {
            self.cur_ns_buf.scrub_clear();
        }
        self.cur_prefix = prefix;
        self.cur_has_ns = false;

        while let Some(sub) = self.reader.next_start_tag_token()? {
            match sub {
                XmlToken::NamespaceDecl {
                    prefix: np,
                    raw_uri,
                    is_escaped,
                } => {
                    let uri = if !is_escaped {
                        SessionSlice::Borrowed(raw_uri)
                    } else {
                        let off = self.cur_attr_arena.len();
                        unescape_attr_into(raw_uri, version, &mut self.cur_attr_arena)?;
                        let len = self.cur_attr_arena.len().saturating_sub(off);
                        SessionSlice::Arena(off, len)
                    };
                    self.cur_ns_decls.push((np, uri));
                }
                XmlToken::Attribute {
                    prefix: ap,
                    local_name: al,
                    raw_value,
                    is_escaped,
                    ..
                } => {
                    let value = if !is_escaped {
                        SessionSlice::Borrowed(raw_value)
                    } else {
                        let off = self.cur_attr_arena.len();
                        unescape_attr_into(raw_value, version, &mut self.cur_attr_arena)?;
                        let len = self.cur_attr_arena.len().saturating_sub(off);
                        SessionSlice::Arena(off, len)
                    };
                    let slot = SessionAttrSlot {
                        prefix: ap,
                        local_name: al,
                        ns_uri: None,
                        value,
                    };
                    if self.cur_attrs_len < SESSION_INLINE_ATTR_CAP {
                        if let Some(dst) = self.cur_attrs_inline.get_mut(self.cur_attrs_len) {
                            *dst = slot;
                        }
                        self.cur_attrs_len += 1;
                    } else {
                        self.cur_attrs_overflow.push(slot);
                    }
                }
                _ => {}
            }
        }

        match prefix {
            None => {
                if let Some(uri) = self.reader.lookup_namespace(None) {
                    self.cur_ns_buf.push_str(uri);
                    self.cur_has_ns = true;
                }
            }
            Some("xml") => {
                self.cur_ns_buf.push_str(XML_NS_URI);
                self.cur_has_ns = true;
            }
            Some(p) => {
                if let Some(uri) = self.reader.lookup_namespace(Some(p)) {
                    self.cur_ns_buf.push_str(uri);
                    self.cur_has_ns = true;
                }
            }
        }

        let mut is_nil = false;
        let iter = self
            .cur_attrs_inline
            .get_mut(..self.cur_attrs_len)
            .unwrap_or(&mut [])
            .iter_mut()
            .chain(self.cur_attrs_overflow.iter_mut());
        for slot in iter {
            let Some(ap) = slot.prefix else {
                continue;
            };
            if ap == "xml" {
                slot.ns_uri = Some(SessionSlice::Borrowed(XML_NS_URI));
                continue;
            }
            let Some(uri) = self.reader.lookup_namespace(Some(ap)) else {
                continue;
            };
            if uri == XSI_NS_URI {
                slot.ns_uri = Some(SessionSlice::Borrowed(XSI_NS_URI));
                if slot.local_name == "nil" {
                    let val = resolve_session_slice(slot.value, self.cur_attr_arena.as_str());
                    is_nil = parse_xsi_nil(val).map_err(|_| {
                        XmlSerializerError::new(
                            XmlSerializerErrorKind::NilViolation,
                            "Invalid xsi:nil lexical value.",
                        )
                    })?;
                }
            } else {
                let off = self.cur_attr_arena.len();
                self.cur_attr_arena.push_str(uri);
                let len = self.cur_attr_arena.len().saturating_sub(off);
                slot.ns_uri = Some(SessionSlice::Arena(off, len));
            }
        }

        Ok(SessionStartHeader { local_name, is_nil })
    }

    /// Verifies that an element marked `xsi:nil="true"` contains no children or non-whitespace text.
    pub fn verify_nil_empty(&mut self) -> Result<(), XmlSerializerError> {
        while let Some(ev) = self.next_child_or_text()? {
            match ev {
                ChildEvent::Text(t) if is_only_xml_whitespace(t.as_str()) => {}
                ChildEvent::Text(_) | ChildEvent::StartElement(_) => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::NilViolation,
                        "Nilled element (xsi:nil='true') must not contain child elements or non-whitespace text.",
                    ));
                }
                ChildEvent::EndElement => return Ok(()),
            }
        }
        Ok(())
    }

    /// Verifies that an element carrying `z:Ref` contains no child elements or non-whitespace text.
    pub fn verify_ref_empty(&mut self) -> Result<(), XmlSerializerError> {
        while let Some(ev) = self.next_child_or_text()? {
            match ev {
                ChildEvent::Text(t) if is_only_xml_whitespace(t.as_str()) => {}
                ChildEvent::Text(_) | ChildEvent::StartElement(_) => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::ReferenceError,
                        "Element with z:Ref must not contain child elements or non-whitespace text.",
                    ));
                }
                ChildEvent::EndElement => return Ok(()),
            }
        }
        Ok(())
    }

    /// Registers a deserialized object under `z:Id`, enforcing uniqueness and `max_references`.
    pub fn store_ref<T: 'static>(
        &mut self,
        id: &str,
        value: Arc<T>,
    ) -> Result<(), XmlSerializerError> {
        if id.is_empty() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::ReferenceError,
                "z:Id attribute value must not be empty.",
            ));
        }
        if self.ref_store.contains_key(id) {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::ReferenceError,
                "Duplicate z:Id reference encountered.",
            ));
        }
        if self.ref_store.len() >= self.options.max_references {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Tracked XML object references exceed max_references.",
            ));
        }
        let _ = self.ref_store.insert(id.to_owned(), Box::new(value));
        Ok(())
    }

    /// Resolves a previously stored object under `z:Ref` and verifies exact runtime type `T`.
    pub fn resolve_ref<T: 'static>(&self, id: &str) -> Result<Arc<T>, XmlSerializerError> {
        let Some(boxed) = self.ref_store.get(id) else {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::ReferenceError,
                "Unresolved z:Ref identifier.",
            ));
        };
        let Some(arc) = boxed.downcast_ref::<Arc<T>>() else {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::ReferenceError,
                "Resolved z:Ref object type does not match expected field type.",
            ));
        };
        Ok(Arc::clone(arc))
    }

    /// Iteratively reads an arbitrary unknown XML subtree into a bounded [`XmlAnyElement`].
    pub fn read_any_element(
        &mut self,
        start: &StartTagInfo,
    ) -> Result<XmlAnyElement, XmlSerializerError> {
        fn start_to_any(s: &StartTagInfo) -> XmlAnyElement {
            XmlAnyElement {
                prefix: s.prefix.clone(),
                local_name: s.local_name.clone(),
                namespace_uri: s.namespace_uri.clone(),
                namespaces: s.namespaces.clone(),
                attributes: s
                    .attributes
                    .iter()
                    .map(|a| XmlAnyAttribute {
                        prefix: a.prefix.clone(),
                        local_name: a.local_name.clone(),
                        namespace_uri: a.namespace_uri.clone(),
                        value: a.value.clone(),
                    })
                    .collect(),
                children: Vec::new(),
            }
        }

        let mut stack: Vec<XmlAnyElement> = vec![start_to_any(start)];
        let mut text_bytes = 0usize;

        while !stack.is_empty() {
            let Some(ev) = self.next_child_or_text()? else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Unexpected EOF while reading wildcard XML element.",
                ));
            };
            match ev {
                ChildEvent::StartElement(child) => {
                    if stack.len() >= self.options.max_depth {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Wildcard XML element nesting exceeds max_depth.",
                        ));
                    }
                    stack.push(start_to_any(&child));
                }
                ChildEvent::Text(text) => {
                    text_bytes = text_bytes.saturating_add(text.len());
                    if text_bytes > self.options.max_text_bytes {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Wildcard XML element text exceeds max_text_bytes.",
                        ));
                    }
                    if let Some(top) = stack.last_mut() {
                        let next_len = top.children.len().saturating_add(1);
                        self.check_collection_len(next_len)?;
                        top.children.push(XmlAnyNode::Text(text));
                    }
                }
                ChildEvent::EndElement => {
                    let Some(done) = stack.pop() else {
                        break;
                    };
                    if let Some(parent) = stack.last_mut() {
                        let next_len = parent.children.len().saturating_add(1);
                        self.check_collection_len(next_len)?;
                        parent.children.push(XmlAnyNode::Element(done));
                    } else {
                        return Ok(done);
                    }
                }
            }
        }

        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected end of wildcard XML element.",
        ))
    }

    /// Skips the body of the currently open element while still enforcing depth, element, and PI caps.
    pub fn skip_element(&mut self) -> Result<(), XmlSerializerError> {
        let mut depth = 1usize;
        while depth > 0 {
            let Some(ev) = self.next_child_or_text()? else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Unexpected EOF while skipping unknown XML element.",
                ));
            };
            match ev {
                ChildEvent::StartElement(_) => {
                    depth = depth.saturating_add(1);
                    if depth > self.options.max_depth {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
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

    fn build_start_tag(
        &mut self,
        prefix: Option<&'a str>,
        local_name: &'a str,
    ) -> Result<StartTagInfo, XmlSerializerError> {
        let version = self.reader.options().version;
        let mut raw_attrs: Vec<(Option<&'a str>, &'a str, ScrubbedString)> = Vec::new();
        let mut namespaces: Vec<XmlNamespaceEntry> = Vec::new();
        while let Some(sub) = self.reader.next_start_tag_token()? {
            match sub {
                XmlToken::NamespaceDecl {
                    prefix: np,
                    raw_uri,
                    is_escaped,
                } => {
                    let mut uri = ScrubbedString::with_capacity(raw_uri.len());
                    if is_escaped {
                        unescape_attr_into(raw_uri, version, &mut uri)?;
                    } else {
                        uri.push_str(raw_uri);
                    }
                    namespaces.push(XmlNamespaceEntry {
                        prefix: np.filter(|p| !p.is_empty()).map(str::to_owned),
                        uri,
                    });
                }
                XmlToken::Attribute {
                    prefix: ap,
                    local_name: al,
                    raw_value,
                    is_escaped,
                    ..
                } => {
                    let mut val = ScrubbedString::with_capacity(raw_value.len());
                    if is_escaped {
                        unescape_attr_into(raw_value, version, &mut val)?;
                    } else {
                        val.push_str(raw_value);
                    }
                    raw_attrs.push((ap, al, val));
                }
                _ => {}
            }
        }

        let elem_ns = match prefix {
            None => self.reader.lookup_namespace(None).map(str::to_owned),
            Some("xml") => Some(XML_NS_URI.to_owned()),
            Some(p) => self.reader.lookup_namespace(Some(p)).map(str::to_owned),
        };
        let mut is_nil = false;
        let mut attributes = Vec::with_capacity(raw_attrs.len());
        for (ap, al, val) in raw_attrs {
            let attr_ns = match ap {
                None => None,
                Some("xml") => Some(XML_NS_URI.to_owned()),
                Some(p) => self.reader.lookup_namespace(Some(p)).map(str::to_owned),
            };
            if attr_ns.as_deref() == Some(XSI_NS_URI) && al == "nil" {
                is_nil = parse_xsi_nil(val.as_str()).map_err(|_| {
                    XmlSerializerError::new(
                        XmlSerializerErrorKind::NilViolation,
                        "Invalid xsi:nil lexical value.",
                    )
                })?;
            }
            attributes.push(StartAttr {
                prefix: ap.map(str::to_owned),
                local_name: al.to_owned(),
                namespace_uri: attr_ns,
                value: val,
            });
        }

        Ok(StartTagInfo {
            prefix: prefix.map(str::to_owned),
            local_name: local_name.to_owned(),
            namespace_uri: elem_ns,
            namespaces,
            attributes,
            is_nil,
        })
    }

    fn charge_element(&mut self) -> Result<(), XmlSerializerError> {
        let next = self.elements_seen.saturating_add(1);
        if next > self.options.max_elements {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML element count exceeds max_elements.",
            ));
        }
        self.elements_seen = next;
        Ok(())
    }
}

#[inline]
fn resolve_session_slice<'a>(slice: SessionSlice<'a>, arena: &'a str) -> &'a str {
    match slice {
        SessionSlice::Borrowed(s) => s,
        SessionSlice::Arena(off, len) => arena.get(off..off.saturating_add(len)).unwrap_or(""),
    }
}

/// Bounded breakout-safe streaming XML write session backing `XmlSerialize` (Tier 2).
#[derive(Debug)]
pub struct XmlWriteSession {
    writer: Utf8XmlWriter,
    options: XmlSerializerOptions,
    ref_ids: HashMap<usize, String>,
    next_ref_id: usize,
    prefix_map: HashMap<String, String>,
}

impl XmlWriteSession {
    /// Creates a new write session configured from `options`.
    pub fn new(options: XmlSerializerOptions) -> Result<Self, XmlSerializerError> {
        let mut writer = Utf8XmlWriter::with_capacity(256, options.writer_options());
        if options.emit_xml_declaration {
            writer.write_xml_declaration(Some("UTF-8"), None)?;
        }
        Ok(Self::from_writer(writer, options))
    }

    /// Creates a write session borrowing an existing [`Utf8XmlWriter`] (preserving its active
    /// element and namespace stack) so callers can serialize typed sub-elements directly into an
    /// outer document without double-parsing.
    #[must_use]
    pub fn from_writer(writer: Utf8XmlWriter, options: XmlSerializerOptions) -> Self {
        let mut prefix_map = HashMap::with_capacity(options.namespace_prefixes.len());
        for (uri, prefix) in &options.namespace_prefixes {
            let _ = prefix_map.insert(uri.clone(), prefix.clone());
        }
        Self {
            writer,
            options,
            ref_ids: HashMap::new(),
            next_ref_id: 0,
            prefix_map,
        }
    }

    /// Consumes this write session and returns the underlying [`Utf8XmlWriter`].
    #[must_use]
    pub fn into_writer(self) -> Utf8XmlWriter {
        self.writer
    }

    /// Returns a mutable reference to the underlying [`Utf8XmlWriter`].
    #[must_use]
    pub fn writer_mut(&mut self) -> &mut Utf8XmlWriter {
        &mut self.writer
    }

    /// Registers a preferred namespace prefix mapping for `namespace_uri` (builder form).
    #[must_use]
    pub fn with_namespace_prefix(
        mut self,
        namespace_uri: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        self.bind_namespace_prefix(namespace_uri, prefix);
        self
    }

    /// Registers a preferred namespace prefix mapping for `namespace_uri`.
    pub fn bind_namespace_prefix(
        &mut self,
        namespace_uri: impl Into<String>,
        prefix: impl Into<String>,
    ) {
        let _ = self.prefix_map.insert(namespace_uri.into(), prefix.into());
    }

    fn effective_prefix<'a>(
        prefix_map: &'a HashMap<String, String>,
        explicit_prefix: Option<&'a str>,
        namespace_uri: Option<&str>,
    ) -> Option<&'a str> {
        if explicit_prefix.is_some() {
            return explicit_prefix;
        }
        namespace_uri.and_then(|ns| prefix_map.get(ns).map(String::as_str))
    }

    /// Registers `ptr_key` on first visit or returns its previously assigned `z:Id` string.
    pub fn register_or_lookup_ref(
        &mut self,
        ptr_key: usize,
    ) -> Result<RefLookup, XmlSerializerError> {
        if let Some(existing) = self.ref_ids.get(&ptr_key) {
            return Ok(RefLookup::AlreadySeen(existing.clone()));
        }
        if self.ref_ids.len() >= self.options.max_references {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Tracked XML object references exceed max_references.",
            ));
        }
        self.next_ref_id = self.next_ref_id.saturating_add(1);
        let id = format!("i{}", self.next_ref_id);
        let _ = self.ref_ids.insert(ptr_key, id.clone());
        Ok(RefLookup::FirstVisit(id))
    }

    /// Returns the active [`XmlSerializerOptions`].
    #[must_use]
    pub const fn options(&self) -> &XmlSerializerOptions {
        &self.options
    }

    /// Checks a collection length against `max_collection_items`.
    pub fn check_collection_len(&self, len: usize) -> Result<(), XmlSerializerError> {
        if len > self.options.max_collection_items {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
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
    ) -> Result<(), XmlSerializerError> {
        let eff_prefix = Self::effective_prefix(&self.prefix_map, prefix, namespace_uri);
        self.writer
            .write_start_element_ns(eff_prefix, local_name, namespace_uri)?;
        Ok(())
    }

    /// Writes an unprefixed attribute on the open start tag.
    pub fn write_attribute(&mut self, name: &str, value: &str) -> Result<(), XmlSerializerError> {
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
    ) -> Result<(), XmlSerializerError> {
        let eff_prefix = Self::effective_prefix(&self.prefix_map, prefix, namespace_uri);
        self.writer
            .write_attribute_ns(eff_prefix, local_name, namespace_uri, value)?;
        Ok(())
    }

    /// Writes a self-closing element marked `xsi:nil="true"`.
    pub fn write_nil_element(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<(), XmlSerializerError> {
        let eff_prefix = Self::effective_prefix(&self.prefix_map, prefix, namespace_uri);
        self.writer
            .write_start_element_ns(eff_prefix, local_name, namespace_uri)?;
        self.writer
            .write_attribute_ns(Some("xsi"), "nil", Some(XSI_NS_URI), "true")?;
        self.writer.write_end_element()?;
        Ok(())
    }

    /// Writes a namespace declaration (`xmlns` or `xmlns:prefix`) on the open start tag.
    pub fn write_namespace_decl(
        &mut self,
        prefix: Option<&str>,
        uri: &str,
    ) -> Result<(), XmlSerializerError> {
        self.writer.write_namespace_decl(prefix, uri)?;
        Ok(())
    }

    /// Writes a wildcard [`XmlAnyAttribute`] on the open start tag.
    pub fn write_any_attribute(
        &mut self,
        attr: &XmlAnyAttribute,
    ) -> Result<(), XmlSerializerError> {
        self.writer.write_attribute_ns(
            attr.prefix.as_deref(),
            &attr.local_name,
            attr.namespace_uri.as_deref(),
            attr.value.as_str(),
        )?;
        Ok(())
    }

    /// Iteratively writes a wildcard [`XmlAnyElement`] subtree respecting `max_depth` and
    /// `max_collection_items`.
    pub fn write_any_element(&mut self, elem: &XmlAnyElement) -> Result<(), XmlSerializerError> {
        enum Frame<'a> {
            Enter(&'a XmlAnyElement),
            Exit,
            Child(&'a XmlAnyNode),
        }

        let mut stack = vec![Frame::Enter(elem)];
        let mut depth = 0usize;

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(el) => {
                    depth = depth.saturating_add(1);
                    if depth > self.options.max_depth {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "Wildcard XML element nesting exceeds max_depth.",
                        ));
                    }
                    self.check_collection_len(el.children.len())?;
                    if el.namespaces.is_empty() {
                        self.writer.write_start_element_ns(
                            el.prefix.as_deref(),
                            &el.local_name,
                            el.namespace_uri.as_deref(),
                        )?;
                    } else {
                        let qname = match el.prefix.as_deref() {
                            Some(p) if !p.is_empty() => format!("{p}:{}", el.local_name),
                            _ => el.local_name.clone(),
                        };
                        self.writer.write_start_element(&qname)?;
                        for ns in &el.namespaces {
                            self.writer
                                .write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())?;
                        }
                    }
                    for attr in &el.attributes {
                        self.write_any_attribute(attr)?;
                    }
                    stack.push(Frame::Exit);
                    for child in el.children.iter().rev() {
                        stack.push(Frame::Child(child));
                    }
                }
                Frame::Exit => {
                    self.writer.write_end_element()?;
                    depth = depth.saturating_sub(1);
                }
                Frame::Child(node) => match node {
                    XmlAnyNode::Element(sub) => stack.push(Frame::Enter(sub)),
                    XmlAnyNode::Text(t) => self.write_text(t.as_str())?,
                },
            }
        }
        Ok(())
    }

    /// Writes a CDATA section inside the open element, enforcing `max_text_bytes`.
    pub fn write_cdata(&mut self, data: &str) -> Result<(), XmlSerializerError> {
        if data.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "CDATA section exceeds max_text_bytes.",
            ));
        }
        self.writer.write_cdata(data)?;
        Ok(())
    }

    /// Writes an XML comment inside the open element, enforcing `max_text_bytes`.
    pub fn write_comment(&mut self, comment: &str) -> Result<(), XmlSerializerError> {
        if comment.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML comment exceeds max_text_bytes.",
            ));
        }
        self.writer.write_comment(comment)?;
        Ok(())
    }

    /// Writes a processing instruction inside the open element, enforcing `max_text_bytes`.
    pub fn write_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> Result<(), XmlSerializerError> {
        if data.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Processing instruction data exceeds max_text_bytes.",
            ));
        }
        self.writer.write_processing_instruction(target, data)?;
        Ok(())
    }

    /// Writes escaped character data inside the open element.
    pub fn write_text(&mut self, text: &str) -> Result<(), XmlSerializerError> {
        if text.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        self.writer.write_text(text)?;
        Ok(())
    }

    /// Closes the currently open element.
    pub fn write_end_element(&mut self) -> Result<(), XmlSerializerError> {
        self.writer.write_end_element()?;
        Ok(())
    }

    /// Finalizes the document into a zero-on-drop [`ScrubbedBuf`], enforcing `max_document_bytes`.
    pub fn finish(self) -> Result<ScrubbedBuf, XmlSerializerError> {
        let out = self.writer.finish()?;
        if out.len() > self.options.max_document_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Serialized XML output exceeds max_document_bytes.",
            ));
        }
        Ok(out)
    }
}
