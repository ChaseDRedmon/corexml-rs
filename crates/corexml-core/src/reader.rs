//! Zero-`unsafe`, bounded, fail-closed streaming UTF-8 XML 1.0/1.1 reader built on top of
//! [`Utf8TokenReader`].

use crate::buffer::ScrubbedString;
use crate::error::XmlProcessingError;
use crate::options::Utf8XmlReaderOptions;
use crate::token_reader::{
    Utf8TokenReader, XML_NS_URI, XmlToken, normalize_eol_into, unescape_attr_into,
    unescape_text_into,
};

/// Parsed XML declaration (`<?xml ... ?>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDecl {
    /// Declared XML version string (e.g. `"1.0"` or `"1.1"`).
    pub version: String,
    /// Optional declared encoding name.
    pub encoding: Option<String>,
    /// Optional `standalone` flag (`Some(true)` for `"yes"`, `Some(false)` for `"no"`).
    pub standalone: Option<bool>,
}

/// Namespace-resolved attribute attached to [`XmlEvent::StartElement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttribute {
    /// Optional namespace prefix (excluding `xmlns`).
    pub prefix: Option<String>,
    /// Attribute local name.
    pub local_name: String,
    /// Resolved namespace URI (`None` for unprefixed attributes).
    pub namespace_uri: Option<String>,
    /// Normalized attribute value held in a zero-on-drop [`ScrubbedString`].
    pub value: ScrubbedString,
}

/// Namespace declaration (`xmlns` or `xmlns:prefix`) attached to [`XmlEvent::StartElement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlNamespaceDecl {
    /// Declared prefix (`None` for default namespace `xmlns="..."`).
    pub prefix: Option<String>,
    /// Declared namespace URI (empty string indicates unbinding).
    pub uri: ScrubbedString,
}

/// Events yielded by [`Utf8XmlReader::read_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlEvent {
    /// Leading XML declaration (`<?xml ... ?>`).
    XmlDeclaration(XmlDecl),
    /// Start tag (`<elem ...>` or `<elem .../>`).
    ///
    /// Self-closing tags yield `StartElement { is_empty: true, .. }` followed immediately by a
    /// matching [`XmlEvent::EndElement`] on the next call to [`Utf8XmlReader::read_event`].
    StartElement {
        /// Optional element prefix.
        prefix: Option<String>,
        /// Element local name.
        local_name: String,
        /// Resolved element namespace URI.
        namespace_uri: Option<String>,
        /// Normalized non-`xmlns` attributes with duplicate raw & expanded names rejected.
        attributes: Vec<XmlAttribute>,
        /// Namespace declarations introduced on this element.
        namespaces: Vec<XmlNamespaceDecl>,
        /// Whether the tag was self-closing (`/>`).
        is_empty: bool,
    },
    /// Closing tag (`</elem>`) or synthetic close following a self-closing tag.
    EndElement {
        /// Optional element prefix.
        prefix: Option<String>,
        /// Element local name.
        local_name: String,
        /// Resolved element namespace URI.
        namespace_uri: Option<String>,
    },
    /// Character data with EOL normalization and predefined/numeric references expanded.
    ///
    /// Pure-whitespace element content is preserved verbatim (`DIV-07`).
    Text(ScrubbedString),
    /// Unescaped `<![CDATA[...]]>` character data with EOL normalization.
    CData(ScrubbedString),
    /// Comment body (`<!--...-->`) with EOL normalization.
    Comment(ScrubbedString),
    /// Processing instruction (`<?target data?>`).
    ProcessingInstruction {
        /// NCName target (never `xml` case-insensitively, never containing `:`).
        target: String,
        /// Optional instruction data with leading separator whitespace stripped.
        data: ScrubbedString,
    },
}

/// Zero-`unsafe`, fail-closed streaming UTF-8 XML 1.0/1.1 reader.
#[derive(Debug)]
pub struct Utf8XmlReader<'a> {
    inner: Utf8TokenReader<'a>,
    last_event_start: usize,
    elem_ns_stack: Vec<Option<String>>,
}

impl<'a> Utf8XmlReader<'a> {
    /// Creates a strict UTF-8 reader over raw XML bytes.
    ///
    /// Rejects UTF-16/UTF-32 BOMs (`DIV-06`), duplicate UTF-8 BOMs, invalid UTF-8 sequences,
    /// and documents exceeding `options.max_document_bytes`.
    pub fn new(input: &'a [u8], options: Utf8XmlReaderOptions) -> Result<Self, XmlProcessingError> {
        Ok(Self {
            inner: Utf8TokenReader::new(input, options)?,
            last_event_start: 0,
            elem_ns_stack: Vec::new(),
        })
    }

    /// Creates a strict UTF-8 reader over an already-validated UTF-8 string slice.
    pub fn from_str(
        input: &'a str,
        options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        Ok(Self {
            inner: Utf8TokenReader::from_str(input, options)?,
            last_event_start: 0,
            elem_ns_stack: Vec::new(),
        })
    }

    /// Creates a reader over UTF-8 text transcoded by [`crate::encoding::decode_xml_bytes`].
    pub fn from_decoded_utf8(
        input: &'a str,
        options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        Ok(Self {
            inner: Utf8TokenReader::from_decoded_utf8(input, options)?,
            last_event_start: 0,
            elem_ns_stack: Vec::new(),
        })
    }

    /// Returns the current 1-indexed line number.
    #[must_use]
    pub fn line(&self) -> u32 {
        self.inner.line()
    }

    /// Returns the current 1-indexed column number.
    #[must_use]
    pub fn column(&self) -> u32 {
        self.inner.column()
    }

    /// Returns the current element nesting depth (`0` outside the root element).
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.inner.depth()
    }

    /// Returns the current byte offset inside the BOM-stripped UTF-8 input slice immediately
    /// after the most recently emitted event.
    #[must_use]
    pub const fn byte_offset(&self) -> usize {
        self.inner.byte_offset()
    }

    /// Returns the starting byte offset inside the BOM-stripped UTF-8 input slice of the most
    /// recently emitted event (for [`XmlEvent::StartElement`], the exact offset of `'<'`).
    #[must_use]
    pub const fn last_event_start_offset(&self) -> usize {
        self.last_event_start
    }

    /// Returns the underlying BOM-stripped validated UTF-8 input slice.
    #[must_use]
    pub const fn input_str(&self) -> &'a str {
        self.inner.input_str()
    }

    /// Resolves `prefix` (`None` for the default namespace) against active in-scope namespace
    /// bindings, returning `None` if unbound or explicitly unbound to `""`.
    #[must_use]
    pub fn lookup_namespace(&self, prefix: Option<&str>) -> Option<&str> {
        self.inner.lookup_namespace(prefix)
    }

    /// Reads the next XML event, returning `Ok(None)` at well-formed end-of-document.
    pub fn read_event(&mut self) -> Result<Option<XmlEvent>, XmlProcessingError> {
        let version = self.inner.options().version;
        let Some(tok) = self.inner.read_token()? else {
            return Ok(None);
        };
        self.last_event_start = self.inner.token_start_offset();

        match tok {
            XmlToken::XmlDeclaration {
                version,
                encoding,
                standalone,
            } => Ok(Some(XmlEvent::XmlDeclaration(XmlDecl {
                version: version.to_owned(),
                encoding: encoding.map(str::to_owned),
                standalone,
            }))),
            XmlToken::StartElement {
                prefix, local_name, ..
            } => {
                let start_offset = self.last_event_start;
                let mut raw_attrs: Vec<(Option<&'a str>, &'a str, ScrubbedString)> = Vec::new();
                let mut ns_decls: Vec<XmlNamespaceDecl> = Vec::new();

                while let Some(sub) = self.inner.next_start_tag_token()? {
                    match sub {
                        XmlToken::NamespaceDecl {
                            prefix: dp,
                            raw_uri,
                            is_escaped,
                        } => {
                            let uri = if is_escaped {
                                let mut s = ScrubbedString::with_capacity(raw_uri.len());
                                unescape_attr_into(raw_uri, version, &mut s)?;
                                s
                            } else {
                                let mut s = ScrubbedString::with_capacity(raw_uri.len());
                                s.push_str(raw_uri);
                                s
                            };
                            ns_decls.push(XmlNamespaceDecl {
                                prefix: dp.map(str::to_owned),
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
                            let val = if is_escaped {
                                let mut s = ScrubbedString::with_capacity(raw_value.len());
                                unescape_attr_into(raw_value, version, &mut s)?;
                                s
                            } else {
                                let mut s = ScrubbedString::with_capacity(raw_value.len());
                                s.push_str(raw_value);
                                s
                            };
                            raw_attrs.push((ap, al, val));
                        }
                        XmlToken::EndElement {
                            prefix: ep,
                            local_name: el,
                            ..
                        } => {
                            // unreachable while in_start_tag, handled defensively.
                            let _ = (ep, el);
                            break;
                        }
                        _ => break,
                    }
                }

                let is_empty = self.inner.last_start_was_empty();
                let elem_ns = match prefix {
                    None => self.inner.lookup_namespace(None).map(str::to_owned),
                    Some("xml") => Some(XML_NS_URI.to_owned()),
                    Some(p) => self.inner.lookup_namespace(Some(p)).map(str::to_owned),
                };

                let mut attributes = Vec::with_capacity(raw_attrs.len());
                for (ap, al, val) in raw_attrs {
                    let attr_ns = match ap {
                        None => None,
                        Some("xml") => Some(XML_NS_URI.to_owned()),
                        Some(p) => self.inner.lookup_namespace(Some(p)).map(str::to_owned),
                    };
                    attributes.push(XmlAttribute {
                        prefix: ap.map(str::to_owned),
                        local_name: al.to_owned(),
                        namespace_uri: attr_ns,
                        value: val,
                    });
                }

                self.elem_ns_stack.push(elem_ns.clone());
                self.last_event_start = start_offset;
                Ok(Some(XmlEvent::StartElement {
                    prefix: prefix.map(str::to_owned),
                    local_name: local_name.to_owned(),
                    namespace_uri: elem_ns,
                    attributes,
                    namespaces: ns_decls,
                    is_empty,
                }))
            }
            XmlToken::EndElement {
                prefix, local_name, ..
            } => {
                let namespace_uri = self.elem_ns_stack.pop().flatten();
                Ok(Some(XmlEvent::EndElement {
                    prefix: prefix.map(str::to_owned),
                    local_name: local_name.to_owned(),
                    namespace_uri,
                }))
            }
            XmlToken::Text { raw, is_escaped } => {
                let mut out = ScrubbedString::with_capacity(raw.len());
                if is_escaped {
                    unescape_text_into(raw, version, &mut out)?;
                } else {
                    out.push_str(raw);
                }
                Ok(Some(XmlEvent::Text(out)))
            }
            XmlToken::CData { raw, is_escaped } => {
                let mut out = ScrubbedString::with_capacity(raw.len());
                if is_escaped {
                    normalize_eol_into(raw, version, &mut out);
                } else {
                    out.push_str(raw);
                }
                Ok(Some(XmlEvent::CData(out)))
            }
            XmlToken::Comment { raw, is_escaped } => {
                let mut out = ScrubbedString::with_capacity(raw.len());
                if is_escaped {
                    normalize_eol_into(raw, version, &mut out);
                } else {
                    out.push_str(raw);
                }
                Ok(Some(XmlEvent::Comment(out)))
            }
            XmlToken::ProcessingInstruction {
                target,
                raw_data,
                is_escaped,
            } => {
                let mut data = ScrubbedString::with_capacity(raw_data.len());
                if is_escaped {
                    normalize_eol_into(raw_data, version, &mut data);
                } else {
                    data.push_str(raw_data);
                }
                Ok(Some(XmlEvent::ProcessingInstruction {
                    target: target.to_owned(),
                    data,
                }))
            }
            XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => Ok(None),
        }
    }
}
