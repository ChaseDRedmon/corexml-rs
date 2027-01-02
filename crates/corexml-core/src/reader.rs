//! Zero-`unsafe`, bounded, fail-closed streaming UTF-8 XML 1.0/1.1 reader built on top of
//! [`Utf8TokenReader`].

use std::io::BufRead;
use std::ops::ControlFlow;

use memchr::memchr;

use crate::buffer::{ScrubbedBuf, ScrubbedString};
use crate::chars::is_xml_whitespace;
use crate::encoding::detect_encoding;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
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

/// Chunk size read per refill in [`BufReadXmlReader`].
const STREAM_CHUNK_BYTES: usize = 4096;

/// Bounded, zero-`unsafe`, incremental [`BufRead`]-backed UTF-8 XML 1.0/1.1 event reader.
///
/// Unlike [`Utf8XmlReader`], which borrows an entire `&str`, `BufReadXmlReader` pulls small
/// chunks on demand from `R` into a zero-on-drop [`ScrubbedBuf`] so callers can inspect early
/// elements (such as a document header) and stop without reading or buffering the remainder of a
/// large XML stream.
#[derive(Debug)]
pub struct BufReadXmlReader<R: BufRead> {
    source: R,
    options: Utf8XmlReaderOptions,
    buf: ScrubbedBuf,
    pos: usize,
    total_bytes_read: usize,
    eof: bool,
    bom_checked: bool,
    seen_decl: bool,
    seen_root: bool,
    root_closed: bool,
    elem_stack: Vec<(Option<String>, String, Option<String>)>,
    ns_stack: Vec<(usize, Option<String>, ScrubbedString)>,
    pending_end: Option<(Option<String>, String, Option<String>)>,
}

impl<R: BufRead> BufReadXmlReader<R> {
    /// Creates a new streaming reader over `source` bounded by `options`.
    #[must_use]
    pub fn new(source: R, options: Utf8XmlReaderOptions) -> Self {
        Self {
            source,
            options,
            buf: ScrubbedBuf::with_capacity(STREAM_CHUNK_BYTES),
            pos: 0,
            total_bytes_read: 0,
            eof: false,
            bom_checked: false,
            seen_decl: false,
            seen_root: false,
            root_closed: false,
            elem_stack: Vec::new(),
            ns_stack: Vec::new(),
            pending_end: None,
        }
    }

    /// Consumes this reader and returns the underlying [`BufRead`] source.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.source
    }

    /// Returns the total number of bytes pulled from the underlying reader so far.
    #[must_use]
    pub const fn bytes_read(&self) -> usize {
        self.total_bytes_read
    }

    /// Reads the next XML event incrementally, pulling more bytes from the underlying source
    /// only when required to complete the next token.
    pub fn read_event(&mut self) -> Result<Option<XmlEvent>, XmlProcessingError> {
        if let Some((prefix, local_name, namespace_uri)) = self.pending_end.take() {
            self.pop_namespaces_at_current_depth();
            return Ok(Some(XmlEvent::EndElement {
                prefix,
                local_name,
                namespace_uri,
            }));
        }

        self.ensure_bom_checked()?;

        if self.unread().is_empty() && !self.eof {
            self.fill_more()?;
        }
        if self.unread().is_empty() {
            if !self.seen_root || !self.elem_stack.is_empty() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            return Ok(None);
        }

        let first = match self.unread().first().copied() {
            Some(b) => b,
            None => return Ok(None),
        };

        if first != b'<' {
            return self.read_text_event().map(Some);
        }

        // Need at least 2 bytes to classify markup (`<?`, `<!`, `</`, `<name`).
        while self.unread().len() < 2 && !self.eof {
            self.fill_more()?;
        }
        let second = self
            .unread()
            .get(1)
            .copied()
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;

        match second {
            b'?' => self.read_pi_or_decl_event().map(Some),
            b'!' => self.read_bang_event().map(Some),
            b'/' => self.read_end_tag_event().map(Some),
            _ => self.read_start_tag_event().map(Some),
        }
    }

    fn unread(&self) -> &[u8] {
        self.buf.as_slice().get(self.pos..).unwrap_or(&[])
    }

    fn consume(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n);
        if self.pos >= self.buf.len() {
            self.buf.scrub_clear();
            self.pos = 0;
        } else if self.pos >= STREAM_CHUNK_BYTES {
            let tail_len = self.buf.len().saturating_sub(self.pos);
            let mut compacted = ScrubbedBuf::with_capacity(tail_len.max(STREAM_CHUNK_BYTES));
            if let Some(tail) = self.buf.as_slice().get(self.pos..) {
                compacted.extend_from_slice(tail);
            }
            self.buf.scrub_clear();
            self.buf = compacted;
            self.pos = 0;
        }
    }

    fn fill_more(&mut self) -> Result<bool, XmlProcessingError> {
        if self.eof {
            return Ok(false);
        }
        let chunk = self
            .source
            .fill_buf()
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
        if chunk.is_empty() {
            self.eof = true;
            return Ok(false);
        }
        let take = chunk.len().min(STREAM_CHUNK_BYTES);
        let remaining = self
            .options
            .max_document_bytes
            .saturating_sub(self.total_bytes_read);
        if remaining == 0 {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let to_copy = take.min(remaining);
        if let Some(slice) = chunk.get(..to_copy) {
            self.buf.extend_from_slice(slice);
        }
        self.source.consume(to_copy);
        self.total_bytes_read = self.total_bytes_read.saturating_add(to_copy);
        // If the source still had more bytes beyond max_document_bytes, detect overflow immediately
        // when the next fill is attempted.
        Ok(true)
    }

    fn ensure_bom_checked(&mut self) -> Result<(), XmlProcessingError> {
        if self.bom_checked {
            return Ok(());
        }
        while self.unread().len() < 6 && !self.eof {
            self.fill_more()?;
        }
        let head = self.unread();
        if head.starts_with(&[0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF]) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        let detected = detect_encoding(head);
        if !matches!(
            detected,
            crate::encoding::XmlDetectedEncoding::Utf8
                | crate::encoding::XmlDetectedEncoding::Utf8WithBom
        ) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
            self.consume(3);
        }
        self.bom_checked = true;
        Ok(())
    }

    fn read_text_event(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        loop {
            if let Some(lt) = memchr(b'<', self.unread()) {
                let raw_bytes = self
                    .unread()
                    .get(..lt)
                    .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?
                    .to_vec();
                self.consume(lt);
                return self.decode_text_bytes(&raw_bytes);
            }
            if !self.fill_more()? {
                let raw_bytes = self.unread().to_vec();
                let len = raw_bytes.len();
                self.consume(len);
                return self.decode_text_bytes(&raw_bytes);
            }
        }
    }

    fn decode_text_bytes(&self, raw_bytes: &[u8]) -> Result<XmlEvent, XmlProcessingError> {
        let raw = std::str::from_utf8(raw_bytes)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        if self.elem_stack.is_empty() {
            if !raw.bytes().all(is_xml_whitespace) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            let mut out = ScrubbedString::with_capacity(raw.len());
            normalize_eol_into(raw, self.options.version, &mut out);
            return Ok(XmlEvent::Text(out));
        }
        if raw.contains("]]>") {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let mut out = ScrubbedString::with_capacity(raw.len());
        unescape_text_into(raw, self.options.version, &mut out)?;
        Ok(XmlEvent::Text(out))
    }

    fn read_until_marker(&mut self, marker: &[u8]) -> Result<ScrubbedBuf, XmlProcessingError> {
        let finder = memchr::memmem::Finder::new(marker);
        loop {
            if let Some(idx) = finder.find(self.unread()) {
                let end = idx.saturating_add(marker.len());
                let mut out = ScrubbedBuf::with_capacity(end);
                if let Some(slice) = self.unread().get(..end) {
                    out.extend_from_slice(slice);
                }
                self.consume(end);
                return Ok(out);
            }
            if !self.fill_more()? {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
        }
    }

    fn read_pi_or_decl_event(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        let raw = self.read_until_marker(b"?>")?;
        let text = std::str::from_utf8(raw.as_slice())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let is_decl_candidate = text
            .get(2..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("xml"))
            && text
                .as_bytes()
                .get(5)
                .is_some_and(|&b| is_xml_whitespace(b) || b == b'?');
        if is_decl_candidate {
            if self.seen_decl || self.seen_root {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            let probe = format!("{text}<_r/>");
            let mut r = Utf8XmlReader::from_str(&probe, self.options)?;
            match r.read_event()? {
                Some(ev @ XmlEvent::XmlDeclaration(_)) => {
                    self.seen_decl = true;
                    return Ok(ev);
                }
                _ => {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            }
        }
        let probe = format!("{text}<_r/>");
        let mut r = Utf8XmlReader::from_str(&probe, self.options)?;
        match r.read_event()? {
            Some(ev @ XmlEvent::ProcessingInstruction { .. }) => Ok(ev),
            _ => Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            )),
        }
    }

    fn read_bang_event(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        while self.unread().len() < 9 && !self.eof {
            self.fill_more()?;
        }
        if self.unread().starts_with(b"<!--") {
            let raw = self.read_until_marker(b"-->")?;
            let text = std::str::from_utf8(raw.as_slice())
                .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
            let body = text
                .strip_prefix("<!--")
                .and_then(|s| s.strip_suffix("-->"))
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
            if body.contains("--") || body.ends_with('-') {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            if !crate::scan::validate_raw_xml_str(body, self.options.version) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            let mut out = ScrubbedString::with_capacity(body.len());
            normalize_eol_into(body, self.options.version, &mut out);
            return Ok(XmlEvent::Comment(out));
        }
        if self.unread().starts_with(b"<![CDATA[") {
            if self.elem_stack.is_empty() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            let raw = self.read_until_marker(b"]]>")?;
            let text = std::str::from_utf8(raw.as_slice())
                .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
            let body = text
                .strip_prefix("<![CDATA[")
                .and_then(|s| s.strip_suffix("]]>"))
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
            if !crate::scan::validate_raw_xml_str(body, self.options.version) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            let mut out = ScrubbedString::with_capacity(body.len());
            normalize_eol_into(body, self.options.version, &mut out);
            return Ok(XmlEvent::CData(out));
        }
        if self.unread().starts_with(b"<!DOCTYPE") && !self.options.allow_dtd {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::DtdProhibited,
            ));
        }
        Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ))
    }

    fn read_start_tag_event(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        if self.root_closed {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let next_depth = self.elem_stack.len().saturating_add(1);
        if next_depth > self.options.max_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }

        // Scan until closing `>` outside attribute quotes.
        let mut scan_idx = 1usize;
        let mut quote: Option<u8> = None;
        let tag_end = loop {
            let unread = self.unread();
            let mut found = None;
            while scan_idx < unread.len() {
                let Some(&b) = unread.get(scan_idx) else {
                    break;
                };
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    found = Some(scan_idx.saturating_add(1));
                    break;
                }
                scan_idx = scan_idx.saturating_add(1);
            }
            if let Some(end) = found {
                break end;
            }
            if !self.fill_more()? {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
        };

        let mut tag_buf = ScrubbedBuf::with_capacity(tag_end);
        if let Some(slice) = self.unread().get(..tag_end) {
            tag_buf.extend_from_slice(slice);
        }
        self.consume(tag_end);

        let tag_str = std::str::from_utf8(tag_buf.as_slice())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let is_empty = tag_str.ends_with("/>");
        let self_closing_tag = if is_empty {
            tag_str.to_owned()
        } else {
            let head = tag_str
                .strip_suffix('>')
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
            format!("{head}/>")
        };

        let wrapped = self.wrap_with_active_namespaces(&self_closing_tag);
        let mut probe_opts = self.options;
        probe_opts.max_depth = probe_opts.max_depth.saturating_add(2);
        probe_opts.max_document_bytes = wrapped.len().saturating_add(64);
        let mut r = Utf8XmlReader::from_str(&wrapped, probe_opts)?;
        // Skip wrapper <_cxml_ns> start element when namespaces were injected.
        if !self.ns_stack.is_empty() {
            let _ = r.read_event()?;
        }
        let Some(XmlEvent::StartElement {
            prefix,
            local_name,
            namespace_uri,
            attributes,
            namespaces,
            ..
        }) = r.read_event()?
        else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        };

        self.seen_root = true;
        let depth = next_depth;
        for ns in &namespaces {
            if self.ns_stack.len() >= self.options.max_namespace_declarations {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded,
                ));
            }
            self.ns_stack
                .push((depth, ns.prefix.clone(), ns.uri.clone()));
        }

        if is_empty {
            self.pending_end = Some((prefix.clone(), local_name.clone(), namespace_uri.clone()));
            if depth == 1 {
                self.root_closed = true;
            }
        } else {
            self.elem_stack
                .push((prefix.clone(), local_name.clone(), namespace_uri.clone()));
        }

        Ok(XmlEvent::StartElement {
            prefix,
            local_name,
            namespace_uri,
            attributes,
            namespaces,
            is_empty,
        })
    }

    fn read_end_tag_event(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        let end_pos = loop {
            if let Some(gt) = memchr(b'>', self.unread()) {
                break gt.saturating_add(1);
            }
            if !self.fill_more()? {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
        };
        let mut tag_buf = ScrubbedBuf::with_capacity(end_pos);
        if let Some(slice) = self.unread().get(..end_pos) {
            tag_buf.extend_from_slice(slice);
        }
        self.consume(end_pos);

        let tag_str = std::str::from_utf8(tag_buf.as_slice())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let inner = tag_str
            .strip_prefix("</")
            .and_then(|s| s.strip_suffix('>'))
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
        let trimmed = inner.trim_end_matches(|c: char| is_xml_whitespace(c as u8));
        if trimmed.is_empty() || trimmed.bytes().any(is_xml_whitespace) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }

        let Some((exp_prefix, exp_local, exp_ns)) = self.elem_stack.pop() else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        };
        let expected_qname = match exp_prefix.as_deref() {
            Some(p) => format!("{p}:{exp_local}"),
            None => exp_local.clone(),
        };
        if trimmed != expected_qname {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }

        let closed_depth = self.elem_stack.len().saturating_add(1);
        while self
            .ns_stack
            .last()
            .is_some_and(|(d, _, _)| *d >= closed_depth)
        {
            let _ = self.ns_stack.pop();
        }
        if self.elem_stack.is_empty() {
            self.root_closed = true;
        }

        Ok(XmlEvent::EndElement {
            prefix: exp_prefix,
            local_name: exp_local,
            namespace_uri: exp_ns,
        })
    }

    fn pop_namespaces_at_current_depth(&mut self) {
        let empty_depth = self.elem_stack.len().saturating_add(1);
        while self
            .ns_stack
            .last()
            .is_some_and(|(d, _, _)| *d >= empty_depth)
        {
            let _ = self.ns_stack.pop();
        }
    }

    fn wrap_with_active_namespaces(&self, self_closing_tag: &str) -> String {
        if self.ns_stack.is_empty() {
            return self_closing_tag.to_owned();
        }
        let mut active: Vec<(Option<&str>, &str)> = Vec::new();
        for (_, prefix, uri) in self.ns_stack.iter().rev() {
            let key = prefix.as_deref();
            if !active.iter().any(|(p, _)| *p == key) {
                active.push((key, uri.as_str()));
            }
        }
        let mut out = String::with_capacity(self_closing_tag.len().saturating_add(128));
        out.push_str("<_cxml_ns");
        for (prefix, uri) in active {
            match prefix {
                None => out.push_str(" xmlns=\""),
                Some(p) => {
                    out.push_str(" xmlns:");
                    out.push_str(p);
                    out.push_str("=\"");
                }
            }
            for ch in uri.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '"' => out.push_str("&quot;"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
        }
        out.push('>');
        out.push_str(self_closing_tag);
        out.push_str("</_cxml_ns>");
        out
    }
}

/// Streams XML events from `reader` using [`BufReadXmlReader`] and stops immediately before
/// emitting any start element for which `stop_before(local_name, namespace_uri)` returns `true`
/// (or when `on_event` returns [`ControlFlow::Break`]), without reading the rest of `reader`.
///
/// Returns `Ok(true)` if stopped early and `Ok(false)` if EOF was reached normally.
pub fn read_xml_prefix_until<R, S, F>(
    reader: &mut R,
    options: Utf8XmlReaderOptions,
    mut stop_before: S,
    mut on_event: F,
) -> Result<bool, XmlProcessingError>
where
    R: BufRead,
    S: FnMut(&str, Option<&str>) -> bool,
    F: FnMut(XmlEvent) -> Result<ControlFlow<()>, XmlProcessingError>,
{
    let mut xml_reader = BufReadXmlReader::new(reader, options);
    while let Some(ev) = xml_reader.read_event()? {
        if let XmlEvent::StartElement {
            ref local_name,
            ref namespace_uri,
            ..
        } = ev
            && stop_before(local_name.as_str(), namespace_uri.as_deref())
        {
            return Ok(true);
        }
        if matches!(on_event(ev)?, ControlFlow::Break(())) {
            return Ok(true);
        }
    }
    Ok(false)
}
