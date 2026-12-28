//! Zero-`unsafe`, bounded, fail-closed streaming UTF-8 XML 1.0/1.1 reader ported from CoreXml's
//! `Utf8XmlReader`.

use std::collections::HashSet;

use crate::buffer::ScrubbedString;
use crate::chars::{
    is_name_char, is_name_start_char, is_ncname, is_valid_xml_10_char, is_valid_xml_11_char_ref,
    is_valid_xml_11_raw_char, is_xml_whitespace, split_qname,
};
use crate::encoding::{detect_encoding, is_valid_xml_enc_name};
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::{Utf8XmlReaderOptions, Xml10Edition, XmlVersion};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    PrologStart,
    Prolog,
    InRoot,
    Epilog,
    Finished,
}

#[derive(Debug)]
struct OpenElement {
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    depth: usize,
}

#[derive(Debug)]
struct NsBinding {
    prefix: Option<String>,
    uri: ScrubbedString,
    depth: usize,
}

#[derive(Debug)]
struct RawAttr {
    prefix: Option<String>,
    local_name: String,
    value: ScrubbedString,
}

/// Zero-`unsafe`, fail-closed streaming UTF-8 XML 1.0/1.1 reader.
#[derive(Debug)]
pub struct Utf8XmlReader<'a> {
    input: &'a str,
    pos: usize,
    last_event_start: usize,
    line: u32,
    column: u32,
    options: Utf8XmlReaderOptions,
    state: ReaderState,
    stack: Vec<OpenElement>,
    ns_bindings: Vec<NsBinding>,
    pending_empty_end: Option<(Option<String>, String, Option<String>)>,
    allow_transcoded_encoding_decl: bool,
}

impl<'a> Utf8XmlReader<'a> {
    /// Creates a strict UTF-8 reader over raw XML bytes.
    ///
    /// Rejects UTF-16/UTF-32 BOMs (`DIV-06`), duplicate UTF-8 BOMs, invalid UTF-8 sequences,
    /// and documents exceeding `options.max_document_bytes`.
    pub fn new(input: &'a [u8], options: Utf8XmlReaderOptions) -> Result<Self, XmlProcessingError> {
        if input.len() > options.max_document_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }

        let detected = detect_encoding(input);
        if detected.is_utf16() || detected.is_utf32() {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::InvalidEncoding,
                "UTF-16/UTF-32 byte order mark is not supported by Utf8XmlReader.",
            ));
        }

        let stripped = input.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(input);
        if stripped.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }

        let text = std::str::from_utf8(stripped)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;

        Self::init(text, options, false)
    }

    /// Creates a strict UTF-8 reader over an already-validated UTF-8 string slice.
    pub fn from_str(
        input: &'a str,
        options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        if input.len() > options.max_document_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
        if stripped.starts_with('\u{FEFF}') {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        Self::init(stripped, options, false)
    }

    /// Creates a reader over UTF-8 text transcoded by [`crate::encoding::decode_xml_bytes`].
    ///
    /// Permits the XML declaration to retain its original validated encoding name (such as
    /// `"UTF-16"` or `"ISO-8859-1"`) because `decode_xml_bytes` already verified BOM/declaration
    /// consistency and strict decoding.
    pub fn from_decoded_utf8(
        input: &'a str,
        options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        if input.len() > options.max_document_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        Self::init(input, options, true)
    }

    fn init(
        input: &'a str,
        options: Utf8XmlReaderOptions,
        allow_transcoded_encoding_decl: bool,
    ) -> Result<Self, XmlProcessingError> {
        if options.edition == Xml10Edition::Fourth && options.version == XmlVersion::Xml11 {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "Xml10Edition::Fourth cannot be combined with XmlVersion::Xml11.",
            ));
        }
        Ok(Self {
            input,
            pos: 0,
            last_event_start: 0,
            line: 1,
            column: 1,
            options,
            state: ReaderState::PrologStart,
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            pending_empty_end: None,
            allow_transcoded_encoding_decl,
        })
    }

    /// Returns the current 1-indexed line number.
    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }

    /// Returns the current 1-indexed column number.
    #[must_use]
    pub const fn column(&self) -> u32 {
        self.column
    }

    /// Returns the current element nesting depth (`0` outside the root element).
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.stack.len()
    }

    /// Returns the current byte offset inside the BOM-stripped UTF-8 input slice immediately
    /// after the most recently emitted event.
    #[must_use]
    pub const fn byte_offset(&self) -> usize {
        self.pos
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
        self.input
    }

    /// Resolves `prefix` (`None` for the default namespace) against active in-scope namespace
    /// bindings, returning `None` if unbound or explicitly unbound to `""`.
    #[must_use]
    pub fn lookup_namespace(&self, prefix: Option<&str>) -> Option<&str> {
        if prefix == Some("xml") {
            return Some(XML_NS_URI);
        }
        self.ns_bindings
            .iter()
            .rev()
            .find(|b| b.prefix.as_deref() == prefix)
            .and_then(|b| (!b.uri.as_str().is_empty()).then_some(b.uri.as_str()))
    }

    /// Reads the next XML event, returning `Ok(None)` at well-formed end-of-document.
    pub fn read_event(&mut self) -> Result<Option<XmlEvent>, XmlProcessingError> {
        if let Some((prefix, local_name, namespace_uri)) = self.pending_empty_end.take() {
            self.pop_element_scope()?;
            return Ok(Some(XmlEvent::EndElement {
                prefix,
                local_name,
                namespace_uri,
            }));
        }

        loop {
            match self.state {
                ReaderState::Finished => return Ok(None),
                ReaderState::PrologStart => {
                    self.last_event_start = self.pos;
                    if self.remaining().is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if self.remaining().starts_with("<?xml")
                        && self
                            .remaining()
                            .as_bytes()
                            .get(5)
                            .is_some_and(|&b| is_xml_whitespace(b))
                    {
                        let decl = self.parse_xml_declaration()?;
                        self.state = ReaderState::Prolog;
                        return Ok(Some(XmlEvent::XmlDeclaration(decl)));
                    }
                    if self.options.version == XmlVersion::Xml11 {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    self.state = ReaderState::Prolog;
                }
                ReaderState::Prolog => {
                    self.skip_misc_whitespace()?;
                    self.last_event_start = self.pos;
                    if self.remaining().is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if self.remaining().starts_with("<!--") {
                        let comment = self.parse_comment()?;
                        return Ok(Some(XmlEvent::Comment(comment)));
                    }
                    if self.remaining().starts_with("<?") {
                        let pi = self.parse_pi()?;
                        return Ok(Some(pi));
                    }
                    if self.remaining().starts_with("<!DOCTYPE") {
                        if !self.options.allow_dtd {
                            return Err(self.err(XmlProcessingFailureKind::DtdProhibited));
                        }
                        return Err(XmlProcessingError::at_with_static_message(
                            XmlProcessingFailureKind::DtdProhibited,
                            self.line,
                            self.column,
                            "Internal and external DTD subset parsing is disabled in corexml-core.",
                        ));
                    }
                    if self.remaining().starts_with("<!") || self.remaining().starts_with("</") {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if self.remaining().starts_with('<') {
                        return Ok(Some(self.parse_start_element()?));
                    }
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                ReaderState::InRoot => {
                    self.last_event_start = self.pos;
                    if self.remaining().is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if self.remaining().starts_with("<!--") {
                        let comment = self.parse_comment()?;
                        return Ok(Some(XmlEvent::Comment(comment)));
                    }
                    if self.remaining().starts_with("<![CDATA[") {
                        let cdata = self.parse_cdata()?;
                        return Ok(Some(XmlEvent::CData(cdata)));
                    }
                    if self.remaining().starts_with("<?") {
                        let pi = self.parse_pi()?;
                        return Ok(Some(pi));
                    }
                    if self.remaining().starts_with("</") {
                        let end = self.parse_end_element()?;
                        return Ok(Some(end));
                    }
                    if self.remaining().starts_with("<!") {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if self.remaining().starts_with('<') {
                        return Ok(Some(self.parse_start_element()?));
                    }
                    let text = self.parse_text()?;
                    if !text.is_empty() {
                        return Ok(Some(XmlEvent::Text(text)));
                    }
                }
                ReaderState::Epilog => {
                    self.skip_misc_whitespace()?;
                    self.last_event_start = self.pos;
                    if self.remaining().is_empty() {
                        self.state = ReaderState::Finished;
                        return Ok(None);
                    }
                    if self.remaining().starts_with("<!--") {
                        let comment = self.parse_comment()?;
                        return Ok(Some(XmlEvent::Comment(comment)));
                    }
                    if self.remaining().starts_with("<?") {
                        let pi = self.parse_pi()?;
                        return Ok(Some(pi));
                    }
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
            }
        }
    }

    fn remaining(&self) -> &'a str {
        self.input.get(self.pos..).unwrap_or("")
    }

    fn err(&self, kind: XmlProcessingFailureKind) -> XmlProcessingError {
        XmlProcessingError::at(kind, self.line, self.column)
    }

    fn is_valid_raw_char(&self, ch: char) -> bool {
        match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_char(ch),
            XmlVersion::Xml11 => is_valid_xml_11_raw_char(ch),
        }
    }

    fn is_valid_char_ref(&self, ch: char) -> bool {
        match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_char(ch),
            XmlVersion::Xml11 => is_valid_xml_11_char_ref(ch),
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    /// Consumes one raw character (validating against XML 1.0/1.1) and applies EOL normalization.
    fn next_normalized_char(&mut self) -> Result<Option<(char, bool)>, XmlProcessingError> {
        let Some(ch) = self.peek_char() else {
            return Ok(None);
        };
        if !self.is_valid_raw_char(ch) {
            return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
        }
        self.pos = self.pos.saturating_add(ch.len_utf8());

        if ch == '\r' {
            let next = self.peek_char();
            if next == Some('\n') {
                self.pos = self.pos.saturating_add(1);
            } else if self.options.version == XmlVersion::Xml11 && next == Some('\u{0085}') {
                self.pos = self.pos.saturating_add('\u{0085}'.len_utf8());
            }
            self.line = self.line.saturating_add(1);
            self.column = 1;
            return Ok(Some(('\n', true)));
        }

        if ch == '\n'
            || (self.options.version == XmlVersion::Xml11 && matches!(ch, '\u{0085}' | '\u{2028}'))
        {
            self.line = self.line.saturating_add(1);
            self.column = 1;
            return Ok(Some(('\n', true)));
        }

        self.column = self.column.saturating_add(1);
        Ok(Some((ch, false)))
    }

    fn consume_literal(&mut self, literal: &str) -> Result<(), XmlProcessingError> {
        if !self.remaining().starts_with(literal) {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(literal.len());
        let cols = u32::try_from(literal.chars().count()).unwrap_or(u32::MAX);
        self.column = self.column.saturating_add(cols);
        Ok(())
    }

    fn is_active_xml_whitespace(&self, ch: char) -> bool {
        matches!(ch, ' ' | '\t' | '\r' | '\n')
            || (self.options.version == XmlVersion::Xml11 && matches!(ch, '\u{0085}' | '\u{2028}'))
    }

    fn skip_xml_decl_whitespace(&mut self) -> Result<bool, XmlProcessingError> {
        let mut saw_ws = false;
        while let Some(ch) = self.peek_char() {
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                let _ = self.next_normalized_char()?;
                saw_ws = true;
            } else {
                break;
            }
        }
        Ok(saw_ws)
    }

    fn skip_xml_whitespace(&mut self) -> Result<bool, XmlProcessingError> {
        let mut saw_ws = false;
        while let Some(ch) = self.peek_char() {
            if self.is_active_xml_whitespace(ch) {
                let _ = self.next_normalized_char()?;
                saw_ws = true;
            } else {
                break;
            }
        }
        Ok(saw_ws)
    }

    fn skip_misc_whitespace(&mut self) -> Result<(), XmlProcessingError> {
        while let Some(ch) = self.peek_char() {
            if self.is_active_xml_whitespace(ch) {
                let _ = self.next_normalized_char()?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_xml_declaration(&mut self) -> Result<XmlDecl, XmlProcessingError> {
        self.consume_literal("<?xml")?;
        if !self.skip_xml_decl_whitespace()? {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        // Mandatory first pseudo-attribute: version
        let (name, version) = self.parse_pseudo_attr()?;
        if name != "version" {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let valid_version = match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_version(&version, self.options.edition),
            XmlVersion::Xml11 => version == "1.1",
        };
        if !valid_version {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let mut encoding: Option<String> = None;
        let mut standalone: Option<bool> = None;

        let mut saw_ws = self.skip_xml_decl_whitespace()?;
        if self.remaining().starts_with("?>") {
            self.consume_literal("?>")?;
            return Ok(XmlDecl {
                version,
                encoding,
                standalone,
            });
        }

        if !saw_ws {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let (next_name, next_val) = self.parse_pseudo_attr()?;
        match next_name.as_str() {
            "encoding" => {
                if !is_valid_xml_enc_name(&next_val) {
                    return Err(self.err(XmlProcessingFailureKind::InvalidEncoding));
                }
                if !self.allow_transcoded_encoding_decl {
                    let is_utf8 = next_val.eq_ignore_ascii_case("utf-8");
                    let is_ascii =
                        next_val.eq_ignore_ascii_case("us-ascii") && self.input.is_ascii();
                    if !is_utf8 && !is_ascii {
                        return Err(self.err(XmlProcessingFailureKind::InvalidEncoding));
                    }
                }
                encoding = Some(next_val);
            }
            "standalone" => {
                standalone = Some(parse_standalone_value(&next_val, self.line, self.column)?);
            }
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        }

        saw_ws = self.skip_xml_decl_whitespace()?;
        if self.remaining().starts_with("?>") {
            self.consume_literal("?>")?;
            return Ok(XmlDecl {
                version,
                encoding,
                standalone,
            });
        }

        // Only `standalone` may follow `encoding`.
        if encoding.is_none() || standalone.is_some() || !saw_ws {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let (last_name, last_val) = self.parse_pseudo_attr()?;
        if last_name != "standalone" {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        standalone = Some(parse_standalone_value(&last_val, self.line, self.column)?);

        let _ = self.skip_xml_decl_whitespace()?;
        self.consume_literal("?>")?;
        Ok(XmlDecl {
            version,
            encoding,
            standalone,
        })
    }

    fn parse_pseudo_attr(&mut self) -> Result<(String, String), XmlProcessingError> {
        let name_start = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_lowercase() {
                self.pos = self.pos.saturating_add(1);
                self.column = self.column.saturating_add(1);
            } else {
                break;
            }
        }
        let name = self
            .input
            .get(name_start..self.pos)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if name.is_empty() {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let _ = self.skip_xml_decl_whitespace()?;
        self.consume_literal("=")?;
        let _ = self.skip_xml_decl_whitespace()?;
        let quote = match self.peek_char() {
            Some(q @ ('"' | '\'')) => q,
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        };
        self.pos = self.pos.saturating_add(1);
        self.column = self.column.saturating_add(1);
        let val_start = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch == quote {
                let val = self
                    .input
                    .get(val_start..self.pos)
                    .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                self.pos = self.pos.saturating_add(1);
                self.column = self.column.saturating_add(1);
                return Ok((name.to_owned(), val.to_owned()));
            }
            if !self.is_valid_raw_char(ch) || matches!(ch, '\r' | '\n' | '\u{0085}' | '\u{2028}') {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
            self.column = self.column.saturating_add(1);
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    fn parse_xml_name(&mut self) -> Result<String, XmlProcessingError> {
        let start = self.pos;
        let Some(first) = self.peek_char() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        if first != ':' && !is_name_start_char(first, self.options.edition) {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(first.len_utf8());
        self.column = self.column.saturating_add(1);

        while let Some(ch) = self.peek_char() {
            if ch == ':' || is_name_char(ch, self.options.edition) {
                self.pos = self.pos.saturating_add(ch.len_utf8());
                self.column = self.column.saturating_add(1);
                if self.pos.saturating_sub(start) > self.options.max_name_length {
                    return Err(self.err(XmlProcessingFailureKind::MaxNameLengthExceeded));
                }
            } else {
                break;
            }
        }

        let name = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if name.len() > self.options.max_name_length {
            return Err(self.err(XmlProcessingFailureKind::MaxNameLengthExceeded));
        }
        Ok(name.to_owned())
    }

    fn parse_comment(&mut self) -> Result<ScrubbedString, XmlProcessingError> {
        self.consume_literal("<!--")?;
        let mut out = ScrubbedString::new();
        while !self.remaining().is_empty() {
            if self.remaining().starts_with("-->") {
                self.consume_literal("-->")?;
                return Ok(out);
            }
            if self.remaining().starts_with("--") {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            if let Some((ch, _)) = self.next_normalized_char()? {
                out.push(ch);
            }
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    fn parse_cdata(&mut self) -> Result<ScrubbedString, XmlProcessingError> {
        self.consume_literal("<![CDATA[")?;
        let mut out = ScrubbedString::new();
        while !self.remaining().is_empty() {
            if self.remaining().starts_with("]]>") {
                self.consume_literal("]]>")?;
                return Ok(out);
            }
            if let Some((ch, _)) = self.next_normalized_char()? {
                out.push(ch);
            }
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    fn parse_pi(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        self.consume_literal("<?")?;
        let target = self.parse_xml_name()?;
        // Namespaces 1.0/1.1 forbid ':' inside PI targets.
        if !is_ncname(&target, self.options.edition) {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        if target.eq_ignore_ascii_case("xml") {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let mut data = ScrubbedString::new();
        if self.remaining().starts_with("?>") {
            self.consume_literal("?>")?;
            return Ok(XmlEvent::ProcessingInstruction { target, data });
        }

        if !self.skip_xml_whitespace()? {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        while !self.remaining().is_empty() {
            if self.remaining().starts_with("?>") {
                self.consume_literal("?>")?;
                return Ok(XmlEvent::ProcessingInstruction { target, data });
            }
            if let Some((ch, _)) = self.next_normalized_char()? {
                data.push(ch);
            }
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    fn parse_text(&mut self) -> Result<ScrubbedString, XmlProcessingError> {
        let mut out = ScrubbedString::new();
        let mut bracket_run = 0usize;
        while let Some(ch) = self.peek_char() {
            if ch == '<' {
                break;
            }
            if ch == '&' {
                bracket_run = 0;
                let expanded = self.parse_reference()?;
                out.push(expanded);
                continue;
            }
            let Some((norm, _)) = self.next_normalized_char()? else {
                break;
            };
            if norm == ']' {
                bracket_run = bracket_run.saturating_add(1);
            } else if norm == '>' && bracket_run >= 2 {
                // XML 1.0 §2.4 forbids literal "]]>" in element character data.
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            } else {
                bracket_run = 0;
            }
            out.push(norm);
        }
        Ok(out)
    }

    fn parse_attribute_value(&mut self) -> Result<ScrubbedString, XmlProcessingError> {
        let quote = match self.peek_char() {
            Some(q @ ('"' | '\'')) => q,
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        };
        self.pos = self.pos.saturating_add(1);
        self.column = self.column.saturating_add(1);

        let mut out = ScrubbedString::new();
        while let Some(ch) = self.peek_char() {
            if ch == quote {
                self.pos = self.pos.saturating_add(1);
                self.column = self.column.saturating_add(1);
                return Ok(out);
            }
            if ch == '<' {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            if ch == '&' {
                let expanded = self.parse_reference()?;
                out.push(expanded);
                continue;
            }
            let Some((norm, was_eol)) = self.next_normalized_char()? else {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            };
            if was_eol || norm == '\t' {
                out.push(' ');
            } else {
                out.push(norm);
            }
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    fn parse_reference(&mut self) -> Result<char, XmlProcessingError> {
        self.consume_literal("&")?;
        let semi_rel = memchr::memchr(b';', self.remaining().as_bytes())
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        let body = self
            .remaining()
            .get(..semi_rel)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if body.is_empty() {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let resolved = if let Some(num) = body.strip_prefix('#') {
            if num.is_empty() {
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            if let Some(max_len) = self.options.max_char_ref_length
                && num.len() > max_len
            {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            let scalar = if let Some(hex) = num.strip_prefix('x') {
                if hex.is_empty() {
                    return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                }
                let mut acc = 0u32;
                let trimmed = hex.trim_start_matches('0');
                for &b in hex.as_bytes() {
                    if hex_digit(b).is_none() {
                        return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                    }
                }
                for &b in trimmed.as_bytes() {
                    let digit = hex_digit(b)
                        .ok_or_else(|| self.err(XmlProcessingFailureKind::IllegalCharacter))?;
                    acc = acc
                        .checked_mul(16)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or_else(|| self.err(XmlProcessingFailureKind::IllegalCharacter))?;
                }
                acc
            } else {
                let mut acc = 0u32;
                if !num.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                }
                let trimmed = num.trim_start_matches('0');
                for &b in trimmed.as_bytes() {
                    let digit = u32::from(b - b'0');
                    acc = acc
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or_else(|| self.err(XmlProcessingFailureKind::IllegalCharacter))?;
                }
                acc
            };
            let ch = char::from_u32(scalar)
                .ok_or_else(|| self.err(XmlProcessingFailureKind::IllegalCharacter))?;
            if !self.is_valid_char_ref(ch) {
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            ch
        } else {
            match body {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => return Err(self.err(XmlProcessingFailureKind::UnknownEntity)),
            }
        };

        let advance = semi_rel.saturating_add(1);
        self.pos = self.pos.saturating_add(advance);
        let cols = u32::try_from(body.chars().count().saturating_add(1)).unwrap_or(u32::MAX);
        self.column = self.column.saturating_add(cols);
        Ok(resolved)
    }

    fn parse_start_element(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        self.consume_literal("<")?;
        let raw_name = self.parse_xml_name()?;
        let (elem_prefix, elem_local) = split_qname(&raw_name, self.options.edition)
            .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if elem_prefix.as_deref() == Some("xmlns") {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(self.err(XmlProcessingFailureKind::MaxDepthExceeded));
        }

        let mut seen_raw: HashSet<String> = HashSet::new();
        let mut raw_attrs: Vec<RawAttr> = Vec::new();
        let mut ns_decls: Vec<XmlNamespaceDecl> = Vec::new();
        let mut is_empty = false;

        loop {
            let saw_ws = self.skip_xml_whitespace()?;
            if self.remaining().starts_with("/>") {
                self.consume_literal("/>")?;
                is_empty = true;
                break;
            }
            if self.remaining().starts_with('>') {
                self.consume_literal(">")?;
                break;
            }
            if !saw_ws {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }

            let attr_raw_name = self.parse_xml_name()?;
            let (attr_prefix, attr_local) = split_qname(&attr_raw_name, self.options.edition)
                .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
                .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;

            if !seen_raw.insert(attr_raw_name) {
                return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
            }

            let _ = self.skip_xml_whitespace()?;
            self.consume_literal("=")?;
            let _ = self.skip_xml_whitespace()?;
            let value = self.parse_attribute_value()?;

            if attr_prefix.is_none() && attr_local == "xmlns" {
                self.validate_ns_binding(None, value.as_str())?;
                if self.ns_bindings.len() >= self.options.max_namespace_declarations {
                    return Err(
                        self.err(XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded)
                    );
                }
                self.ns_bindings.push(NsBinding {
                    prefix: None,
                    uri: value.clone(),
                    depth: new_depth,
                });
                ns_decls.push(XmlNamespaceDecl {
                    prefix: None,
                    uri: value,
                });
            } else if attr_prefix.as_deref() == Some("xmlns") {
                self.validate_ns_binding(Some(attr_local.as_str()), value.as_str())?;
                if self.ns_bindings.len() >= self.options.max_namespace_declarations {
                    return Err(
                        self.err(XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded)
                    );
                }
                self.ns_bindings.push(NsBinding {
                    prefix: Some(attr_local.clone()),
                    uri: value.clone(),
                    depth: new_depth,
                });
                ns_decls.push(XmlNamespaceDecl {
                    prefix: Some(attr_local),
                    uri: value,
                });
            } else {
                if raw_attrs.len() >= self.options.max_attributes_per_element {
                    return Err(self.err(XmlProcessingFailureKind::MaxAttributesExceeded));
                }
                raw_attrs.push(RawAttr {
                    prefix: attr_prefix,
                    local_name: attr_local,
                    value,
                });
            }
        }

        let elem_ns = self.resolve_element_ns(elem_prefix.as_deref())?;

        let mut attributes: Vec<XmlAttribute> = Vec::with_capacity(raw_attrs.len());
        let mut seen_expanded: HashSet<(Option<String>, String)> =
            HashSet::with_capacity(raw_attrs.len());

        for attr in raw_attrs {
            let attr_ns = self.resolve_attribute_ns(attr.prefix.as_deref())?;
            if !seen_expanded.insert((attr_ns.clone(), attr.local_name.clone())) {
                return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
            }
            attributes.push(XmlAttribute {
                prefix: attr.prefix,
                local_name: attr.local_name,
                namespace_uri: attr_ns,
                value: attr.value,
            });
        }

        self.stack.push(OpenElement {
            prefix: elem_prefix.clone(),
            local_name: elem_local.clone(),
            namespace_uri: elem_ns.clone(),
            depth: new_depth,
        });
        self.state = ReaderState::InRoot;

        if is_empty {
            self.pending_empty_end =
                Some((elem_prefix.clone(), elem_local.clone(), elem_ns.clone()));
        }

        Ok(XmlEvent::StartElement {
            prefix: elem_prefix,
            local_name: elem_local,
            namespace_uri: elem_ns,
            attributes,
            namespaces: ns_decls,
            is_empty,
        })
    }

    fn parse_end_element(&mut self) -> Result<XmlEvent, XmlProcessingError> {
        self.consume_literal("</")?;
        let raw_name = self.parse_xml_name()?;
        let (prefix, local_name) = split_qname(&raw_name, self.options.edition)
            .map(|(p, l)| (p.map(str::to_owned), l.to_owned()))
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        let _ = self.skip_xml_whitespace()?;
        self.consume_literal(">")?;

        let Some(top) = self.stack.last() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        if top.prefix != prefix || top.local_name != local_name {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let namespace_uri = top.namespace_uri.clone();
        self.pop_element_scope()?;
        Ok(XmlEvent::EndElement {
            prefix,
            local_name,
            namespace_uri,
        })
    }

    fn pop_element_scope(&mut self) -> Result<(), XmlProcessingError> {
        let Some(closed) = self.stack.pop() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        while let Some(last) = self.ns_bindings.last() {
            if last.depth == closed.depth {
                let _ = self.ns_bindings.pop();
            } else {
                break;
            }
        }
        if self.stack.is_empty() {
            self.state = ReaderState::Epilog;
        }
        Ok(())
    }

    fn validate_ns_binding(
        &self,
        prefix: Option<&str>,
        uri: &str,
    ) -> Result<(), XmlProcessingError> {
        match prefix {
            None => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                Ok(())
            }
            Some("xmlns") => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
            Some("xml") => {
                if uri != XML_NS_URI {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                Ok(())
            }
            Some(_) => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                if uri.is_empty() && self.options.version == XmlVersion::Xml10 {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                Ok(())
            }
        }
    }

    fn lookup_ns(&self, prefix: Option<&str>) -> Option<&str> {
        self.ns_bindings
            .iter()
            .rev()
            .find(|b| b.prefix.as_deref() == prefix)
            .map(|b| b.uri.as_str())
    }

    fn resolve_element_ns(
        &self,
        prefix: Option<&str>,
    ) -> Result<Option<String>, XmlProcessingError> {
        match prefix {
            None => match self.lookup_ns(None) {
                Some("") | None => Ok(None),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
            Some("xml") => Ok(Some(XML_NS_URI.to_owned())),
            Some("xmlns") => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
            Some(p) => match self.lookup_ns(Some(p)) {
                Some("") | None => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
        }
    }

    fn resolve_attribute_ns(
        &self,
        prefix: Option<&str>,
    ) -> Result<Option<String>, XmlProcessingError> {
        match prefix {
            None => Ok(None),
            Some("xml") => Ok(Some(XML_NS_URI.to_owned())),
            Some("xmlns") => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
            Some(p) => match self.lookup_ns(Some(p)) {
                Some("") | None => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
                Some(uri) => Ok(Some(uri.to_owned())),
            },
        }
    }
}

fn is_valid_xml_10_version(version: &str, edition: Xml10Edition) -> bool {
    match edition {
        Xml10Edition::Fourth => version == "1.0",
        // XML 1.0 Fifth Edition (Erratum E21) defines VersionNum ::= '1.' [0-9]+.
        // Reject explicit "1.1" in Xml10 mode so callers must opt into XmlVersion::Xml11.
        Xml10Edition::Fifth => {
            let Some(rest) = version.strip_prefix("1.") else {
                return false;
            };
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && version != "1.1"
        }
    }
}

fn parse_standalone_value(value: &str, line: u32, column: u32) -> Result<bool, XmlProcessingError> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(XmlProcessingError::at(
            XmlProcessingFailureKind::MalformedXml,
            line,
            column,
        )),
    }
}

const fn hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}
