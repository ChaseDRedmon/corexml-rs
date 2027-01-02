//! Zero-`unsafe`, zero-copy streaming UTF-8 XML 1.0/1.1 tokenizer (`Utf8TokenReader<'a>`).
//!
//! Yields borrowed [`XmlToken<'a>`] slices directly from the validated input `&'a str` with lazy
//! entity unescaping and EOL normalization, zero per-event heap allocation, inline pairwise
//! duplicate-attribute checking up to 32 attributes, and lazy `(line, column)` calculation.

use core::mem::DropGuard;
use std::cell::Cell;
#[cfg(kani)]
use std::collections::BTreeSet;
#[cfg(not(kani))]
use std::collections::HashSet;

#[cfg(not(kani))]
type DedupSet<T> = HashSet<T>;
#[cfg(kani)]
type DedupSet<T> = BTreeSet<T>;

#[cfg(not(kani))]
fn new_dedup_set<T>(cap: usize) -> DedupSet<T> {
    HashSet::with_capacity(cap)
}

#[cfg(kani)]
fn new_dedup_set<T: Ord>(_cap: usize) -> DedupSet<T> {
    BTreeSet::new()
}

#[cfg(not(kani))]
fn clear_dedup_set<T>(set: &mut DedupSet<T>) {
    set.drain();
}

#[cfg(kani)]
fn clear_dedup_set<T: Ord>(set: &mut DedupSet<T>) {
    set.clear();
}

use memchr::memmem;
use zeroize::Zeroizing;

use crate::buffer::ScrubbedString;
use crate::chars::{
    is_name_char, is_name_start_char, is_ncname, is_valid_xml_10_char, is_valid_xml_11_char_ref,
    is_valid_xml_11_raw_char, is_xml_whitespace, split_qname,
};
use crate::encoding::{detect_encoding, is_valid_xml_enc_name};
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::{Utf8XmlReaderOptions, Xml10Edition, XmlVersion};
use crate::scan::{
    is_valid_ef_sequence, scan_ascii_qname, scan_read_attr_xml10, scan_read_attr_xml11,
    scan_read_text_xml10, scan_read_text_xml11, scan_xml10_whitespace,
};

pub(crate) const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
pub(crate) const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";
const PAIRWISE_DUP_CAP: usize = 32;

/// Zero-copy borrowed token yielded by [`Utf8TokenReader::read_token`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlToken<'a> {
    /// Leading XML declaration (`<?xml ... ?>`).
    XmlDeclaration {
        /// Declared XML version string (e.g. `"1.0"` or `"1.1"`).
        version: &'a str,
        /// Optional declared encoding name.
        encoding: Option<&'a str>,
        /// Optional `standalone` flag (`Some(true)` for `"yes"`, `Some(false)` for `"no"`).
        standalone: Option<bool>,
    },
    /// Opening tag name (`<elem` or `<p:elem`). Attributes and namespace declarations follow
    /// while [`Utf8TokenReader::in_start_tag`] is `true`.
    StartElement {
        /// Full element QName slice inside the input document.
        qname: &'a str,
        /// Optional namespace prefix slice.
        prefix: Option<&'a str>,
        /// Element local name slice.
        local_name: &'a str,
    },
    /// Namespace declaration (`xmlns="..."` or `xmlns:p="..."`) inside an open start tag.
    NamespaceDecl {
        /// Declared prefix (`None` for the default namespace `xmlns`).
        prefix: Option<&'a str>,
        /// Raw URI slice from the input (unescape via [`unescape_attr_into`] if `is_escaped`).
        raw_uri: &'a str,
        /// `true` if `raw_uri` contains references, `\r`/`\n`/`\t`, or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
    /// Non-`xmlns` attribute inside an open start tag.
    Attribute {
        /// Full attribute QName slice inside the input document.
        qname: &'a str,
        /// Optional namespace prefix slice.
        prefix: Option<&'a str>,
        /// Attribute local name slice.
        local_name: &'a str,
        /// Raw attribute value slice (unescape via [`unescape_attr_into`] if `is_escaped`).
        raw_value: &'a str,
        /// `true` if `raw_value` contains references, `\r`/`\n`/`\t`, or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
    /// Closing tag (`</elem>`) or synthetic close following a self-closing tag (`<elem/>`).
    EndElement {
        /// Full element QName slice inside the input document.
        qname: &'a str,
        /// Optional namespace prefix slice.
        prefix: Option<&'a str>,
        /// Element local name slice.
        local_name: &'a str,
    },
    /// Character data slice (`raw` needs unescaping/EOL normalization only when `is_escaped`).
    Text {
        /// Raw text slice from the input document.
        raw: &'a str,
        /// `true` if `raw` contains `&`, `\r`, or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
    /// `<![CDATA[...]]>` body slice (`raw` needs EOL normalization only when `is_escaped`).
    CData {
        /// Raw CDATA body slice from the input document.
        raw: &'a str,
        /// `true` if `raw` contains `\r` or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
    /// `<!--...-->` body slice (`raw` needs EOL normalization only when `is_escaped`).
    Comment {
        /// Raw comment body slice from the input document.
        raw: &'a str,
        /// `true` if `raw` contains `\r` or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
    /// `<?target data?>` processing instruction.
    ProcessingInstruction {
        /// NCName PI target slice.
        target: &'a str,
        /// Raw PI data slice with leading separator whitespace stripped.
        raw_data: &'a str,
        /// `true` if `raw_data` contains `\r` or XML 1.1 NEL/LS.
        is_escaped: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    PrologStart,
    Prolog,
    InStartTag,
    InRoot,
    Fragment,
    Epilog,
    Finished,
}

#[derive(Debug, Clone, Copy)]
struct OpenElemSlot {
    qname_start: u32,
    qname_len: u32,
    /// `0` means no prefix; otherwise byte length of prefix before `':'`.
    prefix_len: u32,
    depth: u32,
}

impl OpenElemSlot {
    const EMPTY: Self = Self {
        qname_start: 0,
        qname_len: 0,
        prefix_len: 0,
        depth: 0,
    };
}

const INLINE_STACK_CAP: usize = 8;
const INLINE_ATTR_CAP: usize = 8;

struct InlineStack {
    inline: [OpenElemSlot; INLINE_STACK_CAP],
    inline_len: usize,
    overflow: Vec<OpenElemSlot>,
}

impl InlineStack {
    #[inline]
    const fn new() -> Self {
        Self {
            inline: [OpenElemSlot::EMPTY; INLINE_STACK_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.inline_len.saturating_add(self.overflow.len())
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.inline_len == 0 && self.overflow.is_empty()
    }

    #[inline]
    fn last(&self) -> Option<&OpenElemSlot> {
        if !self.overflow.is_empty() {
            self.overflow.last()
        } else if self.inline_len > 0 {
            self.inline.get(self.inline_len.saturating_sub(1))
        } else {
            None
        }
    }

    #[inline]
    fn push(&mut self, slot: OpenElemSlot) {
        if self.inline_len < INLINE_STACK_CAP {
            if let Some(dst) = self.inline.get_mut(self.inline_len) {
                *dst = slot;
            }
            self.inline_len += 1;
        } else {
            self.overflow.push(slot);
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<OpenElemSlot> {
        if !self.overflow.is_empty() {
            self.overflow.pop()
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            self.inline.get(self.inline_len).copied()
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum NsUri<'a> {
    Borrowed(&'a str),
    Arena(u32, u32),
}

#[derive(Debug, Clone, Copy)]
struct NsSlot<'a> {
    prefix: Option<&'a str>,
    uri: NsUri<'a>,
    depth: u32,
}

#[derive(Debug, Clone, Copy)]
struct TagAttrSlot {
    qname_start: u32,
    qname_len: u32,
    /// `0` means no prefix; otherwise byte length of prefix before `':'`.
    prefix_len: u32,
    is_ns_decl: bool,
}

impl TagAttrSlot {
    const EMPTY: Self = Self {
        qname_start: 0,
        qname_len: 0,
        prefix_len: 0,
        is_ns_decl: false,
    };
}

struct InlineTagAttrs {
    inline: [TagAttrSlot; INLINE_ATTR_CAP],
    inline_len: usize,
    overflow: Vec<TagAttrSlot>,
}

impl InlineTagAttrs {
    #[inline]
    const fn new() -> Self {
        Self {
            inline: [TagAttrSlot::EMPTY; INLINE_ATTR_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.inline_len.saturating_add(self.overflow.len())
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.inline_len == 0 && self.overflow.is_empty()
    }

    #[inline]
    fn clear(&mut self) {
        self.inline_len = 0;
        if !self.overflow.is_empty() {
            #[allow(clippy::disallowed_methods)]
            self.overflow.clear();
        }
    }

    #[inline]
    fn push(&mut self, slot: TagAttrSlot) {
        if self.inline_len < INLINE_ATTR_CAP {
            if let Some(dst) = self.inline.get_mut(self.inline_len) {
                *dst = slot;
            }
            self.inline_len += 1;
        } else {
            self.overflow.push(slot);
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&TagAttrSlot> {
        if idx < self.inline_len {
            self.inline.get(idx)
        } else {
            self.overflow.get(idx.saturating_sub(self.inline_len))
        }
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &TagAttrSlot> {
        self.inline
            .get(..self.inline_len)
            .unwrap_or(&[])
            .iter()
            .chain(self.overflow.iter())
    }
}

/// Zero-`unsafe`, zero-copy streaming UTF-8 XML 1.0/1.1 tokenizer.
pub struct Utf8TokenReader<'a> {
    input: &'a str,
    pos: usize,
    token_start: usize,
    line_cache: Cell<(usize, u32, u32)>,
    options: Utf8XmlReaderOptions,
    state: ReaderState,
    stack: InlineStack,
    ns_bindings: Vec<NsSlot<'a>>,
    ns_arena: ScrubbedString,
    tag_attrs: InlineTagAttrs,
    tag_attr_keys_inline: Zeroizing<[u64; INLINE_ATTR_CAP]>,
    tag_attr_keys_overflow: Option<Box<Zeroizing<[u64; PAIRWISE_DUP_CAP]>>>,
    tag_raw_set: Option<DedupSet<&'a str>>,
    tag_attr_count: usize,
    tag_had_prefixed_attr: bool,
    pending_empty_end: Option<OpenElemSlot>,
    last_start_was_empty: bool,
    allow_transcoded_encoding_decl: bool,
}

impl std::fmt::Debug for Utf8TokenReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Utf8TokenReader")
            .field("pos", &self.pos)
            .field("token_start", &self.token_start)
            .field("state", &self.state)
            .field("depth", &self.stack.len())
            .field("options", &self.options)
            .finish()
    }
}

impl<'a> Utf8TokenReader<'a> {
    /// Creates a strict zero-copy UTF-8 tokenizer over raw XML bytes.
    ///
    /// Rejects UTF-16/UTF-32 BOMs (`DIV-06`), duplicate UTF-8 BOMs, invalid UTF-8 sequences,
    /// and documents exceeding `options.max_document_bytes`.
    pub fn new(input: &'a [u8], options: Utf8XmlReaderOptions) -> Result<Self, XmlProcessingError> {
        if input.len() > options.max_document_bytes {
            crate::telemetry::XmlTelemetry::record_failure_kind(
                XmlProcessingFailureKind::MaxSizeExceeded,
            );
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

    /// Creates a strict zero-copy UTF-8 tokenizer over an already-validated `&str`.
    pub fn from_str(
        input: &'a str,
        options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        if input.len() > options.max_document_bytes {
            crate::telemetry::XmlTelemetry::record_failure_kind(
                XmlProcessingFailureKind::MaxSizeExceeded,
            );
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

    /// Creates a strict zero-copy UTF-8 tokenizer in fragment mode (`fragment_mode = true`,
    /// `allow_dtd = false`) over an already-validated `&str` without allocating a synthetic
    /// wrapper element.
    pub fn for_fragment(
        fragment: &'a str,
        mut options: Utf8XmlReaderOptions,
    ) -> Result<Self, XmlProcessingError> {
        options.fragment_mode = true;
        options.allow_dtd = false;
        Self::from_str(fragment, options)
    }

    /// Creates a tokenizer over UTF-8 text transcoded by [`crate::encoding::decode_xml_bytes`].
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
        if u32::try_from(input.len()).is_err() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let initial_state = if options.fragment_mode {
            ReaderState::Fragment
        } else {
            ReaderState::PrologStart
        };
        Ok(Self {
            input,
            pos: 0,
            token_start: 0,
            line_cache: Cell::new((0, 1, 1)),
            options,
            state: initial_state,
            stack: InlineStack::new(),
            ns_bindings: Vec::new(),
            ns_arena: ScrubbedString::new(),
            tag_attrs: InlineTagAttrs::new(),
            tag_attr_keys_inline: Zeroizing::new([0u64; INLINE_ATTR_CAP]),
            tag_attr_keys_overflow: None,
            tag_raw_set: None,
            tag_attr_count: 0,
            tag_had_prefixed_attr: false,
            pending_empty_end: None,
            last_start_was_empty: false,
            allow_transcoded_encoding_decl,
        })
    }

    /// Returns the active [`Utf8XmlReaderOptions`].
    #[must_use]
    pub const fn options(&self) -> Utf8XmlReaderOptions {
        self.options
    }

    /// Returns the current 1-indexed line number (computed lazily).
    #[must_use]
    pub fn line(&self) -> u32 {
        self.update_line_cache(self.pos).0
    }

    /// Returns the current 1-indexed column number (computed lazily).
    #[must_use]
    pub fn column(&self) -> u32 {
        self.update_line_cache(self.pos).1
    }

    /// Returns the current element nesting depth (`0` outside any element).
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.stack.len()
    }

    /// Returns the byte offset immediately after the most recently emitted token.
    #[must_use]
    pub const fn byte_offset(&self) -> usize {
        self.pos
    }

    /// Returns the starting byte offset inside [`Self::input_str`] of the most recently emitted token.
    #[must_use]
    pub const fn token_start_offset(&self) -> usize {
        self.token_start
    }

    /// Returns the underlying BOM-stripped validated UTF-8 input slice.
    #[must_use]
    pub const fn input_str(&self) -> &'a str {
        self.input
    }

    /// Returns `true` while the tokenizer is inside an unclosed start tag (`<elem ...`).
    #[must_use]
    pub const fn in_start_tag(&self) -> bool {
        matches!(self.state, ReaderState::InStartTag)
    }

    /// Returns `true` if the most recently completed start tag was self-closing (`/>`).
    #[must_use]
    pub const fn last_start_was_empty(&self) -> bool {
        self.last_start_was_empty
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
            .find(|b| b.prefix == prefix)
            .and_then(|b| {
                let uri = self.resolve_ns_uri(b.uri);
                (!uri.is_empty()).then_some(uri)
            })
    }

    /// Reads the next borrowed [`XmlToken<'a>`], returning `Ok(None)` at well-formed EOF.
    #[inline]
    pub fn read_token(&mut self) -> Result<Option<XmlToken<'a>>, XmlProcessingError> {
        loop {
            match self.state {
                ReaderState::Finished => return Ok(None),
                ReaderState::InStartTag => {
                    if let Some(tok) = self.read_attr_or_close_start_tag()? {
                        return Ok(Some(tok));
                    }
                }
                ReaderState::InRoot => {
                    if let Some(slot) = self.pending_empty_end.take() {
                        let qname = self.slot_slice(slot.qname_start, slot.qname_len);
                        let (prefix, local_name) = split_slot(qname, slot.prefix_len);
                        self.token_start = self.pos;
                        self.pop_element_scope()?;
                        return Ok(Some(XmlToken::EndElement {
                            qname,
                            prefix,
                            local_name,
                        }));
                    }
                    let rem = self.remaining_bytes();
                    if rem.is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    self.token_start = self.pos;
                    if rem.first() == Some(&b'<') {
                        let b1 = rem.get(1).copied();
                        if b1 == Some(b'/') {
                            return Ok(Some(self.parse_end_element()?));
                        }
                        if b1 == Some(b'!') {
                            if rem.starts_with(b"<!--") {
                                return Ok(Some(self.parse_comment()?));
                            }
                            if rem.starts_with(b"<![CDATA[") {
                                return Ok(Some(self.parse_cdata()?));
                            }
                            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                        }
                        if b1 == Some(b'?') {
                            return Ok(Some(self.parse_pi()?));
                        }
                        return Ok(Some(self.parse_start_element()?));
                    }
                    if let Some(tok) = self.parse_text()? {
                        return Ok(Some(tok));
                    }
                }
                ReaderState::PrologStart => {
                    self.token_start = self.pos;
                    let rem = self.remaining_bytes();
                    if rem.is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if rem.starts_with(b"<?xml")
                        && rem.get(5).is_some_and(|&b| is_xml_whitespace(b))
                    {
                        let decl = self.parse_xml_declaration()?;
                        self.state = ReaderState::Prolog;
                        return Ok(Some(decl));
                    }
                    if self.options.version == XmlVersion::Xml11 {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    self.state = ReaderState::Prolog;
                }
                ReaderState::Prolog => {
                    self.skip_misc_whitespace()?;
                    self.token_start = self.pos;
                    let rem = self.remaining_bytes();
                    if rem.is_empty() {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if rem.starts_with(b"<!--") {
                        return Ok(Some(self.parse_comment()?));
                    }
                    if rem.starts_with(b"<?") {
                        return Ok(Some(self.parse_pi()?));
                    }
                    if rem.starts_with(b"<!DOCTYPE") {
                        if !self.options.allow_dtd {
                            return Err(self.err(XmlProcessingFailureKind::DtdProhibited));
                        }
                        return Err(XmlProcessingError::at_with_static_message(
                            XmlProcessingFailureKind::DtdProhibited,
                            self.line(),
                            self.column(),
                            "Internal and external DTD subset parsing is disabled in corexml-core.",
                        ));
                    }
                    if rem.starts_with(b"<!") || rem.starts_with(b"</") {
                        return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                    }
                    if rem.first() == Some(&b'<') {
                        return Ok(Some(self.parse_start_element()?));
                    }
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                ReaderState::Fragment => {
                    if let Some(slot) = self.pending_empty_end.take() {
                        let qname = self.slot_slice(slot.qname_start, slot.qname_len);
                        let (prefix, local_name) = split_slot(qname, slot.prefix_len);
                        self.token_start = self.pos;
                        self.pop_element_scope()?;
                        return Ok(Some(XmlToken::EndElement {
                            qname,
                            prefix,
                            local_name,
                        }));
                    }
                    let rem = self.remaining_bytes();
                    if rem.is_empty() {
                        if !self.stack.is_empty() {
                            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                        }
                        self.state = ReaderState::Finished;
                        return Ok(None);
                    }
                    self.token_start = self.pos;
                    if rem.first() == Some(&b'<') {
                        let b1 = rem.get(1).copied();
                        if b1 == Some(b'/') {
                            return Ok(Some(self.parse_end_element()?));
                        }
                        if b1 == Some(b'!') {
                            if rem.starts_with(b"<!--") {
                                return Ok(Some(self.parse_comment()?));
                            }
                            if rem.starts_with(b"<![CDATA[") {
                                return Ok(Some(self.parse_cdata()?));
                            }
                            if rem.starts_with(b"<!DOCTYPE") {
                                return Err(self.err(XmlProcessingFailureKind::DtdProhibited));
                            }
                            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                        }
                        if b1 == Some(b'?') {
                            return Ok(Some(self.parse_pi()?));
                        }
                        return Ok(Some(self.parse_start_element()?));
                    }
                    if let Some(tok) = self.parse_text()? {
                        return Ok(Some(tok));
                    }
                }
                ReaderState::Epilog => {
                    self.skip_misc_whitespace()?;
                    self.token_start = self.pos;
                    let rem = self.remaining_bytes();
                    if rem.is_empty() {
                        self.state = ReaderState::Finished;
                        return Ok(None);
                    }
                    if rem.starts_with(b"<!--") {
                        return Ok(Some(self.parse_comment()?));
                    }
                    if rem.starts_with(b"<?") {
                        return Ok(Some(self.parse_pi()?));
                    }
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
            }
        }
    }

    /// Reads the next attribute or namespace declaration inside the currently open start tag,
    /// returning `Ok(None)` once the closing `>` or `/>` has been consumed and finalized.
    #[inline]
    pub fn next_start_tag_token(&mut self) -> Result<Option<XmlToken<'a>>, XmlProcessingError> {
        if !self.in_start_tag() {
            return Ok(None);
        }
        self.read_attr_or_close_start_tag()
    }

    /// Drives the tokenizer through any remaining attributes/namespace declarations of the
    /// current open start tag, returning `true` if it was self-closing (`/>`).
    pub fn finish_start_tag(&mut self) -> Result<bool, XmlProcessingError> {
        while self.in_start_tag() {
            let _ = self.read_attr_or_close_start_tag()?;
        }
        Ok(self.last_start_was_empty)
    }

    #[inline]
    fn remaining(&self) -> &'a str {
        self.input.get(self.pos..).unwrap_or("")
    }

    #[inline]
    fn remaining_bytes(&self) -> &'a [u8] {
        self.input.as_bytes().get(self.pos..).unwrap_or(&[])
    }

    #[inline]
    fn slot_slice(&self, start: u32, len: u32) -> &'a str {
        let s = start as usize;
        let e = s.saturating_add(len as usize);
        self.input.get(s..e).unwrap_or("")
    }

    #[inline]
    fn resolve_ns_uri(&self, uri: NsUri<'a>) -> &str {
        match uri {
            NsUri::Borrowed(s) => s,
            NsUri::Arena(off, len) => {
                let s = off as usize;
                let e = s.saturating_add(len as usize);
                self.ns_arena.as_str().get(s..e).unwrap_or("")
            }
        }
    }

    fn update_line_cache(&self, target: usize) -> (u32, u32) {
        let (mut pos, mut line, mut col) = self.line_cache.get();
        if target < pos {
            pos = 0;
            line = 1;
            col = 1;
        }
        let end = target.min(self.input.len());
        let slice = self.input.get(pos..end).unwrap_or("");
        let mut iter = slice.chars().peekable();
        while let Some(ch) = iter.next() {
            if ch == '\r' {
                if iter.peek() == Some(&'\n')
                    || (self.options.version == XmlVersion::Xml11
                        && iter.peek() == Some(&'\u{0085}'))
                {
                    let _ = iter.next();
                }
                line = line.saturating_add(1);
                col = 1;
            } else if ch == '\n'
                || (self.options.version == XmlVersion::Xml11
                    && matches!(ch, '\u{0085}' | '\u{2028}'))
            {
                line = line.saturating_add(1);
                col = 1;
            } else {
                col = col.saturating_add(1);
            }
        }
        self.line_cache.set((end, line, col));
        (line, col)
    }

    #[cold]
    #[optimize(size)]
    fn err(&self, kind: XmlProcessingFailureKind) -> XmlProcessingError {
        crate::telemetry::XmlTelemetry::record_failure_kind(kind);
        let (line, col) = self.update_line_cache(self.pos);
        XmlProcessingError::at(kind, line, col)
    }

    #[inline]
    fn is_valid_raw_char(&self, ch: char) -> bool {
        match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_char(ch),
            XmlVersion::Xml11 => is_valid_xml_11_raw_char(ch),
        }
    }

    #[inline]
    fn skip_xml_whitespace(&mut self) -> Result<bool, XmlProcessingError> {
        let rem = self.remaining_bytes();
        let ws = scan_xml10_whitespace(rem);
        if ws > 0 {
            self.pos = self.pos.saturating_add(ws);
        }
        if self.options.version == XmlVersion::Xml10 {
            return Ok(ws > 0);
        }
        let mut saw_ws = ws > 0;
        while let Some(b) = self.remaining_bytes().first().copied() {
            if is_xml_whitespace(b) {
                self.pos = self.pos.saturating_add(1);
                saw_ws = true;
            } else if b == 0xC2 && self.remaining_bytes().get(1) == Some(&0x85) {
                self.pos = self.pos.saturating_add(2);
                saw_ws = true;
            } else if b == 0xE2
                && self.remaining_bytes().get(1) == Some(&0x80)
                && self.remaining_bytes().get(2) == Some(&0xA8)
            {
                self.pos = self.pos.saturating_add(3);
                saw_ws = true;
            } else {
                break;
            }
        }
        Ok(saw_ws)
    }

    fn skip_xml_decl_whitespace(&mut self) -> bool {
        let ws = scan_xml10_whitespace(self.remaining_bytes());
        self.pos = self.pos.saturating_add(ws);
        ws > 0
    }

    fn skip_misc_whitespace(&mut self) -> Result<(), XmlProcessingError> {
        let _ = self.skip_xml_whitespace()?;
        Ok(())
    }

    #[cold]
    #[optimize(size)]
    fn parse_xml_declaration(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(5); // "<?xml"
        if !self.skip_xml_decl_whitespace() {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let (name, version) = self.parse_pseudo_attr()?;
        if name != "version" {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let valid_version = match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_version(version, self.options.edition),
            XmlVersion::Xml11 => version == "1.1",
        };
        if !valid_version {
            let kind = if is_syntactic_xml_version_num(version) {
                XmlProcessingFailureKind::UnsupportedXmlVersion
            } else {
                XmlProcessingFailureKind::MalformedXml
            };
            return Err(self.err(kind));
        }

        let mut encoding: Option<&'a str> = None;
        let mut standalone: Option<bool> = None;

        let mut saw_ws = self.skip_xml_decl_whitespace();
        if self.remaining_bytes().starts_with(b"?>") {
            self.pos = self.pos.saturating_add(2);
            return Ok(XmlToken::XmlDeclaration {
                version,
                encoding,
                standalone,
            });
        }
        if !saw_ws {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let (next_name, next_val) = self.parse_pseudo_attr()?;
        match next_name {
            "encoding" => {
                if !is_valid_xml_enc_name(next_val) {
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
                standalone = Some(self.parse_standalone(next_val)?);
            }
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        }

        saw_ws = self.skip_xml_decl_whitespace();
        if self.remaining_bytes().starts_with(b"?>") {
            self.pos = self.pos.saturating_add(2);
            return Ok(XmlToken::XmlDeclaration {
                version,
                encoding,
                standalone,
            });
        }
        if encoding.is_none() || standalone.is_some() || !saw_ws {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        let (last_name, last_val) = self.parse_pseudo_attr()?;
        if last_name != "standalone" {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        standalone = Some(self.parse_standalone(last_val)?);

        let _ = self.skip_xml_decl_whitespace();
        if !self.remaining_bytes().starts_with(b"?>") {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(2);
        Ok(XmlToken::XmlDeclaration {
            version,
            encoding,
            standalone,
        })
    }

    fn parse_standalone(&self, value: &str) -> Result<bool, XmlProcessingError> {
        match value {
            "yes" => Ok(true),
            "no" => Ok(false),
            _ => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        }
    }

    fn parse_pseudo_attr(&mut self) -> Result<(&'a str, &'a str), XmlProcessingError> {
        let name_start = self.pos;
        while let Some(&b) = self.remaining_bytes().first() {
            if b.is_ascii_lowercase() {
                self.pos = self.pos.saturating_add(1);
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
        let _ = self.skip_xml_decl_whitespace();
        if self.remaining_bytes().first() != Some(&b'=') {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(1);
        let _ = self.skip_xml_decl_whitespace();
        let quote = match self.remaining_bytes().first().copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        };
        self.pos = self.pos.saturating_add(1);
        let val_start = self.pos;
        while let Some(ch) = self.remaining().chars().next() {
            if ch as u32 == u32::from(quote) {
                let val = self
                    .input
                    .get(val_start..self.pos)
                    .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                self.pos = self.pos.saturating_add(1);
                return Ok((name, val));
            }
            if !self.is_valid_raw_char(ch) || matches!(ch, '\r' | '\n' | '\u{0085}' | '\u{2028}') {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    #[inline]
    fn parse_qname(&mut self) -> Result<(&'a str, Option<&'a str>, &'a str), XmlProcessingError> {
        let start = self.pos;
        let rem = self.remaining_bytes();
        let (len, colon, needs_unicode) = scan_ascii_qname(rem);
        if !needs_unicode && len > 0 {
            if len > self.options.max_name_length {
                self.pos = start.saturating_add(self.options.max_name_length);
                return Err(self.err(XmlProcessingFailureKind::MaxNameLengthExceeded));
            }
            self.pos = start.saturating_add(len);
            let qname = self
                .input
                .get(start..self.pos)
                .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
            return match colon {
                None => Ok((qname, None, qname)),
                Some(c) => {
                    let p = qname
                        .get(..c)
                        .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                    let l = qname
                        .get(c.saturating_add(1)..)
                        .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                    Ok((qname, Some(p), l))
                }
            };
        }
        self.parse_qname_unicode()
    }

    #[cold]
    #[optimize(size)]
    fn parse_qname_unicode(
        &mut self,
    ) -> Result<(&'a str, Option<&'a str>, &'a str), XmlProcessingError> {
        let start = self.pos;
        let Some(first) = self.remaining().chars().next() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        if first != ':' && !is_name_start_char(first, self.options.edition) {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(first.len_utf8());
        if self.pos.saturating_sub(start) > self.options.max_name_length {
            return Err(self.err(XmlProcessingFailureKind::MaxNameLengthExceeded));
        }
        while let Some(ch) = self.remaining().chars().next() {
            if ch == ':' || is_name_char(ch, self.options.edition) {
                self.pos = self.pos.saturating_add(ch.len_utf8());
                if self.pos.saturating_sub(start) > self.options.max_name_length {
                    return Err(self.err(XmlProcessingFailureKind::MaxNameLengthExceeded));
                }
            } else {
                break;
            }
        }
        let qname = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        let Some((prefix, local)) = split_qname(qname, self.options.edition) else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        Ok((qname, prefix, local))
    }

    #[inline]
    fn parse_start_element(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(1); // '<'
        let name_start = self.pos;
        let (qname, prefix, local_name) = self.parse_qname()?;
        if prefix == Some("xmlns") {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(self.err(XmlProcessingFailureKind::MaxDepthExceeded));
        }
        let depth_u32 = u32::try_from(new_depth)
            .map_err(|_| self.err(XmlProcessingFailureKind::MaxDepthExceeded))?;

        self.stack.push(OpenElemSlot {
            qname_start: name_start as u32,
            qname_len: qname.len() as u32,
            prefix_len: prefix.map_or(0, str::len) as u32,
            depth: depth_u32,
        });
        if prefix.is_none() {
            let rem = self.remaining_bytes();
            let first = rem.first().copied();
            if first == Some(b'>') {
                self.pos = self.pos.saturating_add(1);
                self.last_start_was_empty = false;
                self.state = if self.options.fragment_mode {
                    ReaderState::Fragment
                } else {
                    ReaderState::InRoot
                };
                return Ok(XmlToken::StartElement {
                    qname,
                    prefix,
                    local_name,
                });
            }
            if first == Some(b'/') && rem.get(1) == Some(&b'>') {
                self.pos = self.pos.saturating_add(2);
                self.last_start_was_empty = true;
                self.pending_empty_end = self.stack.last().copied();
                self.state = if self.options.fragment_mode {
                    ReaderState::Fragment
                } else {
                    ReaderState::InRoot
                };
                return Ok(XmlToken::StartElement {
                    qname,
                    prefix,
                    local_name,
                });
            }
        }
        if !self.tag_attrs.is_empty() {
            self.tag_attrs.clear();
        }
        if let Some(ref mut set) = self.tag_raw_set
            && !set.is_empty()
        {
            clear_dedup_set(set);
        }
        self.tag_attr_count = 0;
        self.tag_had_prefixed_attr = false;
        self.last_start_was_empty = false;
        self.state = ReaderState::InStartTag;

        Ok(XmlToken::StartElement {
            qname,
            prefix,
            local_name,
        })
    }

    #[inline]
    fn read_attr_or_close_start_tag(&mut self) -> Result<Option<XmlToken<'a>>, XmlProcessingError> {
        let saw_ws = {
            let rem = self.remaining_bytes();
            if rem.first() == Some(&b' ') && rem.get(1).is_some_and(|&b| b > b' ') {
                self.pos = self.pos.saturating_add(1);
                true
            } else {
                self.skip_xml_whitespace()?
            }
        };
        let rem = self.remaining_bytes();
        let Some(&b0) = rem.first() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        if b0 == b'>' {
            self.pos = self.pos.saturating_add(1);
            self.finalize_start_tag()?;
            self.last_start_was_empty = false;
            self.state = if self.options.fragment_mode {
                ReaderState::Fragment
            } else {
                ReaderState::InRoot
            };
            return Ok(None);
        }
        if b0 == b'/' {
            if rem.get(1) != Some(&b'>') {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            self.pos = self.pos.saturating_add(2);
            self.finalize_start_tag()?;
            self.last_start_was_empty = true;
            self.pending_empty_end = self.stack.last().copied();
            self.state = if self.options.fragment_mode {
                ReaderState::Fragment
            } else {
                ReaderState::InRoot
            };
            return Ok(None);
        }
        if !saw_ws {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }

        self.token_start = self.pos;
        let attr_start = self.pos;
        let (attr_qname, attr_prefix, attr_local) = self.parse_qname()?;
        let attr_key = self.check_raw_attr_duplicate(attr_qname)?;

        if self.remaining_bytes().first() != Some(&b'=') {
            let _ = self.skip_xml_whitespace()?;
            if self.remaining_bytes().first() != Some(&b'=') {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
        }
        self.pos = self.pos.saturating_add(1);
        if !matches!(self.remaining_bytes().first(), Some(b'"' | b'\'')) {
            let _ = self.skip_xml_whitespace()?;
        }
        let (raw_value, is_escaped) = self.parse_attribute_value_raw()?;

        let is_default_ns = attr_prefix.is_none() && attr_local.len() == 5 && attr_local == "xmlns";
        let is_prefixed_ns = attr_prefix == Some("xmlns");
        let is_ns_decl = is_default_ns || is_prefixed_ns;

        let attr_start_u32 = attr_start as u32;
        let attr_len_u32 = attr_qname.len() as u32;
        let attr_prefix_len_u32 = attr_prefix.map_or(0, str::len) as u32;

        let attr_idx = self.tag_attrs.len();
        if attr_idx < INLINE_ATTR_CAP {
            if let Some(slot) = self.tag_attr_keys_inline.get_mut(attr_idx) {
                *slot = attr_key;
            }
        } else if attr_idx < PAIRWISE_DUP_CAP {
            let overflow = self
                .tag_attr_keys_overflow
                .get_or_insert_with(|| Box::new(Zeroizing::new([0u64; PAIRWISE_DUP_CAP])));
            if let Some(slot) = overflow.get_mut(attr_idx.saturating_sub(INLINE_ATTR_CAP)) {
                *slot = attr_key;
            }
        }

        if is_ns_decl {
            let decl_prefix = if is_default_ns {
                None
            } else {
                Some(attr_local)
            };
            let uri_entry = if !is_escaped {
                self.validate_ns_binding(decl_prefix, raw_value)?;
                NsUri::Borrowed(raw_value)
            } else {
                let mut unesc = ScrubbedString::with_capacity(raw_value.len());
                unescape_attr_into(raw_value, self.options.version, &mut unesc)?;
                self.validate_ns_binding(decl_prefix, unesc.as_str())?;
                let off = u32::try_from(self.ns_arena.len())
                    .map_err(|_| self.err(XmlProcessingFailureKind::MaxSizeExceeded))?;
                let len = u32::try_from(unesc.len())
                    .map_err(|_| self.err(XmlProcessingFailureKind::MaxSizeExceeded))?;
                self.ns_arena.push_str(unesc.as_str());
                NsUri::Arena(off, len)
            };
            if self.ns_bindings.len() >= self.options.max_namespace_declarations {
                return Err(self.err(XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded));
            }
            let cur_depth = self.stack.last().map_or(1, |s| s.depth);
            self.ns_bindings.push(NsSlot {
                prefix: decl_prefix,
                uri: uri_entry,
                depth: cur_depth,
            });
            self.tag_attrs.push(TagAttrSlot {
                qname_start: attr_start_u32,
                qname_len: attr_len_u32,
                prefix_len: attr_prefix_len_u32,
                is_ns_decl: true,
            });
            return Ok(Some(XmlToken::NamespaceDecl {
                prefix: decl_prefix,
                raw_uri: raw_value,
                is_escaped,
            }));
        }

        if self.tag_attr_count >= self.options.max_attributes_per_element {
            return Err(self.err(XmlProcessingFailureKind::MaxAttributesExceeded));
        }
        self.tag_attr_count = self.tag_attr_count.saturating_add(1);
        if attr_prefix.is_some() {
            self.tag_had_prefixed_attr = true;
        }
        self.tag_attrs.push(TagAttrSlot {
            qname_start: attr_start_u32,
            qname_len: attr_len_u32,
            prefix_len: attr_prefix_len_u32,
            is_ns_decl: false,
        });
        Ok(Some(XmlToken::Attribute {
            qname: attr_qname,
            prefix: attr_prefix,
            local_name: attr_local,
            raw_value,
            is_escaped,
        }))
    }

    #[inline]
    fn check_raw_attr_duplicate(&mut self, qname: &'a str) -> Result<u64, XmlProcessingError> {
        let len = self.tag_attrs.len();
        if len < PAIRWISE_DUP_CAP {
            let key = pack_short_name_key(qname.as_bytes());
            if key != 0 {
                let inline_len = len.min(INLINE_ATTR_CAP);
                if let Some(keys) = self.tag_attr_keys_inline.get(..inline_len) {
                    for &existing in keys {
                        if existing == key {
                            return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
                        }
                    }
                }
                if len > INLINE_ATTR_CAP
                    && let Some(ref overflow) = self.tag_attr_keys_overflow
                    && let Some(keys) = overflow.get(..len.saturating_sub(INLINE_ATTR_CAP))
                {
                    for &existing in keys {
                        if existing == key {
                            return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
                        }
                    }
                }
            } else {
                for slot in self.tag_attrs.iter() {
                    if slot.qname_len as usize != qname.len() {
                        continue;
                    }
                    let existing = self.slot_slice(slot.qname_start, slot.qname_len);
                    if existing == qname {
                        return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
                    }
                }
            }
            return Ok(key);
        }
        let set = if let Some(ref mut s) = self.tag_raw_set {
            s
        } else {
            let mut s = new_dedup_set(len.saturating_mul(2));
            for slot in self.tag_attrs.iter() {
                let existing = self.slot_slice(slot.qname_start, slot.qname_len);
                let _ = s.insert(existing);
            }
            self.tag_raw_set.insert(s)
        };
        if !set.insert(qname) {
            return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
        }
        Ok(0)
    }

    #[inline]
    fn finalize_start_tag(&mut self) -> Result<(), XmlProcessingError> {
        if let Some(top) = self.stack.last().copied()
            && top.prefix_len > 0
        {
            let qname = self.slot_slice(top.qname_start, top.qname_len);
            let (prefix, _) = split_slot(qname, top.prefix_len);
            if let Some(p) = prefix {
                if p == "xmlns" {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                if p != "xml" && self.lookup_namespace(Some(p)).is_none() {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
            }
        }
        if self.tag_had_prefixed_attr {
            self.validate_expanded_attrs()?;
        }
        Ok(())
    }

    #[cold]
    #[optimize(size)]
    fn validate_expanded_attrs(&self) -> Result<(), XmlProcessingError> {
        if self.tag_attr_count <= PAIRWISE_DUP_CAP {
            let total = self.tag_attrs.len();
            for i in 0..total {
                let Some(a) = self.tag_attrs.get(i) else {
                    break;
                };
                if a.is_ns_decl {
                    continue;
                }
                let a_qname = self.slot_slice(a.qname_start, a.qname_len);
                let (a_prefix, a_local) = split_slot(a_qname, a.prefix_len);
                let a_ns = self.resolve_attr_ns_strict(a_prefix)?;
                for j in i.saturating_add(1)..total {
                    let Some(b) = self.tag_attrs.get(j) else {
                        break;
                    };
                    if b.is_ns_decl {
                        continue;
                    }
                    let b_qname = self.slot_slice(b.qname_start, b.qname_len);
                    let (b_prefix, b_local) = split_slot(b_qname, b.prefix_len);
                    if a_local != b_local {
                        continue;
                    }
                    let b_ns = self.resolve_attr_ns_strict(b_prefix)?;
                    if a_ns == b_ns {
                        return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
                    }
                }
            }
            return Ok(());
        }

        let mut seen: DedupSet<(Option<&str>, &str)> = new_dedup_set(self.tag_attr_count);
        for slot in self.tag_attrs.iter() {
            if slot.is_ns_decl {
                continue;
            }
            let qname = self.slot_slice(slot.qname_start, slot.qname_len);
            let (prefix, local) = split_slot(qname, slot.prefix_len);
            let ns = self.resolve_attr_ns_strict(prefix)?;
            if !seen.insert((ns, local)) {
                return Err(self.err(XmlProcessingFailureKind::DuplicateAttribute));
            }
        }
        Ok(())
    }

    fn resolve_attr_ns_strict(
        &self,
        prefix: Option<&str>,
    ) -> Result<Option<&str>, XmlProcessingError> {
        match prefix {
            None => Ok(None),
            Some("xml") => Ok(Some(XML_NS_URI)),
            Some("xmlns") => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
            Some(p) => match self.lookup_namespace(Some(p)) {
                Some(uri) => Ok(Some(uri)),
                None => Err(self.err(XmlProcessingFailureKind::MalformedXml)),
            },
        }
    }

    #[inline]
    fn parse_end_element(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(2); // "</"
        if let Some(top) = self.stack.last().copied() {
            let expected_qname = self.slot_slice(top.qname_start, top.qname_len);
            let expected_len = expected_qname.len();
            let rem = self.remaining_bytes();
            if rem.starts_with(expected_qname.as_bytes()) && rem.get(expected_len) == Some(&b'>') {
                let qname = self
                    .input
                    .get(self.pos..self.pos.saturating_add(expected_len))
                    .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                self.pos = self.pos.saturating_add(expected_len.saturating_add(1));
                let (prefix, local_name) = split_slot(qname, top.prefix_len);
                self.pop_element_scope()?;
                return Ok(XmlToken::EndElement {
                    qname,
                    prefix,
                    local_name,
                });
            }
        }
        let (qname, prefix, local_name) = self.parse_qname()?;
        let _ = self.skip_xml_whitespace()?;
        if self.remaining_bytes().first() != Some(&b'>') {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pos = self.pos.saturating_add(1);

        let Some(top) = self.stack.last().copied() else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        let expected_qname = self.slot_slice(top.qname_start, top.qname_len);
        if expected_qname != qname {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        self.pop_element_scope()?;
        Ok(XmlToken::EndElement {
            qname,
            prefix,
            local_name,
        })
    }

    #[inline]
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
            if !self.ns_arena.is_empty() {
                self.ns_arena.scrub_clear();
            }
            self.state = if self.options.fragment_mode {
                ReaderState::Fragment
            } else {
                ReaderState::Epilog
            };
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

    #[inline]
    fn parse_text(&mut self) -> Result<Option<XmlToken<'a>>, XmlProcessingError> {
        let start = self.pos;
        let bytes = self.input.as_bytes();
        let mut is_escaped = false;
        let xml11 = self.options.version == XmlVersion::Xml11;
        let mut close_hits = 0u32;

        'outer: while self.pos < bytes.len() {
            let Some(rem) = bytes.get(self.pos..) else {
                break;
            };
            let plain = if xml11 {
                scan_read_text_xml11(rem)
            } else {
                scan_read_text_xml10(rem)
            };
            if plain > 0 {
                self.pos = self.pos.saturating_add(plain);
            }
            close_hits = if plain < 8 {
                close_hits.saturating_add(1)
            } else {
                0
            };
            let Some(&b) = bytes.get(self.pos) else {
                break;
            };
            if b == b'<' {
                break;
            }
            if b == b'&' {
                is_escaped = true;
                self.validate_reference_at_pos()?;
                if close_hits >= 3 && !xml11 {
                    let mut plain_run = 0u32;
                    while let Some(&db) = bytes.get(self.pos) {
                        if db == b'<' {
                            break 'outer;
                        }
                        if db == b'&' {
                            self.validate_reference_at_pos()?;
                            plain_run = 0;
                            continue;
                        }
                        if db == b'\r' {
                            self.pos = self.pos.saturating_add(1);
                            plain_run = 0;
                            continue;
                        }
                        if db == b']' {
                            let mut count = 1usize;
                            self.pos = self.pos.saturating_add(1);
                            while bytes.get(self.pos) == Some(&b']') {
                                count = count.saturating_add(1);
                                self.pos = self.pos.saturating_add(1);
                            }
                            if count >= 2 && bytes.get(self.pos) == Some(&b'>') {
                                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                            }
                            plain_run = 0;
                            continue;
                        }
                        if db == 0xEF {
                            if !is_valid_ef_sequence(bytes, self.pos) {
                                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                            }
                            self.pos = self.pos.saturating_add(3);
                            plain_run = 0;
                            continue;
                        }
                        if db < 0x20 && db != b'\n' && db != b'\t' {
                            return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                        }
                        self.pos = self.pos.saturating_add(1);
                        plain_run = plain_run.saturating_add(1);
                        if plain_run >= 24 {
                            break;
                        }
                    }
                    close_hits = 0;
                }
                continue;
            }
            if b == b'\r' {
                is_escaped = true;
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if b == b']' {
                let mut count = 1usize;
                self.pos = self.pos.saturating_add(1);
                while bytes.get(self.pos) == Some(&b']') {
                    count = count.saturating_add(1);
                    self.pos = self.pos.saturating_add(1);
                }
                if count >= 2 && bytes.get(self.pos) == Some(&b'>') {
                    return Err(self.err(XmlProcessingFailureKind::MalformedXml));
                }
                continue;
            }
            if !xml11 {
                if b == 0xEF {
                    if !is_valid_ef_sequence(bytes, self.pos) {
                        return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                    }
                    self.pos = self.pos.saturating_add(3);
                    continue;
                }
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            let Some(ch) = self.remaining().chars().next() else {
                break;
            };
            if !is_valid_xml_11_raw_char(ch) {
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            if matches!(ch, '\u{0085}' | '\u{2028}') {
                is_escaped = true;
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }

        if self.pos == start {
            return Ok(None);
        }
        let raw = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        Ok(Some(XmlToken::Text { raw, is_escaped }))
    }

    #[inline]
    fn parse_attribute_value_raw(&mut self) -> Result<(&'a str, bool), XmlProcessingError> {
        let bytes = self.input.as_bytes();
        let quote = match bytes.get(self.pos).copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => return Err(self.err(XmlProcessingFailureKind::MalformedXml)),
        };
        self.pos = self.pos.saturating_add(1);
        let start = self.pos;
        let mut is_escaped = false;
        let xml11 = self.options.version == XmlVersion::Xml11;

        while self.pos < bytes.len() {
            let Some(rem) = bytes.get(self.pos..) else {
                break;
            };
            let plain = if xml11 {
                scan_read_attr_xml11(rem, quote)
            } else {
                scan_read_attr_xml10(rem, quote)
            };
            if plain > 0 {
                self.pos = self.pos.saturating_add(plain);
            }
            let Some(&b) = bytes.get(self.pos) else {
                break;
            };
            if b == quote {
                let raw = self
                    .input
                    .get(start..self.pos)
                    .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
                self.pos = self.pos.saturating_add(1);
                return Ok((raw, is_escaped));
            }
            if b == b'<' {
                return Err(self.err(XmlProcessingFailureKind::MalformedXml));
            }
            if b == b'&' {
                is_escaped = true;
                self.validate_reference_at_pos()?;
                continue;
            }
            if matches!(b, b'\r' | b'\n' | b'\t') {
                is_escaped = true;
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if !xml11 {
                if b == 0xEF {
                    if !is_valid_ef_sequence(bytes, self.pos) {
                        return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
                    }
                    self.pos = self.pos.saturating_add(3);
                    continue;
                }
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            let Some(ch) = self.remaining().chars().next() else {
                break;
            };
            if !is_valid_xml_11_raw_char(ch) {
                return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
            }
            if matches!(ch, '\u{0085}' | '\u{2028}') {
                is_escaped = true;
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err(self.err(XmlProcessingFailureKind::MalformedXml))
    }

    #[inline]
    fn validate_reference_at_pos(&mut self) -> Result<(), XmlProcessingError> {
        let after = self.pos.saturating_add(1);
        let rem = self
            .input
            .as_bytes()
            .get(after..)
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        let advance =
            validate_reference_bytes(rem, self.options.version, self.options.max_char_ref_length)
                .map_err(|kind| {
                self.pos = after;
                self.err(kind)
            })?;
        self.pos = after.saturating_add(advance);
        Ok(())
    }

    fn parse_comment(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(4); // "<!--"
        let start = self.pos;
        let rem = self.remaining_bytes();
        let Some(rel) = memmem::find(rem, b"--") else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        if rem.get(rel.saturating_add(2)) != Some(&b'>') {
            self.pos = start.saturating_add(rel);
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let raw = self
            .input
            .get(start..start.saturating_add(rel))
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if !crate::scan::validate_raw_xml_str(raw, self.options.version) {
            return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
        }
        let is_escaped = has_eol_escape(raw.as_bytes(), self.options.version);
        self.pos = start.saturating_add(rel).saturating_add(3);
        Ok(XmlToken::Comment { raw, is_escaped })
    }

    fn parse_cdata(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(9); // "<![CDATA["
        let start = self.pos;
        let rem = self.remaining_bytes();
        let Some(rel) = memmem::find(rem, b"]]>") else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        let raw = self
            .input
            .get(start..start.saturating_add(rel))
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if !crate::scan::validate_raw_xml_str(raw, self.options.version) {
            return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
        }
        let is_escaped = has_eol_escape(raw.as_bytes(), self.options.version);
        self.pos = start.saturating_add(rel).saturating_add(3);
        Ok(XmlToken::CData { raw, is_escaped })
    }

    fn parse_pi(&mut self) -> Result<XmlToken<'a>, XmlProcessingError> {
        self.pos = self.pos.saturating_add(2); // "<?"
        let (target, prefix, _) = self.parse_qname()?;
        if prefix.is_some() || !is_ncname(target, self.options.edition) {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        if target.eq_ignore_ascii_case("xml") {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        if self.remaining_bytes().starts_with(b"?>") {
            let empty_data = self.input.get(self.pos..self.pos).unwrap_or("");
            self.pos = self.pos.saturating_add(2);
            return Ok(XmlToken::ProcessingInstruction {
                target,
                raw_data: empty_data,
                is_escaped: false,
            });
        }
        if !self.skip_xml_whitespace()? {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        }
        let start = self.pos;
        let rem = self.remaining_bytes();
        let Some(rel) = memmem::find(rem, b"?>") else {
            return Err(self.err(XmlProcessingFailureKind::MalformedXml));
        };
        let raw_data = self
            .input
            .get(start..start.saturating_add(rel))
            .ok_or_else(|| self.err(XmlProcessingFailureKind::MalformedXml))?;
        if !crate::scan::validate_raw_xml_str(raw_data, self.options.version) {
            return Err(self.err(XmlProcessingFailureKind::IllegalCharacter));
        }
        let is_escaped = has_eol_escape(raw_data.as_bytes(), self.options.version);
        self.pos = start.saturating_add(rel).saturating_add(2);
        Ok(XmlToken::ProcessingInstruction {
            target,
            raw_data,
            is_escaped,
        })
    }
}

#[inline]
fn pack_short_name_key(bytes: &[u8]) -> u64 {
    if bytes.len() > 8 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if let Some(dst) = buf.get_mut(..bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    u64::from_le_bytes(buf)
}

#[inline]
fn split_slot(qname: &str, prefix_len: u32) -> (Option<&str>, &str) {
    if prefix_len == 0 {
        return (None, qname);
    }
    let p_end = prefix_len as usize;
    let prefix = qname.get(..p_end);
    let local = qname.get(p_end.saturating_add(1)..).unwrap_or("");
    (prefix, local)
}

#[inline]
fn has_eol_escape(bytes: &[u8], version: XmlVersion) -> bool {
    if memchr::memchr(b'\r', bytes).is_some() {
        return true;
    }
    if version == XmlVersion::Xml11 {
        return memchr::memchr2(0xC2, 0xE2, bytes).is_some_and(|_| {
            memmem::find(bytes, &[0xC2, 0x85]).is_some()
                || memmem::find(bytes, &[0xE2, 0x80, 0xA8]).is_some()
        });
    }
    false
}

/// Validates a reference immediately following `'&'`, returning the byte count consumed including `';'`.
#[inline]
pub(crate) fn validate_reference_bytes(
    after_amp: &[u8],
    version: XmlVersion,
    max_char_ref_length: Option<usize>,
) -> Result<usize, XmlProcessingFailureKind> {
    match after_amp.first().copied() {
        Some(b'a') => {
            if after_amp.starts_with(b"amp;") {
                return Ok(4);
            }
            if after_amp.starts_with(b"apos;") {
                return Ok(5);
            }
        }
        Some(b'l') => {
            if after_amp.starts_with(b"lt;") {
                return Ok(3);
            }
        }
        Some(b'g') => {
            if after_amp.starts_with(b"gt;") {
                return Ok(3);
            }
        }
        Some(b'q') => {
            if after_amp.starts_with(b"quot;") {
                return Ok(5);
            }
        }
        Some(b'#') => {
            let Some(semi) = memchr::memchr(b';', after_amp) else {
                return Err(XmlProcessingFailureKind::MalformedXml);
            };
            let num = after_amp
                .get(1..semi)
                .ok_or(XmlProcessingFailureKind::MalformedXml)?;
            let _ = parse_char_ref_scalar(num, version, max_char_ref_length)?;
            return Ok(semi.saturating_add(1));
        }
        _ => {}
    }
    let Some(semi) = memchr::memchr(b';', after_amp) else {
        return Err(XmlProcessingFailureKind::MalformedXml);
    };
    if semi == 0 {
        return Err(XmlProcessingFailureKind::MalformedXml);
    }
    Err(XmlProcessingFailureKind::UnknownEntity)
}

fn parse_char_ref_scalar(
    num: &[u8],
    version: XmlVersion,
    max_char_ref_length: Option<usize>,
) -> Result<char, XmlProcessingFailureKind> {
    if num.is_empty() {
        return Err(XmlProcessingFailureKind::IllegalCharacter);
    }
    if let Some(max_len) = max_char_ref_length
        && num.len() > max_len
    {
        return Err(XmlProcessingFailureKind::MalformedXml);
    }
    let scalar = if let Some(hex) = num.strip_prefix(b"x") {
        if hex.is_empty() {
            return Err(XmlProcessingFailureKind::IllegalCharacter);
        }
        let mut acc = 0u32;
        let mut started = false;
        for &b in hex {
            let digit = hex_digit(b).ok_or(XmlProcessingFailureKind::IllegalCharacter)?;
            if !started && digit == 0 {
                continue;
            }
            started = true;
            acc = acc
                .checked_mul(16)
                .and_then(|v| v.checked_add(digit))
                .ok_or(XmlProcessingFailureKind::IllegalCharacter)?;
        }
        acc
    } else {
        let mut acc = 0u32;
        let mut started = false;
        for &b in num {
            if !b.is_ascii_digit() {
                return Err(XmlProcessingFailureKind::IllegalCharacter);
            }
            let digit = u32::from(b - b'0');
            if !started && digit == 0 {
                continue;
            }
            started = true;
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or(XmlProcessingFailureKind::IllegalCharacter)?;
        }
        acc
    };
    let ch = char::from_u32(scalar).ok_or(XmlProcessingFailureKind::IllegalCharacter)?;
    let valid = match version {
        XmlVersion::Xml10 => is_valid_xml_10_char(ch),
        XmlVersion::Xml11 => is_valid_xml_11_char_ref(ch),
    };
    if !valid {
        return Err(XmlProcessingFailureKind::IllegalCharacter);
    }
    Ok(ch)
}

#[inline]
fn decode_reference_bytes(
    after_amp: &[u8],
    version: XmlVersion,
) -> Result<(char, usize), XmlProcessingError> {
    match after_amp.first().copied() {
        Some(b'a') => {
            if after_amp.starts_with(b"amp;") {
                return Ok(('&', 4));
            }
            if after_amp.starts_with(b"apos;") {
                return Ok(('\'', 5));
            }
        }
        Some(b'l') => {
            if after_amp.starts_with(b"lt;") {
                return Ok(('<', 3));
            }
        }
        Some(b'g') => {
            if after_amp.starts_with(b"gt;") {
                return Ok(('>', 3));
            }
        }
        Some(b'q') => {
            if after_amp.starts_with(b"quot;") {
                return Ok(('"', 5));
            }
        }
        Some(b'#') => {
            let semi = memchr::memchr(b';', after_amp)
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
            let num = after_amp
                .get(1..semi)
                .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
            let ch = parse_char_ref_scalar(num, version, None).map_err(XmlProcessingError::new)?;
            return Ok((ch, semi.saturating_add(1)));
        }
        _ => {}
    }
    Err(XmlProcessingError::new(
        XmlProcessingFailureKind::UnknownEntity,
    ))
}

trait TextSink {
    fn push_str(&mut self, s: &str);
    fn push_char(&mut self, c: char);
}

impl TextSink for ScrubbedString {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.push_str(s);
    }
    #[inline]
    fn push_char(&mut self, c: char) {
        self.push(c);
    }
}

impl TextSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.push_str(s);
    }
    #[inline]
    fn push_char(&mut self, c: char) {
        self.push(c);
    }
}

/// Unescapes character references and applies XML 1.0/1.1 EOL normalization on element text,
/// appending the result into `out`.
///
/// On error (e.g., an invalid entity or illegal XML character), any partial bytes appended during
/// this call are deterministically volatile-zeroized and truncated back to the starting length.
pub fn unescape_text_into(
    raw: &str,
    version: XmlVersion,
    out: &mut ScrubbedString,
) -> Result<(), XmlProcessingError> {
    let start_len = out.len();
    let mut guard = DropGuard::new((out, start_len), |(buf, len)| buf.scrub_truncate(len));
    guard.0.reserve(raw.len());
    unescape_text_sink(raw, version, guard.0)?;
    let _ = DropGuard::dismiss(guard);
    Ok(())
}

/// Unescapes character references and applies XML 1.0/1.1 EOL normalization directly into a
/// caller-owned `String` (used by Tier-1 `String` deserialization to avoid an intermediate copy).
pub fn unescape_text_to_string(
    raw: &str,
    version: XmlVersion,
    out: &mut String,
) -> Result<(), XmlProcessingError> {
    out.reserve(raw.len());
    unescape_text_sink(raw, version, out)
}

#[inline]
fn flush_text_stage(stage: &[u8; 512], w: &mut usize, out: &mut impl TextSink) {
    if *w > 0 {
        if let Some(chunk) = stage.get(..*w)
            && let Ok(s) = std::str::from_utf8(chunk)
        {
            out.push_str(s);
        }
        *w = 0;
    }
}

fn unescape_text_dense_xml10(
    raw: &str,
    mut pos: usize,
    out: &mut impl TextSink,
) -> Result<usize, XmlProcessingError> {
    let bytes = raw.as_bytes();
    let mut stage = Zeroizing::new([0u8; 512]);
    let mut w = 0usize;
    let mut plain_run = 0u32;

    while let Some(&b) = bytes.get(pos) {
        if w >= 504 {
            flush_text_stage(&stage, &mut w, out);
        }
        if b < 0x80 {
            if b == b'&' {
                let after = pos.saturating_add(1);
                let after_slice = bytes.get(after..).unwrap_or(&[]);
                let (ch, used) = decode_reference_bytes(after_slice, XmlVersion::Xml10)?;
                if ch.is_ascii() {
                    if let Some(slot) = stage.get_mut(w) {
                        *slot = ch as u8;
                    }
                    w += 1;
                } else {
                    let mut tmp = [0u8; 4];
                    let enc = ch.encode_utf8(&mut tmp).as_bytes();
                    let end = w.saturating_add(enc.len());
                    if let Some(dst) = stage.get_mut(w..end) {
                        dst.copy_from_slice(enc);
                        w = end;
                    }
                }
                pos = after.saturating_add(used);
                plain_run = 0;
                continue;
            }
            if b == b'\r' {
                if let Some(slot) = stage.get_mut(w) {
                    *slot = b'\n';
                }
                w += 1;
                let next = pos.saturating_add(1);
                pos = if bytes.get(next) == Some(&b'\n') {
                    pos.saturating_add(2)
                } else {
                    next
                };
                plain_run = 0;
                continue;
            }
            if let Some(slot) = stage.get_mut(w) {
                *slot = b;
            }
            w += 1;
            pos += 1;
            plain_run += 1;
            if plain_run >= 32 {
                flush_text_stage(&stage, &mut w, out);
                return Ok(pos);
            }
            continue;
        }
        let clen = if b < 0xE0 {
            2usize
        } else if b < 0xF0 {
            3usize
        } else {
            4usize
        };
        let end_in = pos.saturating_add(clen);
        let Some(seq) = bytes.get(pos..end_in) else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        };
        let end_out = w.saturating_add(clen);
        if let Some(dst) = stage.get_mut(w..end_out) {
            dst.copy_from_slice(seq);
            w = end_out;
        }
        pos = end_in;
        plain_run = plain_run.saturating_add(clen as u32);
        if plain_run >= 32 {
            flush_text_stage(&stage, &mut w, out);
            return Ok(pos);
        }
    }
    flush_text_stage(&stage, &mut w, out);
    Ok(pos)
}

#[inline]
fn unescape_text_sink(
    raw: &str,
    version: XmlVersion,
    out: &mut impl TextSink,
) -> Result<(), XmlProcessingError> {
    let bytes = raw.as_bytes();
    let xml11 = version == XmlVersion::Xml11;
    let mut pos = 0usize;
    let mut copy_start = 0usize;
    let mut close_hits = 0u32;

    while let Some(rem) = bytes.get(pos..) {
        let hit = if xml11 {
            memchr::memchr3(b'&', b'\r', 0xC2, rem)
                .into_iter()
                .chain(memchr::memchr(0xE2, rem))
                .min()
        } else {
            memchr::memchr2(b'&', b'\r', rem)
        };
        let Some(rel) = hit else {
            break;
        };
        close_hits = if rel < 8 {
            close_hits.saturating_add(1)
        } else {
            0
        };
        let idx = pos.saturating_add(rel);
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if xml11 && b == 0xC2 && bytes.get(idx.saturating_add(1)) != Some(&0x85) {
            pos = idx.saturating_add(2);
            continue;
        }
        if xml11
            && b == 0xE2
            && (bytes.get(idx.saturating_add(1)) != Some(&0x80)
                || bytes.get(idx.saturating_add(2)) != Some(&0xA8))
        {
            pos = idx.saturating_add(3);
            continue;
        }
        if idx > copy_start
            && let Some(clean) = raw.get(copy_start..idx)
        {
            out.push_str(clean);
        }
        match b {
            b'&' => {
                let after = idx.saturating_add(1);
                let after_slice = bytes.get(after..).unwrap_or(&[]);
                let (ch, used) = decode_reference_bytes(after_slice, version)?;
                out.push_char(ch);
                pos = after.saturating_add(used);
            }
            b'\r' => {
                out.push_char('\n');
                let next = idx.saturating_add(1);
                if bytes.get(next) == Some(&b'\n') {
                    pos = idx.saturating_add(2);
                } else if xml11
                    && bytes.get(next) == Some(&0xC2)
                    && bytes.get(idx.saturating_add(2)) == Some(&0x85)
                {
                    pos = idx.saturating_add(3);
                } else {
                    pos = next;
                }
            }
            0xC2 => {
                out.push_char('\n');
                pos = idx.saturating_add(2);
            }
            0xE2 => {
                out.push_char('\n');
                pos = idx.saturating_add(3);
            }
            _ => pos = idx.saturating_add(1),
        }
        copy_start = pos;
        if close_hits >= 3 && !xml11 {
            pos = unescape_text_dense_xml10(raw, pos, out)?;
            copy_start = pos;
            close_hits = 0;
        }
    }

    if copy_start < raw.len()
        && let Some(tail) = raw.get(copy_start..)
    {
        out.push_str(tail);
    }
    Ok(())
}

/// Unescapes character references and applies XML 1.0/1.1 attribute-value normalization
/// (raw whitespace/EOL -> `' '`, character references preserved verbatim), appending into `out`.
///
/// On error, any partial bytes appended during this call are deterministically volatile-zeroized
/// and truncated back to the starting length.
pub fn unescape_attr_into(
    raw: &str,
    version: XmlVersion,
    out: &mut ScrubbedString,
) -> Result<(), XmlProcessingError> {
    let start_len = out.len();
    let mut guard = DropGuard::new((out, start_len), |(buf, len)| buf.scrub_truncate(len));
    unescape_attr_into_inner(raw, version, guard.0)?;
    let _ = DropGuard::dismiss(guard);
    Ok(())
}

fn unescape_attr_into_inner(
    raw: &str,
    version: XmlVersion,
    out: &mut ScrubbedString,
) -> Result<(), XmlProcessingError> {
    out.reserve(raw.len());
    let bytes = raw.as_bytes();
    let xml11 = version == XmlVersion::Xml11;
    let mut pos = 0usize;
    let mut copy_start = 0usize;

    while let Some(rem) = bytes.get(pos..) {
        let mut next_idx: Option<usize> = None;
        for (rel, &b) in rem.iter().enumerate() {
            if matches!(b, b'&' | b'\r' | b'\n' | b'\t') || (xml11 && (b == 0xC2 || b == 0xE2)) {
                next_idx = Some(pos.saturating_add(rel));
                break;
            }
        }
        let Some(idx) = next_idx else {
            break;
        };
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if xml11 && b == 0xC2 && bytes.get(idx.saturating_add(1)) != Some(&0x85) {
            pos = idx.saturating_add(2);
            continue;
        }
        if xml11
            && b == 0xE2
            && (bytes.get(idx.saturating_add(1)) != Some(&0x80)
                || bytes.get(idx.saturating_add(2)) != Some(&0xA8))
        {
            pos = idx.saturating_add(3);
            continue;
        }
        if idx > copy_start
            && let Some(clean) = raw.get(copy_start..idx)
        {
            out.push_str(clean);
        }
        match b {
            b'&' => {
                let after = idx.saturating_add(1);
                let after_slice = bytes.get(after..).unwrap_or(&[]);
                let (ch, used) = decode_reference_bytes(after_slice, version)?;
                out.push(ch);
                pos = after.saturating_add(used);
            }
            b'\r' => {
                out.push(' ');
                let next = idx.saturating_add(1);
                if bytes.get(next) == Some(&b'\n') {
                    pos = idx.saturating_add(2);
                } else if xml11
                    && bytes.get(next) == Some(&0xC2)
                    && bytes.get(idx.saturating_add(2)) == Some(&0x85)
                {
                    pos = idx.saturating_add(3);
                } else {
                    pos = next;
                }
            }
            b'\n' | b'\t' => {
                out.push(' ');
                pos = idx.saturating_add(1);
            }
            0xC2 => {
                out.push(' ');
                pos = idx.saturating_add(2);
            }
            0xE2 => {
                out.push(' ');
                pos = idx.saturating_add(3);
            }
            _ => pos = idx.saturating_add(1),
        }
        copy_start = pos;
    }

    if copy_start < raw.len()
        && let Some(tail) = raw.get(copy_start..)
    {
        out.push_str(tail);
    }
    Ok(())
}

/// Applies XML 1.0/1.1 EOL normalization (`\r\n`, `\r`, and XML 1.1 NEL/LS -> `\n`) without
/// expanding `&` references (for CDATA, comments, and processing instructions).
pub fn normalize_eol_into(raw: &str, version: XmlVersion, out: &mut ScrubbedString) {
    out.reserve(raw.len());
    let bytes = raw.as_bytes();
    let xml11 = version == XmlVersion::Xml11;
    let mut pos = 0usize;
    let mut copy_start = 0usize;

    while let Some(rem) = bytes.get(pos..) {
        let hit = if xml11 {
            memchr::memchr3(b'\r', 0xC2, 0xE2, rem)
        } else {
            memchr::memchr(b'\r', rem)
        };
        let Some(rel) = hit else {
            break;
        };
        let idx = pos.saturating_add(rel);
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if xml11 && b == 0xC2 && bytes.get(idx.saturating_add(1)) != Some(&0x85) {
            pos = idx.saturating_add(2);
            continue;
        }
        if xml11
            && b == 0xE2
            && (bytes.get(idx.saturating_add(1)) != Some(&0x80)
                || bytes.get(idx.saturating_add(2)) != Some(&0xA8))
        {
            pos = idx.saturating_add(3);
            continue;
        }
        if idx > copy_start
            && let Some(clean) = raw.get(copy_start..idx)
        {
            out.push_str(clean);
        }
        out.push('\n');
        match b {
            b'\r' => {
                let next = idx.saturating_add(1);
                if bytes.get(next) == Some(&b'\n') {
                    pos = idx.saturating_add(2);
                } else if xml11
                    && bytes.get(next) == Some(&0xC2)
                    && bytes.get(idx.saturating_add(2)) == Some(&0x85)
                {
                    pos = idx.saturating_add(3);
                } else {
                    pos = next;
                }
            }
            0xC2 => pos = idx.saturating_add(2),
            0xE2 => pos = idx.saturating_add(3),
            _ => pos = idx.saturating_add(1),
        }
        copy_start = pos;
    }

    if copy_start < raw.len()
        && let Some(tail) = raw.get(copy_start..)
    {
        out.push_str(tail);
    }
}

fn is_valid_xml_10_version(version: &str, edition: Xml10Edition) -> bool {
    match edition {
        Xml10Edition::Fourth => version == "1.0",
        Xml10Edition::Fifth => {
            let Some(rest) = version.strip_prefix("1.") else {
                return false;
            };
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && version != "1.1"
        }
    }
}

/// Returns `true` when `version` matches syntactically valid `<digits>.<digits>` XML version
/// syntax (e.g., `"1.1"`, `"1.2"`, `"2.0"`), allowing callers to distinguish
/// [`XmlProcessingFailureKind::UnsupportedXmlVersion`] from malformed syntax.
fn is_syntactic_xml_version_num(version: &str) -> bool {
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

const fn hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

/// Validates an XML fragment (zero, one, or multiple top-level elements/nodes) directly via
/// [`Utf8TokenReader::for_fragment`] without allocating a synthetic wrapper element.
///
/// Always enforces `allow_dtd = false` and exact `options.max_depth` (no `+1` wrapper offset).
pub fn validate_xml_fragment(
    fragment: &str,
    options: Utf8XmlReaderOptions,
) -> Result<(), XmlProcessingError> {
    let mut reader = Utf8TokenReader::for_fragment(fragment, options)?;
    while reader.read_token()?.is_some() {}
    Ok(())
}

/// Streams a validated XML fragment directly into a [`crate::writer::Utf8XmlWriter`] without
/// allocating a synthetic wrapper element.
///
/// Always enforces `allow_dtd = false`, rejects XML declarations and processing instructions
/// with [`XmlProcessingFailureKind::MalformedXml`], omits comments, and replays start/end
/// elements, namespace declarations, attributes, text, and CDATA with lazy unescaping.
///
/// # Security / Signature Warning
///
/// Re-serializing an **already-signed** XML fragment (such as a signed SAML 2.0 assertion or
/// XMLDSig subtree) through [`crate::writer::Utf8XmlWriter`] can normalize attribute quoting,
/// empty-element syntax (`<a/>` vs `<a></a>`), or comments and **invalidate enveloped XMLDSig
/// signatures**. To embed an already-signed fragment byte-for-byte safely, validate it with
/// [`validate_xml_fragment`] and write the original slice via
/// [`crate::writer::Utf8XmlWriter::write_raw_xml`] instead.
pub fn replay_xml_fragment(
    fragment: &str,
    options: Utf8XmlReaderOptions,
    writer: &mut crate::writer::Utf8XmlWriter,
) -> Result<(), XmlProcessingError> {
    let mut reader = Utf8TokenReader::for_fragment(fragment, options)?;
    let mut scratch = ScrubbedString::new();
    while let Some(tok) = reader.read_token()? {
        match tok {
            XmlToken::XmlDeclaration { .. } | XmlToken::ProcessingInstruction { .. } => {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            XmlToken::Comment { .. } => {}
            XmlToken::StartElement { qname, .. } => {
                writer.write_start_element(qname)?;
                while let Some(st) = reader.next_start_tag_token()? {
                    match st {
                        XmlToken::NamespaceDecl {
                            prefix,
                            raw_uri,
                            is_escaped,
                        } => {
                            if is_escaped {
                                scratch.scrub_clear();
                                unescape_attr_into(raw_uri, options.version, &mut scratch)?;
                                writer.write_namespace_decl(prefix, scratch.as_str())?;
                            } else {
                                writer.write_namespace_decl(prefix, raw_uri)?;
                            }
                        }
                        XmlToken::Attribute {
                            qname: aqname,
                            raw_value,
                            is_escaped,
                            ..
                        } => {
                            if is_escaped {
                                scratch.scrub_clear();
                                unescape_attr_into(raw_value, options.version, &mut scratch)?;
                                writer.write_attribute(aqname, scratch.as_str())?;
                            } else {
                                writer.write_attribute(aqname, raw_value)?;
                            }
                        }
                        _ => {}
                    }
                }
            }
            XmlToken::EndElement { .. } => {
                writer.write_end_element()?;
            }
            XmlToken::Text { raw, is_escaped } => {
                if is_escaped {
                    scratch.scrub_clear();
                    unescape_text_into(raw, options.version, &mut scratch)?;
                    writer.write_text(scratch.as_str())?;
                } else {
                    writer.write_text(raw)?;
                }
            }
            XmlToken::CData { raw, is_escaped } => {
                if is_escaped {
                    scratch.scrub_clear();
                    normalize_eol_into(raw, options.version, &mut scratch);
                    writer.write_cdata(scratch.as_str())?;
                } else {
                    writer.write_cdata(raw)?;
                }
            }
            XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
        }
    }
    Ok(())
}
