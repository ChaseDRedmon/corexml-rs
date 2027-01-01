//! Tier-1 zero-copy single-pass UTF-8 XML reader for `#[derive(XmlDeserialize)]` fast paths.
//!
//! Handles optional XML 1.0 declarations, default namespaces (`xmlns="..."` / `xmlns=""`),
//! `xmlns:xsi` + `xsi:nil`, inline pairwise attribute duplicate checks, and zero-copy borrowed
//! scalar parsing directly from `&'a str`. Cleanly declines (`Ok(None)` / `Decline`) to the
//! Tier-2 [`crate::XmlReadSession`] when encountering rare constructs such as `xml:space`,
//! non-`xsi` prefixes, comments, CDATA, or allowed processing instructions.

use corexml_core::scan::{
    is_all_xml_whitespace_bytes, is_valid_ef_sequence, scan_ascii_qname, scan_read_attr_xml10,
    scan_read_text_xml10, scan_xml10_whitespace,
};
use corexml_core::{
    ScrubbedString, XmlProcessingFailureKind, XmlVersion, detect_encoding, is_valid_xml_10_char,
    is_valid_xml_enc_name, parse_xsi_nil, unescape_attr_into, unescape_text_into,
};
use zeroize::Zeroizing;

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::options::XmlSerializerOptions;
use crate::session::XSI_NS_URI;

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";
const PAIRWISE_DUP_CAP: usize = 32;

#[allow(clippy::indexing_slicing)]
const fn build_plain_text_ascii_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut b = 0x20usize;
    while b <= 0x7F {
        lut[b] = 1;
        b += 1;
    }
    lut[b'\n' as usize] = 1;
    lut[b'\t' as usize] = 1;
    lut[b'<' as usize] = 0;
    lut[b'&' as usize] = 0;
    lut[b']' as usize] = 0;
    lut
}

const PLAIN_TEXT_ASCII_LUT: [u8; 256] = build_plain_text_ascii_lut();

/// Borrowed non-declaration attribute recorded on the current start tag.
#[derive(Debug, Clone, Copy)]
pub struct FastAttr<'a> {
    /// Attribute local name slice inside the input document.
    pub local_name: &'a str,
    /// `true` if this attribute belongs to the `xsi` namespace.
    pub is_xsi: bool,
    /// Raw attribute value slice inside the input document.
    pub raw_value: &'a str,
    /// `true` if `raw_value` needs unescaping/attribute-EOL normalization.
    pub is_escaped: bool,
}

/// Start-tag snapshot produced by [`FastXmlReader::read_start_tag`].
#[derive(Debug, Clone, Copy)]
pub struct FastStartTag<'a> {
    /// Element local name slice.
    pub local_name: &'a str,
    /// Effective default namespace URI inside this element's scope.
    pub default_ns_in_scope: Option<&'a str>,
    /// Whether `xsi` prefix is bound to [`XSI_NS_URI`] inside this element's scope.
    pub xsi_bound_in_scope: bool,
    /// Whether the element was self-closing (`/>`).
    pub is_empty: bool,
    /// Whether `xsi:nil="true"` / `xsi:nil="1"` was present.
    pub is_nil: bool,
    /// Whether at least one ordinary (non-`xmlns`, non-`xsi`) attribute was present.
    pub has_attrs: bool,
}

/// Outcome of reading a root start tag or child element start tag.
#[derive(Debug, Clone, Copy)]
pub enum FastStartOutcome<'a> {
    /// Parsed cleanly on Tier 1.
    Start(FastStartTag<'a>),
    /// Encountered a construct routed to Tier 2 (`xml:space`, prefix, comment, etc.).
    Decline,
}

/// Outcome of reading the next item inside an open element body.
#[derive(Debug, Clone, Copy)]
pub enum FastChildOutcome<'a> {
    /// Nested child element start tag.
    StartElement(FastStartTag<'a>),
    /// Raw character data slice (`is_escaped` indicates whether unescaping/EOL norm is needed).
    Text {
        /// Raw slice inside the input document.
        raw: &'a str,
        /// Whether `&` or `\r` was encountered.
        is_escaped: bool,
    },
    /// Matching closing tag for the current open element (already consumed).
    EndElement,
    /// Encountered a construct routed to Tier 2.
    Decline,
}

/// Tier-1 zero-copy single-pass UTF-8 XML reader.
#[derive(Debug)]
pub struct FastXmlReader<'a> {
    input: &'a str,
    pos: usize,
    options: &'a XmlSerializerOptions,
    depth: usize,
    elements_seen: usize,
    attrs: Vec<FastAttr<'a>>,
    scratch: ScrubbedString,
}

impl<'a> FastXmlReader<'a> {
    /// Opens a Tier-1 fast reader over raw UTF-8 XML bytes.
    #[inline]
    pub fn new(
        utf8_xml: &'a [u8],
        options: &'a XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML input exceeds max_document_bytes.",
            ));
        }
        let detected = detect_encoding(utf8_xml);
        if detected.is_utf16() || detected.is_utf32() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "UTF-16/UTF-32 byte order mark is not supported by Utf8XmlReader.",
            ));
        }
        let stripped = utf8_xml
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(utf8_xml);
        if stripped.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Duplicate UTF-8 byte order mark.",
            ));
        }
        let input = std::str::from_utf8(stripped).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Invalid UTF-8 byte sequence.",
            )
        })?;
        Ok(Self {
            input,
            pos: 0,
            options,
            depth: 0,
            elements_seen: 0,
            attrs: Vec::new(),
            scratch: ScrubbedString::new(),
        })
    }

    /// Returns the active [`XmlSerializerOptions`].
    #[must_use]
    #[inline]
    pub const fn options(&self) -> &'a XmlSerializerOptions {
        self.options
    }

    #[inline]
    pub(crate) const fn validated_str(&self) -> &'a str {
        self.input
    }

    /// Returns the ordinary (non-`xmlns`, non-`xsi`) attributes of the most recently parsed start tag.
    #[must_use]
    #[inline]
    pub fn attrs(&self) -> &[FastAttr<'a>] {
        self.attrs.as_slice()
    }

    /// Returns the normalized attribute value string for `attr`, borrowing zero-copy when
    /// `!attr.is_escaped` or unescaping into internal scratch memory otherwise.
    #[inline]
    pub fn attr_value<'b>(&'b mut self, attr: FastAttr<'a>) -> Result<&'b str, XmlSerializerError> {
        if !attr.is_escaped {
            return Ok(attr.raw_value);
        }
        self.scratch.scrub_clear();
        unescape_attr_into(attr.raw_value, XmlVersion::Xml10, &mut self.scratch)?;
        Ok(self.scratch.as_str())
    }

    /// Unescapes (or borrows directly) a raw text slice into `self.scratch`, checking `max_text_bytes`.
    #[inline]
    pub fn normalize_text<'b>(
        &'b mut self,
        raw: &'a str,
        is_escaped: bool,
    ) -> Result<&'b str, XmlSerializerError> {
        if !is_escaped {
            if raw.len() > self.options.max_text_bytes {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::LimitExceeded,
                    "Element text exceeds max_text_bytes.",
                ));
            }
            return Ok(raw);
        }
        self.scratch.scrub_clear();
        unescape_text_into(raw, XmlVersion::Xml10, &mut self.scratch)?;
        if self.scratch.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        Ok(self.scratch.as_str())
    }

    /// Parses optional leading XML 1.0 declaration and whitespace up to the root `<` tag.
    ///
    /// Returns `Ok(false)` to decline cleanly to Tier 2 (e.g. comment or permitted PI in prolog).
    pub fn skip_prolog_to_root(&mut self) -> Result<bool, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        if bytes.starts_with(b"<?xml")
            && bytes
                .get(5)
                .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            && !self.parse_xml_decl()?
        {
            return Ok(false);
        }
        self.skip_ws();
        let rem = self.remaining_bytes();
        if rem.is_empty() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::MissingRequiredMember,
                "Unexpected end of XML input before root element.",
            ));
        }
        if rem.starts_with(b"<!DOCTYPE") {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::DtdProhibited,
                "DTD processing is prohibited.",
            ));
        }
        if rem.starts_with(b"<!--") {
            return Ok(false);
        }
        if rem.starts_with(b"<?") {
            if self.options.reject_processing_instructions {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::ProcessingInstructionProhibited,
                    "XML processing instructions are prohibited.",
                ));
            }
            return Ok(false);
        }
        if rem.first() != Some(&b'<') {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Malformed XML before root element.",
            ));
        }
        Ok(true)
    }

    /// Verifies that only XML 1.0 whitespace follows the closing root tag.
    #[inline]
    pub fn verify_epilog(&mut self) -> Result<bool, XmlSerializerError> {
        self.skip_ws();
        let rem = self.remaining_bytes();
        if rem.is_empty() {
            return Ok(true);
        }
        if rem.starts_with(b"<!--") {
            return Ok(false);
        }
        if rem.starts_with(b"<?") {
            if self.options.reject_processing_instructions {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::ProcessingInstructionProhibited,
                    "XML processing instructions are prohibited.",
                ));
            }
            return Ok(false);
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected trailing data after root XML element.",
        ))
    }

    /// Reads an opening start tag starting at `self.pos` (`'<'`).
    #[inline]
    pub fn read_start_tag(
        &mut self,
        parent_default_ns: Option<&'a str>,
        parent_xsi_bound: bool,
    ) -> Result<FastStartOutcome<'a>, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        if bytes.get(self.pos) != Some(&b'<') {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Expected '<' starting XML element.",
            ));
        }
        let name_start = self.pos.saturating_add(1);
        let name_rem = bytes.get(name_start..).unwrap_or(&[]);
        let (name_len, colon, needs_unicode) = scan_ascii_qname(name_rem);
        if needs_unicode || colon.is_some() || name_len == 0 {
            return Ok(FastStartOutcome::Decline);
        }
        if name_len > 4096 {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "XML element name exceeds maximum length.",
            ));
        }
        let local_name = self
            .input
            .get(name_start..name_start.saturating_add(name_len))
            .ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Truncated start tag.",
                )
            })?;

        let after_name = name_start.saturating_add(name_len);
        let next_b = bytes.get(after_name).copied();

        if next_b == Some(b'>') {
            self.charge_element_and_depth()?;
            self.pos = after_name.saturating_add(1);
            if !self.attrs.is_empty() {
                #[allow(clippy::disallowed_methods)]
                self.attrs.clear();
            }
            return Ok(FastStartOutcome::Start(FastStartTag {
                local_name,
                default_ns_in_scope: parent_default_ns,
                xsi_bound_in_scope: parent_xsi_bound,
                is_empty: false,
                is_nil: false,
                has_attrs: false,
            }));
        }
        if next_b == Some(b'/') && bytes.get(after_name.saturating_add(1)) == Some(&b'>') {
            self.charge_element_and_depth()?;
            self.pos = after_name.saturating_add(2);
            if !self.attrs.is_empty() {
                #[allow(clippy::disallowed_methods)]
                self.attrs.clear();
            }
            return Ok(FastStartOutcome::Start(FastStartTag {
                local_name,
                default_ns_in_scope: parent_default_ns,
                xsi_bound_in_scope: parent_xsi_bound,
                is_empty: true,
                is_nil: false,
                has_attrs: false,
            }));
        }

        self.read_start_tag_with_attrs(local_name, after_name, parent_default_ns, parent_xsi_bound)
    }

    fn read_start_tag_with_attrs(
        &mut self,
        local_name: &'a str,
        after_name: usize,
        parent_default_ns: Option<&'a str>,
        parent_xsi_bound: bool,
    ) -> Result<FastStartOutcome<'a>, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        self.pos = after_name;
        if !self.attrs.is_empty() {
            #[allow(clippy::disallowed_methods)]
            self.attrs.clear();
        }

        let mut default_ns = parent_default_ns;
        let mut xsi_bound = parent_xsi_bound;
        let mut saw_default_ns = false;
        let mut saw_xmlns_xsi = false;
        let mut raw_nil: Option<(&'a str, bool)> = None;
        let mut ns_count = 0usize;

        loop {
            let ws = scan_xml10_whitespace(self.remaining_bytes());
            self.pos = self.pos.saturating_add(ws);
            let Some(&b0) = bytes.get(self.pos) else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Unterminated XML start tag.",
                ));
            };
            let is_empty = if b0 == b'>' {
                self.pos = self.pos.saturating_add(1);
                false
            } else if b0 == b'/' {
                if bytes.get(self.pos.saturating_add(1)) != Some(&b'>') {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Expected '>' after '/' in start tag.",
                    ));
                }
                self.pos = self.pos.saturating_add(2);
                true
            } else {
                if ws == 0 {
                    return Ok(FastStartOutcome::Decline);
                }
                let attr_rem = self.remaining_bytes();
                let (alen, acolon, aneeds) = scan_ascii_qname(attr_rem);
                if aneeds || alen == 0 || alen > 4096 {
                    return Ok(FastStartOutcome::Decline);
                }
                let a_start = self.pos;
                let a_qname = self
                    .input
                    .get(a_start..a_start.saturating_add(alen))
                    .ok_or_else(|| {
                        XmlSerializerError::new(
                            XmlSerializerErrorKind::XmlProcessing,
                            "Truncated attribute name.",
                        )
                    })?;
                self.pos = a_start.saturating_add(alen);
                self.skip_ws();
                if bytes.get(self.pos) != Some(&b'=') {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Expected '=' after XML attribute name.",
                    ));
                }
                self.pos = self.pos.saturating_add(1);
                self.skip_ws();
                let (raw_val, is_escaped) = match self.read_attr_value_raw()? {
                    Some(v) => v,
                    None => return Ok(FastStartOutcome::Decline),
                };

                if acolon.is_none() {
                    if a_qname == "xmlns" {
                        if saw_default_ns || is_escaped {
                            return Ok(FastStartOutcome::Decline);
                        }
                        if raw_val == XML_NS_URI || raw_val == XMLNS_NS_URI {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::XmlProcessing,
                                "Reserved namespace URI cannot be bound to default namespace.",
                            ));
                        }
                        saw_default_ns = true;
                        ns_count = ns_count.saturating_add(1);
                        default_ns = (!raw_val.is_empty()).then_some(raw_val);
                        continue;
                    }
                    if self.attrs.len() >= self.options.max_attributes_per_element {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::XmlProcessing,
                            "XML attribute count exceeds max_attributes_per_element.",
                        ));
                    }
                    if self.attrs.len() >= PAIRWISE_DUP_CAP {
                        return Ok(FastStartOutcome::Decline);
                    }
                    for existing in &self.attrs {
                        if !existing.is_xsi && existing.local_name == a_qname {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::XmlProcessing,
                                "Duplicate XML attribute.",
                            ));
                        }
                    }
                    self.attrs.push(FastAttr {
                        local_name: a_qname,
                        is_xsi: false,
                        raw_value: raw_val,
                        is_escaped,
                    });
                    continue;
                }

                // Prefixed attributes: only `xmlns:xsi` and `xsi:nil` / `xsi:type` stay on Tier 1.
                if a_qname == "xmlns:xsi" {
                    if saw_xmlns_xsi || is_escaped || raw_val != XSI_NS_URI {
                        return Ok(FastStartOutcome::Decline);
                    }
                    saw_xmlns_xsi = true;
                    xsi_bound = true;
                    ns_count = ns_count.saturating_add(1);
                    continue;
                }
                if a_qname == "xsi:nil" {
                    if raw_nil.is_some() {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::XmlProcessing,
                            "Duplicate xsi:nil attribute.",
                        ));
                    }
                    raw_nil = Some((raw_val, is_escaped));
                    continue;
                }
                // `xml:space` or any other prefixed attribute declines cleanly to Tier 2.
                return Ok(FastStartOutcome::Decline);
            };

            // Start tag closed (`>` or `/>`).
            let _ = ns_count;
            let mut is_nil = false;
            if let Some((nil_raw, nil_esc)) = raw_nil {
                if !xsi_bound || nil_esc {
                    return Ok(FastStartOutcome::Decline);
                }
                is_nil = parse_xsi_nil(nil_raw).map_err(|_| {
                    XmlSerializerError::new(
                        XmlSerializerErrorKind::NilViolation,
                        "Invalid xsi:nil lexical value.",
                    )
                })?;
            }
            self.charge_element_and_depth()?;
            return Ok(FastStartOutcome::Start(FastStartTag {
                local_name,
                default_ns_in_scope: default_ns,
                xsi_bound_in_scope: xsi_bound,
                is_empty,
                is_nil,
                has_attrs: !self.attrs.is_empty(),
            }));
        }
    }

    #[inline]
    fn read_attr_value_raw(&mut self) -> Result<Option<(&'a str, bool)>, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        let quote = match bytes.get(self.pos).copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Expected quote starting XML attribute value.",
                ));
            }
        };
        self.pos = self.pos.saturating_add(1);
        let start = self.pos;
        let mut is_escaped = false;

        while self.pos < bytes.len() {
            let Some(rem) = bytes.get(self.pos..) else {
                break;
            };
            let plain = scan_read_attr_xml10(rem, quote);
            if plain > 0 {
                self.pos = self.pos.saturating_add(plain);
            }
            let Some(&b) = bytes.get(self.pos) else {
                break;
            };
            if b == quote {
                let raw = self.input.get(start..self.pos).ok_or_else(|| {
                    XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Truncated attribute.",
                    )
                })?;
                self.pos = self.pos.saturating_add(1);
                return Ok(Some((raw, is_escaped)));
            }
            if b == b'<' {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Illegal '<' in XML attribute value.",
                ));
            }
            if b == b'&' {
                is_escaped = true;
                // Let Tier 2 handle references inside attributes for rare paths, or validate inline.
                let after = self.pos.saturating_add(1);
                let after_rem = bytes.get(after..).unwrap_or(&[]);
                let Ok(used) = validate_ref_fast(after_rem) else {
                    return Ok(None);
                };
                self.pos = after.saturating_add(used);
                continue;
            }
            if matches!(b, b'\r' | b'\n' | b'\t') {
                is_escaped = true;
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if b == 0xEF {
                if !is_valid_ef_sequence(bytes, self.pos) {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Illegal XML 1.0 character in attribute.",
                    ));
                }
                self.pos = self.pos.saturating_add(3);
                continue;
            }
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Illegal XML 1.0 character in attribute.",
            ));
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unterminated XML attribute value.",
        ))
    }

    /// Reads the next child element start tag, text run, or closing `</parent_tag>` inside an
    /// open element body.
    #[inline]
    pub fn read_next_child_or_end(
        &mut self,
        parent_tag: &str,
        parent_default_ns: Option<&'a str>,
        parent_xsi_bound: bool,
    ) -> Result<FastChildOutcome<'a>, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        loop {
            let ws = scan_xml10_whitespace(self.remaining_bytes());
            if ws > 0 {
                self.pos = self.pos.saturating_add(ws);
            }
            let Some(&b0) = bytes.get(self.pos) else {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Unexpected EOF inside XML element.",
                ));
            };
            if b0 == b'<' {
                let b1 = bytes.get(self.pos.saturating_add(1)).copied();
                if b1 == Some(b'/') {
                    if self.consume_end_tag(parent_tag)? {
                        return Ok(FastChildOutcome::EndElement);
                    }
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Mismatched closing XML tag.",
                    ));
                }
                if b1 == Some(b'!') {
                    if self.remaining_bytes().starts_with(b"<!DOCTYPE") {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::DtdProhibited,
                            "DTD processing is prohibited.",
                        ));
                    }
                    return Ok(FastChildOutcome::Decline);
                }
                if b1 == Some(b'?') {
                    if self.options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                    return Ok(FastChildOutcome::Decline);
                }
                return match self.read_start_tag(parent_default_ns, parent_xsi_bound)? {
                    FastStartOutcome::Start(tag) => Ok(FastChildOutcome::StartElement(tag)),
                    FastStartOutcome::Decline => Ok(FastChildOutcome::Decline),
                };
            }

            let Some((raw, is_escaped)) = self.scan_text_run()? else {
                return Ok(FastChildOutcome::Decline);
            };
            if !raw.is_empty() {
                return Ok(FastChildOutcome::Text { raw, is_escaped });
            }
        }
    }

    /// Reads the entire text content of a scalar element and consumes its closing `</close_tag>`.
    ///
    /// Returns `Ok(Some(slice))` borrowing directly from the input document when unescaped, or
    /// from `self.scratch` when entities/CR were expanded; returns `Ok(None)` to decline to Tier 2.
    #[inline]
    pub fn read_scalar_text_and_close<'b>(
        &'b mut self,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<&'b str>, XmlSerializerError> {
        if is_empty {
            self.depth = self.depth.saturating_sub(1);
            return Ok(Some(""));
        }
        let max_bytes = self.options.max_text_bytes;
        let start = self.pos;
        let bytes = self.input.as_bytes();
        let rem = bytes.get(start..).unwrap_or(&[]);
        let plain = scan_read_text_xml10_short_first(rem);
        let stop_pos = start.saturating_add(plain);
        if bytes.get(stop_pos) == Some(&b'<') {
            self.pos = stop_pos;
            if !self.after_scalar_text_close(close_tag)? {
                return Ok(None);
            }
            if plain > max_bytes {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::LimitExceeded,
                    "Element text exceeds max_text_bytes.",
                ));
            }
            let raw = self.input.get(start..stop_pos).ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Truncated XML text.",
                )
            })?;
            return Ok(Some(raw));
        }
        if plain > max_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        self.scratch.scrub_clear();
        if plain > 0
            && let Some(leading) = self.input.get(start..stop_pos)
        {
            self.scratch.push_str(leading);
        }
        self.pos = stop_pos;
        let mut scratch = std::mem::take(&mut self.scratch);
        let ok = self.decode_escaped_text_until_lt(&mut scratch, max_bytes);
        self.scratch = scratch;
        if !ok? {
            return Ok(None);
        }
        if !self.after_scalar_text_close(close_tag)? {
            return Ok(None);
        }
        Ok(Some(self.scratch.as_str()))
    }

    /// Reads a scalar element directly into an owned `String` (single allocation even when escaped).
    #[inline]
    pub fn read_string_and_close(
        &mut self,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<String>, XmlSerializerError> {
        if is_empty {
            self.depth = self.depth.saturating_sub(1);
            return Ok(Some(String::new()));
        }
        let max_bytes = self.options.max_text_bytes;
        let start = self.pos;
        let bytes = self.input.as_bytes();
        let rem = bytes.get(start..).unwrap_or(&[]);
        let plain = scan_read_text_xml10_short_first(rem);
        let stop_pos = start.saturating_add(plain);
        if bytes.get(stop_pos) == Some(&b'<') {
            self.pos = stop_pos;
            if !self.after_scalar_text_close(close_tag)? {
                return Ok(None);
            }
            if plain > max_bytes {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::LimitExceeded,
                    "Element text exceeds max_text_bytes.",
                ));
            }
            let raw = self.input.get(start..stop_pos).ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Truncated XML text.",
                )
            })?;
            return Ok(Some(raw.to_owned()));
        }
        if plain > max_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        let mut out = String::with_capacity(plain.saturating_add(64).min(max_bytes));
        if plain > 0
            && let Some(leading) = self.input.get(start..stop_pos)
        {
            out.push_str(leading);
        }
        self.pos = stop_pos;
        if !self.decode_escaped_text_until_lt(&mut out, max_bytes)? {
            return Ok(None);
        }
        if !self.after_scalar_text_close(close_tag)? {
            return Ok(None);
        }
        Ok(Some(out))
    }

    /// Reads a scalar element directly into a [`ScrubbedString`] (single allocation).
    #[inline]
    pub fn read_scrubbed_string_and_close(
        &mut self,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<ScrubbedString>, XmlSerializerError> {
        if is_empty {
            self.depth = self.depth.saturating_sub(1);
            return Ok(Some(ScrubbedString::new()));
        }
        let max_bytes = self.options.max_text_bytes;
        let start = self.pos;
        let bytes = self.input.as_bytes();
        let rem = bytes.get(start..).unwrap_or(&[]);
        let plain = scan_read_text_xml10_short_first(rem);
        let stop_pos = start.saturating_add(plain);
        if bytes.get(stop_pos) == Some(&b'<') {
            self.pos = stop_pos;
            if !self.after_scalar_text_close(close_tag)? {
                return Ok(None);
            }
            if plain > max_bytes {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::LimitExceeded,
                    "Element text exceeds max_text_bytes.",
                ));
            }
            let raw = self.input.get(start..stop_pos).ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Truncated XML text.",
                )
            })?;
            let mut out = ScrubbedString::with_capacity(raw.len());
            out.push_str(raw);
            return Ok(Some(out));
        }
        if plain > max_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        let mut out = ScrubbedString::with_capacity(plain.saturating_add(64).min(max_bytes));
        if plain > 0
            && let Some(leading) = self.input.get(start..stop_pos)
        {
            out.push_str(leading);
        }
        self.pos = stop_pos;
        if !self.decode_escaped_text_until_lt(&mut out, max_bytes)? {
            return Ok(None);
        }
        if !self.after_scalar_text_close(close_tag)? {
            return Ok(None);
        }
        Ok(Some(out))
    }

    #[inline(never)]
    fn decode_escaped_text_until_lt(
        &mut self,
        out: &mut impl FastTextSink,
        max_bytes: usize,
    ) -> Result<bool, XmlSerializerError> {
        let mut stage = Zeroizing::new([0u8; 64]);
        match self.decode_escaped_text_stage::<64, true>(out, max_bytes, &mut stage)? {
            DecodeStageOutcome::Done => Ok(true),
            DecodeStageOutcome::Declined => Ok(false),
            DecodeStageOutcome::Full => self.decode_escaped_text_long(out, max_bytes),
        }
    }

    #[inline(never)]
    fn decode_escaped_text_long(
        &mut self,
        out: &mut impl FastTextSink,
        max_bytes: usize,
    ) -> Result<bool, XmlSerializerError> {
        out.reserve(1024.min(max_bytes.saturating_sub(out.byte_len())));
        let mut stage = Zeroizing::new([0u8; 512]);
        match self.decode_escaped_text_stage::<512, false>(out, max_bytes, &mut stage)? {
            DecodeStageOutcome::Done => Ok(true),
            DecodeStageOutcome::Declined | DecodeStageOutcome::Full => Ok(false),
        }
    }

    fn decode_escaped_text_stage<const N: usize, const RETURN_ON_FULL: bool>(
        &mut self,
        out: &mut impl FastTextSink,
        max_bytes: usize,
        stage: &mut [u8; N],
    ) -> Result<DecodeStageOutcome, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        let flush_at = N.saturating_sub(8);
        let mut w = 0usize;
        let mut pos = self.pos;

        while let Some(&b) = bytes.get(pos) {
            if w >= flush_at {
                if let Err(err) = flush_fast_stage(stage, &mut w, out, max_bytes) {
                    self.pos = pos;
                    return Err(err);
                }
                if RETURN_ON_FULL {
                    self.pos = pos;
                    return Ok(DecodeStageOutcome::Full);
                }
            }
            if PLAIN_TEXT_ASCII_LUT
                .get(usize::from(b))
                .copied()
                .unwrap_or(0)
                != 0
            {
                if let Some(slot) = stage.get_mut(w) {
                    *slot = b;
                }
                w += 1;
                pos = pos.saturating_add(1);
                continue;
            }
            if b == b'&' {
                let after = pos.saturating_add(1);
                let after_rem = bytes.get(after..).unwrap_or(&[]);
                let Ok((ch, used)) = decode_ref_fast(after_rem) else {
                    self.pos = pos;
                    return Ok(DecodeStageOutcome::Declined);
                };
                if let Some(slot) = stage.get_mut(w) {
                    *slot = ch;
                }
                w += 1;
                pos = after.saturating_add(used);
                continue;
            }
            if b == b'<' {
                break;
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
                continue;
            }
            if b == b']' {
                let mut count = 0usize;
                while bytes.get(pos) == Some(&b']') {
                    if w >= flush_at {
                        if let Err(err) = flush_fast_stage(stage, &mut w, out, max_bytes) {
                            self.pos = pos;
                            return Err(err);
                        }
                        if RETURN_ON_FULL {
                            self.pos = pos;
                            return Ok(DecodeStageOutcome::Full);
                        }
                    }
                    if let Some(slot) = stage.get_mut(w) {
                        *slot = b']';
                    }
                    w += 1;
                    pos = pos.saturating_add(1);
                    count = count.saturating_add(1);
                }
                if count >= 2 && bytes.get(pos) == Some(&b'>') {
                    self.pos = pos;
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Literal ']]>' is prohibited in XML character data.",
                    ));
                }
                continue;
            }
            if b < 0x20 {
                self.pos = pos;
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Illegal XML 1.0 character in element text.",
                ));
            }
            if b == 0xEF {
                if !is_valid_ef_sequence(bytes, pos) {
                    self.pos = pos;
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Illegal XML 1.0 character in element text.",
                    ));
                }
                let end_in = pos.saturating_add(3);
                if let Some(seq) = bytes.get(pos..end_in) {
                    let end_out = w.saturating_add(3);
                    if let Some(dst) = stage.get_mut(w..end_out) {
                        dst.copy_from_slice(seq);
                        w = end_out;
                    }
                }
                pos = end_in;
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
                self.pos = pos;
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Truncated UTF-8 sequence in element text.",
                ));
            };
            let end_out = w.saturating_add(clen);
            if let Some(dst) = stage.get_mut(w..end_out) {
                dst.copy_from_slice(seq);
                w = end_out;
            }
            pos = end_in;
        }
        self.pos = pos;
        flush_fast_stage(stage, &mut w, out, max_bytes)?;
        Ok(DecodeStageOutcome::Done)
    }

    /// Verifies that a nilled element contains only optional XML whitespace before its close tag.
    pub fn verify_nil_empty(
        &mut self,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<bool, XmlSerializerError> {
        if is_empty {
            self.depth = self.depth.saturating_sub(1);
            return Ok(true);
        }
        self.skip_ws();
        let rem = self.remaining_bytes();
        if rem.starts_with(b"</") {
            if !self.consume_end_tag(close_tag)? {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Mismatched closing tag on nilled element.",
                ));
            }
            return Ok(true);
        }
        if rem.starts_with(b"<!--") || rem.starts_with(b"<?") || rem.starts_with(b"<![CDATA[") {
            return Ok(false);
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::NilViolation,
            "Nilled element (xsi:nil='true') must not contain child elements or non-whitespace text.",
        ))
    }

    /// Skips an unmapped element subtree on Tier 1 while enforcing depth, element, DTD, and PI rules.
    pub fn skip_element_fast(
        &mut self,
        tag_name: &str,
        is_empty: bool,
        default_ns: Option<&'a str>,
        xsi_bound: bool,
    ) -> Result<bool, XmlSerializerError> {
        if is_empty {
            self.depth = self.depth.saturating_sub(1);
            return Ok(true);
        }
        loop {
            match self.read_next_child_or_end(tag_name, default_ns, xsi_bound)? {
                FastChildOutcome::StartElement(child) => {
                    if !self.skip_element_fast(
                        child.local_name,
                        child.is_empty,
                        child.default_ns_in_scope,
                        child.xsi_bound_in_scope,
                    )? {
                        return Ok(false);
                    }
                }
                FastChildOutcome::Text { .. } => {}
                FastChildOutcome::EndElement => return Ok(true),
                FastChildOutcome::Decline => return Ok(false),
            }
        }
    }

    /// Decrements depth on exit from a self-closing element (`/>`).
    #[inline]
    pub fn finish_empty_element(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Checks whether `raw` contains only XML 1.0 whitespace.
    #[must_use]
    #[inline]
    pub fn is_all_whitespace(raw: &str) -> bool {
        is_all_xml_whitespace_bytes(raw.as_bytes())
    }

    #[inline]
    fn after_scalar_text_close(&mut self, close_tag: &str) -> Result<bool, XmlSerializerError> {
        let rem = self.remaining_bytes();
        if rem.starts_with(b"</") {
            if !self.consume_end_tag(close_tag)? {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Mismatched closing XML tag on scalar element.",
                ));
            }
            return Ok(true);
        }
        if rem.starts_with(b"<!--") || rem.starts_with(b"<![CDATA[") || rem.starts_with(b"<?") {
            return Ok(false);
        }
        if rem.first() == Some(&b'<') {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Unexpected child element inside scalar XML element.",
            ));
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unexpected EOF while reading scalar XML element.",
        ))
    }

    #[inline]
    fn consume_end_tag(&mut self, expected: &str) -> Result<bool, XmlSerializerError> {
        let start = self.pos.saturating_add(2); // skip "</"
        let bytes = self.input.as_bytes();
        let after_name = start.saturating_add(expected.len());
        let Some(name_slice) = bytes.get(start..after_name) else {
            return Ok(false);
        };
        if name_slice != expected.as_bytes() {
            return Ok(false);
        }
        let mut cursor = after_name;
        if bytes.get(cursor) == Some(&b'>') {
            self.pos = cursor.saturating_add(1);
            self.depth = self.depth.saturating_sub(1);
            return Ok(true);
        }
        let ws = scan_xml10_whitespace(bytes.get(cursor..).unwrap_or(&[]));
        cursor = cursor.saturating_add(ws);
        if bytes.get(cursor) == Some(&b'>') {
            self.pos = cursor.saturating_add(1);
            self.depth = self.depth.saturating_sub(1);
            return Ok(true);
        }
        Ok(false)
    }

    #[inline]
    fn scan_text_run(&mut self) -> Result<Option<(&'a str, bool)>, XmlSerializerError> {
        let bytes = self.input.as_bytes();
        let start = self.pos;
        let mut is_escaped = false;

        while self.pos < bytes.len() {
            let Some(rem) = bytes.get(self.pos..) else {
                break;
            };
            let plain = scan_read_text_xml10_short_first(rem);
            if plain > 0 {
                self.pos = self.pos.saturating_add(plain);
            }
            let Some(&b) = bytes.get(self.pos) else {
                break;
            };
            if b == b'<' {
                break;
            }
            if b == b'&' {
                is_escaped = true;
                let after = self.pos.saturating_add(1);
                let after_rem = bytes.get(after..).unwrap_or(&[]);
                let Ok(used) = validate_ref_fast(after_rem) else {
                    return Ok(None);
                };
                self.pos = after.saturating_add(used);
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
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Literal ']]>' is prohibited in XML character data.",
                    ));
                }
                continue;
            }
            if b == 0xEF {
                if !is_valid_ef_sequence(bytes, self.pos) {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Illegal XML 1.0 character in element text.",
                    ));
                }
                self.pos = self.pos.saturating_add(3);
                continue;
            }
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Illegal XML 1.0 character in element text.",
            ));
        }

        let raw = self.input.get(start..self.pos).ok_or_else(|| {
            XmlSerializerError::new(XmlSerializerErrorKind::XmlProcessing, "Truncated XML text.")
        })?;
        Ok(Some((raw, is_escaped)))
    }

    #[inline]
    fn charge_element_and_depth(&mut self) -> Result<(), XmlSerializerError> {
        let next_elems = self.elements_seen.saturating_add(1);
        if next_elems > self.options.max_elements {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML element count exceeds max_elements.",
            ));
        }
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.options.max_depth {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML nesting depth exceeds max_depth.",
            ));
        }
        self.elements_seen = next_elems;
        self.depth = next_depth;
        Ok(())
    }

    fn parse_xml_decl(&mut self) -> Result<bool, XmlSerializerError> {
        self.pos = self.pos.saturating_add(5); // "<?xml"
        if scan_xml10_whitespace(self.remaining_bytes()) == 0 {
            return Ok(false);
        }
        self.skip_ws();
        let Some((name, version)) = self.parse_pseudo_attr()? else {
            return Ok(false);
        };
        if name != "version" {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "XML declaration must begin with version.",
            ));
        }
        let valid_ver = version
            .strip_prefix("1.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            && version != "1.1";
        if !valid_ver {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Unsupported XML version in declaration.",
            ));
        }
        let mut saw_encoding = false;
        let mut saw_standalone = false;
        let mut ws = scan_xml10_whitespace(self.remaining_bytes());
        self.pos = self.pos.saturating_add(ws);
        if self.remaining_bytes().starts_with(b"?>") {
            self.pos = self.pos.saturating_add(2);
            return Ok(true);
        }
        if ws == 0 {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Missing whitespace in XML declaration.",
            ));
        }
        let Some((next_name, next_val)) = self.parse_pseudo_attr()? else {
            return Ok(false);
        };
        match next_name {
            "encoding" => {
                if !is_valid_xml_enc_name(next_val) {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Invalid XML declaration encoding name.",
                    ));
                }
                let ok_enc = next_val.eq_ignore_ascii_case("utf-8")
                    || (next_val.eq_ignore_ascii_case("us-ascii") && self.input.is_ascii());
                if !ok_enc {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Encoding declaration does not match UTF-8 input.",
                    ));
                }
                saw_encoding = true;
            }
            "standalone" => {
                if !matches!(next_val, "yes" | "no") {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::XmlProcessing,
                        "Invalid standalone value in XML declaration.",
                    ));
                }
                saw_standalone = true;
            }
            _ => {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Unexpected pseudo-attribute in XML declaration.",
                ));
            }
        }
        ws = scan_xml10_whitespace(self.remaining_bytes());
        self.pos = self.pos.saturating_add(ws);
        if self.remaining_bytes().starts_with(b"?>") {
            self.pos = self.pos.saturating_add(2);
            return Ok(true);
        }
        if !saw_encoding || saw_standalone || ws == 0 {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Malformed XML declaration.",
            ));
        }
        let Some((last_name, last_val)) = self.parse_pseudo_attr()? else {
            return Ok(false);
        };
        if last_name != "standalone" || !matches!(last_val, "yes" | "no") {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Malformed standalone declaration.",
            ));
        }
        self.skip_ws();
        if !self.remaining_bytes().starts_with(b"?>") {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Unterminated XML declaration.",
            ));
        }
        self.pos = self.pos.saturating_add(2);
        Ok(true)
    }

    fn parse_pseudo_attr(&mut self) -> Result<Option<(&'a str, &'a str)>, XmlSerializerError> {
        let name_start = self.pos;
        while self
            .remaining_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        {
            self.pos = self.pos.saturating_add(1);
        }
        let name = self.input.get(name_start..self.pos).unwrap_or("");
        if name.is_empty() {
            return Ok(None);
        }
        self.skip_ws();
        if self.remaining_bytes().first() != Some(&b'=') {
            return Ok(None);
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let quote = match self.remaining_bytes().first().copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => return Ok(None),
        };
        self.pos = self.pos.saturating_add(1);
        let val_start = self.pos;
        while let Some(ch) = self.input.get(self.pos..).and_then(|s| s.chars().next()) {
            if ch as u32 == u32::from(quote) {
                let val = self.input.get(val_start..self.pos).unwrap_or("");
                self.pos = self.pos.saturating_add(1);
                return Ok(Some((name, val)));
            }
            if !is_valid_xml_10_char(ch) || matches!(ch, '\r' | '\n') {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::XmlProcessing,
                    "Illegal character in XML declaration.",
                ));
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Unterminated XML declaration value.",
        ))
    }

    #[inline]
    fn skip_ws(&mut self) {
        let ws = scan_xml10_whitespace(self.remaining_bytes());
        self.pos = self.pos.saturating_add(ws);
    }

    #[inline]
    fn remaining_bytes(&self) -> &'a [u8] {
        self.input.as_bytes().get(self.pos..).unwrap_or(&[])
    }
}

trait FastTextSink {
    fn byte_len(&self) -> usize;
    fn reserve(&mut self, additional: usize);
    fn push_str(&mut self, s: &str);
}

impl FastTextSink for String {
    #[inline]
    fn byte_len(&self) -> usize {
        self.len()
    }
    #[inline]
    fn reserve(&mut self, additional: usize) {
        self.reserve(additional);
    }
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.push_str(s);
    }
}

impl FastTextSink for ScrubbedString {
    #[inline]
    fn byte_len(&self) -> usize {
        self.len()
    }
    #[inline]
    fn reserve(&mut self, additional: usize) {
        self.reserve(additional);
    }
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.push_str(s);
    }
}

#[derive(Clone, Copy)]
enum DecodeStageOutcome {
    Done,
    Declined,
    Full,
}

#[inline]
fn scan_read_text_xml10_short_first(rem: &[u8]) -> usize {
    let limit = rem.len().min(8);
    let mut i = 0usize;
    while i < limit {
        let b = match rem.get(i) {
            Some(&byte) => byte,
            None => return i,
        };
        let bad = ((b < 0x20) & (b != b'\n') & (b != b'\t'))
            | (b == b'<')
            | (b == b'&')
            | (b == b']')
            | (b == 0xEF);
        if bad {
            return i;
        }
        i += 1;
    }
    if rem.len() <= 8 {
        return i;
    }
    i.saturating_add(scan_read_text_xml10(rem.get(8..).unwrap_or(&[])))
}

#[inline]
fn flush_fast_stage<const N: usize>(
    stage: &[u8; N],
    w: &mut usize,
    out: &mut impl FastTextSink,
    max_bytes: usize,
) -> Result<(), XmlSerializerError> {
    if *w == 0 {
        return Ok(());
    }
    let next = out.byte_len().saturating_add(*w);
    if next > max_bytes {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::LimitExceeded,
            "Element text exceeds max_text_bytes.",
        ));
    }
    if let Some(chunk) = stage.get(..*w)
        && let Ok(s) = std::str::from_utf8(chunk)
    {
        out.push_str(s);
    }
    *w = 0;
    Ok(())
}

#[inline]
fn decode_ref_fast(after_amp: &[u8]) -> Result<(u8, usize), XmlProcessingFailureKind> {
    match after_amp.first().copied() {
        Some(b'a') => {
            if after_amp.starts_with(b"amp;") {
                return Ok((b'&', 4));
            }
            if after_amp.starts_with(b"apos;") {
                return Ok((b'\'', 5));
            }
        }
        Some(b'l') if after_amp.starts_with(b"lt;") => {
            return Ok((b'<', 3));
        }
        Some(b'g') if after_amp.starts_with(b"gt;") => {
            return Ok((b'>', 3));
        }
        Some(b'q') if after_amp.starts_with(b"quot;") => {
            return Ok((b'"', 5));
        }
        _ => {}
    }
    Err(XmlProcessingFailureKind::MalformedXml)
}

#[inline]
fn validate_ref_fast(after_amp: &[u8]) -> Result<usize, XmlProcessingFailureKind> {
    decode_ref_fast(after_amp).map(|(_, used)| used)
}
