//! Zero-`unsafe`, breakout-safe, zero-on-reuse streaming UTF-8 XML 1.0/1.1 writer ported from
//! CoreXml's `Utf8XmlWriter`.

use std::collections::HashSet;

use memchr::memmem;
use zeroize::Zeroize;

use crate::buffer::{ScrubbedBuf, ScrubbedString};
use crate::chars::{
    is_ncname, is_valid_xml_10_char, is_valid_xml_11_char_ref, is_valid_xml_11_raw_char,
    split_qname,
};
use crate::encoding::is_valid_xml_enc_name;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::{Utf8XmlWriterOptions, XmlVersion};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

#[derive(Debug)]
struct WriterElem {
    prefix: Option<String>,
    local_name: String,
    depth: usize,
}

#[derive(Debug)]
struct WriterNsBinding {
    prefix: Option<String>,
    uri: ScrubbedString,
    depth: usize,
}

#[derive(Debug)]
struct PendingAttr {
    prefix: Option<String>,
    local_name: String,
}

/// Zero-`unsafe`, breakout-safe UTF-8 XML writer writing into a [`ScrubbedBuf`].
#[derive(Debug)]
pub struct Utf8XmlWriter {
    buf: ScrubbedBuf,
    options: Utf8XmlWriterOptions,
    stack: Vec<WriterElem>,
    ns_bindings: Vec<WriterNsBinding>,
    current_attrs: Vec<PendingAttr>,
    current_raw_names: HashSet<String>,
    in_start_tag: bool,
    wrote_decl: bool,
    saw_root: bool,
    root_closed: bool,
}

impl Utf8XmlWriter {
    /// Creates a new [`Utf8XmlWriter`] using `options`.
    #[must_use]
    pub fn new(options: Utf8XmlWriterOptions) -> Self {
        Self {
            buf: ScrubbedBuf::new(),
            options,
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            current_attrs: Vec::new(),
            current_raw_names: HashSet::new(),
            in_start_tag: false,
            wrote_decl: false,
            saw_root: false,
            root_closed: false,
        }
    }

    /// Creates a new [`Utf8XmlWriter`] pre-allocated with `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize, options: Utf8XmlWriterOptions) -> Self {
        Self {
            buf: ScrubbedBuf::with_capacity(capacity),
            options,
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            current_attrs: Vec::new(),
            current_raw_names: HashSet::new(),
            in_start_tag: false,
            wrote_decl: false,
            saw_root: false,
            root_closed: false,
        }
    }

    /// Writes a leading XML declaration (`<?xml version="..." ...?>`).
    pub fn write_xml_declaration(
        &mut self,
        encoding: Option<&str>,
        standalone: Option<bool>,
    ) -> Result<(), XmlProcessingError> {
        if !self.buf.is_empty() || self.wrote_decl || self.saw_root {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let ver = match self.options.version {
            XmlVersion::Xml10 => "1.0",
            XmlVersion::Xml11 => "1.1",
        };
        self.buf.extend_from_slice(b"<?xml version=\"");
        self.buf.extend_from_slice(ver.as_bytes());
        self.buf.extend_from_slice(b"\"");
        if let Some(enc) = encoding {
            if !is_valid_xml_enc_name(enc) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            }
            self.buf.extend_from_slice(b" encoding=\"");
            self.buf.extend_from_slice(enc.as_bytes());
            self.buf.extend_from_slice(b"\"");
        }
        if let Some(flag) = standalone {
            self.buf.extend_from_slice(b" standalone=\"");
            self.buf
                .extend_from_slice(if flag { b"yes" } else { b"no" });
            self.buf.extend_from_slice(b"\"");
        }
        self.buf.extend_from_slice(b"?>");
        self.wrote_decl = true;
        Ok(())
    }

    /// Opens a start tag with the given element QName.
    pub fn write_start_element(&mut self, name: &str) -> Result<(), XmlProcessingError> {
        self.close_open_start_tag()?;
        if self.root_closed {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        if name.len() > self.options.max_name_length {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNameLengthExceeded,
            ));
        }
        let (prefix, local_name) = if self.options.validate_names {
            let Some((p, l)) = split_qname(name, self.options.edition) else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            if p == Some("xmlns") {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            (p.map(str::to_owned), l.to_owned())
        } else {
            match name.split_once(':') {
                Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                None => (None, name.to_owned()),
            }
        };

        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }

        self.buf.extend_from_slice(b"<");
        self.buf.extend_from_slice(name.as_bytes());
        self.stack.push(WriterElem {
            prefix,
            local_name,
            depth: new_depth,
        });
        self.in_start_tag = true;
        self.saw_root = true;
        Ok(())
    }

    /// Opens a start tag with optional prefix, local name, and namespace URI, emitting an
    /// `xmlns` / `xmlns:prefix` declaration automatically when the URI is not already in scope.
    pub fn write_start_element_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<(), XmlProcessingError> {
        self.close_open_start_tag()?;
        if self.root_closed {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        if self.options.validate_names {
            if !is_ncname(local_name, self.options.edition) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            if let Some(p) = prefix
                && (!is_ncname(p, self.options.edition) || p == "xmlns")
            {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
        }
        let qname_len = match prefix {
            Some(p) => p.len().saturating_add(1).saturating_add(local_name.len()),
            None => local_name.len(),
        };
        if qname_len > self.options.max_name_length {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNameLengthExceeded,
            ));
        }

        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }

        let needs_decl = match (prefix, namespace_uri) {
            (Some("xml"), Some(XML_NS_URI)) | (Some("xml"), None) => None,
            (Some("xml"), Some(_)) => {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            (Some(_), None) => None,
            (None, None) => (!self.lookup_ns(None).unwrap_or("").is_empty()).then_some((None, "")),
            (Some(p), Some(uri)) => {
                if uri.is_empty() {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
                (self.lookup_ns(Some(p)) != Some(uri)).then_some((Some(p), uri))
            }
            (None, Some(uri)) => (self.lookup_ns(None) != Some(uri)).then_some((None, uri)),
        };

        self.buf.extend_from_slice(b"<");
        if let Some(p) = prefix {
            self.buf.extend_from_slice(p.as_bytes());
            self.buf.extend_from_slice(b":");
        }
        self.buf.extend_from_slice(local_name.as_bytes());
        self.stack.push(WriterElem {
            prefix: prefix.map(str::to_owned),
            local_name: local_name.to_owned(),
            depth: new_depth,
        });
        self.in_start_tag = true;
        self.saw_root = true;

        if let Some((decl_prefix, decl_uri)) = needs_decl {
            self.write_namespace_decl(decl_prefix, decl_uri)?;
        }
        Ok(())
    }

    /// Writes an `xmlns` or `xmlns:prefix` declaration on the currently open start tag.
    pub fn write_namespace_decl(
        &mut self,
        prefix: Option<&str>,
        uri: &str,
    ) -> Result<(), XmlProcessingError> {
        if !self.in_start_tag {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let raw_name = match prefix {
            None => "xmlns".to_owned(),
            Some(p) => {
                if self.options.validate_names
                    && (!is_ncname(p, self.options.edition) || p == "xmlns")
                {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
                if p.len().saturating_add(6) > self.options.max_name_length {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxNameLengthExceeded,
                    ));
                }
                format!("xmlns:{p}")
            }
        };

        match prefix {
            None => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            }
            Some("xml") => {
                if uri != XML_NS_URI {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            }
            Some(_) => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
                if uri.is_empty() && self.options.version == XmlVersion::Xml10 {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            }
        }

        if !self.current_raw_names.insert(raw_name.clone()) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::DuplicateAttribute,
            ));
        }
        if self.ns_bindings.len() >= self.options.max_namespace_declarations {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded,
            ));
        }

        self.buf.extend_from_slice(b" ");
        self.buf.extend_from_slice(raw_name.as_bytes());
        self.buf.extend_from_slice(b"=\"");
        self.write_escaped_attr_value(uri)?;
        self.buf.extend_from_slice(b"\"");

        let mut stored_uri = ScrubbedString::with_capacity(uri.len());
        stored_uri.push_str(uri);
        self.ns_bindings.push(WriterNsBinding {
            prefix: prefix.map(str::to_owned),
            uri: stored_uri,
            depth: self.stack.len(),
        });
        Ok(())
    }

    /// Writes an attribute on the currently open start tag.
    pub fn write_attribute(&mut self, name: &str, value: &str) -> Result<(), XmlProcessingError> {
        if !self.in_start_tag {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        if name.len() > self.options.max_name_length {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNameLengthExceeded,
            ));
        }
        if name == "xmlns" {
            return self.write_namespace_decl(None, value);
        }
        if let Some(p) = name.strip_prefix("xmlns:") {
            return self.write_namespace_decl(Some(p), value);
        }

        let (prefix, local_name) = if self.options.validate_names {
            let Some((p, l)) = split_qname(name, self.options.edition) else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            (p.map(str::to_owned), l.to_owned())
        } else {
            match name.split_once(':') {
                Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                None => (None, name.to_owned()),
            }
        };

        if self.current_attrs.len() >= self.options.max_attributes_per_element {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxAttributesExceeded,
            ));
        }
        if !self.current_raw_names.insert(name.to_owned()) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::DuplicateAttribute,
            ));
        }

        self.buf.extend_from_slice(b" ");
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.extend_from_slice(b"=\"");
        self.write_escaped_attr_value(value)?;
        self.buf.extend_from_slice(b"\"");

        self.current_attrs.push(PendingAttr { prefix, local_name });
        Ok(())
    }

    /// Writes a namespace-qualified attribute on the currently open start tag, emitting an
    /// `xmlns:prefix` declaration automatically if not already bound to `namespace_uri`.
    pub fn write_attribute_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
        value: &str,
    ) -> Result<(), XmlProcessingError> {
        if !self.in_start_tag {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        if let Some(p) = prefix {
            if let Some(uri) = namespace_uri {
                if p == "xml" {
                    if uri != XML_NS_URI {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    }
                } else if self.lookup_ns(Some(p)) != Some(uri) {
                    self.write_namespace_decl(Some(p), uri)?;
                }
            }
            let qname = format!("{p}:{local_name}");
            self.write_attribute(&qname, value)
        } else if namespace_uri.is_some() {
            // Unprefixed attributes cannot belong to a namespace in XML Namespaces.
            Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ))
        } else {
            self.write_attribute(local_name, value)
        }
    }

    /// Writes character data with strict XML 1.0/1.1 validation and escaping.
    pub fn write_text(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        if self.stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.close_open_start_tag()?;
        for ch in text.chars() {
            self.write_escaped_text_char(ch)?;
        }
        Ok(())
    }

    /// Writes a pre-validated raw XML fragment directly inside the currently open element.
    ///
    /// Rejects calls outside an open element and validates every scalar value against the active
    /// XML version's raw character rules.
    pub fn write_raw_xml(&mut self, raw_xml: &str) -> Result<(), XmlProcessingError> {
        if self.stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.close_open_start_tag()?;
        for ch in raw_xml.chars() {
            if !self.is_valid_raw_char(ch) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
        }
        self.buf.extend_from_slice(raw_xml.as_bytes());
        Ok(())
    }

    /// Writes a `<![CDATA[...]]>` section, splitting embedded `]]>` breakouts when
    /// `options.prevent_breakouts` is enabled.
    pub fn write_cdata(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        if self.stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.close_open_start_tag()?;
        for ch in text.chars() {
            if !self.is_valid_raw_char(ch) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
        }
        let bytes = text.as_bytes();
        if !self.options.prevent_breakouts {
            if memmem::find(bytes, b"]]>").is_some() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            self.buf.extend_from_slice(b"<![CDATA[");
            self.buf.extend_from_slice(bytes);
            self.buf.extend_from_slice(b"]]>");
            return Ok(());
        }

        self.buf.extend_from_slice(b"<![CDATA[");
        let mut cursor = 0usize;
        while let Some(slice) = bytes.get(cursor..) {
            let Some(rel) = memmem::find(slice, b"]]>") else {
                self.buf.extend_from_slice(slice);
                break;
            };
            if let Some(before) = slice.get(..rel) {
                self.buf.extend_from_slice(before);
            }
            // Split "]]>" safely across two adjacent CDATA sections.
            self.buf.extend_from_slice(b"]]]]><![CDATA[>");
            cursor = cursor.saturating_add(rel).saturating_add(3);
        }
        self.buf.extend_from_slice(b"]]>");
        Ok(())
    }

    /// Writes a comment (`<!--...-->`), rejecting `--` anywhere and trailing `-`.
    pub fn write_comment(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        self.close_open_start_tag()?;
        for ch in text.chars() {
            if !self.is_valid_raw_char(ch) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
        }
        let bytes = text.as_bytes();
        if memmem::find(bytes, b"--").is_some() || bytes.ends_with(b"-") {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.buf.extend_from_slice(b"<!--");
        self.buf.extend_from_slice(bytes);
        self.buf.extend_from_slice(b"-->");
        Ok(())
    }

    /// Writes a processing instruction (`<?target data?>`), rejecting non-NCName targets, `xml`,
    /// illegal characters, and embedded `?>` breakouts.
    pub fn write_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> Result<(), XmlProcessingError> {
        self.close_open_start_tag()?;
        if target.len() > self.options.max_name_length {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNameLengthExceeded,
            ));
        }
        if self.options.validate_names
            && (!is_ncname(target, self.options.edition) || target.eq_ignore_ascii_case("xml"))
        {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        for ch in data.chars() {
            if !self.is_valid_raw_char(ch) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
        }
        if memmem::find(data.as_bytes(), b"?>").is_some() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.buf.extend_from_slice(b"<?");
        self.buf.extend_from_slice(target.as_bytes());
        if !data.is_empty() {
            self.buf.extend_from_slice(b" ");
            self.buf.extend_from_slice(data.as_bytes());
        }
        self.buf.extend_from_slice(b"?>");
        Ok(())
    }

    /// Closes the current element, emitting `/>` if empty or `</name>` otherwise.
    pub fn write_end_element(&mut self) -> Result<(), XmlProcessingError> {
        let Some(elem) = self.stack.last() else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        };
        let depth = elem.depth;
        if self.in_start_tag {
            self.validate_pending_expanded_attrs()?;
            self.buf.extend_from_slice(b"/>");
            self.in_start_tag = false;
            self.clear_current_attr_state();
            let _ = self.stack.pop();
        } else {
            let Some(closed) = self.stack.pop() else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            self.buf.extend_from_slice(b"</");
            if let Some(p) = closed.prefix {
                self.buf.extend_from_slice(p.as_bytes());
                self.buf.extend_from_slice(b":");
            }
            self.buf.extend_from_slice(closed.local_name.as_bytes());
            self.buf.extend_from_slice(b">");
        }

        while let Some(last) = self.ns_bindings.last() {
            if last.depth == depth {
                let _ = self.ns_bindings.pop();
            } else {
                break;
            }
        }
        if self.stack.is_empty() {
            self.root_closed = true;
        }
        Ok(())
    }

    /// Finalizes the document and returns the written UTF-8 bytes in a [`ScrubbedBuf`].
    pub fn finish(mut self) -> Result<ScrubbedBuf, XmlProcessingError> {
        if !self.saw_root || !self.stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let out = std::mem::take(&mut self.buf);
        self.scrub_reset();
        Ok(out)
    }

    /// Securely wipes the output buffer and resets all writer state for safe reuse.
    #[allow(clippy::disallowed_methods)]
    pub fn scrub_reset(&mut self) {
        self.buf.scrub_clear();
        for elem in &mut self.stack {
            if let Some(ref mut p) = elem.prefix {
                p.zeroize();
            }
            elem.local_name.zeroize();
        }
        self.stack.clear();
        for binding in &mut self.ns_bindings {
            if let Some(ref mut p) = binding.prefix {
                p.zeroize();
            }
            binding.uri.scrub_clear();
        }
        self.ns_bindings.clear();
        self.clear_current_attr_state();
        self.in_start_tag = false;
        self.wrote_decl = false;
        self.saw_root = false;
        self.root_closed = false;
    }

    fn close_open_start_tag(&mut self) -> Result<(), XmlProcessingError> {
        if self.in_start_tag {
            self.validate_pending_expanded_attrs()?;
            self.buf.extend_from_slice(b">");
            self.in_start_tag = false;
            self.clear_current_attr_state();
        }
        Ok(())
    }

    #[allow(clippy::disallowed_methods)]
    fn clear_current_attr_state(&mut self) {
        for attr in &mut self.current_attrs {
            if let Some(ref mut p) = attr.prefix {
                p.zeroize();
            }
            attr.local_name.zeroize();
        }
        self.current_attrs.clear();
        self.current_raw_names.clear();
    }

    fn validate_pending_expanded_attrs(&self) -> Result<(), XmlProcessingError> {
        if self.current_attrs.is_empty() {
            return Ok(());
        }
        let mut seen: HashSet<(Option<&str>, &str)> =
            HashSet::with_capacity(self.current_attrs.len());
        for attr in &self.current_attrs {
            let ns_uri = match attr.prefix.as_deref() {
                None => None,
                Some("xml") => Some(XML_NS_URI),
                Some(p) => match self.lookup_ns(Some(p)) {
                    Some("") | None => {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    }
                    Some(uri) => Some(uri),
                },
            };
            if !seen.insert((ns_uri, attr.local_name.as_str())) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::DuplicateAttribute,
                ));
            }
        }
        Ok(())
    }

    fn lookup_ns(&self, prefix: Option<&str>) -> Option<&str> {
        self.ns_bindings
            .iter()
            .rev()
            .find(|b| b.prefix.as_deref() == prefix)
            .map(|b| b.uri.as_str())
    }

    fn is_valid_raw_char(&self, ch: char) -> bool {
        match self.options.version {
            XmlVersion::Xml10 => is_valid_xml_10_char(ch),
            XmlVersion::Xml11 => is_valid_xml_11_raw_char(ch),
        }
    }

    fn write_escaped_attr_value(&mut self, value: &str) -> Result<(), XmlProcessingError> {
        let mut utf8 = [0u8; 4];
        for ch in value.chars() {
            match self.options.version {
                XmlVersion::Xml10 => {
                    if !is_valid_xml_10_char(ch) {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::IllegalCharacter,
                        ));
                    }
                }
                XmlVersion::Xml11 => {
                    if !is_valid_xml_11_char_ref(ch) {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::IllegalCharacter,
                        ));
                    }
                }
            }
            match ch {
                '&' => self.buf.extend_from_slice(b"&amp;"),
                '<' => self.buf.extend_from_slice(b"&lt;"),
                '>' => self.buf.extend_from_slice(b"&gt;"),
                '"' => self.buf.extend_from_slice(b"&quot;"),
                '\t' => self.buf.extend_from_slice(b"&#x9;"),
                '\n' => self.buf.extend_from_slice(b"&#xA;"),
                '\r' => self.buf.extend_from_slice(b"&#xD;"),
                '\u{0085}' if self.options.version == XmlVersion::Xml11 => {
                    self.buf.extend_from_slice(b"&#x85;");
                }
                '\u{2028}' if self.options.version == XmlVersion::Xml11 => {
                    self.buf.extend_from_slice(b"&#x2028;");
                }
                _ if self.options.version == XmlVersion::Xml11 && !is_valid_xml_11_raw_char(ch) => {
                    let esc = format!("&#x{:X};", ch as u32);
                    self.buf.extend_from_slice(esc.as_bytes());
                }
                _ => {
                    let encoded = ch.encode_utf8(&mut utf8);
                    self.buf.extend_from_slice(encoded.as_bytes());
                }
            }
        }
        utf8.zeroize();
        Ok(())
    }

    fn write_escaped_text_char(&mut self, ch: char) -> Result<(), XmlProcessingError> {
        let mut utf8 = [0u8; 4];
        match self.options.version {
            XmlVersion::Xml10 => {
                if !is_valid_xml_10_char(ch) {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::IllegalCharacter,
                    ));
                }
            }
            XmlVersion::Xml11 => {
                if !is_valid_xml_11_char_ref(ch) {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::IllegalCharacter,
                    ));
                }
            }
        }
        match ch {
            '&' => self.buf.extend_from_slice(b"&amp;"),
            '<' => self.buf.extend_from_slice(b"&lt;"),
            '>' => self.buf.extend_from_slice(b"&gt;"),
            '\r' => self.buf.extend_from_slice(b"&#xD;"),
            '\u{0085}' if self.options.version == XmlVersion::Xml11 => {
                self.buf.extend_from_slice(b"&#x85;");
            }
            '\u{2028}' if self.options.version == XmlVersion::Xml11 => {
                self.buf.extend_from_slice(b"&#x2028;");
            }
            _ if self.options.version == XmlVersion::Xml11 && !is_valid_xml_11_raw_char(ch) => {
                let esc = format!("&#x{:X};", ch as u32);
                self.buf.extend_from_slice(esc.as_bytes());
            }
            _ => {
                let encoded = ch.encode_utf8(&mut utf8);
                self.buf.extend_from_slice(encoded.as_bytes());
            }
        }
        utf8.zeroize();
        Ok(())
    }
}

impl Drop for Utf8XmlWriter {
    fn drop(&mut self) {
        if self.options.zero_buffers_on_drop {
            self.scrub_reset();
        }
    }
}
