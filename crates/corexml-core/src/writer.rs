//! Zero-`unsafe`, breakout-safe, zero-on-reuse streaming UTF-8 XML 1.0/1.1 writer ported from
//! CoreXml's `Utf8XmlWriter`.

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

use memchr::memmem;
use zeroize::Zeroize;

use crate::buffer::{ScrubbedBuf, ScrubbedString};
use crate::chars::{is_ncname, split_qname};
use crate::encoding::is_valid_xml_enc_name;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::{Utf8XmlWriterOptions, XmlVersion};
use crate::scan::{
    is_ascii_ncname, split_ascii_qname, validate_raw_xml_str, write_escaped_attr_into,
    write_escaped_text_into,
};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";
const PAIRWISE_DUP_CAP: usize = 32;

#[derive(Debug, Clone, Copy)]
struct WriterElemSlot {
    offset: u32,
    /// `0` means unprefixed; otherwise byte length of prefix before `':'` inside `elem_names`.
    prefix_len: u32,
    total_len: u32,
    depth: u32,
}

#[derive(Debug)]
struct WriterNsBinding {
    prefix: Option<String>,
    uri: ScrubbedString,
    depth: usize,
}

#[derive(Debug, Clone, Copy)]
struct PendingAttrSlot {
    offset: u32,
    total_len: u32,
    /// `0` means unprefixed; otherwise byte length of prefix before `':'` inside `attr_names`.
    prefix_len: u32,
    is_ns_decl: bool,
}

/// Zero-`unsafe`, breakout-safe UTF-8 XML writer writing into a [`ScrubbedBuf`].
#[derive(Debug)]
pub struct Utf8XmlWriter {
    buf: ScrubbedBuf,
    options: Utf8XmlWriterOptions,
    elem_names: ScrubbedBuf,
    stack: Vec<WriterElemSlot>,
    ns_bindings: Vec<WriterNsBinding>,
    attr_names: ScrubbedBuf,
    current_attrs: Vec<PendingAttrSlot>,
    current_ordinary_attr_count: usize,
    current_had_prefixed_attr: bool,
    in_start_tag: bool,
    wrote_decl: bool,
    saw_root: bool,
    root_closed: bool,
    faulted: bool,
}

impl Utf8XmlWriter {
    /// Creates a new [`Utf8XmlWriter`] using `options`.
    #[must_use]
    pub fn new(options: Utf8XmlWriterOptions) -> Self {
        Self {
            buf: ScrubbedBuf::new(),
            options,
            elem_names: ScrubbedBuf::new(),
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            attr_names: ScrubbedBuf::new(),
            current_attrs: Vec::new(),
            current_ordinary_attr_count: 0,
            current_had_prefixed_attr: false,
            in_start_tag: false,
            wrote_decl: false,
            saw_root: false,
            root_closed: false,
            faulted: false,
        }
    }

    /// Creates a new [`Utf8XmlWriter`] pre-allocated with `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize, options: Utf8XmlWriterOptions) -> Self {
        Self {
            buf: ScrubbedBuf::with_capacity(capacity),
            options,
            elem_names: ScrubbedBuf::new(),
            stack: Vec::new(),
            ns_bindings: Vec::new(),
            attr_names: ScrubbedBuf::new(),
            current_attrs: Vec::new(),
            current_ordinary_attr_count: 0,
            current_had_prefixed_attr: false,
            in_start_tag: false,
            wrote_decl: false,
            saw_root: false,
            root_closed: false,
            faulted: false,
        }
    }

    /// Returns `true` if a previous write operation failed and latched the writer into a
    /// faulted state until [`Self::scrub_reset`] is called.
    #[must_use]
    #[inline]
    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }

    #[inline]
    fn guard_fault<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, XmlProcessingError>,
    ) -> Result<T, XmlProcessingError> {
        if self.faulted {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XML writer is in a faulted state.",
            ));
        }
        match f(self) {
            Ok(v) => Ok(v),
            Err(err) => {
                crate::telemetry::XmlTelemetry::record_failure_kind(err.kind);
                self.faulted = true;
                if self.options.zero_buffers_on_drop {
                    self.buf.scrub_clear();
                    self.elem_names.scrub_clear();
                    self.clear_current_attr_state();
                }
                Err(err)
            }
        }
    }

    /// Writes a leading XML declaration (`<?xml version="..." ...?>`).
    pub fn write_xml_declaration(
        &mut self,
        encoding: Option<&str>,
        standalone: Option<bool>,
    ) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_xml_declaration_inner(encoding, standalone))
    }

    fn write_xml_declaration_inner(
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
        if self.buf.capacity() == 0 {
            self.buf.reserve(256);
        }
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
    #[inline]
    pub fn write_start_element(&mut self, name: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_start_element_inner(name))
    }

    fn write_start_element_inner(&mut self, name: &str) -> Result<(), XmlProcessingError> {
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
            let split = split_ascii_qname(name).or_else(|| split_qname(name, self.options.edition));
            let Some((p, l)) = split else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            if p == Some("xmlns") {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            (p, l)
        } else {
            match name.split_once(':') {
                Some((p, l)) => (Some(p), l),
                None => (None, name),
            }
        };

        let new_depth = self.stack.len().saturating_add(1);
        if new_depth > self.options.max_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }
        if !self.saw_root && self.buf.capacity() == 0 {
            self.buf.reserve(256);
        }

        let offset = u32::try_from(self.elem_names.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        let total_len = u32::try_from(name.len()).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;
        let prefix_len = u32::try_from(prefix.map_or(0, str::len)).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;
        let depth_u32 = u32::try_from(new_depth)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxDepthExceeded))?;
        let _ = local_name;

        self.elem_names.extend_from_slice(name.as_bytes());
        self.buf.push(b'<');
        self.buf.extend_from_slice(name.as_bytes());
        self.stack.push(WriterElemSlot {
            offset,
            prefix_len,
            total_len,
            depth: depth_u32,
        });
        self.in_start_tag = true;
        self.saw_root = true;
        Ok(())
    }

    /// Opens a start tag with optional prefix, local name, and namespace URI, emitting an
    /// `xmlns` / `xmlns:prefix` declaration automatically when the URI is not already in scope.
    #[inline]
    pub fn write_start_element_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
    ) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| {
            this.write_start_element_ns_inner(prefix, local_name, namespace_uri)
        })
    }

    fn write_start_element_ns_inner(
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
            if !is_ascii_ncname(local_name) && !is_ncname(local_name, self.options.edition) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            if let Some(p) = prefix
                && ((!is_ascii_ncname(p) && !is_ncname(p, self.options.edition)) || p == "xmlns")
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

        if !self.saw_root && self.buf.capacity() == 0 {
            self.buf.reserve(256);
        }

        let offset = u32::try_from(self.elem_names.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        let total_len = u32::try_from(qname_len).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;
        let prefix_len = u32::try_from(prefix.map_or(0, str::len)).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;
        let depth_u32 = u32::try_from(new_depth)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxDepthExceeded))?;

        self.buf.push(b'<');
        if let Some(p) = prefix {
            self.buf.extend_from_slice(p.as_bytes());
            self.buf.push(b':');
            self.elem_names.extend_from_slice(p.as_bytes());
            self.elem_names.push(b':');
        }
        self.buf.extend_from_slice(local_name.as_bytes());
        self.elem_names.extend_from_slice(local_name.as_bytes());

        self.stack.push(WriterElemSlot {
            offset,
            prefix_len,
            total_len,
            depth: depth_u32,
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
        self.guard_fault(|this| this.write_namespace_decl_inner(prefix, uri))
    }

    fn write_namespace_decl_inner(
        &mut self,
        prefix: Option<&str>,
        uri: &str,
    ) -> Result<(), XmlProcessingError> {
        if !self.in_start_tag {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        match prefix {
            None => {
                if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            }
            Some(p) => {
                if self.options.validate_names
                    && ((!is_ascii_ncname(p) && !is_ncname(p, self.options.edition))
                        || p == "xmlns")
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
                if p == "xml" {
                    if uri != XML_NS_URI {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    }
                } else {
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
        }

        let offset = u32::try_from(self.attr_names.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        match prefix {
            None => self.attr_names.extend_from_slice(b"xmlns"),
            Some(p) => {
                self.attr_names.extend_from_slice(b"xmlns:");
                self.attr_names.extend_from_slice(p.as_bytes());
            }
        }
        let total_len = u32::try_from(self.attr_names.len().saturating_sub(offset as usize))
            .map_err(|_| {
                XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
            })?;

        if self.has_duplicate_raw_attr(offset, total_len) {
            self.attr_names.scrub_truncate(offset as usize);
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::DuplicateAttribute,
            ));
        }
        if self.ns_bindings.len() >= self.options.max_namespace_declarations {
            self.attr_names.scrub_truncate(offset as usize);
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded,
            ));
        }

        self.buf.extend_from_slice(b" xmlns");
        if let Some(p) = prefix {
            self.buf.push(b':');
            self.buf.extend_from_slice(p.as_bytes());
        }
        self.buf.extend_from_slice(b"=\"");
        write_escaped_attr_into(&mut self.buf, uri, self.options.version)?;
        self.buf.push(b'"');

        self.current_attrs.push(PendingAttrSlot {
            offset,
            total_len,
            prefix_len: if prefix.is_some() { 5 } else { 0 },
            is_ns_decl: true,
        });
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
    #[inline]
    pub fn write_attribute(&mut self, name: &str, value: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_attribute_inner(name, value))
    }

    fn write_attribute_inner(&mut self, name: &str, value: &str) -> Result<(), XmlProcessingError> {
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

        let prefix = if self.options.validate_names {
            let split = split_ascii_qname(name).or_else(|| split_qname(name, self.options.edition));
            let Some((p, _l)) = split else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            p
        } else {
            name.split_once(':').map(|(p, _)| p)
        };

        self.write_attr_validated(prefix, name, None, value)
    }

    /// Writes a namespace-qualified attribute on the currently open start tag, emitting an
    /// `xmlns:prefix` declaration automatically if not already bound to `namespace_uri`.
    #[inline]
    pub fn write_attribute_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        namespace_uri: Option<&str>,
        value: &str,
    ) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| {
            this.write_attribute_ns_inner(prefix, local_name, namespace_uri, value)
        })
    }

    fn write_attribute_ns_inner(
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
            if self.options.validate_names
                && ((!is_ascii_ncname(p) && !is_ncname(p, self.options.edition))
                    || (!is_ascii_ncname(local_name)
                        && !is_ncname(local_name, self.options.edition)))
            {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            let qname_len = p.len().saturating_add(1).saturating_add(local_name.len());
            if qname_len > self.options.max_name_length {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxNameLengthExceeded,
                ));
            }
            if p == "xmlns" {
                return self.write_namespace_decl(Some(local_name), value);
            }
            self.write_attr_validated(Some(p), p, Some(local_name), value)
        } else if namespace_uri.is_some() {
            Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ))
        } else {
            self.write_attribute(local_name, value)
        }
    }

    fn write_attr_validated(
        &mut self,
        prefix: Option<&str>,
        part1: &str,
        part2: Option<&str>,
        value: &str,
    ) -> Result<(), XmlProcessingError> {
        if self.current_ordinary_attr_count >= self.options.max_attributes_per_element {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxAttributesExceeded,
            ));
        }
        let offset = u32::try_from(self.attr_names.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        self.attr_names.extend_from_slice(part1.as_bytes());
        if let Some(local) = part2 {
            self.attr_names.push(b':');
            self.attr_names.extend_from_slice(local.as_bytes());
        }
        let total_len = u32::try_from(self.attr_names.len().saturating_sub(offset as usize))
            .map_err(|_| {
                XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
            })?;
        if self.has_duplicate_raw_attr(offset, total_len) {
            self.attr_names.scrub_truncate(offset as usize);
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::DuplicateAttribute,
            ));
        }
        let prefix_len = u32::try_from(prefix.map_or(0, str::len)).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;

        self.buf.push(b' ');
        self.buf.extend_from_slice(part1.as_bytes());
        if let Some(local) = part2 {
            self.buf.push(b':');
            self.buf.extend_from_slice(local.as_bytes());
        }
        self.buf.extend_from_slice(b"=\"");
        write_escaped_attr_into(&mut self.buf, value, self.options.version)?;
        self.buf.push(b'"');

        self.current_ordinary_attr_count = self.current_ordinary_attr_count.saturating_add(1);
        if prefix.is_some() {
            self.current_had_prefixed_attr = true;
        }
        self.current_attrs.push(PendingAttrSlot {
            offset,
            total_len,
            prefix_len,
            is_ns_decl: false,
        });
        Ok(())
    }

    fn has_duplicate_raw_attr(&self, new_off: u32, new_len: u32) -> bool {
        let base = self.attr_names.as_slice();
        let new_s = new_off as usize;
        let new_slice = base
            .get(new_s..new_s.saturating_add(new_len as usize))
            .unwrap_or(&[]);
        if self.current_attrs.len() < PAIRWISE_DUP_CAP {
            for slot in &self.current_attrs {
                let s = slot.offset as usize;
                let existing = base
                    .get(s..s.saturating_add(slot.total_len as usize))
                    .unwrap_or(&[]);
                if existing == new_slice {
                    return true;
                }
            }
            return false;
        }
        let mut seen: DedupSet<&[u8]> = new_dedup_set(self.current_attrs.len());
        for slot in &self.current_attrs {
            let s = slot.offset as usize;
            let existing = base
                .get(s..s.saturating_add(slot.total_len as usize))
                .unwrap_or(&[]);
            let _ = seen.insert(existing);
        }
        seen.contains(new_slice)
    }

    /// Writes character data with strict XML 1.0/1.1 validation and escaping.
    #[inline]
    pub fn write_text(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| {
            if this.stack.is_empty() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            this.close_open_start_tag()?;
            write_escaped_text_into(&mut this.buf, text, this.options.version)
        })
    }

    /// Writes a pre-validated raw XML fragment directly inside the currently open element.
    pub fn write_raw_xml(&mut self, raw_xml: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| {
            if this.stack.is_empty() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            this.close_open_start_tag()?;
            if !validate_raw_xml_str(raw_xml, this.options.version) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            this.buf.extend_from_slice(raw_xml.as_bytes());
            Ok(())
        })
    }

    /// Writes a `<![CDATA[...]]>` section, splitting embedded `]]>` breakouts when
    /// `options.prevent_breakouts` is enabled.
    pub fn write_cdata(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_cdata_inner(text))
    }

    fn write_cdata_inner(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        if self.stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.close_open_start_tag()?;
        if !validate_raw_xml_str(text, self.options.version) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::IllegalCharacter,
            ));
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
            self.buf.extend_from_slice(b"]]]]><![CDATA[>");
            cursor = cursor.saturating_add(rel).saturating_add(3);
        }
        self.buf.extend_from_slice(b"]]>");
        Ok(())
    }

    /// Writes a comment (`<!--...-->`), rejecting `--` anywhere and trailing `-`.
    pub fn write_comment(&mut self, text: &str) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| {
            this.close_open_start_tag()?;
            if !validate_raw_xml_str(text, this.options.version) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            let bytes = text.as_bytes();
            if memmem::find(bytes, b"--").is_some() || bytes.ends_with(b"-") {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            this.buf.extend_from_slice(b"<!--");
            this.buf.extend_from_slice(bytes);
            this.buf.extend_from_slice(b"-->");
            Ok(())
        })
    }

    /// Writes a processing instruction (`<?target data?>`), rejecting non-NCName targets, `xml`,
    /// illegal characters, and embedded `?>` breakouts.
    pub fn write_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_processing_instruction_inner(target, data))
    }

    fn write_processing_instruction_inner(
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
            && ((!is_ascii_ncname(target) && !is_ncname(target, self.options.edition))
                || target.eq_ignore_ascii_case("xml"))
        {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        if !validate_raw_xml_str(data, self.options.version) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::IllegalCharacter,
            ));
        }
        if memmem::find(data.as_bytes(), b"?>").is_some() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        self.buf.extend_from_slice(b"<?");
        self.buf.extend_from_slice(target.as_bytes());
        if !data.is_empty() {
            self.buf.push(b' ');
            self.buf.extend_from_slice(data.as_bytes());
        }
        self.buf.extend_from_slice(b"?>");
        Ok(())
    }

    /// Closes the current element, emitting `/>` if empty or `</name>` otherwise.
    #[inline]
    pub fn write_end_element(&mut self) -> Result<(), XmlProcessingError> {
        self.guard_fault(|this| this.write_end_element_inner())
    }

    fn write_end_element_inner(&mut self) -> Result<(), XmlProcessingError> {
        let Some(elem) = self.stack.last().copied() else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        };
        let depth = elem.depth as usize;
        if self.in_start_tag {
            if self.current_had_prefixed_attr {
                self.validate_pending_expanded_attrs()?;
            }
            self.buf.extend_from_slice(b"/>");
            self.in_start_tag = false;
            self.clear_current_attr_state();
            let _ = self.stack.pop();
            self.elem_names.scrub_truncate(elem.offset as usize);
        } else {
            let _ = self.stack.pop();
            let start = elem.offset as usize;
            let end = start.saturating_add(elem.total_len as usize);
            self.buf.extend_from_slice(b"</");
            if let Some(name_bytes) = self.elem_names.as_slice().get(start..end) {
                self.buf.extend_from_slice(name_bytes);
            }
            self.buf.push(b'>');
            self.elem_names.scrub_truncate(start);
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
        let _ = elem.prefix_len;
        Ok(())
    }

    /// Returns the number of UTF-8 bytes currently buffered in this writer.
    #[must_use]
    #[inline]
    pub fn written_len(&self) -> usize {
        self.buf.len()
    }

    /// Finalizes the document and returns the written UTF-8 bytes in a [`ScrubbedBuf`].
    pub fn finish(mut self) -> Result<ScrubbedBuf, XmlProcessingError> {
        if self.faulted {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XML writer is in a faulted state.",
            ));
        }
        if !self.saw_root || !self.stack.is_empty() {
            self.faulted = true;
            if self.options.zero_buffers_on_drop {
                self.buf.scrub_clear();
            }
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
        self.elem_names.scrub_clear();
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
        self.faulted = false;
    }

    #[inline]
    fn close_open_start_tag(&mut self) -> Result<(), XmlProcessingError> {
        if self.in_start_tag {
            if self.current_had_prefixed_attr {
                self.validate_pending_expanded_attrs()?;
            }
            self.buf.push(b'>');
            self.in_start_tag = false;
            self.clear_current_attr_state();
        }
        Ok(())
    }

    #[inline]
    fn clear_current_attr_state(&mut self) {
        if !self.attr_names.is_empty() {
            self.attr_names.scrub_clear();
        }
        #[allow(clippy::disallowed_methods)]
        self.current_attrs.clear();
        self.current_ordinary_attr_count = 0;
        self.current_had_prefixed_attr = false;
    }

    #[cold]
    #[optimize(size)]
    fn validate_pending_expanded_attrs(&self) -> Result<(), XmlProcessingError> {
        let base = self.attr_names.as_slice();
        let mut seen: DedupSet<(Option<&str>, &[u8])> =
            new_dedup_set(self.current_ordinary_attr_count);
        for attr in &self.current_attrs {
            if attr.is_ns_decl {
                continue;
            }
            let s = attr.offset as usize;
            let e = s.saturating_add(attr.total_len as usize);
            let qname = base.get(s..e).unwrap_or(&[]);
            let (ns_uri, local_bytes) = if attr.prefix_len == 0 {
                (None, qname)
            } else {
                let p_end = attr.prefix_len as usize;
                let prefix_str = qname
                    .get(..p_end)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or("");
                let local = qname.get(p_end.saturating_add(1)..).unwrap_or(&[]);
                let ns = if prefix_str == "xml" {
                    Some(XML_NS_URI)
                } else {
                    match self.lookup_ns(Some(prefix_str)) {
                        Some("") | None => {
                            return Err(XmlProcessingError::new(
                                XmlProcessingFailureKind::MalformedXml,
                            ));
                        }
                        Some(uri) => Some(uri),
                    }
                };
                (ns, local)
            };
            if !seen.insert((ns_uri, local_bytes)) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::DuplicateAttribute,
                ));
            }
        }
        Ok(())
    }

    #[inline]
    fn lookup_ns(&self, prefix: Option<&str>) -> Option<&str> {
        self.ns_bindings
            .iter()
            .rev()
            .find(|b| b.prefix.as_deref() == prefix)
            .map(|b| b.uri.as_str())
    }
}

impl Drop for Utf8XmlWriter {
    fn drop(&mut self) {
        if self.options.zero_buffers_on_drop {
            self.scrub_reset();
        }
    }
}

/// Appends a single validated, XML-1.0-escaped attribute fragment (` name="value"`) directly
/// to `out` without requiring a wrapper element.
pub fn write_attribute_fragment(
    out: &mut ScrubbedBuf,
    name: &str,
    value: &str,
) -> Result<(), XmlProcessingError> {
    let valid_name = split_ascii_qname(name)
        .or_else(|| split_qname(name, crate::options::Xml10Edition::Fifth))
        .is_some();
    if !valid_name {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    }
    let start_len = out.len();
    out.push(b' ');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"=\"");
    if let Err(err) = write_escaped_attr_into(out, value, XmlVersion::Xml10) {
        out.scrub_truncate(start_len);
        return Err(err);
    }
    out.push(b'"');
    Ok(())
}

/// Appends a validated namespace declaration attribute fragment (` xmlns="..."` or
/// ` xmlns:prefix="..."`) directly to `out` without requiring a dummy wrapper element.
pub fn write_namespace_decl_fragment(
    out: &mut ScrubbedBuf,
    prefix: Option<&str>,
    uri: &str,
) -> Result<(), XmlProcessingError> {
    match prefix {
        None => {
            if uri == XML_NS_URI || uri == XMLNS_NS_URI {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            write_attribute_fragment(out, "xmlns", uri)
        }
        Some(p) => {
            if (!is_ascii_ncname(p) && !is_ncname(p, crate::options::Xml10Edition::Fifth))
                || p == "xmlns"
            {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            if p == "xml" {
                if uri != XML_NS_URI {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                }
            } else if uri.is_empty() || uri == XML_NS_URI || uri == XMLNS_NS_URI {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            }
            let start_len = out.len();
            out.extend_from_slice(b" xmlns:");
            out.extend_from_slice(p.as_bytes());
            out.extend_from_slice(b"=\"");
            if let Err(err) = write_escaped_attr_into(out, uri, XmlVersion::Xml10) {
                out.scrub_truncate(start_len);
                return Err(err);
            }
            out.push(b'"');
            Ok(())
        }
    }
}

/// Escapes `value` for XML character content into `out`, validating all characters against
/// `version` (rejecting illegal XML 1.0 C0 controls and `U+FFFE`/`U+FFFF`) via SWAR scanning.
pub fn escape_xml_text_into(
    value: &str,
    version: XmlVersion,
    out: &mut String,
) -> Result<(), XmlProcessingError> {
    let mut buf = ScrubbedBuf::with_capacity(value.len());
    write_escaped_text_into(&mut buf, value, version)?;
    let s = std::str::from_utf8(buf.as_slice())
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
    out.push_str(s);
    Ok(())
}

/// Escapes `value` for a double-quoted XML attribute value into `out`, validating all characters
/// against `version` (rejecting illegal XML 1.0 C0 controls and `U+FFFE`/`U+FFFF`, and escaping
/// `&`, `<`, `>`, `"`, `\r`, `\n`, `\t`) via SWAR scanning.
pub fn escape_xml_attr_into(
    value: &str,
    version: XmlVersion,
    out: &mut String,
) -> Result<(), XmlProcessingError> {
    let mut buf = ScrubbedBuf::with_capacity(value.len());
    write_escaped_attr_into(&mut buf, value, version)?;
    let s = std::str::from_utf8(buf.as_slice())
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
    out.push_str(s);
    Ok(())
}

/// Escapes `value` for XML 1.0 element text, rejecting illegal control characters.
pub fn escape_xml_text(value: &str) -> Result<String, XmlProcessingError> {
    let mut out = String::with_capacity(value.len());
    escape_xml_text_into(value, XmlVersion::Xml10, &mut out)?;
    Ok(out)
}

/// Escapes `value` for a double-quoted XML 1.0 attribute value, rejecting illegal control
/// characters and preserving `\r`/`\n`/`\t` via numeric character references.
pub fn escape_xml_attr(value: &str) -> Result<String, XmlProcessingError> {
    let mut out = String::with_capacity(value.len());
    escape_xml_attr_into(value, XmlVersion::Xml10, &mut out)?;
    Ok(out)
}
