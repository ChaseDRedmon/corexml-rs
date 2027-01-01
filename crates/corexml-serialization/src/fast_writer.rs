//! Tier-1 zero-allocation direct UTF-8 XML writer for `#[derive(XmlSerialize)]` fast paths.

use core::fmt::Write as _;

use corexml_core::scan::{
    StackFmtBuf, format_i128_stack, format_u128_stack, is_ascii_ncname, write_escaped_attr_into,
    write_escaped_text_into,
};
use corexml_core::{ScrubbedBuf, XmlVersion, XsdDateTime, XsdDuration, encode_xsd_base64};

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::options::XmlSerializerOptions;
use crate::session::XSI_NS_URI;

/// Direct zero-allocation UTF-8 XML writer used by Tier-1 generated `serialize_xml_fast` handlers.
///
/// Writes fused compile-time tag literals and stack-formatted scalars directly into a single
/// [`ScrubbedBuf`] while enforcing `max_depth`, `max_collection_items`, `max_text_bytes`,
/// `max_document_bytes`, `allow_non_finite_floats`, and breakout-safe XML 1.0 escaping.
#[derive(Debug)]
pub struct FastXmlWriter<'a> {
    buf: ScrubbedBuf,
    options: &'a XmlSerializerOptions,
    depth: usize,
    active_default_ns: Option<&'a str>,
    xsi_bound: bool,
}

impl<'a> FastXmlWriter<'a> {
    /// Creates a new [`FastXmlWriter`] pre-allocated for `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize, options: &'a XmlSerializerOptions) -> Self {
        let mut buf = ScrubbedBuf::with_capacity(capacity.max(128));
        if options.emit_xml_declaration {
            buf.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
        }
        Self {
            buf,
            options,
            depth: 0,
            active_default_ns: None,
            xsi_bound: false,
        }
    }

    /// Returns the active [`XmlSerializerOptions`].
    #[must_use]
    #[inline]
    pub const fn options(&self) -> &'a XmlSerializerOptions {
        self.options
    }

    /// Returns the currently active default namespace URI in scope.
    #[must_use]
    #[inline]
    pub const fn active_default_ns(&self) -> Option<&'a str> {
        self.active_default_ns
    }

    /// Restores the active default namespace URI when exiting an element scope.
    #[inline]
    pub fn set_default_ns(&mut self, ns: Option<&'a str>) {
        self.active_default_ns = ns;
    }

    /// Returns whether `xmlns:xsi` is currently bound in scope.
    #[must_use]
    #[inline]
    pub const fn xsi_bound(&self) -> bool {
        self.xsi_bound
    }

    /// Restores whether `xmlns:xsi` is bound when exiting an element scope.
    #[inline]
    pub fn set_xsi_bound(&mut self, bound: bool) {
        self.xsi_bound = bound;
    }

    /// Enters an element nesting level, enforcing `options.max_depth`.
    #[inline]
    pub fn enter_depth(&mut self) -> Result<(), XmlSerializerError> {
        let next = self.depth.saturating_add(1);
        if next > self.options.max_depth {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML nesting depth exceeds max_depth.",
            ));
        }
        self.depth = next;
        Ok(())
    }

    /// Exits an element nesting level.
    #[inline]
    pub fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Enforces `options.max_collection_items`.
    #[inline]
    pub fn check_collection_len(&self, len: usize) -> Result<(), XmlSerializerError> {
        if len > self.options.max_collection_items {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML collection exceeds max_collection_items.",
            ));
        }
        Ok(())
    }

    /// Appends a pre-validated raw XML literal byte slice directly into the output buffer.
    #[inline]
    pub fn write_raw_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a single raw ASCII byte directly into the output buffer.
    #[inline]
    pub fn write_raw_byte(&mut self, byte: u8) {
        self.buf.push(byte);
    }

    /// Writes `<tag` and emits `xmlns="..."` or `xmlns=""` if `target_ns` differs from the active
    /// default namespace, returning the previous default namespace to restore on exit.
    ///
    /// Returns `Ok(None)` if `tag` is not a plain ASCII NCName (caller should fall back to Tier 2).
    #[inline]
    pub fn open_tag_ns(
        &mut self,
        tag: &str,
        target_ns: Option<&'a str>,
    ) -> Result<Option<Option<&'a str>>, XmlSerializerError> {
        if !is_ascii_ncname(tag) {
            return Ok(None);
        }
        self.enter_depth()?;
        let normalized_ns = target_ns.filter(|s| !s.is_empty());
        let prev = self.active_default_ns;
        self.buf.push(b'<');
        self.buf.extend_from_slice(tag.as_bytes());
        if normalized_ns != prev {
            self.buf.extend_from_slice(b" xmlns=\"");
            if let Some(uri) = normalized_ns {
                write_escaped_attr_into(&mut self.buf, uri, XmlVersion::Xml10)?;
            }
            self.buf.push(b'"');
            self.active_default_ns = normalized_ns;
        }
        Ok(Some(prev))
    }

    /// Writes `<tag xmlns="..." ... xsi:nil="true"/>` directly for a nil element.
    #[inline]
    pub fn write_nil_element(
        &mut self,
        tag: &str,
        target_ns: Option<&'a str>,
    ) -> Result<bool, XmlSerializerError> {
        let Some(prev_ns) = self.open_tag_ns(tag, target_ns)? else {
            return Ok(false);
        };
        if !self.xsi_bound {
            self.buf.extend_from_slice(b" xmlns:xsi=\"");
            self.buf.extend_from_slice(XSI_NS_URI.as_bytes());
            self.buf.push(b'"');
        }
        self.buf.extend_from_slice(b" xsi:nil=\"true\"/>");
        self.active_default_ns = prev_ns;
        self.leave_depth();
        Ok(true)
    }

    /// Writes escaped element text directly into the output buffer.
    #[inline]
    pub fn write_text_str(&mut self, value: &str) -> Result<(), XmlSerializerError> {
        if value.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Element text exceeds max_text_bytes.",
            ));
        }
        write_escaped_text_into(&mut self.buf, value, XmlVersion::Xml10)?;
        Ok(())
    }

    /// Writes an escaped double-quoted attribute value directly into the output buffer.
    #[inline]
    pub fn write_attr_str(&mut self, value: &str) -> Result<(), XmlSerializerError> {
        if value.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        write_escaped_attr_into(&mut self.buf, value, XmlVersion::Xml10)?;
        Ok(())
    }

    /// Writes a boolean literal (`"true"` / `"false"`).
    #[inline]
    pub fn write_bool(&mut self, value: bool) {
        self.buf
            .extend_from_slice(if value { b"true" } else { b"false" });
    }

    /// Writes a signed integer using zero-allocation stack formatting.
    #[inline]
    pub fn write_i128(&mut self, value: i128) {
        let mut tmp = [0u8; 40];
        self.buf
            .extend_from_slice(format_i128_stack(value, &mut tmp));
    }

    /// Writes an unsigned integer using zero-allocation stack formatting.
    #[inline]
    pub fn write_u128(&mut self, value: u128) {
        let mut tmp = [0u8; 40];
        self.buf
            .extend_from_slice(format_u128_stack(value, &mut tmp));
    }

    /// Writes a finite `f32` (or non-finite if allowed) using zero-allocation stack formatting.
    #[inline]
    pub fn write_f32(&mut self, value: f32) -> Result<(), XmlSerializerError> {
        if !value.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        let mut tmp = StackFmtBuf::<64>::new();
        let _ = write!(&mut tmp, "{value}");
        self.buf.extend_from_slice(tmp.as_bytes());
        Ok(())
    }

    /// Writes a finite `f64` (or non-finite if allowed) using zero-allocation stack formatting.
    #[inline]
    pub fn write_f64(&mut self, value: f64) -> Result<(), XmlSerializerError> {
        if !value.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        let mut tmp = StackFmtBuf::<64>::new();
        let _ = write!(&mut tmp, "{value}");
        self.buf.extend_from_slice(tmp.as_bytes());
        Ok(())
    }

    /// Writes a single XML-escaped `char` as text or attribute value.
    #[inline]
    pub fn write_char(&mut self, value: char, is_attr: bool) -> Result<(), XmlSerializerError> {
        let mut utf8 = [0u8; 4];
        let s = value.encode_utf8(&mut utf8);
        if is_attr {
            self.write_attr_str(s)
        } else {
            self.write_text_str(s)
        }
    }

    /// Writes an `XsdDateTime` directly using stack formatting.
    #[inline]
    pub fn write_xsd_datetime(&mut self, value: &XsdDateTime) {
        let mut tmp = StackFmtBuf::<64>::new();
        let _ = write!(
            &mut tmp,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            value.year, value.month, value.day, value.hour, value.minute, value.second
        );
        if value.nanoseconds > 0 {
            let mut frac = StackFmtBuf::<16>::new();
            let _ = write!(&mut frac, "{:09}", value.nanoseconds);
            let trimmed = frac.as_str().trim_end_matches('0');
            let _ = tmp.push_bytes(b".");
            let _ = tmp.push_bytes(trimmed.as_bytes());
        }
        if let Some(off) = value.offset_minutes {
            if off == 0 {
                let _ = tmp.push_bytes(b"Z");
            } else {
                let sign = if off < 0 { b'-' } else { b'+' };
                let abs = off.unsigned_abs();
                let _ = tmp.push_bytes(&[sign]);
                let _ = write!(&mut tmp, "{:02}:{:02}", abs / 60, abs % 60);
            }
        }
        self.buf.extend_from_slice(tmp.as_bytes());
    }

    /// Writes an `XsdDuration` directly using stack formatting.
    #[inline]
    pub fn write_xsd_duration(&mut self, value: &XsdDuration) {
        let mut tmp = StackFmtBuf::<96>::new();
        if value.negative {
            let _ = tmp.push_bytes(b"-");
        }
        let _ = tmp.push_bytes(b"P");
        if value.years > 0 {
            let _ = write!(&mut tmp, "{}Y", value.years);
        }
        if value.months > 0 {
            let _ = write!(&mut tmp, "{}M", value.months);
        }
        if value.days > 0 {
            let _ = write!(&mut tmp, "{}D", value.days);
        }
        let has_time =
            value.hours > 0 || value.minutes > 0 || value.seconds > 0 || value.nanoseconds > 0;
        if has_time {
            let _ = tmp.push_bytes(b"T");
            if value.hours > 0 {
                let _ = write!(&mut tmp, "{}H", value.hours);
            }
            if value.minutes > 0 {
                let _ = write!(&mut tmp, "{}M", value.minutes);
            }
            if value.seconds > 0 || value.nanoseconds > 0 {
                let _ = write!(&mut tmp, "{}", value.seconds);
                if value.nanoseconds > 0 {
                    let mut frac = StackFmtBuf::<16>::new();
                    let _ = write!(&mut frac, "{:09}", value.nanoseconds);
                    let _ = tmp.push_bytes(b".");
                    let _ = tmp.push_bytes(frac.as_str().trim_end_matches('0').as_bytes());
                }
                let _ = tmp.push_bytes(b"S");
            }
        } else if value.years == 0 && value.months == 0 && value.days == 0 {
            let _ = tmp.push_bytes(b"T0S");
        }
        self.buf.extend_from_slice(tmp.as_bytes());
    }

    /// Writes canonical RFC 4648 base64 bytes after checking `options.max_decoded_binary_bytes`.
    pub fn write_base64_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlSerializerError> {
        if bytes.len() > self.options.max_decoded_binary_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Binary value exceeds max_decoded_binary_bytes.",
            ));
        }
        let encoded = encode_xsd_base64(bytes);
        self.buf.extend_from_slice(encoded.as_bytes());
        Ok(())
    }

    /// Finalizes the output buffer, enforcing `options.max_document_bytes`.
    #[inline]
    pub fn finish(self) -> Result<ScrubbedBuf, XmlSerializerError> {
        if self.buf.len() > self.options.max_document_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Serialized XML output exceeds max_document_bytes.",
            ));
        }
        Ok(self.buf)
    }
}
