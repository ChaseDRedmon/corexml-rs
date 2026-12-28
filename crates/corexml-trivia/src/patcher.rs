//! Minimal-diff byte-span patcher leaving untouched XML ranges byte-for-byte identical.

use corexml_core::{ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions};

use crate::document::{TextSpan, XmlTriviaDocument};
use crate::error::{TriviaError, TriviaFailureKind};

#[derive(Debug, Clone)]
struct SpanEdit {
    span: TextSpan,
    replacement: Vec<u8>,
}

/// Collects non-overlapping span edits against an [`XmlTriviaDocument`].
#[derive(Debug)]
pub struct XmlSpanPatcher<'a> {
    doc: &'a XmlTriviaDocument,
    edits: Vec<SpanEdit>,
}

impl<'a> XmlSpanPatcher<'a> {
    /// Creates a new patcher bound to `doc`.
    #[must_use]
    pub const fn new(doc: &'a XmlTriviaDocument) -> Self {
        Self {
            doc,
            edits: Vec::new(),
        }
    }

    /// Returns the number of queued span edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// Replaces the text content of `elem_idx` (expanding self-closing `<Tag/>` if needed),
    /// escaping XML special characters.
    pub fn replace_element_text(
        &mut self,
        elem_idx: usize,
        new_text: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let escaped = escape_xml_text(new_text);
        if let Some(cs) = el.content_span {
            self.edits.push(SpanEdit {
                span: cs,
                replacement: escaped.into_bytes(),
            });
        } else {
            // Self-closing: replace `/>` at end of start_tag_span with `>escaped</qname>`.
            let end = el.start_tag_span.end();
            let slash_start = end.saturating_sub(2);
            self.edits.push(SpanEdit {
                span: TextSpan::new(slash_start, 2),
                replacement: format!(">{escaped}</{}>", el.qname).into_bytes(),
            });
        }
        Ok(self)
    }

    /// Sets or inserts an attribute on `elem_idx`, preserving original quote style when updating.
    pub fn set_attribute(
        &mut self,
        elem_idx: usize,
        attr_name: &str,
        new_value: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        if let Some(existing) = el.attributes.iter().find(|a| a.name == attr_name) {
            let escaped = escape_xml_attr(new_value, existing.quote_byte);
            self.edits.push(SpanEdit {
                span: existing.value_span,
                replacement: escaped.into_bytes(),
            });
        } else {
            let escaped = escape_xml_attr(new_value, b'"');
            let insert_at = if el.is_empty_element {
                el.start_tag_span.end().saturating_sub(2)
            } else {
                el.start_tag_span.end().saturating_sub(1)
            };
            self.edits.push(SpanEdit {
                span: TextSpan::new(insert_at, 0),
                replacement: format!(" {attr_name}=\"{escaped}\"").into_bytes(),
            });
        }
        Ok(self)
    }

    /// Removes an existing attribute span (including its leading whitespace).
    pub fn remove_attribute(
        &mut self,
        elem_idx: usize,
        attr_name: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        if let Some(existing) = el.attributes.iter().find(|a| a.name == attr_name) {
            self.edits.push(SpanEdit {
                span: existing.raw_span,
                replacement: Vec::new(),
            });
        }
        Ok(self)
    }

    /// Replaces the entire element with a validated DTD-free raw XML fragment.
    pub fn replace_element_raw_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        validate_fragment(fragment_xml)?;
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        self.edits.push(SpanEdit {
            span: el.full_span,
            replacement: fragment_xml.as_bytes().to_vec(),
        });
        Ok(self)
    }

    /// Replaces the inner XML content of `elem_idx` with a validated DTD-free fragment,
    /// expanding self-closing `<Tag/>` elements into `<Tag>{fragment}</Tag>`.
    pub fn replace_element_inner_raw_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        validate_fragment(fragment_xml)?;
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        if let Some(cs) = el.content_span {
            self.edits.push(SpanEdit {
                span: cs,
                replacement: fragment_xml.as_bytes().to_vec(),
            });
        } else {
            let slash_start = el.start_tag_span.end().saturating_sub(2);
            self.edits.push(SpanEdit {
                span: TextSpan::new(slash_start, 2),
                replacement: format!(">{fragment_xml}</{}>", el.qname).into_bytes(),
            });
        }
        Ok(self)
    }

    /// Removes `elem_idx` verbatim, consuming a single immediately trailing `\r\n` or `\n`
    /// if present.
    pub fn remove_element(&mut self, elem_idx: usize) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let raw = self.doc.raw_bytes();
        let end = el.full_span.end();
        let extra = if raw.get(end..end.saturating_add(2)) == Some(b"\r\n") {
            2
        } else if raw.get(end) == Some(&b'\n') {
            1
        } else {
            0
        };
        self.edits.push(SpanEdit {
            span: TextSpan::new(el.full_span.start, el.full_span.len.saturating_add(extra)),
            replacement: Vec::new(),
        });
        Ok(self)
    }

    /// Inserts a validated DTD-free XML child fragment right before `elem_idx`'s closing tag.
    pub fn insert_child_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        validate_fragment(fragment_xml)?;
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        if let Some(cs) = el.content_span {
            self.edits.push(SpanEdit {
                span: TextSpan::new(cs.end(), 0),
                replacement: fragment_xml.as_bytes().to_vec(),
            });
        } else {
            let slash_start = el.start_tag_span.end().saturating_sub(2);
            self.edits.push(SpanEdit {
                span: TextSpan::new(slash_start, 2),
                replacement: format!(">{fragment_xml}</{}>", el.qname).into_bytes(),
            });
        }
        Ok(self)
    }

    /// Inserts a validated DTD-free XML fragment immediately after `elem_idx`'s closing tag.
    pub fn insert_after_element(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        validate_fragment(fragment_xml)?;
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        self.edits.push(SpanEdit {
            span: TextSpan::new(el.full_span.end(), 0),
            replacement: fragment_xml.as_bytes().to_vec(),
        });
        Ok(self)
    }

    /// Applies all queued non-overlapping edits, copying untouched byte ranges verbatim.
    pub fn apply(&self) -> Result<ScrubbedBuf, TriviaError> {
        let raw = self.doc.raw_bytes();
        let mut sorted = self.edits.clone();
        sorted.sort_by_key(|e| (e.span.start, e.span.end()));
        for pair in sorted.windows(2) {
            if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                && b.span.start < a.span.end()
            {
                return Err(TriviaError::new(
                    TriviaFailureKind::OverlappingEdit,
                    "CXML_TRIVIA_OVERLAP",
                ));
            }
        }
        let mut out = ScrubbedBuf::with_capacity(raw.len());
        let mut cursor = 0usize;
        for edit in &sorted {
            if edit.span.end() > raw.len() || edit.span.start < cursor {
                return Err(TriviaError::new(
                    TriviaFailureKind::OutOfBoundsSpan,
                    "CXML_TRIVIA_OOB_SPAN",
                ));
            }
            if let Some(prefix) = raw.get(cursor..edit.span.start) {
                out.extend_from_slice(prefix);
            }
            out.extend_from_slice(&edit.replacement);
            cursor = edit.span.end();
        }
        if let Some(tail) = raw.get(cursor..) {
            out.extend_from_slice(tail);
        }
        Ok(out)
    }
}

fn validate_fragment(fragment: &str) -> Result<(), TriviaError> {
    if fragment.contains("<!DOCTYPE") || fragment.contains("<!ENTITY") {
        return Err(TriviaError::new(
            TriviaFailureKind::DtdProhibited,
            "CXML_TRIVIA_DTD",
        ));
    }
    let wrapped = format!("<_root>{fragment}</_root>");
    let mut reader = Utf8XmlReader::new(
        wrapped.as_bytes(),
        Utf8XmlReaderOptions {
            allow_dtd: false,
            max_document_bytes: wrapped.len().max(1024),
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG"))?;
    while reader
        .read_event()
        .map_err(|e| {
            if e.kind == corexml_core::XmlProcessingFailureKind::DtdProhibited {
                TriviaError::new(TriviaFailureKind::DtdProhibited, "CXML_TRIVIA_DTD")
            } else {
                TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG")
            }
        })?
        .is_some()
    {}
    Ok(())
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_xml_attr(s: &str, quote: u8) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote == b'"' => out.push_str("&quot;"),
            '\'' if quote == b'\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
