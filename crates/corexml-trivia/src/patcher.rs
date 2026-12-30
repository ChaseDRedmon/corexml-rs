//! Minimal-diff byte-span patcher leaving untouched XML ranges byte-for-byte identical,
//! distinguishing non-empty range edits, empty-span replacements, and FIFO insertions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlProcessingError, XmlProcessingFailureKind,
};

use crate::codec::{
    escape_xml_attr_strict, escape_xml_text_strict, validate_attribute_name,
    validate_namespace_decl,
};
use crate::document::{TextSpan, XmlTriviaDocument};
use crate::error::{TriviaError, TriviaFailureKind};

#[derive(Debug, Clone)]
struct RangeEdit {
    span: TextSpan,
    replacement: Vec<u8>,
}

/// Collects non-overlapping span edits against an [`XmlTriviaDocument`].
#[derive(Debug)]
pub struct XmlSpanPatcher<'a> {
    doc: &'a XmlTriviaDocument,
    range_edits: Vec<RangeEdit>,
    empty_replacements: BTreeMap<usize, Vec<u8>>,
    insertions: BTreeMap<usize, Vec<Vec<u8>>>,
    added_attributes: HashSet<(usize, String)>,
    added_attr_counts: HashMap<usize, usize>,
    removed_attr_counts: HashMap<usize, usize>,
    edit_count: usize,
    deferred_overlap: bool,
}

impl<'a> XmlSpanPatcher<'a> {
    /// Creates a new patcher bound to `doc`.
    #[must_use]
    pub fn new(doc: &'a XmlTriviaDocument) -> Self {
        Self {
            doc,
            range_edits: Vec::new(),
            empty_replacements: BTreeMap::new(),
            insertions: BTreeMap::new(),
            added_attributes: HashSet::new(),
            added_attr_counts: HashMap::new(),
            removed_attr_counts: HashMap::new(),
            edit_count: 0,
            deferred_overlap: false,
        }
    }

    /// Returns the number of queued span edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edit_count
    }

    /// Replaces the text content of `elem_idx` (expanding self-closing `<Tag/>` if needed),
    /// strictly validating XML 1.0 characters and escaping special characters.
    pub fn replace_element_text(
        &mut self,
        elem_idx: usize,
        new_text: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let escaped = escape_xml_text_strict(new_text)?;
        if let Some(cs) = el.content_span {
            self.record_replacement(cs, escaped.into_bytes());
        } else {
            let end = el.start_tag_span.end();
            let slash_start = end.saturating_sub(2);
            self.record_replacement(
                TextSpan::new(slash_start, 2),
                format!(">{escaped}</{}>", el.qname).into_bytes(),
            );
        }
        Ok(self)
    }

    /// Replaces an existing attribute's value while preserving its leading trivia, `=` spacing,
    /// and quote delimiter. Returns `OutOfBoundsSpan` if the attribute does not exist.
    pub fn replace_attribute_value(
        &mut self,
        elem_idx: usize,
        attr_name: &str,
        new_value: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let existing = el
            .attributes
            .iter()
            .find(|a| a.name == attr_name)
            .ok_or_else(|| {
                TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_NO_ATTR")
            })?;
        validate_namespace_decl(attr_name, new_value)?;
        let escaped = escape_xml_attr_strict(new_value, existing.quote_byte)?;
        self.record_replacement(existing.value_span, escaped.into_bytes());
        Ok(self)
    }

    /// Sets or inserts an attribute on `elem_idx`, preserving original quote style when updating
    /// and preserving opening-tag closing trivia (`<Tag  />`) when inserting.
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
            validate_namespace_decl(attr_name, new_value)?;
            let escaped = escape_xml_attr_strict(new_value, existing.quote_byte)?;
            self.record_replacement(existing.value_span, escaped.into_bytes());
        } else {
            validate_attribute_name(attr_name, self.doc.options().max_name_length)?;
            validate_namespace_decl(attr_name, new_value)?;
            if !self
                .added_attributes
                .insert((elem_idx, attr_name.to_owned()))
            {
                return Err(TriviaError::new(
                    TriviaFailureKind::OverlappingEdit,
                    "CXML_TRIVIA_DUP_ADDED_ATTR",
                ));
            }
            let added = self.added_attr_counts.get(&elem_idx).copied().unwrap_or(0);
            let removed = self
                .removed_attr_counts
                .get(&elem_idx)
                .copied()
                .unwrap_or(0);
            let effective = el
                .attributes
                .len()
                .saturating_sub(removed)
                .saturating_add(added);
            if effective >= self.doc.options().max_attributes {
                return Err(TriviaError::new(
                    TriviaFailureKind::LimitExceeded,
                    "CXML_TRIVIA_LIMIT_ATTRS",
                ));
            }

            let escaped = escape_xml_attr_strict(new_value, b'"')?;
            let insert_at = self
                .doc
                .open_tag_closing_trivia_span(elem_idx)
                .map(|s| s.start)
                .unwrap_or_else(|| {
                    if el.is_empty_element {
                        el.start_tag_span.end().saturating_sub(2)
                    } else {
                        el.start_tag_span.end().saturating_sub(1)
                    }
                });
            self.record_insertion(
                insert_at,
                format!(" {attr_name}=\"{escaped}\"").into_bytes(),
            );
            self.added_attr_counts
                .insert(elem_idx, added.saturating_add(1));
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
            self.record_replacement(existing.raw_span, Vec::new());
            let prev = self
                .removed_attr_counts
                .get(&elem_idx)
                .copied()
                .unwrap_or(0);
            self.removed_attr_counts
                .insert(elem_idx, prev.saturating_add(1));
        }
        Ok(self)
    }

    /// Replaces the entire element with a validated DTD-free raw XML fragment.
    pub fn replace_element_raw_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let parent_depth = self
            .doc
            .parent_index(elem_idx)
            .and_then(|p| self.doc.element_depth(p))
            .unwrap_or(0);
        validate_fragment(fragment_xml, self.doc.options().max_depth, parent_depth)?;
        self.record_replacement(el.full_span, fragment_xml.as_bytes().to_vec());
        Ok(self)
    }

    /// Replaces the inner XML content of `elem_idx` with a validated DTD-free fragment,
    /// expanding self-closing `<Tag/>` elements into `<Tag>{fragment}</Tag>`.
    pub fn replace_element_inner_raw_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let elem_depth = self.doc.element_depth(elem_idx).unwrap_or(1);
        validate_fragment(fragment_xml, self.doc.options().max_depth, elem_depth)?;
        if let Some(cs) = el.content_span {
            self.record_replacement(cs, fragment_xml.as_bytes().to_vec());
        } else {
            let slash_start = el.start_tag_span.end().saturating_sub(2);
            self.record_replacement(
                TextSpan::new(slash_start, 2),
                format!(">{fragment_xml}</{}>", el.qname).into_bytes(),
            );
        }
        Ok(self)
    }

    /// Removes a non-root element verbatim, consuming a single immediately trailing `\r\n` or `\n`
    /// if present.
    pub fn remove_element(&mut self, elem_idx: usize) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        if self.doc.parent_index(elem_idx).is_none() {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_REMOVE_ROOT",
            ));
        }
        let raw = self.doc.raw_bytes();
        let end = el.full_span.end();
        let extra = if raw.get(end..end.saturating_add(2)) == Some(b"\r\n") {
            2
        } else if raw.get(end) == Some(&b'\n') {
            1
        } else {
            0
        };
        self.record_replacement(
            TextSpan::new(el.full_span.start, el.full_span.len.saturating_add(extra)),
            Vec::new(),
        );
        Ok(self)
    }

    /// Inserts a validated DTD-free XML child fragment right before `elem_idx`'s closing tag.
    pub fn insert_child_xml(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let elem_depth = self.doc.element_depth(elem_idx).unwrap_or(1);
        validate_fragment(fragment_xml, self.doc.options().max_depth, elem_depth)?;
        if let Some(cs) = el.content_span {
            self.record_insertion(cs.end(), fragment_xml.as_bytes().to_vec());
        } else {
            let slash_start = el.start_tag_span.end().saturating_sub(2);
            self.record_replacement(
                TextSpan::new(slash_start, 2),
                format!(">{fragment_xml}</{}>", el.qname).into_bytes(),
            );
        }
        Ok(self)
    }

    /// Inserts a validated DTD-free XML fragment immediately after non-root `elem_idx`.
    pub fn insert_after_element(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let parent_idx = self.doc.parent_index(elem_idx).ok_or_else(|| {
            TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_SIBLING_OF_ROOT",
            )
        })?;
        let parent_depth = self.doc.element_depth(parent_idx).unwrap_or(1);
        validate_fragment(fragment_xml, self.doc.options().max_depth, parent_depth)?;
        self.record_insertion(el.full_span.end(), fragment_xml.as_bytes().to_vec());
        Ok(self)
    }

    /// Inserts a validated DTD-free XML fragment immediately before non-root `elem_idx`.
    pub fn insert_before_element(
        &mut self,
        elem_idx: usize,
        fragment_xml: &str,
    ) -> Result<&mut Self, TriviaError> {
        let el = self.doc.element(elem_idx).ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::OutOfBoundsSpan, "CXML_TRIVIA_BAD_ELEM")
        })?;
        let parent_idx = self.doc.parent_index(elem_idx).ok_or_else(|| {
            TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_SIBLING_OF_ROOT",
            )
        })?;
        let parent_depth = self.doc.element_depth(parent_idx).unwrap_or(1);
        validate_fragment(fragment_xml, self.doc.options().max_depth, parent_depth)?;
        self.record_insertion(el.full_span.start, fragment_xml.as_bytes().to_vec());
        Ok(self)
    }

    /// Inserts a structured, auto-escaped XML element written via [`Utf8XmlWriter`] immediately
    /// after non-root `elem_idx`.
    pub fn insert_after_element_with<F>(
        &mut self,
        elem_idx: usize,
        write_fragment: F,
    ) -> Result<&mut Self, TriviaError>
    where
        F: FnOnce(&mut Utf8XmlWriter) -> Result<(), XmlProcessingError>,
    {
        let buf = self.build_structured_fragment(write_fragment)?;
        let frag = std::str::from_utf8(buf.as_slice()).map_err(|_| {
            TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG")
        })?;
        self.insert_after_element(elem_idx, frag)
    }

    /// Inserts a structured, auto-escaped XML element written via [`Utf8XmlWriter`] immediately
    /// before non-root `elem_idx`.
    pub fn insert_before_element_with<F>(
        &mut self,
        elem_idx: usize,
        write_fragment: F,
    ) -> Result<&mut Self, TriviaError>
    where
        F: FnOnce(&mut Utf8XmlWriter) -> Result<(), XmlProcessingError>,
    {
        let buf = self.build_structured_fragment(write_fragment)?;
        let frag = std::str::from_utf8(buf.as_slice()).map_err(|_| {
            TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG")
        })?;
        self.insert_before_element(elem_idx, frag)
    }

    fn build_structured_fragment<F>(&self, write_fragment: F) -> Result<ScrubbedBuf, TriviaError>
    where
        F: FnOnce(&mut Utf8XmlWriter) -> Result<(), XmlProcessingError>,
    {
        let opts = self.doc.options();
        let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
            max_depth: opts.max_depth,
            max_attributes_per_element: opts.max_attributes,
            max_name_length: opts.max_name_length,
            zero_buffers_on_drop: true,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        });
        write_fragment(&mut writer)?;
        let buf = writer.finish()?;
        if buf.is_empty() {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_EMPTY_FRAG",
            ));
        }
        Ok(buf)
    }

    fn record_replacement(&mut self, span: TextSpan, replacement: Vec<u8>) {
        if span.is_empty() {
            if let std::collections::btree_map::Entry::Vacant(e) =
                self.empty_replacements.entry(span.start)
            {
                e.insert(replacement);
                self.edit_count = self.edit_count.saturating_add(1);
            } else {
                self.deferred_overlap = true;
            }
        } else {
            self.range_edits.push(RangeEdit { span, replacement });
            self.edit_count = self.edit_count.saturating_add(1);
        }
    }

    fn record_insertion(&mut self, offset: usize, bytes: Vec<u8>) {
        self.insertions.entry(offset).or_default().push(bytes);
        self.edit_count = self.edit_count.saturating_add(1);
    }

    /// Applies all queued non-overlapping edits, copying untouched byte ranges verbatim.
    pub fn apply(&self) -> Result<ScrubbedBuf, TriviaError> {
        if self.deferred_overlap {
            return Err(TriviaError::new(
                TriviaFailureKind::OverlappingEdit,
                "CXML_TRIVIA_OVERLAP",
            ));
        }
        let raw = self.doc.raw_bytes();
        let mut sorted_ranges = self.range_edits.clone();
        sorted_ranges.sort_by_key(|e| (e.span.start, e.span.end()));

        for pair in sorted_ranges.windows(2) {
            if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                && b.span.start < a.span.end()
            {
                return Err(TriviaError::new(
                    TriviaFailureKind::OverlappingEdit,
                    "CXML_TRIVIA_OVERLAP",
                ));
            }
        }

        // Check bounds and ensure no empty replacement or insertion falls strictly inside a range.
        for r in &sorted_ranges {
            if r.span.end() > raw.len() {
                return Err(TriviaError::new(
                    TriviaFailureKind::OutOfBoundsSpan,
                    "CXML_TRIVIA_OOB_SPAN",
                ));
            }
            if r.span.len > 1 {
                let lo = r.span.start.saturating_add(1);
                let hi = r.span.end().saturating_sub(1);
                if self.empty_replacements.range(lo..=hi).next().is_some()
                    || self.insertions.range(lo..=hi).next().is_some()
                {
                    return Err(TriviaError::new(
                        TriviaFailureKind::OverlappingEdit,
                        "CXML_TRIVIA_OVERLAP",
                    ));
                }
            }
        }
        for &off in self.empty_replacements.keys().chain(self.insertions.keys()) {
            if off > raw.len() {
                return Err(TriviaError::new(
                    TriviaFailureKind::OutOfBoundsSpan,
                    "CXML_TRIVIA_OOB_SPAN",
                ));
            }
        }

        // Collect all distinct event offsets in ascending order.
        let mut offsets: BTreeSet<usize> = BTreeSet::new();
        for r in &sorted_ranges {
            offsets.insert(r.span.start);
        }
        for &off in self.empty_replacements.keys() {
            offsets.insert(off);
        }
        for &off in self.insertions.keys() {
            offsets.insert(off);
        }

        let mut out = ScrubbedBuf::with_capacity(raw.len());
        let mut cursor = 0usize;
        let mut range_idx = 0usize;

        for off in offsets {
            if off < cursor {
                return Err(TriviaError::new(
                    TriviaFailureKind::OverlappingEdit,
                    "CXML_TRIVIA_OVERLAP",
                ));
            }
            if off > cursor
                && let Some(prefix) = raw.get(cursor..off)
            {
                out.extend_from_slice(prefix);
                cursor = off;
            }
            // Insertions at `off` always precede replacements starting at `off`.
            if let Some(chain) = self.insertions.get(&off) {
                for bytes in chain {
                    out.extend_from_slice(bytes);
                }
            }
            if let Some(empty_rep) = self.empty_replacements.get(&off) {
                out.extend_from_slice(empty_rep);
            }
            if let Some(r) = sorted_ranges.get(range_idx)
                && r.span.start == off
            {
                out.extend_from_slice(&r.replacement);
                cursor = r.span.end();
                range_idx = range_idx.saturating_add(1);
            }
        }

        if let Some(tail) = raw.get(cursor..) {
            out.extend_from_slice(tail);
        }
        Ok(out)
    }

    /// Applies all queued edits and decodes the patched output as a UTF-8 string (stripping any
    /// leading UTF-8 BOM).
    pub fn to_xml_string(&self) -> Result<String, TriviaError> {
        let buf = self.apply()?;
        let slice = if buf.as_slice().starts_with(&[0xEF, 0xBB, 0xBF]) {
            buf.as_slice().get(3..).unwrap_or(&[])
        } else {
            buf.as_slice()
        };
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_UTF8"))
    }
}

fn validate_fragment(
    fragment: &str,
    max_depth: usize,
    parent_depth: usize,
) -> Result<(), TriviaError> {
    if fragment.contains("<!DOCTYPE") || fragment.contains("<!ENTITY") {
        return Err(TriviaError::new(
            TriviaFailureKind::DtdProhibited,
            "CXML_TRIVIA_DTD",
        ));
    }
    let remaining_depth = max_depth.saturating_sub(parent_depth);
    if remaining_depth == 0 {
        return Err(TriviaError::new(
            TriviaFailureKind::LimitExceeded,
            "CXML_TRIVIA_LIMIT_DEPTH",
        ));
    }
    let wrapped = format!("<_root>{fragment}</_root>");
    let mut reader = Utf8XmlReader::new(
        wrapped.as_bytes(),
        Utf8XmlReaderOptions {
            allow_dtd: false,
            max_depth: remaining_depth.saturating_add(1),
            max_document_bytes: wrapped.len().max(1024),
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(|e| match e.kind {
        XmlProcessingFailureKind::DtdProhibited => {
            TriviaError::new(TriviaFailureKind::DtdProhibited, "CXML_TRIVIA_DTD")
        }
        XmlProcessingFailureKind::MaxDepthExceeded => {
            TriviaError::new(TriviaFailureKind::LimitExceeded, "CXML_TRIVIA_LIMIT_DEPTH")
        }
        _ => TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG"),
    })?;
    while reader
        .read_event()
        .map_err(|e| match e.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                TriviaError::new(TriviaFailureKind::DtdProhibited, "CXML_TRIVIA_DTD")
            }
            XmlProcessingFailureKind::MaxDepthExceeded => {
                TriviaError::new(TriviaFailureKind::LimitExceeded, "CXML_TRIVIA_LIMIT_DEPTH")
            }
            _ => TriviaError::new(TriviaFailureKind::InvalidFragment, "CXML_TRIVIA_BAD_FRAG"),
        })?
        .is_some()
    {}
    Ok(())
}
