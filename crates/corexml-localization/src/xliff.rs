//! OASIS XLIFF 1.2 and 2.0/2.1/2.2 minimal-diff editors with inline codes and BCP-47 validation.

use corexml_core::ScrubbedBuf;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaElement, XmlTriviaOptions};
use thiserror::Error;

use crate::resx::{attr_val, inner_text};

/// OASIS XLIFF 1.2 namespace URI.
pub const XLIFF_12_NS: &str = "urn:oasis:names:tc:xliff:document:1.2";
/// OASIS XLIFF 2.0/2.1/2.2 namespace URI.
pub const XLIFF_20_NS: &str = "urn:oasis:names:tc:xliff:document:2.0";

/// Error returned by XLIFF 1.2/2.x parsing or editing operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct XliffError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

impl XliffError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    fn from_trivia(err: corexml_trivia::TriviaError) -> Self {
        Self::new(err.code, "XLIFF trivia XML error.")
    }
}

/// Extracted inline markup code (`<ph>`, `<g>`, `<x>`, `<pc>`, `<sc>`, `<ec>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XliffInlineCode {
    /// Element local name.
    pub name: String,
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@ctype` / `@type`.
    pub code_type: Option<String>,
    /// Exact raw XML slice.
    pub raw_xml: String,
    /// Nesting depth within the segment.
    pub depth: usize,
}

/// Extracted `<source>` or `<target>` segment content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XliffSegmentContent {
    /// Concatenated plain text content (inline elements stripped).
    pub plain_text: String,
    /// Exact raw inner XML slice.
    pub raw_inner_xml: String,
    /// Effective `xml:space="preserve"` flag.
    pub preserve_whitespace: bool,
    /// Nested inline markup codes.
    pub inline_codes: Vec<XliffInlineCode>,
    /// Underlying element index.
    pub element_index: usize,
}

/// XLIFF 1.2 `<trans-unit>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xliff12TransUnit {
    /// `@id`.
    pub id: String,
    /// Optional `@resname`.
    pub res_name: Option<String>,
    /// `@translate` flag (defaults to `true`).
    pub translate: bool,
    /// `@approved` flag (defaults to `false`).
    pub approved: bool,
    /// `<source>` content.
    pub source: XliffSegmentContent,
    /// Optional `<target>` content.
    pub target: Option<XliffSegmentContent>,
    /// Underlying element index.
    pub element_index: usize,
}

/// XLIFF 1.2 `<file>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xliff12File {
    /// `@original`.
    pub original: String,
    /// `@source-language`.
    pub source_language: String,
    /// Optional `@target-language`.
    pub target_language: Option<String>,
    /// Optional `@datatype`.
    pub data_type: Option<String>,
    /// `<trans-unit>` entries.
    pub units: Vec<Xliff12TransUnit>,
    /// Underlying element index.
    pub element_index: usize,
}

/// Minimal-diff OASIS XLIFF 1.2 document editor.
#[derive(Debug)]
pub struct Xliff12Document {
    doc: XmlTriviaDocument,
    namespace_uri: String,
    edits: Vec<XliffEdit>,
}

/// XLIFF 2.x `<segment>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xliff2Segment {
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@state`.
    pub state: Option<String>,
    /// `<source>` content.
    pub source: XliffSegmentContent,
    /// Optional `<target>` content.
    pub target: Option<XliffSegmentContent>,
    /// Underlying element index.
    pub element_index: usize,
}

/// XLIFF 2.x `<unit>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xliff2Unit {
    /// `@id`.
    pub id: String,
    /// Optional `@name`.
    pub name: Option<String>,
    /// `<segment>` entries.
    pub segments: Vec<Xliff2Segment>,
    /// Underlying element index.
    pub element_index: usize,
}

/// XLIFF 2.x `<file>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xliff2File {
    /// `@id`.
    pub id: String,
    /// Optional `@original`.
    pub original: Option<String>,
    /// `<unit>` entries.
    pub units: Vec<Xliff2Unit>,
    /// Underlying element index.
    pub element_index: usize,
}

/// Minimal-diff OASIS XLIFF 2.0 / 2.1 / 2.2 document editor.
#[derive(Debug)]
pub struct Xliff2Document {
    doc: XmlTriviaDocument,
    namespace_uri: String,
    version: String,
    source_language: String,
    target_language: Option<String>,
    edits: Vec<XliffEdit>,
}

#[derive(Debug, Clone)]
enum XliffEdit {
    ReplaceText {
        elem_idx: usize,
        text: String,
    },
    ReplaceInnerRaw {
        elem_idx: usize,
        xml: String,
    },
    InsertChild {
        elem_idx: usize,
        xml: String,
    },
    SetAttr {
        elem_idx: usize,
        name: String,
        value: String,
    },
}

/// Validates a BCP-47 language tag (ASCII alphanumeric subtags separated by `-`, primary 2–8 alpha).
#[must_use]
pub fn is_valid_bcp47_tag(tag: &str) -> bool {
    let trimmed = tag.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let mut parts = trimmed.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=8).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|sub| (1..=8).contains(&sub.len()) && sub.bytes().all(|b| b.is_ascii_alphanumeric()))
}

impl Xliff12Document {
    /// Parses UTF-8 XLIFF 1.2 XML bytes strictly (DTDs refused, BCP-47 tags validated).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, XliffError> {
        let doc = XmlTriviaDocument::parse(utf8_xml, options).map_err(XliffError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(XliffError::new("XLIFF_EMPTY", "Missing <xliff> root."));
        };
        if root.local_name != "xliff" {
            return Err(XliffError::new(
                "XLIFF_INVALID_ROOT",
                format!("Expected <xliff>, found <{}>.", root.local_name),
            ));
        }
        let namespace_uri = attr_val(&doc, root, "xmlns").unwrap_or_else(|| XLIFF_12_NS.to_owned());
        for &cid in &root.children {
            if let Some(f) = doc.element(cid)
                && f.local_name == "file"
            {
                if let Some(sl) = attr_val(&doc, f, "source-language")
                    && !is_valid_bcp47_tag(&sl)
                {
                    return Err(XliffError::new(
                        "XLIFF_INVALID_BCP47",
                        format!("Invalid source-language BCP-47 tag '{sl}'."),
                    ));
                }
                if let Some(tl) = attr_val(&doc, f, "target-language")
                    && !is_valid_bcp47_tag(&tl)
                {
                    return Err(XliffError::new(
                        "XLIFF_INVALID_BCP47",
                        format!("Invalid target-language BCP-47 tag '{tl}'."),
                    ));
                }
            }
        }
        Ok(Self {
            doc,
            namespace_uri,
            edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Detected namespace URI.
    #[must_use]
    pub fn namespace_uri(&self) -> &str {
        &self.namespace_uri
    }

    /// Number of queued edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// Enumerates all `<file>` entries and `<trans-unit>` items.
    #[must_use]
    pub fn files(&self) -> Vec<Xliff12File> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        for &fid in &root.children {
            let Some(file_el) = self.doc.element(fid) else {
                continue;
            };
            if file_el.local_name != "file" {
                continue;
            }
            let mut units = Vec::new();
            if let Some(body) = self.doc.find_child(fid, "body") {
                collect_xliff12_units(&self.doc, body, &mut units);
            }
            out.push(Xliff12File {
                original: attr_val(&self.doc, file_el, "original").unwrap_or_default(),
                source_language: attr_val(&self.doc, file_el, "source-language")
                    .unwrap_or_default(),
                target_language: attr_val(&self.doc, file_el, "target-language"),
                data_type: attr_val(&self.doc, file_el, "datatype"),
                units,
                element_index: fid,
            });
        }
        out
    }

    /// Updates (or inserts) escaped plain-text `<target>` for `unit_id`.
    pub fn set_target_text(
        &mut self,
        unit_id: &str,
        target_text: &str,
        preserve_whitespace: bool,
    ) -> Result<&mut Self, XliffError> {
        let unit = self.find_unit(unit_id)?;
        if let Some(target) = unit.target {
            if preserve_whitespace {
                self.edits.push(XliffEdit::SetAttr {
                    elem_idx: target.element_index,
                    name: "xml:space".to_owned(),
                    value: "preserve".to_owned(),
                });
            }
            self.edits.push(XliffEdit::ReplaceText {
                elem_idx: target.element_index,
                text: target_text.to_owned(),
            });
        } else {
            let sp = if preserve_whitespace {
                " xml:space=\"preserve\""
            } else {
                ""
            };
            let esc = corexml_core::escape_xml_text(target_text).map_err(|_| {
                XliffError::new(
                    "XLIFF_XML_ILLEGAL_CHAR",
                    "Element text contains an illegal XML 1.0 character.",
                )
            })?;
            self.edits.push(XliffEdit::InsertChild {
                elem_idx: unit.element_index,
                xml: format!("<target{sp}>{esc}</target>"),
            });
        }
        Ok(self)
    }

    /// Updates (or inserts) validated DTD-free raw inline XML inside `<target>` for `unit_id`.
    pub fn set_target_raw_xml(
        &mut self,
        unit_id: &str,
        target_inner_xml: &str,
        preserve_whitespace: bool,
    ) -> Result<&mut Self, XliffError> {
        let unit = self.find_unit(unit_id)?;
        if let Some(target) = unit.target {
            if preserve_whitespace {
                self.edits.push(XliffEdit::SetAttr {
                    elem_idx: target.element_index,
                    name: "xml:space".to_owned(),
                    value: "preserve".to_owned(),
                });
            }
            self.edits.push(XliffEdit::ReplaceInnerRaw {
                elem_idx: target.element_index,
                xml: target_inner_xml.to_owned(),
            });
        } else {
            let sp = if preserve_whitespace {
                " xml:space=\"preserve\""
            } else {
                ""
            };
            self.edits.push(XliffEdit::InsertChild {
                elem_idx: unit.element_index,
                xml: format!("<target{sp}>{target_inner_xml}</target>"),
            });
        }
        Ok(self)
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, XliffError> {
        apply_edits(&self.doc, &self.edits)
    }

    fn find_unit(&self, unit_id: &str) -> Result<Xliff12TransUnit, XliffError> {
        self.files()
            .into_iter()
            .flat_map(|f| f.units)
            .find(|u| u.id == unit_id)
            .ok_or_else(|| {
                XliffError::new(
                    "XLIFF_UNIT_NOT_FOUND",
                    format!("Unit '{unit_id}' not found."),
                )
            })
    }
}

impl Xliff2Document {
    /// Parses UTF-8 XLIFF 2.0/2.1/2.2 XML bytes strictly (DTDs refused, BCP-47 validated).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, XliffError> {
        let doc = XmlTriviaDocument::parse(utf8_xml, options).map_err(XliffError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(XliffError::new("XLIFF_EMPTY", "Missing <xliff> root."));
        };
        if root.local_name != "xliff" {
            return Err(XliffError::new(
                "XLIFF_INVALID_ROOT",
                format!("Expected <xliff>, found <{}>.", root.local_name),
            ));
        }
        let namespace_uri = attr_val(&doc, root, "xmlns").unwrap_or_else(|| XLIFF_20_NS.to_owned());
        let version = attr_val(&doc, root, "version").unwrap_or_else(|| "2.0".to_owned());
        let source_language = attr_val(&doc, root, "srcLang").unwrap_or_default();
        if !source_language.is_empty() && !is_valid_bcp47_tag(&source_language) {
            return Err(XliffError::new(
                "XLIFF_INVALID_BCP47",
                format!("Invalid srcLang BCP-47 tag '{source_language}'."),
            ));
        }
        let target_language = attr_val(&doc, root, "trgLang");
        if let Some(ref tl) = target_language
            && !is_valid_bcp47_tag(tl)
        {
            return Err(XliffError::new(
                "XLIFF_INVALID_BCP47",
                format!("Invalid trgLang BCP-47 tag '{tl}'."),
            ));
        }
        Ok(Self {
            doc,
            namespace_uri,
            version,
            source_language,
            target_language,
            edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Detected namespace URI.
    #[must_use]
    pub fn namespace_uri(&self) -> &str {
        &self.namespace_uri
    }

    /// Declared XLIFF version (`"2.0"`, `"2.1"`, `"2.2"`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Source BCP-47 tag (`@srcLang`).
    #[must_use]
    pub fn source_language(&self) -> &str {
        &self.source_language
    }

    /// Optional target BCP-47 tag (`@trgLang`).
    #[must_use]
    pub fn target_language(&self) -> Option<&str> {
        self.target_language.as_deref()
    }

    /// Queued minimal-diff edit count.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// Enumerates all XLIFF 2.x `<file>` / `<unit>` / `<segment>` entries.
    #[must_use]
    pub fn files(&self) -> Vec<Xliff2File> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        for &fid in &root.children {
            let Some(file_el) = self.doc.element(fid) else {
                continue;
            };
            if file_el.local_name != "file" {
                continue;
            }
            let mut units = Vec::new();
            collect_xliff2_units(&self.doc, file_el, &mut units);
            out.push(Xliff2File {
                id: attr_val(&self.doc, file_el, "id").unwrap_or_default(),
                original: attr_val(&self.doc, file_el, "original"),
                units,
                element_index: fid,
            });
        }
        out
    }

    /// Updates (or inserts) escaped plain-text `<target>` inside a unit segment.
    pub fn set_target_text(
        &mut self,
        unit_id: &str,
        segment_id: Option<&str>,
        target_text: &str,
        state: Option<&str>,
        preserve_whitespace: bool,
    ) -> Result<&mut Self, XliffError> {
        let seg = self.find_segment(unit_id, segment_id)?;
        if let Some(st) = state {
            self.edits.push(XliffEdit::SetAttr {
                elem_idx: seg.element_index,
                name: "state".to_owned(),
                value: st.to_owned(),
            });
        }
        if let Some(target) = seg.target {
            if preserve_whitespace {
                self.edits.push(XliffEdit::SetAttr {
                    elem_idx: target.element_index,
                    name: "xml:space".to_owned(),
                    value: "preserve".to_owned(),
                });
            }
            self.edits.push(XliffEdit::ReplaceText {
                elem_idx: target.element_index,
                text: target_text.to_owned(),
            });
        } else {
            let sp = if preserve_whitespace {
                " xml:space=\"preserve\""
            } else {
                ""
            };
            let esc = corexml_core::escape_xml_text(target_text).map_err(|_| {
                XliffError::new(
                    "XLIFF_XML_ILLEGAL_CHAR",
                    "Element text contains an illegal XML 1.0 character.",
                )
            })?;
            self.edits.push(XliffEdit::InsertChild {
                elem_idx: seg.element_index,
                xml: format!("<target{sp}>{esc}</target>"),
            });
        }
        Ok(self)
    }

    /// Updates (or inserts) validated raw inline XML inside `<target>` for a unit segment.
    pub fn set_target_raw_xml(
        &mut self,
        unit_id: &str,
        segment_id: Option<&str>,
        target_inner_xml: &str,
        state: Option<&str>,
        preserve_whitespace: bool,
    ) -> Result<&mut Self, XliffError> {
        let seg = self.find_segment(unit_id, segment_id)?;
        if let Some(st) = state {
            self.edits.push(XliffEdit::SetAttr {
                elem_idx: seg.element_index,
                name: "state".to_owned(),
                value: st.to_owned(),
            });
        }
        if let Some(target) = seg.target {
            if preserve_whitespace {
                self.edits.push(XliffEdit::SetAttr {
                    elem_idx: target.element_index,
                    name: "xml:space".to_owned(),
                    value: "preserve".to_owned(),
                });
            }
            self.edits.push(XliffEdit::ReplaceInnerRaw {
                elem_idx: target.element_index,
                xml: target_inner_xml.to_owned(),
            });
        } else {
            let sp = if preserve_whitespace {
                " xml:space=\"preserve\""
            } else {
                ""
            };
            self.edits.push(XliffEdit::InsertChild {
                elem_idx: seg.element_index,
                xml: format!("<target{sp}>{target_inner_xml}</target>"),
            });
        }
        Ok(self)
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, XliffError> {
        apply_edits(&self.doc, &self.edits)
    }

    fn find_segment(
        &self,
        unit_id: &str,
        segment_id: Option<&str>,
    ) -> Result<Xliff2Segment, XliffError> {
        let unit = self
            .files()
            .into_iter()
            .flat_map(|f| f.units)
            .find(|u| u.id == unit_id)
            .ok_or_else(|| {
                XliffError::new(
                    "XLIFF_UNIT_NOT_FOUND",
                    format!("Unit '{unit_id}' not found."),
                )
            })?;
        unit.segments
            .into_iter()
            .find(|s| segment_id.is_none() || s.id.as_deref() == segment_id)
            .ok_or_else(|| XliffError::new("XLIFF_SEGMENT_NOT_FOUND", "Target segment not found."))
    }
}

fn collect_xliff12_units(
    doc: &XmlTriviaDocument,
    container: &XmlTriviaElement,
    out: &mut Vec<Xliff12TransUnit>,
) {
    for &cid in &container.children {
        let Some(el) = doc.element(cid) else {
            continue;
        };
        if el.local_name == "group" {
            collect_xliff12_units(doc, el, out);
        } else if el.local_name == "trans-unit"
            && let Some(src_el) = doc.find_child(cid, "source")
        {
            out.push(Xliff12TransUnit {
                id: attr_val(doc, el, "id").unwrap_or_default(),
                res_name: attr_val(doc, el, "resname"),
                translate: !attr_val(doc, el, "translate")
                    .is_some_and(|v| v.eq_ignore_ascii_case("no")),
                approved: attr_val(doc, el, "approved")
                    .is_some_and(|v| v.eq_ignore_ascii_case("yes")),
                source: read_segment(doc, src_el),
                target: doc.find_child(cid, "target").map(|t| read_segment(doc, t)),
                element_index: cid,
            });
        }
    }
}

fn collect_xliff2_units(
    doc: &XmlTriviaDocument,
    container: &XmlTriviaElement,
    out: &mut Vec<Xliff2Unit>,
) {
    for &cid in &container.children {
        let Some(el) = doc.element(cid) else {
            continue;
        };
        if el.local_name == "group" {
            collect_xliff2_units(doc, el, out);
        } else if el.local_name == "unit" {
            let mut segments = Vec::new();
            for &sid in &el.children {
                if let Some(seg) = doc.element(sid)
                    && seg.local_name == "segment"
                    && let Some(src_el) = doc.find_child(sid, "source")
                {
                    segments.push(Xliff2Segment {
                        id: attr_val(doc, seg, "id"),
                        state: attr_val(doc, seg, "state"),
                        source: read_segment(doc, src_el),
                        target: doc.find_child(sid, "target").map(|t| read_segment(doc, t)),
                        element_index: sid,
                    });
                }
            }
            out.push(Xliff2Unit {
                id: attr_val(doc, el, "id").unwrap_or_default(),
                name: attr_val(doc, el, "name"),
                segments,
                element_index: cid,
            });
        }
    }
}

fn read_segment(doc: &XmlTriviaDocument, el: &XmlTriviaElement) -> XliffSegmentContent {
    let raw_inner_xml = inner_text(doc, el);
    let preserve_whitespace =
        attr_val(doc, el, "xml:space").is_some_and(|v| v.eq_ignore_ascii_case("preserve"));
    let mut inline_codes = Vec::new();
    collect_inline_codes(doc, el, 0, &mut inline_codes);
    let plain_text = strip_inline_markup(&raw_inner_xml);
    XliffSegmentContent {
        plain_text,
        raw_inner_xml,
        preserve_whitespace,
        inline_codes,
        element_index: el.index,
    }
}

fn collect_inline_codes(
    doc: &XmlTriviaDocument,
    parent: &XmlTriviaElement,
    depth: usize,
    out: &mut Vec<XliffInlineCode>,
) {
    for &cid in &parent.children {
        let Some(el) = doc.element(cid) else {
            continue;
        };
        if matches!(
            el.local_name.as_str(),
            "ph" | "g" | "x" | "pc" | "sc" | "ec" | "bx" | "ex" | "bpt" | "ept" | "it"
        ) {
            let raw_xml = std::str::from_utf8(doc.slice(el.full_span).unwrap_or(&[]))
                .unwrap_or("")
                .to_owned();
            out.push(XliffInlineCode {
                name: el.local_name.clone(),
                id: attr_val(doc, el, "id"),
                code_type: attr_val(doc, el, "ctype").or_else(|| attr_val(doc, el, "type")),
                raw_xml,
                depth,
            });
        }
        collect_inline_codes(doc, el, depth.saturating_add(1), out);
    }
}

fn strip_inline_markup(raw_inner: &str) -> String {
    let mut out = String::with_capacity(raw_inner.len());
    let mut in_tag = false;
    for ch in raw_inner.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn apply_edits(doc: &XmlTriviaDocument, edits: &[XliffEdit]) -> Result<ScrubbedBuf, XliffError> {
    let mut patcher = XmlSpanPatcher::new(doc);
    for edit in edits {
        match edit {
            XliffEdit::ReplaceText { elem_idx, text } => {
                patcher
                    .replace_element_text(*elem_idx, text)
                    .map_err(XliffError::from_trivia)?;
            }
            XliffEdit::ReplaceInnerRaw { elem_idx, xml } => {
                patcher
                    .replace_element_inner_raw_xml(*elem_idx, xml)
                    .map_err(XliffError::from_trivia)?;
            }
            XliffEdit::InsertChild { elem_idx, xml } => {
                patcher
                    .insert_child_xml(*elem_idx, xml)
                    .map_err(XliffError::from_trivia)?;
            }
            XliffEdit::SetAttr {
                elem_idx,
                name,
                value,
            } => {
                patcher
                    .set_attribute(*elem_idx, name, value)
                    .map_err(XliffError::from_trivia)?;
            }
        }
    }
    patcher.apply().map_err(XliffError::from_trivia)
}
