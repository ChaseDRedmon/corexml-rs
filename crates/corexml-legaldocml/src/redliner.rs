//! Minimal-diff Akoma Ntoso temporal redliner built over `corexml-trivia`.

use std::collections::{HashMap, HashSet};

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};

use crate::document::{AkomaNtosoOptions, LegalDocMlError, TemporalAmendmentKind};

/// Minimal-diff redline edit targeting an Akoma Ntoso element by `eId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoAmendmentEdit {
    /// Target element's `eId` attribute value.
    pub target_eid: String,
    /// Unique `eId` prefix for emitted `ins`/`del` elements.
    pub change_id: String,
    /// Operation kind.
    pub kind: TemporalAmendmentKind,
    /// Text deleted or replaced.
    pub old_text: Option<String>,
    /// Text inserted or replacement text.
    pub new_text: Option<String>,
    /// Optional effective date (`YYYY-MM-DD`) emitted as `period="#YYYY-MM-DD"`.
    pub effective_date: Option<String>,
}

/// Minimal-diff Akoma Ntoso redliner preserving untouched bytes, comments, and whitespace verbatim.
#[derive(Debug, Clone, Copy)]
pub struct AkomaNtosoRedliner;

impl AkomaNtosoRedliner {
    /// Applies non-overlapping temporal amendments to UTF-8 Akoma Ntoso XML.
    pub fn apply_amendments(
        utf8_xml: &[u8],
        edits: &[AkomaNtosoAmendmentEdit],
        options: &AkomaNtosoOptions,
    ) -> Result<ScrubbedBuf, LegalDocMlError> {
        options.validate()?;
        if utf8_xml.len() > options.max_input_bytes {
            return Err(LegalDocMlError::new(
                "AKN-LIMIT-BYTES",
                "Input exceeds max_input_bytes.",
            ));
        }

        let trivia_doc = XmlTriviaDocument::parse(
            utf8_xml,
            XmlTriviaOptions {
                max_input_bytes: options.max_input_bytes,
                max_depth: options.max_depth,
                ..XmlTriviaOptions::default()
            },
        )
        .map_err(|e| LegalDocMlError::new("AKN-TRIVIA-PARSE", e.to_string()))?;

        let mut by_eid: HashMap<String, usize> = HashMap::new();
        for idx in 0..usize::MAX {
            let Some(el) = trivia_doc.element(idx) else {
                break;
            };
            if let Some(attr) = el.attributes.iter().find(|a| a.name == "eId")
                && let Some(raw_val) = trivia_doc.slice(attr.value_span)
                && let Ok(val) = std::str::from_utf8(raw_val)
                && !val.is_empty()
                && by_eid.insert(val.to_owned(), idx).is_some()
            {
                return Err(LegalDocMlError::new(
                    "AKN-DUP-EID",
                    "Duplicate eId attribute in Akoma Ntoso document.",
                ));
            }
        }

        let mut patcher = XmlSpanPatcher::new(&trivia_doc);
        let mut seen_targets = HashSet::new();

        for edit in edits {
            if edit.target_eid.trim().is_empty() || edit.change_id.trim().is_empty() {
                return Err(LegalDocMlError::new(
                    "AKN-EDIT-INVALID",
                    "target_eid and change_id must be non-empty.",
                ));
            }
            if !seen_targets.insert(edit.target_eid.as_str()) {
                return Err(LegalDocMlError::new(
                    "AKN-EDIT-DUP-TARGET",
                    "Duplicate redline edit targeting the same eId.",
                ));
            }
            let &target_idx = by_eid.get(&edit.target_eid).ok_or_else(|| {
                LegalDocMlError::new("AKN-EDIT-NOT-FOUND", "Target eId not found in document.")
            })?;

            match edit.kind {
                TemporalAmendmentKind::Substitution => {
                    let del_xml = format_redline_elem(
                        "del",
                        &format!("{}_del", edit.change_id),
                        edit.effective_date.as_deref(),
                        edit.old_text.as_deref().unwrap_or(""),
                    )?;
                    let ins_xml = format_redline_elem(
                        "ins",
                        &format!("{}_ins", edit.change_id),
                        edit.effective_date.as_deref(),
                        edit.new_text.as_deref().unwrap_or(""),
                    )?;
                    patcher
                        .insert_after_element(target_idx, &format!("{del_xml}{ins_xml}"))
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                    patcher
                        .set_attribute(target_idx, "status", "amended")
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                }
                TemporalAmendmentKind::Insertion => {
                    let ins_xml = format_redline_elem(
                        "ins",
                        &edit.change_id,
                        edit.effective_date.as_deref(),
                        edit.new_text.as_deref().unwrap_or(""),
                    )?;
                    patcher
                        .insert_after_element(target_idx, &ins_xml)
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                }
                TemporalAmendmentKind::Deletion => {
                    let del_xml = format_redline_elem(
                        "del",
                        &edit.change_id,
                        edit.effective_date.as_deref(),
                        edit.old_text.as_deref().unwrap_or(""),
                    )?;
                    patcher
                        .insert_after_element(target_idx, &del_xml)
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                    patcher
                        .set_attribute(target_idx, "status", "repealed")
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                }
                TemporalAmendmentKind::Repeal => {
                    patcher
                        .set_attribute(target_idx, "status", "repealed")
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                    if let Some(d) = &edit.effective_date {
                        patcher
                            .set_attribute(target_idx, "period", &format!("#{d}"))
                            .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                    }
                }
                TemporalAmendmentKind::Renumbering => {
                    if let Some(new_t) = &edit.new_text {
                        patcher
                            .replace_element_text(target_idx, new_t)
                            .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                    }
                    patcher
                        .set_attribute(target_idx, "status", "renumbered")
                        .map_err(|e| LegalDocMlError::new("AKN-PATCH-ERR", e.to_string()))?;
                }
            }
        }

        patcher
            .apply()
            .map_err(|e| LegalDocMlError::new("AKN-PATCH-APPLY", e.to_string()))
    }
}

fn format_redline_elem(
    elem: &str,
    eid: &str,
    effective_date: Option<&str>,
    text: &str,
) -> Result<String, LegalDocMlError> {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    let map_w =
        |e: corexml_core::XmlProcessingError| LegalDocMlError::new("AKN-WRITE-ERR", e.to_string());
    w.write_start_element(elem).map_err(map_w)?;
    w.write_attribute("eId", eid).map_err(map_w)?;
    if let Some(d) = effective_date {
        w.write_attribute("period", &format!("#{d}"))
            .map_err(map_w)?;
    }
    w.write_text(text).map_err(map_w)?;
    w.write_end_element().map_err(map_w)?;
    let out = w.finish().map_err(map_w)?;
    std::str::from_utf8(out.as_slice())
        .map(str::to_owned)
        .map_err(|_| LegalDocMlError::new("AKN-UTF8", "Writer emitted invalid UTF-8."))
}
