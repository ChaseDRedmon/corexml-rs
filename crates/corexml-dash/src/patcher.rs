//! Bounded MPEG-DASH MPD Patch (`add`/`replace`/`remove`) parser and applier.

use corexml_core::{ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent};

use crate::codec::{DashMpdReader, DashMpdWriter, map_xml_err, parse_s_entry};
use crate::duration::DashDuration;
use crate::error::{DashError, DashLimits};
use crate::models::{DashMpd, DashPatchDocument, DashPatchOperation, DashPatchOperationKind};

/// Parses and applies bounded MPEG-DASH MPD Patch documents.
#[derive(Debug, Default, Clone, Copy)]
pub struct DashMpdPatcher;

impl DashMpdPatcher {
    /// Parses a UTF-8 `<Patch>` document enforcing `limits`.
    pub fn parse_patch(
        patch_utf8: &[u8],
        limits: &DashLimits,
    ) -> Result<DashPatchDocument, DashError> {
        limits.validate()?;
        if patch_utf8.len() > limits.max_document_bytes {
            return Err(DashError::new(
                "DASH_LIMIT_DOCUMENT_BYTES",
                "Patch document exceeds max_document_bytes.",
            ));
        }
        let mut reader = Utf8XmlReader::new(
            patch_utf8,
            Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_document_bytes,
                max_attributes_per_element: limits.max_attributes_per_element,
                allow_dtd: false,
                zero_buffers_on_drop: true,
                ..Utf8XmlReaderOptions::default()
            },
        )
        .map_err(map_xml_err)?;

        let mut doc = DashPatchDocument::default();
        let mut saw_root = false;
        let mut active_op: Option<DashPatchOperation> = None;
        let mut text_buf = ScrubbedString::new();

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    if !saw_root {
                        if local_name != "Patch" {
                            return Err(DashError::new(
                                "DASH_INVALID_PATCH_ROOT",
                                format!("Expected <Patch>, found <{local_name}>."),
                            ));
                        }
                        saw_root = true;
                        for attr in &attributes {
                            match attr.local_name.as_str() {
                                "mpdId" => doc.mpd_id = Some(attr.value.as_str().to_owned()),
                                "originalPublishTime" => {
                                    doc.original_publish_time =
                                        Some(attr.value.as_str().to_owned());
                                }
                                _ => {}
                            }
                        }
                    } else if matches!(local_name.as_str(), "add" | "replace" | "remove") {
                        if doc.operations.len() >= limits.max_patch_operations {
                            return Err(DashError::new(
                                "DASH_LIMIT_PATCH_OPS",
                                "Patch document exceeded max_patch_operations.",
                            ));
                        }
                        let kind = match local_name.as_str() {
                            "add" => DashPatchOperationKind::Add,
                            "replace" => DashPatchOperationKind::Replace,
                            _ => DashPatchOperationKind::Remove,
                        };
                        let mut sel = String::new();
                        let mut pos = None;
                        let mut node_type = None;
                        for attr in &attributes {
                            match attr.local_name.as_str() {
                                "sel" => sel = attr.value.as_str().to_owned(),
                                "pos" => pos = Some(attr.value.as_str().to_owned()),
                                "type" => node_type = Some(attr.value.as_str().to_owned()),
                                _ => {}
                            }
                        }
                        if sel.is_empty() {
                            return Err(DashError::new(
                                "DASH_PATCH_MISSING_SELECTOR",
                                "Patch operation requires non-empty @sel attribute.",
                            ));
                        }
                        text_buf.scrub_clear();
                        active_op = Some(DashPatchOperation {
                            kind,
                            selector: sel,
                            position: pos,
                            node_type,
                            value: None,
                            segment_entry: None,
                        });
                    } else if local_name == "S"
                        && let Some(ref mut op) = active_op
                    {
                        op.segment_entry = Some(parse_s_entry(&attributes)?);
                    }
                }
                XmlEvent::Text(text) | XmlEvent::CData(text) => {
                    if active_op.is_some() {
                        text_buf.push_str(text.as_str());
                    }
                }
                XmlEvent::EndElement { local_name, .. }
                    if matches!(local_name.as_str(), "add" | "replace" | "remove") =>
                {
                    if let Some(mut op) = active_op.take() {
                        let trimmed = text_buf.as_str().trim();
                        if !trimmed.is_empty() {
                            op.value = Some(trimmed.to_owned());
                        }
                        doc.operations.push(op);
                    }
                }
                _ => {}
            }
        }
        if !saw_root {
            return Err(DashError::new(
                "DASH_EMPTY_PATCH",
                "Patch document did not contain <Patch> root.",
            ));
        }
        Ok(doc)
    }

    /// Applies `patch` to a cloned [`DashMpd`] enforcing `limits`.
    pub fn apply_patch(
        mpd: &DashMpd,
        patch: &DashPatchDocument,
        limits: &DashLimits,
    ) -> Result<DashMpd, DashError> {
        limits.validate()?;
        if patch.operations.len() > limits.max_patch_operations {
            return Err(DashError::new(
                "DASH_LIMIT_PATCH_OPS",
                "Patch exceeds max_patch_operations.",
            ));
        }
        let mut out = mpd.clone();
        for op in &patch.operations {
            apply_one(&mut out, op, limits)?;
        }
        Ok(out)
    }

    /// Convenience helper parsing UTF-8 MPD + Patch bytes, applying the patch, and serializing.
    pub fn apply_patch_utf8(
        mpd_utf8: &[u8],
        patch_utf8: &[u8],
        limits: &DashLimits,
    ) -> Result<ScrubbedBuf, DashError> {
        let mpd = DashMpdReader::read_utf8(mpd_utf8, limits)?;
        let patch = Self::parse_patch(patch_utf8, limits)?;
        let updated = Self::apply_patch(&mpd, &patch, limits)?;
        DashMpdWriter::write_utf8(&updated, limits)
    }
}

fn apply_one(
    mpd: &mut DashMpd,
    op: &DashPatchOperation,
    limits: &DashLimits,
) -> Result<(), DashError> {
    let sel = op.selector.trim();
    match sel {
        "/MPD/@publishTime" => {
            mpd.publish_time = match op.kind {
                DashPatchOperationKind::Remove => None,
                DashPatchOperationKind::Add | DashPatchOperationKind::Replace => op.value.clone(),
            };
            return Ok(());
        }
        "/MPD/@mediaPresentationDuration" => {
            mpd.media_presentation_duration = match op.kind {
                DashPatchOperationKind::Remove => None,
                DashPatchOperationKind::Add | DashPatchOperationKind::Replace => match &op.value {
                    Some(v) => Some(DashDuration::parse(v)?),
                    None => None,
                },
            };
            return Ok(());
        }
        "/MPD/@type" if op.kind == DashPatchOperationKind::Replace => {
            if let Some(ref v) = op.value {
                mpd.mpd_type = v.clone();
            }
            return Ok(());
        }
        _ => {}
    }

    if let Some(period_id) = extract_predicate(sel, "/MPD/Period[@id='", "']") {
        if sel.ends_with("/SegmentTimeline")
            && op.kind == DashPatchOperationKind::Add
            && let Some(entry) = op.segment_entry
        {
            let period = mpd
                .periods
                .iter_mut()
                .find(|p| p.id.as_deref() == Some(period_id))
                .ok_or_else(|| {
                    DashError::new("DASH_PATCH_NOT_FOUND", "Target Period not found.")
                })?;
            let tpl = period
                .adaptation_sets
                .first_mut()
                .and_then(|a| a.segment_template.as_mut())
                .ok_or_else(|| {
                    DashError::new(
                        "DASH_PATCH_NOT_FOUND",
                        "Target AdaptationSet SegmentTemplate not found.",
                    )
                })?;
            if tpl.segment_timeline.len() >= limits.max_segment_timeline_entries {
                return Err(DashError::new(
                    "DASH_LIMIT_TIMELINE_ENTRIES",
                    "Patched SegmentTimeline exceeds max_segment_timeline_entries.",
                ));
            }
            tpl.segment_timeline.push(entry);
            return Ok(());
        }
        if op.kind == DashPatchOperationKind::Remove && sel.ends_with("']") {
            mpd.periods.retain(|p| p.id.as_deref() != Some(period_id));
            return Ok(());
        }
    }

    Err(DashError::new(
        "DASH_PATCH_UNSUPPORTED_SELECTOR",
        format!("Unsupported MPD patch selector '{sel}'."),
    ))
}

fn extract_predicate<'a>(selector: &'a str, prefix: &str, close: &str) -> Option<&'a str> {
    let rest = selector.strip_prefix(prefix)?;
    let (id, _) = rest.split_once(close)?;
    Some(id)
}
