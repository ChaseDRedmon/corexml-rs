//! Streaming `Utf8XmlReader` parser and `Utf8XmlWriter` serializer for TTML documents.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{
    IMSC_PARAMETER_NS, LEGACY_TTML_NS, PARAMETER_NS, SMPTE_TT_2010_NS, SMPTE_TT_2013_NS,
    STYLING_NS, TTML_NS, TtmlError, TtmlFailureKind, TtmlOptions,
};
use crate::timecode::{TtmlDropMode, TtmlTimebase, TtmlTimecode, TtmlTimecodeContext};

/// TTML `<style>` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlStyle {
    /// `@xml:id` / `@id`.
    pub id: String,
    /// Space-separated referenced `@style` IDs.
    pub referenced_style_ids: Vec<String>,
    /// Collected `tts:*` styling attributes.
    pub properties: BTreeMap<String, String>,
}

/// TTML `<region>` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlRegion {
    /// `@xml:id` / `@id`.
    pub id: String,
    /// Space-separated referenced `@style` IDs.
    pub referenced_style_ids: Vec<String>,
    /// Collected `tts:*` styling attributes.
    pub properties: BTreeMap<String, String>,
}

/// Inline `<span>` run inside a [`TtmlCue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlSpan {
    /// Decoded span text.
    pub text: String,
    /// Effective `xml:space="preserve"` flag.
    pub preserve_space: bool,
    /// Cascaded `tts:*` properties.
    pub computed_styles: BTreeMap<String, String>,
}

/// Timed subtitle cue (`<p>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlCue {
    /// Optional `@xml:id` / `@id`.
    pub id: Option<String>,
    /// Optional `@region`.
    pub region_id: Option<String>,
    /// Optional `@style`.
    pub style_id: Option<String>,
    /// Exact rational begin time.
    pub begin: TtmlTimecode,
    /// Exact rational end time.
    pub end: TtmlTimecode,
    /// Concatenated cue text.
    pub text: String,
    /// Effective `xml:space="preserve"` flag.
    pub preserve_space: bool,
    /// Cascaded `tts:*` properties.
    pub computed_styles: BTreeMap<String, String>,
    /// Inline `<span>` runs.
    pub spans: Vec<TtmlSpan>,
}

/// Parsed W3C TTML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlDocument {
    /// Root namespace URI (`http://www.w3.org/ns/ttml` or legacy `ttaf1`).
    pub namespace_uri: String,
    /// Optional `xml:lang`.
    pub language: Option<String>,
    /// Optional `ttp:profile`.
    pub profile: Option<String>,
    /// Optional `ttp:cellResolution`.
    pub cell_resolution: Option<String>,
    /// Root `xml:space="preserve"` default.
    pub preserve_space_default: bool,
    /// Timing context parsed from `ttp:*` attributes on `<tt>`.
    pub timecode_context: TtmlTimecodeContext,
    /// Style definitions keyed by ID.
    pub styles: BTreeMap<String, TtmlStyle>,
    /// Region definitions keyed by ID.
    pub regions: BTreeMap<String, TtmlRegion>,
    /// Ordered `<p>` cues.
    pub cues: Vec<TtmlCue>,
    /// Detected external font URI references (forbidden under offline IMSC/EBU-TT-D).
    pub external_font_references: Vec<String>,
    /// `true` if any SMPTE image element or `smpte:backgroundImage` attribute was encountered.
    pub uses_smpte_images: bool,
    pub(crate) has_explicit_timebase: bool,
    pub(crate) has_explicit_drop_mode: bool,
    pub(crate) has_explicit_tick_rate: bool,
    pub(crate) max_div_depth: usize,
    pub(crate) missing_cue_timing_locations: Vec<String>,
    pub(crate) cues_missing_explicit_end: Vec<String>,
    pub(crate) cues_with_dur: Vec<String>,
    pub(crate) uses_font_element: bool,
    pub(crate) imsc12_features_used: Vec<String>,
    pub(crate) unresolved_style_references: Vec<(String, Option<String>)>,
    pub(crate) unresolved_region_references: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone)]
struct PendingSpan {
    text: String,
    preserve_space: bool,
    style_ids: Vec<String>,
    own_styles: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct PendingCue {
    id: Option<String>,
    region_id: Option<String>,
    style_id: Option<String>,
    begin: TtmlTimecode,
    end: TtmlTimecode,
    text: String,
    preserve_space: bool,
    own_styles: BTreeMap<String, String>,
    inherited_style_ids: Vec<String>,
    spans: Vec<PendingSpan>,
}

#[derive(Debug, Clone)]
struct ContainerFrame {
    preserve_space: bool,
    style_ids: Vec<String>,
    styles: BTreeMap<String, String>,
    begin_offset: TtmlTimecode,
    region_id: Option<String>,
    div_depth: usize,
}

#[derive(Debug, Clone)]
struct ActiveSpan {
    text: String,
    preserve_space: bool,
    style_ids: Vec<String>,
    own_styles: BTreeMap<String, String>,
    emitted_child: bool,
}

impl TtmlDocument {
    /// Parses a TTML XML string using bounded streaming [`Utf8XmlReader`] with DTD refusal.
    pub fn parse_str(xml: &str, options: &TtmlOptions) -> Result<Self, TtmlError> {
        Self::parse_utf8(xml.as_bytes(), options)
    }

    /// Reads and parses a TTML document from an arbitrary [`Read`] stream enforcing
    /// `options.max_document_bytes`.
    pub fn parse_reader<R: Read>(reader: R, options: &TtmlOptions) -> Result<Self, TtmlError> {
        let limit = options.max_document_bytes.saturating_add(1);
        let mut buf = Vec::new();
        reader
            .take(u64::try_from(limit).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .map_err(|err| {
                TtmlError::new(
                    TtmlFailureKind::InvalidXml,
                    "TTML_READ_ERROR",
                    format!("Failed reading TTML stream: {err}"),
                )
            })?;
        if buf.len() > options.max_document_bytes {
            return Err(TtmlError::new(
                TtmlFailureKind::LimitExceeded,
                "TTML_LIMIT_BYTES",
                "TTML input exceeds max_document_bytes.",
            ));
        }
        Self::parse_utf8(&buf, options)
    }

    /// Parses UTF-8 TTML bytes using bounded streaming [`Utf8XmlReader`] with DTD refusal.
    pub fn parse_utf8(utf8_xml: &[u8], options: &TtmlOptions) -> Result<Self, TtmlError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut saw_root = false;
        let mut namespace_uri = TTML_NS.to_owned();
        let mut language = None;
        let mut profile = None;
        let mut cell_resolution = None;
        let mut preserve_space_default = false;
        let mut timecode_context = TtmlTimecodeContext::default_context();
        let mut has_explicit_timebase = false;
        let mut has_explicit_drop_mode = false;
        let mut has_explicit_tick_rate = false;
        let mut max_div_depth = 0usize;
        let mut missing_cue_timing_locations: Vec<String> = Vec::new();
        let mut cues_missing_explicit_end: Vec<String> = Vec::new();
        let mut cues_with_dur: Vec<String> = Vec::new();
        let mut uses_font_element = false;
        let mut imsc12_features_used: Vec<String> = Vec::new();
        let mut candidate_style_refs: Vec<(String, Option<String>)> = Vec::new();
        let mut candidate_region_refs: Vec<(String, Option<String>)> = Vec::new();
        let mut styles: BTreeMap<String, TtmlStyle> = BTreeMap::new();
        let mut regions: BTreeMap<String, TtmlRegion> = BTreeMap::new();
        let mut raw_cues: Vec<PendingCue> = Vec::new();
        let mut external_font_references: Vec<String> = Vec::new();
        let mut uses_smpte_images = false;

        let mut stack: Vec<String> = Vec::new();
        let mut containers: Vec<ContainerFrame> = Vec::new();
        let mut active_region_id: Option<String> = None;
        let mut active_cue: Option<PendingCue> = None;
        let mut span_stack: Vec<ActiveSpan> = Vec::new();

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri: elem_ns,
                    attributes,
                    ..
                } => {
                    let ns_str = elem_ns.as_deref().unwrap_or("");
                    if ns_str == SMPTE_TT_2010_NS || ns_str == SMPTE_TT_2013_NS {
                        uses_smpte_images = true;
                    }
                    if local_name == "font"
                        && (ns_str.is_empty() || ns_str == TTML_NS || ns_str == LEGACY_TTML_NS)
                    {
                        uses_font_element = true;
                    }
                    check_font_and_image_attrs(
                        &attributes,
                        &mut external_font_references,
                        &mut uses_smpte_images,
                    );
                    check_imsc12_features(&attributes, &mut imsc12_features_used);

                    if !saw_root {
                        if local_name != "tt" {
                            return Err(TtmlError::new(
                                TtmlFailureKind::InvalidStructure,
                                "TTML_INVALID_ROOT",
                                format!("Expected root <tt>, found <{local_name}>."),
                            ));
                        }
                        if !ns_str.is_empty() && ns_str != TTML_NS && ns_str != LEGACY_TTML_NS {
                            return Err(TtmlError::new(
                                TtmlFailureKind::InvalidStructure,
                                "TTML_INVALID_NAMESPACE",
                                format!("Unsupported TTML namespace '{ns_str}'."),
                            ));
                        }
                        saw_root = true;
                        namespace_uri = if ns_str.is_empty() {
                            TTML_NS.to_owned()
                        } else {
                            ns_str.to_owned()
                        };
                        language = attr_local(&attributes, "lang").map(str::to_owned);
                        profile = attr_ns_or_local(&attributes, PARAMETER_NS, "profile")
                            .map(str::to_owned);
                        cell_resolution =
                            attr_ns_or_local(&attributes, PARAMETER_NS, "cellResolution")
                                .map(str::to_owned);
                        preserve_space_default =
                            attr_local(&attributes, "space") == Some("preserve");
                        let explicit = parse_timing_context(&attributes, &mut timecode_context)?;
                        has_explicit_timebase = explicit.0;
                        has_explicit_drop_mode = explicit.1;
                        has_explicit_tick_rate = explicit.2;
                        containers.push(ContainerFrame {
                            preserve_space: preserve_space_default,
                            style_ids: Vec::new(),
                            styles: collect_tts_styles(&attributes),
                            begin_offset: TtmlTimecode::ZERO,
                            region_id: None,
                            div_depth: 0,
                        });
                    } else if local_name == "style" {
                        let refs: Vec<String> = attr_local(&attributes, "style")
                            .map(|s| s.split_whitespace().map(str::to_owned).collect())
                            .unwrap_or_default();
                        let props = collect_tts_styles(&attributes);
                        let loc = attr_local(&attributes, "id")
                            .map(str::to_owned)
                            .or_else(|| active_region_id.clone());
                        for r in &refs {
                            candidate_style_refs.push((r.clone(), loc.clone()));
                        }
                        if let Some(id) = attr_local(&attributes, "id") {
                            if styles.len() >= options.max_styles {
                                return Err(TtmlError::new(
                                    TtmlFailureKind::LimitExceeded,
                                    "TTML_LIMIT_STYLES",
                                    "TTML exceeded max_styles.",
                                ));
                            }
                            styles.insert(
                                id.to_owned(),
                                TtmlStyle {
                                    id: id.to_owned(),
                                    referenced_style_ids: refs.clone(),
                                    properties: props.clone(),
                                },
                            );
                        }
                        if let Some(ref rid) = active_region_id
                            && let Some(region) = regions.get_mut(rid)
                        {
                            region.referenced_style_ids.extend(refs);
                            region.properties.extend(props);
                        }
                    } else if local_name == "region" {
                        if regions.len() >= options.max_regions {
                            return Err(TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "TTML_LIMIT_REGIONS",
                                "TTML exceeded max_regions.",
                            ));
                        }
                        if let Some(id) = attr_local(&attributes, "id") {
                            let refs: Vec<String> = attr_local(&attributes, "style")
                                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                                .unwrap_or_default();
                            for r in &refs {
                                candidate_style_refs.push((r.clone(), Some(id.to_owned())));
                            }
                            regions.insert(
                                id.to_owned(),
                                TtmlRegion {
                                    id: id.to_owned(),
                                    referenced_style_ids: refs,
                                    properties: collect_tts_styles(&attributes),
                                },
                            );
                            active_region_id = Some(id.to_owned());
                        }
                    } else if matches!(local_name.as_str(), "body" | "div") {
                        let parent = containers.last();
                        let elem_id = attr_local(&attributes, "id").map(str::to_owned);
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => parent.is_some_and(|p| p.preserve_space),
                        };
                        let mut style_ids = parent.map(|p| p.style_ids.clone()).unwrap_or_default();
                        if let Some(s) = attr_local(&attributes, "style") {
                            for part in s.split_whitespace() {
                                candidate_style_refs.push((part.to_owned(), elem_id.clone()));
                                style_ids.push(part.to_owned());
                            }
                        }
                        let mut merged = parent.map(|p| p.styles.clone()).unwrap_or_default();
                        merged.extend(collect_tts_styles(&attributes));
                        let parent_offset =
                            parent.map(|p| p.begin_offset).unwrap_or(TtmlTimecode::ZERO);
                        let begin_offset = match attr_local(&attributes, "begin") {
                            Some(b) => {
                                let local_b = TtmlTimecode::parse(b, &timecode_context)?;
                                parent_offset.checked_add(local_b)?
                            }
                            None => parent_offset,
                        };
                        let region_id = match attr_local(&attributes, "region") {
                            Some(r) => {
                                candidate_region_refs.push((r.to_owned(), elem_id));
                                Some(r.to_owned())
                            }
                            None => parent.and_then(|p| p.region_id.clone()),
                        };
                        let parent_div_depth = parent.map_or(0, |p| p.div_depth);
                        let div_depth = if local_name == "div" {
                            let next = parent_div_depth.saturating_add(1);
                            max_div_depth = max_div_depth.max(next);
                            next
                        } else {
                            parent_div_depth
                        };
                        containers.push(ContainerFrame {
                            preserve_space,
                            style_ids,
                            styles: merged,
                            begin_offset,
                            region_id,
                            div_depth,
                        });
                    } else if local_name == "p" {
                        if raw_cues.len() >= options.max_cues {
                            return Err(TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "TTML_LIMIT_CUES",
                                "TTML exceeded max_cues.",
                            ));
                        }
                        let parent = containers.last();
                        let cue_id = attr_local(&attributes, "id").map(str::to_owned);
                        let cue_loc = cue_id
                            .clone()
                            .unwrap_or_else(|| format!("p#{}", raw_cues.len().saturating_add(1)));
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => parent.is_some_and(|p| p.preserve_space),
                        };
                        let parent_offset =
                            parent.map(|p| p.begin_offset).unwrap_or(TtmlTimecode::ZERO);
                        let begin_attr = attr_local(&attributes, "begin");
                        let end_attr = attr_local(&attributes, "end");
                        let dur_attr = attr_local(&attributes, "dur");
                        if begin_attr.is_none() {
                            missing_cue_timing_locations.push(cue_loc.clone());
                        }
                        if end_attr.is_none() {
                            cues_missing_explicit_end.push(cue_loc.clone());
                        }
                        if dur_attr.is_some() {
                            cues_with_dur.push(cue_loc);
                        }
                        let local_begin = match begin_attr {
                            Some(b) => TtmlTimecode::parse(b, &timecode_context)?,
                            None => TtmlTimecode::ZERO,
                        };
                        let begin = parent_offset.checked_add(local_begin)?;
                        let end_from_end = match end_attr {
                            Some(e) => Some(
                                parent_offset
                                    .checked_add(TtmlTimecode::parse(e, &timecode_context)?)?,
                            ),
                            None => None,
                        };
                        let end_from_dur = match dur_attr {
                            Some(d) => Some(
                                begin.checked_add(TtmlTimecode::parse(d, &timecode_context)?)?,
                            ),
                            None => None,
                        };
                        let end = match (end_from_end, end_from_dur) {
                            (Some(e), Some(d)) => e.min(d),
                            (Some(e), None) => e,
                            (None, Some(d)) => d,
                            (None, None) => begin,
                        };
                        let mut own_styles = parent.map(|p| p.styles.clone()).unwrap_or_default();
                        own_styles.extend(collect_tts_styles(&attributes));
                        let inherited_style_ids =
                            parent.map(|p| p.style_ids.clone()).unwrap_or_default();
                        let region_id = match attr_local(&attributes, "region") {
                            Some(r) => {
                                candidate_region_refs.push((r.to_owned(), cue_id.clone()));
                                Some(r.to_owned())
                            }
                            None => parent.and_then(|p| p.region_id.clone()),
                        };
                        let style_id = attr_local(&attributes, "style").map(str::to_owned);
                        if let Some(ref sid) = style_id {
                            for part in sid.split_whitespace() {
                                candidate_style_refs.push((part.to_owned(), cue_id.clone()));
                            }
                        }
                        active_cue = Some(PendingCue {
                            id: cue_id,
                            region_id,
                            style_id,
                            begin,
                            end,
                            text: String::new(),
                            preserve_space,
                            own_styles,
                            inherited_style_ids,
                            spans: Vec::new(),
                        });
                    } else if local_name == "span"
                        && let Some(ref mut cue) = active_cue
                    {
                        let parent_span = span_stack.last_mut();
                        let (base_preserve, mut style_ids, mut own_styles) =
                            if let Some(ps) = parent_span {
                                if !ps.text.is_empty() {
                                    let flushed = std::mem::take(&mut ps.text);
                                    cue.spans.push(PendingSpan {
                                        text: flushed,
                                        preserve_space: ps.preserve_space,
                                        style_ids: ps.style_ids.clone(),
                                        own_styles: ps.own_styles.clone(),
                                    });
                                }
                                ps.emitted_child = true;
                                (
                                    ps.preserve_space,
                                    ps.style_ids.clone(),
                                    ps.own_styles.clone(),
                                )
                            } else {
                                (cue.preserve_space, Vec::new(), BTreeMap::new())
                            };
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => base_preserve,
                        };
                        if let Some(s) = attr_local(&attributes, "style") {
                            for part in s.split_whitespace() {
                                candidate_style_refs.push((part.to_owned(), cue.id.clone()));
                                style_ids.push(part.to_owned());
                            }
                        }
                        own_styles.extend(collect_tts_styles(&attributes));
                        span_stack.push(ActiveSpan {
                            text: String::new(),
                            preserve_space,
                            style_ids,
                            own_styles,
                            emitted_child: false,
                        });
                    } else if local_name == "br"
                        && let Some(ref mut cue) = active_cue
                    {
                        cue.text.push('\n');
                        if let Some(span) = span_stack.last_mut() {
                            span.text.push('\n');
                        }
                    }

                    stack.push(local_name);
                }
                XmlEvent::Text(text) | XmlEvent::CData(text) => {
                    if let Some(ref mut cue) = active_cue {
                        if let Some(span) = span_stack.last_mut() {
                            let allow_leading = span.emitted_child
                                && span.text.is_empty()
                                && !cue.text.is_empty()
                                && !cue.text.ends_with(' ');
                            append_ttml_text(
                                &mut span.text,
                                text.as_str(),
                                span.preserve_space,
                                allow_leading,
                            );
                            append_ttml_text(
                                &mut cue.text,
                                text.as_str(),
                                span.preserve_space,
                                false,
                            );
                        } else {
                            append_ttml_text(
                                &mut cue.text,
                                text.as_str(),
                                cue.preserve_space,
                                false,
                            );
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    if local_name == "span"
                        && let Some(span) = span_stack.pop()
                        && let Some(ref mut cue) = active_cue
                    {
                        if !span.text.is_empty() || !span.emitted_child {
                            cue.spans.push(PendingSpan {
                                text: span.text,
                                preserve_space: span.preserve_space,
                                style_ids: span.style_ids,
                                own_styles: span.own_styles,
                            });
                        }
                    } else if local_name == "p"
                        && let Some(cue) = active_cue.take()
                    {
                        span_stack = Vec::new();
                        raw_cues.push(cue);
                    } else if local_name == "region" {
                        active_region_id = None;
                    } else if matches!(local_name.as_str(), "body" | "div") {
                        let _ = containers.pop();
                    }
                    let _ = stack.pop();
                }
                _ => {}
            }
        }

        if !saw_root {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidStructure,
                "TTML_EMPTY_DOCUMENT",
                "TTML document is missing root <tt> element.",
            ));
        }

        // Validate all style chains eagerly so cycles fail even when unreferenced by cues.
        for style_id in styles.keys() {
            let mut scratch = BTreeMap::new();
            resolve_style_chain(
                std::slice::from_ref(style_id),
                &styles,
                options.max_style_chain_depth,
                &mut scratch,
            )?;
        }

        let mut unresolved_style_references: Vec<(String, Option<String>)> = Vec::new();
        for (sid, loc) in candidate_style_refs {
            if !styles.contains_key(&sid)
                && !unresolved_style_references
                    .iter()
                    .any(|(existing, eloc)| existing == &sid && eloc == &loc)
            {
                unresolved_style_references.push((sid, loc));
            }
        }
        let mut unresolved_region_references: Vec<(String, Option<String>)> = Vec::new();
        for (rid, loc) in candidate_region_refs {
            if !regions.contains_key(&rid)
                && !unresolved_region_references
                    .iter()
                    .any(|(existing, eloc)| existing == &rid && eloc == &loc)
            {
                unresolved_region_references.push((rid, loc));
            }
        }

        let mut cues = Vec::with_capacity(raw_cues.len());
        for raw in raw_cues {
            let mut computed = BTreeMap::new();
            if let Some(ref rid) = raw.region_id
                && let Some(region) = regions.get(rid)
            {
                resolve_style_chain(
                    &region.referenced_style_ids,
                    &styles,
                    options.max_style_chain_depth,
                    &mut computed,
                )?;
                computed.extend(region.properties.clone());
            }
            resolve_style_chain(
                &raw.inherited_style_ids,
                &styles,
                options.max_style_chain_depth,
                &mut computed,
            )?;
            if let Some(ref sid) = raw.style_id {
                let ids: Vec<String> = sid.split_whitespace().map(str::to_owned).collect();
                resolve_style_chain(&ids, &styles, options.max_style_chain_depth, &mut computed)?;
            }
            computed.extend(raw.own_styles);
            let mut resolved_spans = Vec::with_capacity(raw.spans.len());
            for pending in raw.spans {
                let mut span_styles = BTreeMap::new();
                resolve_style_chain(
                    &pending.style_ids,
                    &styles,
                    options.max_style_chain_depth,
                    &mut span_styles,
                )?;
                span_styles.extend(pending.own_styles);
                resolved_spans.push(TtmlSpan {
                    text: pending.text,
                    preserve_space: pending.preserve_space,
                    computed_styles: span_styles,
                });
            }
            cues.push(TtmlCue {
                id: raw.id,
                region_id: raw.region_id,
                style_id: raw.style_id,
                begin: raw.begin,
                end: raw.end,
                text: raw.text,
                preserve_space: raw.preserve_space,
                computed_styles: computed,
                spans: resolved_spans,
            });
        }

        Ok(Self {
            namespace_uri,
            language,
            profile,
            cell_resolution,
            preserve_space_default,
            timecode_context,
            styles,
            regions,
            cues,
            external_font_references,
            uses_smpte_images,
            has_explicit_timebase,
            has_explicit_drop_mode,
            has_explicit_tick_rate,
            max_div_depth,
            missing_cue_timing_locations,
            cues_missing_explicit_end,
            cues_with_dur,
            uses_font_element,
            imsc12_features_used,
            unresolved_style_references,
            unresolved_region_references,
        })
    }

    /// Serializes this document as UTF-8 TTML XML inside a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(&self) -> Result<ScrubbedBuf, TtmlError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we = |e: corexml_core::XmlProcessingError| {
            TtmlError::new(TtmlFailureKind::InvalidXml, "TTML_WRITE_ERROR", e.message)
        };
        w.write_start_element_ns(None, "tt", Some(&self.namespace_uri))
            .map_err(we)?;
        w.write_attribute("xmlns:ttp", PARAMETER_NS).map_err(we)?;
        w.write_attribute("xmlns:tts", STYLING_NS).map_err(we)?;
        if let Some(ref lang) = self.language {
            w.write_attribute("xml:lang", lang).map_err(we)?;
        }
        if self.preserve_space_default {
            w.write_attribute("xml:space", "preserve").map_err(we)?;
        }
        if let Some(ref prof) = self.profile {
            w.write_attribute("ttp:profile", prof).map_err(we)?;
        }
        if let Some(ref cell) = self.cell_resolution {
            w.write_attribute("ttp:cellResolution", cell).map_err(we)?;
        }
        let tb = match self.timecode_context.timebase {
            TtmlTimebase::Media => "media",
            TtmlTimebase::Smpte => "smpte",
            TtmlTimebase::Clock => "clock",
        };
        w.write_attribute("ttp:timeBase", tb).map_err(we)?;
        if self.timecode_context.frame_rate != 30
            || self.timecode_context.timebase == TtmlTimebase::Smpte
        {
            w.write_attribute(
                "ttp:frameRate",
                &self.timecode_context.frame_rate.to_string(),
            )
            .map_err(we)?;
        }
        if self.timecode_context.frame_rate_multiplier_numerator != 1
            || self.timecode_context.frame_rate_multiplier_denominator != 1
        {
            w.write_attribute(
                "ttp:frameRateMultiplier",
                &format!(
                    "{} {}",
                    self.timecode_context.frame_rate_multiplier_numerator,
                    self.timecode_context.frame_rate_multiplier_denominator
                ),
            )
            .map_err(we)?;
        }
        if self.timecode_context.sub_frame_rate != 1 {
            w.write_attribute(
                "ttp:subFrameRate",
                &self.timecode_context.sub_frame_rate.to_string(),
            )
            .map_err(we)?;
        }
        if self.has_explicit_tick_rate || self.timecode_context.tick_rate != 1 {
            w.write_attribute("ttp:tickRate", &self.timecode_context.tick_rate.to_string())
                .map_err(we)?;
        }
        if self.has_explicit_drop_mode || self.timecode_context.drop_mode != TtmlDropMode::NonDrop {
            let dm = match self.timecode_context.drop_mode {
                TtmlDropMode::NonDrop => "nonDrop",
                TtmlDropMode::DropNtsc => "dropNTSC",
                TtmlDropMode::DropPal => "dropPAL",
            };
            w.write_attribute("ttp:dropMode", dm).map_err(we)?;
        }

        w.write_start_element("head").map_err(we)?;
        if !self.styles.is_empty() {
            w.write_start_element("styling").map_err(we)?;
            for style in self.styles.values() {
                w.write_start_element("style").map_err(we)?;
                w.write_attribute("xml:id", &style.id).map_err(we)?;
                if !style.referenced_style_ids.is_empty() {
                    w.write_attribute("style", &style.referenced_style_ids.join(" "))
                        .map_err(we)?;
                }
                for (k, v) in &style.properties {
                    w.write_attribute(&format!("tts:{k}"), v).map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        if !self.regions.is_empty() {
            w.write_start_element("layout").map_err(we)?;
            for region in self.regions.values() {
                w.write_start_element("region").map_err(we)?;
                w.write_attribute("xml:id", &region.id).map_err(we)?;
                if !region.referenced_style_ids.is_empty() {
                    w.write_attribute("style", &region.referenced_style_ids.join(" "))
                        .map_err(we)?;
                }
                for (k, v) in &region.properties {
                    w.write_attribute(&format!("tts:{k}"), v).map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;

        w.write_start_element("body").map_err(we)?;
        w.write_start_element("div").map_err(we)?;
        for cue in &self.cues {
            w.write_start_element("p").map_err(we)?;
            if let Some(ref id) = cue.id {
                w.write_attribute("xml:id", id).map_err(we)?;
            }
            if let Some(ref rid) = cue.region_id {
                w.write_attribute("region", rid).map_err(we)?;
            }
            if let Some(ref sid) = cue.style_id {
                w.write_attribute("style", sid).map_err(we)?;
            }
            w.write_attribute("begin", &cue.begin.format_offset_seconds(9))
                .map_err(we)?;
            w.write_attribute("end", &cue.end.format_offset_seconds(9))
                .map_err(we)?;
            if cue.preserve_space {
                w.write_attribute("xml:space", "preserve").map_err(we)?;
            }
            write_cue_body(&mut w, cue).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.write_end_element().map_err(we)?;
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }
}

fn write_text_with_breaks(
    w: &mut Utf8XmlWriter,
    text: &str,
) -> Result<(), corexml_core::XmlProcessingError> {
    let mut first = true;
    for line in text.split('\n') {
        if !first {
            w.write_start_element("br")?;
            w.write_end_element()?;
        }
        first = false;
        if !line.is_empty() {
            w.write_text(line)?;
        }
    }
    Ok(())
}

fn write_cue_body(
    w: &mut Utf8XmlWriter,
    cue: &TtmlCue,
) -> Result<(), corexml_core::XmlProcessingError> {
    if cue.spans.is_empty() {
        return write_text_with_breaks(w, &cue.text);
    }
    let mut cursor = 0usize;
    let mut segments: Vec<(Option<&TtmlSpan>, &str)> = Vec::new();
    let mut matched = true;
    for span in &cue.spans {
        if span.text.is_empty() {
            segments.push((Some(span), ""));
            continue;
        }
        if let Some(rest) = cue.text.get(cursor..)
            && let Some(pos) = rest.find(&span.text)
        {
            if pos > 0
                && let Some(prefix) = rest.get(..pos)
            {
                segments.push((None, prefix));
            }
            segments.push((Some(span), span.text.as_str()));
            cursor = cursor.saturating_add(pos).saturating_add(span.text.len());
        } else {
            matched = false;
            break;
        }
    }
    if matched {
        if let Some(tail) = cue.text.get(cursor..)
            && !tail.is_empty()
        {
            segments.push((None, tail));
        }
        for (span_opt, txt) in segments {
            if let Some(span) = span_opt {
                w.write_start_element("span")?;
                if span.preserve_space != cue.preserve_space {
                    w.write_attribute(
                        "xml:space",
                        if span.preserve_space {
                            "preserve"
                        } else {
                            "default"
                        },
                    )?;
                }
                for (k, v) in &span.computed_styles {
                    w.write_attribute(&format!("tts:{k}"), v)?;
                }
                write_text_with_breaks(w, txt)?;
                w.write_end_element()?;
            } else {
                write_text_with_breaks(w, txt)?;
            }
        }
        Ok(())
    } else {
        write_text_with_breaks(w, &cue.text)
    }
}

pub(crate) fn make_reader<'a>(
    utf8_xml: &'a [u8],
    options: &TtmlOptions,
) -> Result<Utf8XmlReader<'a>, TtmlError> {
    if utf8_xml.len() > options.max_document_bytes {
        return Err(TtmlError::new(
            TtmlFailureKind::LimitExceeded,
            "TTML_LIMIT_BYTES",
            "TTML input exceeds max_document_bytes.",
        ));
    }
    Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_document_bytes,
            max_attributes_per_element: options.max_attributes_per_element,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(map_xml_err)
}

pub(crate) fn map_xml_err(err: corexml_core::XmlProcessingError) -> TtmlError {
    let code = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => "TTML_DTD_PROHIBITED",
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded => "TTML_LIMIT_EXCEEDED",
        _ => "TTML_INVALID_XML",
    };
    let kind = if err.kind == XmlProcessingFailureKind::MaxDepthExceeded
        || err.kind == XmlProcessingFailureKind::MaxSizeExceeded
        || err.kind == XmlProcessingFailureKind::MaxAttributesExceeded
    {
        TtmlFailureKind::LimitExceeded
    } else {
        TtmlFailureKind::InvalidXml
    };
    TtmlError::new(kind, code, err.message)
}

pub(crate) fn attr_local<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.local_name == local_name)
        .map(|a| a.value.as_str())
}

fn attr_ns_or_local<'a>(attrs: &'a [XmlAttribute], ns: &str, local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| {
            a.local_name == local_name
                && (a.namespace_uri.as_deref() == Some(ns) || a.namespace_uri.is_none())
        })
        .map(|a| a.value.as_str())
}

fn collect_tts_styles(attrs: &[XmlAttribute]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for attr in attrs {
        if attr.namespace_uri.as_deref() == Some(STYLING_NS)
            || attr.prefix.as_deref() == Some("tts")
        {
            map.insert(attr.local_name.clone(), attr.value.as_str().to_owned());
        }
    }
    map
}

fn check_font_and_image_attrs(
    attrs: &[XmlAttribute],
    external_fonts: &mut Vec<String>,
    uses_smpte_images: &mut bool,
) {
    for attr in attrs {
        let val = attr.value.as_str().trim();
        let lower = val.to_ascii_lowercase();
        if attr.local_name == "backgroundImage"
            && (attr.namespace_uri.as_deref() == Some(SMPTE_TT_2010_NS)
                || attr.namespace_uri.as_deref() == Some(SMPTE_TT_2013_NS)
                || attr.prefix.as_deref() == Some("smpte"))
        {
            *uses_smpte_images = true;
        }
        if (attr.local_name == "src"
            || attr.local_name == "fontFamily"
            || attr.local_name == "href")
            && (lower.contains("http://")
                || lower.contains("https://")
                || lower.contains("file://")
                || lower.contains("ftp://")
                || lower.contains("url("))
        {
            external_fonts.push(val.to_owned());
        }
    }
}

fn check_imsc12_features(attrs: &[XmlAttribute], out: &mut Vec<String>) {
    for attr in attrs {
        let is_tts = attr.namespace_uri.as_deref() == Some(STYLING_NS)
            || attr.prefix.as_deref() == Some("tts");
        let is_ittp = attr.namespace_uri.as_deref() == Some(IMSC_PARAMETER_NS)
            || attr.prefix.as_deref() == Some("ittp");
        let feature = if is_tts
            && matches!(
                attr.local_name.as_str(),
                "ruby"
                    | "rubyPosition"
                    | "rubyAlign"
                    | "rubyReserve"
                    | "textCombine"
                    | "luminanceGain"
                    | "shear"
                    | "lineShear"
                    | "textEmphasis"
                    | "position"
                    | "fontVariant"
                    | "disparity"
            ) {
            Some(format!("tts:{}", attr.local_name))
        } else if is_ittp && matches!(attr.local_name.as_str(), "activeArea" | "aspectRatio") {
            Some(format!("ittp:{}", attr.local_name))
        } else {
            None
        };
        if let Some(name) = feature
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
}

fn parse_timing_context(
    attrs: &[XmlAttribute],
    ctx: &mut TtmlTimecodeContext,
) -> Result<(bool, bool, bool), TtmlError> {
    let mut has_explicit_timebase = false;
    let mut has_explicit_drop_mode = false;
    let mut has_explicit_tick_rate = false;

    if let Some(tb) = attr_ns_or_local(attrs, PARAMETER_NS, "timeBase") {
        has_explicit_timebase = true;
        ctx.timebase = match tb.trim() {
            "media" => TtmlTimebase::Media,
            "smpte" => TtmlTimebase::Smpte,
            "clock" => TtmlTimebase::Clock,
            _ => {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_INVALID_TIMEBASE",
                    format!("Unsupported ttp:timeBase '{tb}'."),
                ));
            }
        };
    }
    if let Some(fr) = attr_ns_or_local(attrs, PARAMETER_NS, "frameRate") {
        ctx.frame_rate = fr.trim().parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_FRAME_RATE",
                "Invalid ttp:frameRate value.",
            )
        })?;
    }
    if let Some(mul) = attr_ns_or_local(attrs, PARAMETER_NS, "frameRateMultiplier") {
        let parts: Vec<&str> = mul.split_whitespace().collect();
        let [n, d] = parts.as_slice() else {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_MULTIPLIER",
                "ttp:frameRateMultiplier must contain exactly two whitespace-separated integers.",
            ));
        };
        ctx.frame_rate_multiplier_numerator = n.parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_MULTIPLIER",
                "Invalid frameRateMultiplier numerator.",
            )
        })?;
        ctx.frame_rate_multiplier_denominator = d.parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_MULTIPLIER",
                "Invalid frameRateMultiplier denominator.",
            )
        })?;
    }
    if let Some(sfr) = attr_ns_or_local(attrs, PARAMETER_NS, "subFrameRate") {
        ctx.sub_frame_rate = sfr.trim().parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_SUBFRAME_RATE",
                "Invalid ttp:subFrameRate value.",
            )
        })?;
    }
    if let Some(tr) = attr_ns_or_local(attrs, PARAMETER_NS, "tickRate") {
        has_explicit_tick_rate = true;
        ctx.tick_rate = tr.trim().parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_TICK_RATE",
                "Invalid ttp:tickRate value.",
            )
        })?;
    }
    if let Some(dm) = attr_ns_or_local(attrs, PARAMETER_NS, "dropMode") {
        has_explicit_drop_mode = true;
        ctx.drop_mode = match dm.trim() {
            "nonDrop" => TtmlDropMode::NonDrop,
            "dropNTSC" => TtmlDropMode::DropNtsc,
            "dropPAL" => TtmlDropMode::DropPal,
            _ => {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_INVALID_DROP_MODE",
                    format!("Unsupported ttp:dropMode '{dm}'."),
                ));
            }
        };
    }
    ctx.validate()?;
    Ok((
        has_explicit_timebase,
        has_explicit_drop_mode,
        has_explicit_tick_rate,
    ))
}

fn append_ttml_text(
    dest: &mut String,
    chunk: &str,
    preserve_space: bool,
    allow_leading_space: bool,
) {
    if preserve_space {
        dest.push_str(chunk);
        return;
    }
    for ch in chunk.chars() {
        if ch.is_whitespace() {
            if (!dest.is_empty() || allow_leading_space) && !dest.ends_with(' ') {
                dest.push(' ');
            }
        } else {
            dest.push(ch);
        }
    }
}

fn resolve_style_chain(
    style_ids: &[String],
    styles: &BTreeMap<String, TtmlStyle>,
    max_depth: usize,
    out: &mut BTreeMap<String, String>,
) -> Result<(), TtmlError> {
    let mut visiting = HashSet::new();
    for id in style_ids {
        resolve_one_style(id, styles, 0, max_depth, &mut visiting, out)?;
    }
    Ok(())
}

fn resolve_one_style(
    id: &str,
    styles: &BTreeMap<String, TtmlStyle>,
    depth: usize,
    max_depth: usize,
    visiting: &mut HashSet<String>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), TtmlError> {
    if depth > max_depth {
        return Err(TtmlError::new(
            TtmlFailureKind::LimitExceeded,
            "TTML_STYLE_CHAIN_DEPTH",
            "TTML style inheritance exceeded max_style_chain_depth.",
        ));
    }
    let Some(style) = styles.get(id) else {
        return Ok(());
    };
    if !visiting.insert(id.to_owned()) {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidStructure,
            "TTML_STYLE_CYCLE",
            format!("Cyclic TTML style reference detected involving '{id}'."),
        ));
    }
    for parent_id in &style.referenced_style_ids {
        resolve_one_style(
            parent_id,
            styles,
            depth.saturating_add(1),
            max_depth,
            visiting,
            out,
        )?;
    }
    out.extend(style.properties.clone());
    let _ = visiting.remove(id);
    Ok(())
}
