//! Streaming `Utf8XmlReader` parser and `Utf8XmlWriter` serializer for TTML documents.

use std::collections::{BTreeMap, HashSet};

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{
    LEGACY_TTML_NS, PARAMETER_NS, SMPTE_TT_2010_NS, SMPTE_TT_2013_NS, STYLING_NS, TTML_NS,
    TtmlError, TtmlFailureKind, TtmlOptions,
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
    spans: Vec<TtmlSpan>,
}

#[derive(Debug, Clone)]
struct ContainerFrame {
    preserve_space: bool,
    style_ids: Vec<String>,
    styles: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct ActiveSpan {
    text: String,
    preserve_space: bool,
    style_ids: Vec<String>,
    own_styles: BTreeMap<String, String>,
}

impl TtmlDocument {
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
        let mut styles: BTreeMap<String, TtmlStyle> = BTreeMap::new();
        let mut regions: BTreeMap<String, TtmlRegion> = BTreeMap::new();
        let mut raw_cues: Vec<PendingCue> = Vec::new();
        let mut external_font_references: Vec<String> = Vec::new();
        let mut uses_smpte_images = false;

        let mut stack: Vec<String> = Vec::new();
        let mut containers: Vec<ContainerFrame> = Vec::new();
        let mut active_cue: Option<PendingCue> = None;
        let mut active_span: Option<ActiveSpan> = None;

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
                    check_font_and_image_attrs(
                        &attributes,
                        &mut external_font_references,
                        &mut uses_smpte_images,
                    );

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
                        parse_timing_context(&attributes, &mut timecode_context)?;
                        containers.push(ContainerFrame {
                            preserve_space: preserve_space_default,
                            style_ids: Vec::new(),
                            styles: collect_tts_styles(&attributes),
                        });
                    } else if local_name == "style" {
                        if styles.len() >= options.max_styles {
                            return Err(TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "TTML_LIMIT_STYLES",
                                "TTML exceeded max_styles.",
                            ));
                        }
                        if let Some(id) = attr_local(&attributes, "id") {
                            let refs = attr_local(&attributes, "style")
                                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                                .unwrap_or_default();
                            styles.insert(
                                id.to_owned(),
                                TtmlStyle {
                                    id: id.to_owned(),
                                    referenced_style_ids: refs,
                                    properties: collect_tts_styles(&attributes),
                                },
                            );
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
                            let refs = attr_local(&attributes, "style")
                                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                                .unwrap_or_default();
                            regions.insert(
                                id.to_owned(),
                                TtmlRegion {
                                    id: id.to_owned(),
                                    referenced_style_ids: refs,
                                    properties: collect_tts_styles(&attributes),
                                },
                            );
                        }
                    } else if matches!(local_name.as_str(), "body" | "div") {
                        let parent = containers.last();
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => parent.is_some_and(|p| p.preserve_space),
                        };
                        let mut style_ids = parent.map(|p| p.style_ids.clone()).unwrap_or_default();
                        if let Some(s) = attr_local(&attributes, "style") {
                            style_ids.extend(s.split_whitespace().map(str::to_owned));
                        }
                        let mut merged = parent.map(|p| p.styles.clone()).unwrap_or_default();
                        merged.extend(collect_tts_styles(&attributes));
                        containers.push(ContainerFrame {
                            preserve_space,
                            style_ids,
                            styles: merged,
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
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => parent.is_some_and(|p| p.preserve_space),
                        };
                        let begin = match attr_local(&attributes, "begin") {
                            Some(b) => TtmlTimecode::parse(b, &timecode_context)?,
                            None => TtmlTimecode::ZERO,
                        };
                        let end = match attr_local(&attributes, "end") {
                            Some(e) => TtmlTimecode::parse(e, &timecode_context)?,
                            None => match attr_local(&attributes, "dur") {
                                Some(d) => {
                                    begin.checked_add(TtmlTimecode::parse(d, &timecode_context)?)?
                                }
                                None => begin,
                            },
                        };
                        let mut own_styles = parent.map(|p| p.styles.clone()).unwrap_or_default();
                        own_styles.extend(collect_tts_styles(&attributes));
                        let inherited_style_ids =
                            parent.map(|p| p.style_ids.clone()).unwrap_or_default();
                        active_cue = Some(PendingCue {
                            id: attr_local(&attributes, "id").map(str::to_owned),
                            region_id: attr_local(&attributes, "region").map(str::to_owned),
                            style_id: attr_local(&attributes, "style").map(str::to_owned),
                            begin,
                            end,
                            text: String::new(),
                            preserve_space,
                            own_styles,
                            inherited_style_ids,
                            spans: Vec::new(),
                        });
                    } else if local_name == "span"
                        && let Some(ref cue) = active_cue
                    {
                        let preserve_space = match attr_local(&attributes, "space") {
                            Some("preserve") => true,
                            Some("default") => false,
                            _ => cue.preserve_space,
                        };
                        let style_ids = attr_local(&attributes, "style")
                            .map(|s| s.split_whitespace().map(str::to_owned).collect())
                            .unwrap_or_default();
                        active_span = Some(ActiveSpan {
                            text: String::new(),
                            preserve_space,
                            style_ids,
                            own_styles: collect_tts_styles(&attributes),
                        });
                    } else if local_name == "br"
                        && let Some(ref mut cue) = active_cue
                    {
                        cue.text.push('\n');
                        if let Some(ref mut span) = active_span {
                            span.text.push('\n');
                        }
                    }

                    stack.push(local_name);
                }
                XmlEvent::Text(text) | XmlEvent::CData(text) => {
                    if let Some(ref mut cue) = active_cue {
                        if let Some(ref mut span) = active_span {
                            append_ttml_text(&mut span.text, text.as_str(), span.preserve_space);
                            append_ttml_text(&mut cue.text, text.as_str(), span.preserve_space);
                        } else {
                            append_ttml_text(&mut cue.text, text.as_str(), cue.preserve_space);
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    if local_name == "span"
                        && let Some(span) = active_span.take()
                        && let Some(ref mut cue) = active_cue
                    {
                        let mut style_map = BTreeMap::new();
                        resolve_style_chain(
                            &span.style_ids,
                            &styles,
                            options.max_style_chain_depth,
                            &mut style_map,
                        )?;
                        style_map.extend(span.own_styles);
                        cue.spans.push(TtmlSpan {
                            text: span.text,
                            preserve_space: span.preserve_space,
                            computed_styles: style_map,
                        });
                    } else if local_name == "p"
                        && let Some(cue) = active_cue.take()
                    {
                        raw_cues.push(cue);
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
            cues.push(TtmlCue {
                id: raw.id,
                region_id: raw.region_id,
                style_id: raw.style_id,
                begin: raw.begin,
                end: raw.end,
                text: raw.text,
                preserve_space: raw.preserve_space,
                computed_styles: computed,
                spans: raw.spans,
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
            w.write_text(&cue.text).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.write_end_element().map_err(we)?;
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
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
                || lower.contains("ftp://"))
        {
            external_fonts.push(val.to_owned());
        }
    }
}

fn parse_timing_context(
    attrs: &[XmlAttribute],
    ctx: &mut TtmlTimecodeContext,
) -> Result<(), TtmlError> {
    if let Some(tb) = attr_ns_or_local(attrs, PARAMETER_NS, "timeBase") {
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
    if let Some(mul) = attr_ns_or_local(attrs, PARAMETER_NS, "frameRateMultiplier")
        && let Some((n, d)) = mul.trim().split_once(' ')
    {
        ctx.frame_rate_multiplier_numerator = n.trim().parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_MULTIPLIER",
                "Invalid frameRateMultiplier numerator.",
            )
        })?;
        ctx.frame_rate_multiplier_denominator = d.trim().parse::<i64>().map_err(|_| {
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
        ctx.tick_rate = tr.trim().parse::<i64>().map_err(|_| {
            TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_TICK_RATE",
                "Invalid ttp:tickRate value.",
            )
        })?;
    }
    if let Some(dm) = attr_ns_or_local(attrs, PARAMETER_NS, "dropMode") {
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
    ctx.validate()
}

fn append_ttml_text(dest: &mut String, chunk: &str, preserve_space: bool) {
    if preserve_space {
        dest.push_str(chunk);
        return;
    }
    for ch in chunk.chars() {
        if ch.is_whitespace() {
            if !dest.is_empty() && !dest.ends_with(' ') {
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
