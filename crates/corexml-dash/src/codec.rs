//! Streaming `Utf8XmlReader` / `Utf8XmlWriter` codec for MPEG-DASH MPD manifests.

use std::collections::BTreeMap;

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter,
    Utf8XmlWriterOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::duration::DashDuration;
use crate::error::{DashError, DashLimits, MPD_NAMESPACE};
use crate::models::{
    DashAdaptationSet, DashMpd, DashPeriod, DashRepresentation, DashSegmentTemplate,
    DashSegmentTimelineEntry,
};

/// Streaming MPEG-DASH MPD reader enforcing [`DashLimits`] and DTD refusal.
#[derive(Debug, Default, Clone, Copy)]
pub struct DashMpdReader;

impl DashMpdReader {
    /// Parses a UTF-8 MPEG-DASH MPD document.
    pub fn read_utf8(utf8_xml: &[u8], limits: &DashLimits) -> Result<DashMpd, DashError> {
        limits.validate()?;
        if utf8_xml.len() > limits.max_document_bytes {
            return Err(DashError::new(
                "DASH_LIMIT_DOCUMENT_BYTES",
                "MPD document exceeds max_document_bytes.",
            ));
        }
        let mut reader = Utf8XmlReader::new(
            utf8_xml,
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

        let mut mpd: Option<DashMpd> = None;
        let mut cur_period: Option<DashPeriod> = None;
        let mut cur_as: Option<DashAdaptationSet> = None;
        let mut cur_rep: Option<DashRepresentation> = None;
        let mut cur_tpl: Option<DashSegmentTemplate> = None;
        let mut tpl_on_rep = false;
        let mut in_base_url = false;
        let mut base_url_buf = ScrubbedString::new();
        let mut total_s_entries = 0usize;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    if mpd.is_none() {
                        if local_name != "MPD" {
                            return Err(DashError::new(
                                "DASH_INVALID_ROOT",
                                format!("Expected <MPD>, found <{local_name}>."),
                            ));
                        }
                        let mut root = DashMpd {
                            namespace_uri: namespace_uri
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| MPD_NAMESPACE.to_owned()),
                            ..DashMpd::default()
                        };
                        for attr in &attributes {
                            let val = attr.value.as_str();
                            match attr.local_name.as_str() {
                                "type" => root.mpd_type = val.to_owned(),
                                "profiles" => root.profiles = Some(val.to_owned()),
                                "mediaPresentationDuration" => {
                                    root.media_presentation_duration =
                                        Some(DashDuration::parse(val)?);
                                }
                                "minBufferTime" => {
                                    root.min_buffer_time = Some(DashDuration::parse(val)?);
                                }
                                "minimumUpdatePeriod" => {
                                    root.minimum_update_period = Some(DashDuration::parse(val)?);
                                }
                                "timeShiftBufferDepth" => {
                                    root.time_shift_buffer_depth = Some(DashDuration::parse(val)?);
                                }
                                "suggestedPresentationDelay" => {
                                    root.suggested_presentation_delay =
                                        Some(DashDuration::parse(val)?);
                                }
                                "availabilityStartTime" => {
                                    root.availability_start_time = Some(val.to_owned());
                                }
                                "publishTime" => root.publish_time = Some(val.to_owned()),
                                _ => insert_extra(&mut root.extra_attributes, attr),
                            }
                        }
                        mpd = Some(root);
                    } else {
                        match local_name.as_str() {
                            "BaseURL" => {
                                in_base_url = true;
                                base_url_buf.scrub_clear();
                            }
                            "Period" => {
                                if let Some(ref root) = mpd
                                    && root.periods.len() >= limits.max_periods
                                {
                                    return Err(DashError::new(
                                        "DASH_LIMIT_PERIODS",
                                        "MPD exceeded max_periods.",
                                    ));
                                }
                                let mut p = DashPeriod::default();
                                for attr in &attributes {
                                    let val = attr.value.as_str();
                                    match attr.local_name.as_str() {
                                        "id" => p.id = Some(val.to_owned()),
                                        "start" => p.start = Some(DashDuration::parse(val)?),
                                        "duration" => p.duration = Some(DashDuration::parse(val)?),
                                        "href" => p.xlink_href = Some(val.to_owned()),
                                        "actuate" => p.xlink_actuate = Some(val.to_owned()),
                                        _ => insert_extra(&mut p.extra_attributes, attr),
                                    }
                                }
                                cur_period = Some(p);
                            }
                            "AdaptationSet" => {
                                if let Some(ref p) = cur_period
                                    && p.adaptation_sets.len()
                                        >= limits.max_adaptation_sets_per_period
                                {
                                    return Err(DashError::new(
                                        "DASH_LIMIT_ADAPTATION_SETS",
                                        "Period exceeded max_adaptation_sets_per_period.",
                                    ));
                                }
                                let mut aset = DashAdaptationSet::default();
                                for attr in &attributes {
                                    let val = attr.value.as_str();
                                    match attr.local_name.as_str() {
                                        "id" => aset.id = Some(val.to_owned()),
                                        "contentType" => aset.content_type = Some(val.to_owned()),
                                        "mimeType" => aset.mime_type = Some(val.to_owned()),
                                        "codecs" => aset.codecs = Some(val.to_owned()),
                                        "lang" => aset.lang = Some(val.to_owned()),
                                        "segmentAlignment" => {
                                            aset.segment_alignment = parse_opt_bool(val);
                                        }
                                        _ => insert_extra(&mut aset.extra_attributes, attr),
                                    }
                                }
                                cur_as = Some(aset);
                            }
                            "Representation" => {
                                if let Some(ref aset) = cur_as
                                    && aset.representations.len()
                                        >= limits.max_representations_per_set
                                {
                                    return Err(DashError::new(
                                        "DASH_LIMIT_REPRESENTATIONS",
                                        "AdaptationSet exceeded max_representations_per_set.",
                                    ));
                                }
                                let mut rep = DashRepresentation::default();
                                for attr in &attributes {
                                    let val = attr.value.as_str();
                                    match attr.local_name.as_str() {
                                        "id" => rep.id = Some(val.to_owned()),
                                        "bandwidth" => {
                                            rep.bandwidth = Some(parse_i64(val, "bandwidth")?);
                                        }
                                        "width" => rep.width = Some(parse_i32(val, "width")?),
                                        "height" => rep.height = Some(parse_i32(val, "height")?),
                                        "frameRate" => rep.frame_rate = Some(val.to_owned()),
                                        "mimeType" => rep.mime_type = Some(val.to_owned()),
                                        "codecs" => rep.codecs = Some(val.to_owned()),
                                        _ => insert_extra(&mut rep.extra_attributes, attr),
                                    }
                                }
                                cur_rep = Some(rep);
                            }
                            "SegmentTemplate" => {
                                let mut tpl = DashSegmentTemplate::default();
                                for attr in &attributes {
                                    let val = attr.value.as_str();
                                    match attr.local_name.as_str() {
                                        "timescale" => tpl.timescale = parse_i64(val, "timescale")?,
                                        "startNumber" => {
                                            tpl.start_number = parse_i64(val, "startNumber")?;
                                        }
                                        "presentationTimeOffset" => {
                                            tpl.presentation_time_offset =
                                                parse_i64(val, "presentationTimeOffset")?;
                                        }
                                        "duration" => {
                                            tpl.duration = Some(parse_i64(val, "duration")?);
                                        }
                                        "initialization" => {
                                            tpl.initialization = Some(val.to_owned());
                                        }
                                        "media" => tpl.media = Some(val.to_owned()),
                                        "availabilityTimeOffset" => {
                                            tpl.availability_time_offset = Some(val.to_owned());
                                        }
                                        "availabilityTimeComplete" => {
                                            tpl.availability_time_complete = parse_opt_bool(val);
                                        }
                                        _ => insert_extra(&mut tpl.extra_attributes, attr),
                                    }
                                }
                                tpl_on_rep = cur_rep.is_some();
                                cur_tpl = Some(tpl);
                            }
                            "S" => {
                                if let Some(ref mut tpl) = cur_tpl {
                                    total_s_entries = total_s_entries.saturating_add(1);
                                    if total_s_entries > limits.max_segment_timeline_entries {
                                        return Err(DashError::new(
                                            "DASH_LIMIT_TIMELINE_ENTRIES",
                                            "SegmentTimeline exceeded max_segment_timeline_entries.",
                                        ));
                                    }
                                    let entry = parse_s_entry(&attributes)?;
                                    tpl.segment_timeline.push(entry);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                XmlEvent::Text(text) | XmlEvent::CData(text) => {
                    if in_base_url {
                        base_url_buf.push_str(text.as_str());
                    }
                }
                XmlEvent::EndElement { local_name, .. } => match local_name.as_str() {
                    "BaseURL" if in_base_url => {
                        in_base_url = false;
                        let url = base_url_buf.as_str().trim().to_owned();
                        if !url.is_empty() {
                            if let Some(ref mut rep) = cur_rep {
                                rep.base_urls.push(url);
                            } else if let Some(ref mut p) = cur_period {
                                p.base_urls.push(url);
                            } else if let Some(ref mut root) = mpd {
                                root.base_urls.push(url);
                            }
                        }
                    }
                    "SegmentTemplate" => {
                        if let Some(tpl) = cur_tpl.take() {
                            if tpl_on_rep {
                                if let Some(ref mut rep) = cur_rep {
                                    rep.segment_template = Some(tpl);
                                }
                            } else if let Some(ref mut aset) = cur_as {
                                aset.segment_template = Some(tpl);
                            }
                        }
                    }
                    "Representation" => {
                        if let Some(rep) = cur_rep.take()
                            && let Some(ref mut aset) = cur_as
                        {
                            aset.representations.push(rep);
                        }
                    }
                    "AdaptationSet" => {
                        if let Some(aset) = cur_as.take()
                            && let Some(ref mut p) = cur_period
                        {
                            p.adaptation_sets.push(aset);
                        }
                    }
                    "Period" => {
                        if let Some(p) = cur_period.take()
                            && let Some(ref mut root) = mpd
                        {
                            root.periods.push(p);
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        mpd.ok_or_else(|| {
            DashError::new("DASH_EMPTY_MPD", "Input did not contain an <MPD> element.")
        })
    }
}

/// Streaming UTF-8 writer for [`DashMpd`] manifests.
#[derive(Debug, Default, Clone, Copy)]
pub struct DashMpdWriter;

impl DashMpdWriter {
    /// Serializes `mpd` into a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(mpd: &DashMpd, limits: &DashLimits) -> Result<ScrubbedBuf, DashError> {
        limits.validate()?;
        if mpd.periods.len() > limits.max_periods {
            return Err(DashError::new(
                "DASH_LIMIT_PERIODS",
                "MPD exceeds max_periods.",
            ));
        }
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we =
            |e: corexml_core::XmlProcessingError| DashError::new("DASH_WRITE_ERROR", e.message);
        w.write_start_element_ns(None, "MPD", Some(&mpd.namespace_uri))
            .map_err(we)?;
        w.write_attribute("type", &mpd.mpd_type).map_err(we)?;
        if let Some(ref v) = mpd.profiles {
            w.write_attribute("profiles", v).map_err(we)?;
        }
        if let Some(v) = mpd.media_presentation_duration {
            w.write_attribute("mediaPresentationDuration", &v.to_iso8601_string(28))
                .map_err(we)?;
        }
        if let Some(v) = mpd.min_buffer_time {
            w.write_attribute("minBufferTime", &v.to_iso8601_string(28))
                .map_err(we)?;
        }
        if let Some(v) = mpd.minimum_update_period {
            w.write_attribute("minimumUpdatePeriod", &v.to_iso8601_string(28))
                .map_err(we)?;
        }
        if let Some(v) = mpd.time_shift_buffer_depth {
            w.write_attribute("timeShiftBufferDepth", &v.to_iso8601_string(28))
                .map_err(we)?;
        }
        if let Some(v) = mpd.suggested_presentation_delay {
            w.write_attribute("suggestedPresentationDelay", &v.to_iso8601_string(28))
                .map_err(we)?;
        }
        if let Some(ref v) = mpd.availability_start_time {
            w.write_attribute("availabilityStartTime", v).map_err(we)?;
        }
        if let Some(ref v) = mpd.publish_time {
            w.write_attribute("publishTime", v).map_err(we)?;
        }
        for (k, v) in &mpd.extra_attributes {
            w.write_attribute(k, v).map_err(we)?;
        }
        for base in &mpd.base_urls {
            w.write_start_element("BaseURL").map_err(we)?;
            w.write_text(base).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        for period in &mpd.periods {
            w.write_start_element("Period").map_err(we)?;
            if let Some(ref v) = period.id {
                w.write_attribute("id", v).map_err(we)?;
            }
            if let Some(v) = period.start {
                w.write_attribute("start", &v.to_iso8601_string(28))
                    .map_err(we)?;
            }
            if let Some(v) = period.duration {
                w.write_attribute("duration", &v.to_iso8601_string(28))
                    .map_err(we)?;
            }
            if let Some(ref v) = period.xlink_href {
                w.write_attribute("xmlns:xlink", "http://www.w3.org/1999/xlink")
                    .map_err(we)?;
                w.write_attribute("xlink:href", v).map_err(we)?;
            }
            if let Some(ref v) = period.xlink_actuate {
                w.write_attribute("xlink:actuate", v).map_err(we)?;
            }
            for (k, v) in &period.extra_attributes {
                w.write_attribute(k, v).map_err(we)?;
            }
            for base in &period.base_urls {
                w.write_start_element("BaseURL").map_err(we)?;
                w.write_text(base).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            for aset in &period.adaptation_sets {
                w.write_start_element("AdaptationSet").map_err(we)?;
                if let Some(ref v) = aset.id {
                    w.write_attribute("id", v).map_err(we)?;
                }
                if let Some(ref v) = aset.content_type {
                    w.write_attribute("contentType", v).map_err(we)?;
                }
                if let Some(ref v) = aset.mime_type {
                    w.write_attribute("mimeType", v).map_err(we)?;
                }
                if let Some(ref v) = aset.codecs {
                    w.write_attribute("codecs", v).map_err(we)?;
                }
                if let Some(ref v) = aset.lang {
                    w.write_attribute("lang", v).map_err(we)?;
                }
                if let Some(v) = aset.segment_alignment {
                    w.write_attribute("segmentAlignment", if v { "true" } else { "false" })
                        .map_err(we)?;
                }
                for (k, v) in &aset.extra_attributes {
                    w.write_attribute(k, v).map_err(we)?;
                }
                if let Some(ref tpl) = aset.segment_template {
                    write_segment_template(&mut w, tpl).map_err(we)?;
                }
                for rep in &aset.representations {
                    w.write_start_element("Representation").map_err(we)?;
                    if let Some(ref v) = rep.id {
                        w.write_attribute("id", v).map_err(we)?;
                    }
                    if let Some(v) = rep.bandwidth {
                        w.write_attribute("bandwidth", &v.to_string()).map_err(we)?;
                    }
                    if let Some(v) = rep.width {
                        w.write_attribute("width", &v.to_string()).map_err(we)?;
                    }
                    if let Some(v) = rep.height {
                        w.write_attribute("height", &v.to_string()).map_err(we)?;
                    }
                    if let Some(ref v) = rep.frame_rate {
                        w.write_attribute("frameRate", v).map_err(we)?;
                    }
                    if let Some(ref v) = rep.mime_type {
                        w.write_attribute("mimeType", v).map_err(we)?;
                    }
                    if let Some(ref v) = rep.codecs {
                        w.write_attribute("codecs", v).map_err(we)?;
                    }
                    for (k, v) in &rep.extra_attributes {
                        w.write_attribute(k, v).map_err(we)?;
                    }
                    for base in &rep.base_urls {
                        w.write_start_element("BaseURL").map_err(we)?;
                        w.write_text(base).map_err(we)?;
                        w.write_end_element().map_err(we)?;
                    }
                    if let Some(ref tpl) = rep.segment_template {
                        write_segment_template(&mut w, tpl).map_err(we)?;
                    }
                    w.write_end_element().map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }
}

fn write_segment_template(
    w: &mut Utf8XmlWriter,
    tpl: &DashSegmentTemplate,
) -> Result<(), corexml_core::XmlProcessingError> {
    w.write_start_element("SegmentTemplate")?;
    w.write_attribute("timescale", &tpl.timescale.to_string())?;
    w.write_attribute("startNumber", &tpl.start_number.to_string())?;
    if tpl.presentation_time_offset != 0 {
        w.write_attribute(
            "presentationTimeOffset",
            &tpl.presentation_time_offset.to_string(),
        )?;
    }
    if let Some(d) = tpl.duration {
        w.write_attribute("duration", &d.to_string())?;
    }
    if let Some(ref v) = tpl.initialization {
        w.write_attribute("initialization", v)?;
    }
    if let Some(ref v) = tpl.media {
        w.write_attribute("media", v)?;
    }
    if let Some(ref v) = tpl.availability_time_offset {
        w.write_attribute("availabilityTimeOffset", v)?;
    }
    if let Some(v) = tpl.availability_time_complete {
        w.write_attribute("availabilityTimeComplete", if v { "true" } else { "false" })?;
    }
    for (k, v) in &tpl.extra_attributes {
        w.write_attribute(k, v)?;
    }
    if !tpl.segment_timeline.is_empty() {
        w.write_start_element("SegmentTimeline")?;
        for s in &tpl.segment_timeline {
            w.write_start_element("S")?;
            if let Some(t) = s.start_time {
                w.write_attribute("t", &t.to_string())?;
            }
            w.write_attribute("d", &s.duration.to_string())?;
            if s.repeat_count != 0 {
                w.write_attribute("r", &s.repeat_count.to_string())?;
            }
            if let Some(k) = s.k {
                w.write_attribute("k", &k.to_string())?;
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()
}

pub(crate) fn parse_s_entry(attrs: &[XmlAttribute]) -> Result<DashSegmentTimelineEntry, DashError> {
    let mut start_time = None;
    let mut duration = None;
    let mut repeat_count = 0i64;
    let mut k = None;
    for attr in attrs {
        let val = attr.value.as_str();
        match attr.local_name.as_str() {
            "t" => start_time = Some(parse_i64(val, "t")?),
            "d" => duration = Some(parse_i64(val, "d")?),
            "r" => repeat_count = parse_i64(val, "r")?,
            "k" => k = Some(parse_i64(val, "k")?),
            _ => {}
        }
    }
    let duration = duration.ok_or_else(|| {
        DashError::new(
            "DASH_MISSING_SEGMENT_DURATION",
            "SegmentTimeline <S> element requires @d duration attribute.",
        )
    })?;
    Ok(DashSegmentTimelineEntry {
        start_time,
        duration,
        repeat_count,
        k,
    })
}

pub(crate) fn map_xml_err(err: corexml_core::XmlProcessingError) -> DashError {
    let code = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => "DASH_DTD_PROHIBITED",
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded => "DASH_LIMIT_EXCEEDED",
        _ => "DASH_INVALID_XML",
    };
    DashError::new(code, err.message)
}

fn insert_extra(map: &mut BTreeMap<String, String>, attr: &XmlAttribute) {
    let key = match &attr.prefix {
        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
        _ => attr.local_name.clone(),
    };
    map.insert(key, attr.value.as_str().to_owned());
}

fn parse_opt_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_i64(s: &str, name: &str) -> Result<i64, DashError> {
    s.trim().parse::<i64>().map_err(|_| {
        DashError::new(
            "DASH_INVALID_INTEGER",
            format!("Invalid integer value for @{name}."),
        )
    })
}

fn parse_i32(s: &str, name: &str) -> Result<i32, DashError> {
    s.trim().parse::<i32>().map_err(|_| {
        DashError::new(
            "DASH_INVALID_INTEGER",
            format!("Invalid 32-bit integer value for @{name}."),
        )
    })
}
