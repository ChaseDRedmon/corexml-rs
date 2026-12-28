//! Streaming SCTE 224 (ESNI) (`<Media>`) reader and writer.

use corexml_core::{ScrubbedBuf, ScrubbedString, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent};

use crate::ebucore::{attr_local, bump};
use crate::models::{
    BroadcastError, BroadcastOptions, SCTE224_DEFAULT_NS, Scte224Audience, Scte224AudienceEntry,
    Scte224MatchSignal, Scte224Media, Scte224MediaPoint, Scte224Policy, Scte224ViewingPolicy,
    make_reader, map_xml_err,
};

/// Streaming UTF-8 codec for SCTE 224 (ESNI) documents.
#[derive(Debug, Default, Clone, Copy)]
pub struct Scte224Codec;

impl Scte224Codec {
    /// Parses a UTF-8 SCTE 224 `<Media>` document enforcing DTD refusal and `options`.
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &BroadcastOptions,
    ) -> Result<Scte224Media, BroadcastError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut media = Scte224Media::default();
        let mut saw_root = false;
        let mut cur_mp: Option<Scte224MediaPoint> = None;
        let mut cur_ms: Option<Scte224MatchSignal> = None;
        let mut cur_aud: Option<Scte224Audience> = None;
        let mut cur_pol: Option<Scte224Policy> = None;
        let mut cur_entry_type: Option<String> = None;
        let mut text = ScrubbedString::new();
        let mut item_count = 0usize;

        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    text.scrub_clear();
                    if !saw_root {
                        if local_name != "Media" {
                            return Err(BroadcastError::new(
                                "SCTE224_INVALID_ROOT",
                                format!("Expected <Media>, found <{local_name}>."),
                            ));
                        }
                        saw_root = true;
                        media.namespace_uri = namespace_uri
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| SCTE224_DEFAULT_NS.to_owned());
                        media.id = attr_local(&attributes, "id").unwrap_or("").to_owned();
                        media.description =
                            attr_local(&attributes, "description").map(str::to_owned);
                        media.last_updated =
                            attr_local(&attributes, "lastUpdated").map(str::to_owned);
                    } else {
                        match local_name.as_str() {
                            "MediaPoint" => {
                                cur_mp = Some(Scte224MediaPoint {
                                    id: attr_local(&attributes, "id").unwrap_or("").to_owned(),
                                    description: attr_local(&attributes, "description")
                                        .map(str::to_owned),
                                    source: attr_local(&attributes, "source").map(str::to_owned),
                                    order: attr_local(&attributes, "order")
                                        .and_then(|o| o.parse::<i32>().ok()),
                                    effective: attr_local(&attributes, "effective")
                                        .map(str::to_owned),
                                    expires: attr_local(&attributes, "expires").map(str::to_owned),
                                    match_time: attr_local(&attributes, "matchTime")
                                        .map(str::to_owned),
                                    ..Scte224MediaPoint::default()
                                });
                            }
                            "MatchSignal" => {
                                cur_ms = Some(Scte224MatchSignal {
                                    match_mode: attr_local(&attributes, "match")
                                        .unwrap_or("ALL")
                                        .to_owned(),
                                    assertions: Vec::new(),
                                    schema: attr_local(&attributes, "schema").map(str::to_owned),
                                });
                            }
                            "Apply" => {
                                if let Some(ref mut mp) = cur_mp
                                    && let Some(pol) = attr_local(&attributes, "policy")
                                {
                                    mp.apply_policies.push(pol.to_owned());
                                }
                            }
                            "Audience" => {
                                cur_aud = Some(Scte224Audience {
                                    id: attr_local(&attributes, "id").unwrap_or("").to_owned(),
                                    description: attr_local(&attributes, "description")
                                        .map(str::to_owned),
                                    entries: Vec::new(),
                                });
                            }
                            "Entry" => {
                                cur_entry_type = attr_local(&attributes, "type").map(str::to_owned);
                            }
                            "Policy" => {
                                cur_pol = Some(Scte224Policy {
                                    id: attr_local(&attributes, "id").unwrap_or("").to_owned(),
                                    description: attr_local(&attributes, "description")
                                        .map(str::to_owned),
                                    viewing_policies: Vec::new(),
                                });
                            }
                            "ViewingPolicy" => {
                                if let Some(ref mut pol) = cur_pol {
                                    bump(&mut item_count, options)?;
                                    pol.viewing_policies.push(Scte224ViewingPolicy {
                                        audience_ref: attr_local(&attributes, "audience")
                                            .unwrap_or("")
                                            .to_owned(),
                                        action: attr_local(&attributes, "action")
                                            .unwrap_or("")
                                            .to_owned(),
                                        content: attr_local(&attributes, "content")
                                            .map(str::to_owned),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "AltId" if !val.is_empty() => {
                            if let Some(ref mut mp) = cur_mp {
                                mp.alt_ids.push(val.to_owned());
                            }
                        }
                        "Assert" if !val.is_empty() => {
                            if let Some(ref mut ms) = cur_ms {
                                bump(&mut item_count, options)?;
                                ms.assertions.push(val.to_owned());
                            }
                        }
                        "MatchSignal" => {
                            if let Some(ms) = cur_ms.take()
                                && let Some(ref mut mp) = cur_mp
                            {
                                mp.match_signal = Some(ms);
                            }
                        }
                        "MediaPoint" => {
                            if let Some(mp) = cur_mp.take() {
                                bump(&mut item_count, options)?;
                                media.media_points.push(mp);
                            }
                        }
                        "Entry" if !val.is_empty() => {
                            if let Some(ref mut aud) = cur_aud {
                                bump(&mut item_count, options)?;
                                aud.entries.push(Scte224AudienceEntry {
                                    entry_type: cur_entry_type.take().unwrap_or_default(),
                                    value: val.to_owned(),
                                });
                            }
                        }
                        "Audience" => {
                            if let Some(aud) = cur_aud.take() {
                                bump(&mut item_count, options)?;
                                media.audiences.push(aud);
                            }
                        }
                        "Policy" => {
                            if let Some(pol) = cur_pol.take() {
                                bump(&mut item_count, options)?;
                                media.policies.push(pol);
                            }
                        }
                        _ => {}
                    }
                    text.scrub_clear();
                }
                _ => {}
            }
        }
        if !saw_root {
            return Err(BroadcastError::new(
                "SCTE224_EMPTY",
                "Empty SCTE 224 document.",
            ));
        }
        Ok(media)
    }

    /// Serializes a [`Scte224Media`] document into a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(media: &Scte224Media) -> Result<ScrubbedBuf, BroadcastError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we = |e: corexml_core::XmlProcessingError| {
            BroadcastError::new("SCTE224_WRITE_ERROR", e.message)
        };
        w.write_start_element_ns(None, "Media", Some(&media.namespace_uri))
            .map_err(we)?;
        w.write_attribute("id", &media.id).map_err(we)?;
        if let Some(ref v) = media.description {
            w.write_attribute("description", v).map_err(we)?;
        }
        if let Some(ref v) = media.last_updated {
            w.write_attribute("lastUpdated", v).map_err(we)?;
        }
        for mp in &media.media_points {
            w.write_start_element("MediaPoint").map_err(we)?;
            w.write_attribute("id", &mp.id).map_err(we)?;
            if let Some(ref v) = mp.description {
                w.write_attribute("description", v).map_err(we)?;
            }
            if let Some(ref v) = mp.source {
                w.write_attribute("source", v).map_err(we)?;
            }
            if let Some(v) = mp.order {
                w.write_attribute("order", &v.to_string()).map_err(we)?;
            }
            if let Some(ref v) = mp.effective {
                w.write_attribute("effective", v).map_err(we)?;
            }
            if let Some(ref v) = mp.expires {
                w.write_attribute("expires", v).map_err(we)?;
            }
            if let Some(ref v) = mp.match_time {
                w.write_attribute("matchTime", v).map_err(we)?;
            }
            for alt in &mp.alt_ids {
                w.write_start_element("AltId").map_err(we)?;
                w.write_text(alt).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ref ms) = mp.match_signal {
                w.write_start_element("MatchSignal").map_err(we)?;
                w.write_attribute("match", &ms.match_mode).map_err(we)?;
                if let Some(ref s) = ms.schema {
                    w.write_attribute("schema", s).map_err(we)?;
                }
                for a in &ms.assertions {
                    w.write_start_element("Assert").map_err(we)?;
                    w.write_text(a).map_err(we)?;
                    w.write_end_element().map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            for p in &mp.apply_policies {
                w.write_start_element("Apply").map_err(we)?;
                w.write_attribute("policy", p).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        for aud in &media.audiences {
            w.write_start_element("Audience").map_err(we)?;
            w.write_attribute("id", &aud.id).map_err(we)?;
            if let Some(ref v) = aud.description {
                w.write_attribute("description", v).map_err(we)?;
            }
            for e in &aud.entries {
                w.write_start_element("Entry").map_err(we)?;
                w.write_attribute("type", &e.entry_type).map_err(we)?;
                w.write_text(&e.value).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        for pol in &media.policies {
            w.write_start_element("Policy").map_err(we)?;
            w.write_attribute("id", &pol.id).map_err(we)?;
            if let Some(ref v) = pol.description {
                w.write_attribute("description", v).map_err(we)?;
            }
            for vp in &pol.viewing_policies {
                w.write_start_element("ViewingPolicy").map_err(we)?;
                w.write_attribute("audience", &vp.audience_ref)
                    .map_err(we)?;
                w.write_attribute("action", &vp.action).map_err(we)?;
                if let Some(ref c) = vp.content {
                    w.write_attribute("content", c).map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }
}
