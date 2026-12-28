//! Streaming EBUCore v1.10 (`<ebuCoreMain>`) reader and writer.

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlWriter, Utf8XmlWriterOptions, XmlAttribute, XmlEvent,
};

use crate::models::{
    BroadcastError, BroadcastOptions, EBUCORE_DEFAULT_NS, EbuCoreDocument, EbuCoreEntity,
    EbuCoreFormat, EbuCoreIdentifier, EbuCoreText, make_reader, map_xml_err,
};

/// Streaming UTF-8 codec for EBUCore v1.10 documents.
#[derive(Debug, Default, Clone, Copy)]
pub struct EbuCoreCodec;

impl EbuCoreCodec {
    /// Parses a UTF-8 EBUCore document enforcing DTD refusal and `options`.
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &BroadcastOptions,
    ) -> Result<EbuCoreDocument, BroadcastError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut doc = EbuCoreDocument::default();
        let mut saw_root = false;
        let mut in_creator = false;
        let mut in_format = false;
        let mut cur_lang: Option<String> = None;
        let mut cur_type_label: Option<String> = None;
        let mut cur_format_label: Option<String> = None;
        let mut cur_creator: Option<EbuCoreEntity> = None;
        let mut cur_format: Option<EbuCoreFormat> = None;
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
                        if local_name != "ebuCoreMain" {
                            return Err(BroadcastError::new(
                                "EBUCORE_INVALID_ROOT",
                                format!("Expected <ebuCoreMain>, found <{local_name}>."),
                            ));
                        }
                        saw_root = true;
                        doc.namespace_uri = namespace_uri
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| EBUCORE_DEFAULT_NS.to_owned());
                        doc.version = attr_local(&attributes, "version").map(str::to_owned);
                        doc.language = attr_local(&attributes, "lang").map(str::to_owned);
                    } else {
                        match local_name.as_str() {
                            "title" | "description" => {
                                cur_lang = attr_local(&attributes, "lang").map(str::to_owned);
                                cur_type_label =
                                    attr_local(&attributes, "typeLabel").map(str::to_owned);
                            }
                            "identifier" => {
                                cur_type_label =
                                    attr_local(&attributes, "typeLabel").map(str::to_owned);
                                cur_format_label =
                                    attr_local(&attributes, "formatLabel").map(str::to_owned);
                            }
                            "creator" => {
                                in_creator = true;
                                cur_creator = Some(EbuCoreEntity {
                                    name: String::new(),
                                    role: None,
                                    organisation: None,
                                });
                            }
                            "role" if in_creator => {
                                if let Some(ref mut c) = cur_creator
                                    && let Some(r) = attr_local(&attributes, "typeLabel")
                                {
                                    c.role = Some(r.to_owned());
                                }
                            }
                            "format" => {
                                in_format = true;
                                cur_format = Some(EbuCoreFormat {
                                    format_id: attr_local(&attributes, "formatId")
                                        .map(str::to_owned),
                                    ..EbuCoreFormat::default()
                                });
                            }
                            "mimeType" if in_format => {
                                if let Some(ref mut f) = cur_format
                                    && let Some(m) = attr_local(&attributes, "typeLabel")
                                {
                                    f.mime_type = Some(m.to_owned());
                                }
                            }
                            "width" if in_format => {
                                if let Some(ref mut f) = cur_format {
                                    // populated on EndElement
                                    let _ = f;
                                }
                            }
                            "language" => {
                                if let Some(c) = attr_local(&attributes, "code") {
                                    bump(&mut item_count, options)?;
                                    doc.core_metadata.languages.push(c.to_owned());
                                }
                            }
                            "date" => {
                                if let Some(c) = attr_local(&attributes, "created") {
                                    doc.core_metadata.date_created = Some(c.to_owned());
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
                        "title" if !val.is_empty() => {
                            bump(&mut item_count, options)?;
                            doc.core_metadata.titles.push(EbuCoreText {
                                value: val.to_owned(),
                                language: cur_lang.take(),
                                type_label: cur_type_label.take(),
                            });
                        }
                        "description" if !val.is_empty() => {
                            bump(&mut item_count, options)?;
                            doc.core_metadata.descriptions.push(EbuCoreText {
                                value: val.to_owned(),
                                language: cur_lang.take(),
                                type_label: cur_type_label.take(),
                            });
                        }
                        "identifier" if !val.is_empty() => {
                            bump(&mut item_count, options)?;
                            doc.core_metadata.identifiers.push(EbuCoreIdentifier {
                                value: val.to_owned(),
                                type_label: cur_type_label.take(),
                                format_label: cur_format_label.take(),
                            });
                        }
                        "name" if in_creator => {
                            if let Some(ref mut c) = cur_creator
                                && !val.is_empty()
                            {
                                c.name = val.to_owned();
                            }
                        }
                        "organisationName" if in_creator => {
                            if let Some(ref mut c) = cur_creator
                                && !val.is_empty()
                            {
                                c.organisation = Some(val.to_owned());
                            }
                        }
                        "creator" if in_creator => {
                            in_creator = false;
                            if let Some(c) = cur_creator.take() {
                                bump(&mut item_count, options)?;
                                doc.core_metadata.creators.push(c);
                            }
                        }
                        "duration" if in_format => {
                            if let Some(ref mut f) = cur_format
                                && !val.is_empty()
                            {
                                f.duration = Some(val.to_owned());
                            }
                        }
                        "width" if in_format => {
                            if let Some(ref mut f) = cur_format {
                                f.video_width = val.parse::<i32>().ok();
                            }
                        }
                        "height" if in_format => {
                            if let Some(ref mut f) = cur_format {
                                f.video_height = val.parse::<i32>().ok();
                            }
                        }
                        "frameRate" if in_format => {
                            if let Some(ref mut f) = cur_format
                                && !val.is_empty()
                            {
                                f.video_frame_rate = Some(val.to_owned());
                            }
                        }
                        "videoCodec" if in_format => {
                            if let Some(ref mut f) = cur_format
                                && !val.is_empty()
                            {
                                f.video_codec = Some(val.to_owned());
                            }
                        }
                        "channels" if in_format => {
                            if let Some(ref mut f) = cur_format {
                                f.audio_channels = val.parse::<i32>().ok();
                            }
                        }
                        "sampleRate" if in_format => {
                            if let Some(ref mut f) = cur_format {
                                f.audio_sample_rate = val.parse::<i32>().ok();
                            }
                        }
                        "audioCodec" if in_format => {
                            if let Some(ref mut f) = cur_format
                                && !val.is_empty()
                            {
                                f.audio_codec = Some(val.to_owned());
                            }
                        }
                        "format" if in_format => {
                            in_format = false;
                            if let Some(f) = cur_format.take() {
                                bump(&mut item_count, options)?;
                                doc.core_metadata.formats.push(f);
                            }
                        }
                        "rights" if !val.is_empty() => {
                            bump(&mut item_count, options)?;
                            doc.core_metadata.rights.push(val.to_owned());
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
                "EBUCORE_EMPTY",
                "Empty EBUCore document.",
            ));
        }
        Ok(doc)
    }

    /// Serializes an [`EbuCoreDocument`] to UTF-8 XML inside a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(doc: &EbuCoreDocument) -> Result<ScrubbedBuf, BroadcastError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we = |e: corexml_core::XmlProcessingError| {
            BroadcastError::new("EBUCORE_WRITE_ERROR", e.message)
        };
        w.write_start_element_ns(None, "ebuCoreMain", Some(&doc.namespace_uri))
            .map_err(we)?;
        if let Some(ref v) = doc.version {
            w.write_attribute("version", v).map_err(we)?;
        }
        if let Some(ref lang) = doc.language {
            w.write_attribute("xml:lang", lang).map_err(we)?;
        }
        w.write_start_element("coreMetadata").map_err(we)?;
        for t in &doc.core_metadata.titles {
            w.write_start_element("title").map_err(we)?;
            if let Some(ref l) = t.language {
                w.write_attribute("xml:lang", l).map_err(we)?;
            }
            if let Some(ref tl) = t.type_label {
                w.write_attribute("typeLabel", tl).map_err(we)?;
            }
            w.write_text(&t.value).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        for d in &doc.core_metadata.descriptions {
            w.write_start_element("description").map_err(we)?;
            if let Some(ref l) = d.language {
                w.write_attribute("xml:lang", l).map_err(we)?;
            }
            if let Some(ref tl) = d.type_label {
                w.write_attribute("typeLabel", tl).map_err(we)?;
            }
            w.write_text(&d.value).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        for id in &doc.core_metadata.identifiers {
            w.write_start_element("identifier").map_err(we)?;
            if let Some(ref tl) = id.type_label {
                w.write_attribute("typeLabel", tl).map_err(we)?;
            }
            if let Some(ref fl) = id.format_label {
                w.write_attribute("formatLabel", fl).map_err(we)?;
            }
            w.write_text(&id.value).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        for c in &doc.core_metadata.creators {
            w.write_start_element("creator").map_err(we)?;
            w.write_start_element("contactDetails").map_err(we)?;
            w.write_start_element("name").map_err(we)?;
            w.write_text(&c.name).map_err(we)?;
            w.write_end_element().map_err(we)?;
            if let Some(ref org) = c.organisation {
                w.write_start_element("organisationName").map_err(we)?;
                w.write_text(org).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
            if let Some(ref r) = c.role {
                w.write_start_element("role").map_err(we)?;
                w.write_attribute("typeLabel", r).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        for f in &doc.core_metadata.formats {
            w.write_start_element("format").map_err(we)?;
            if let Some(ref id) = f.format_id {
                w.write_attribute("formatId", id).map_err(we)?;
            }
            if let Some(ref d) = f.duration {
                w.write_start_element("duration").map_err(we)?;
                w.write_text(d).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ref m) = f.mime_type {
                w.write_start_element("mimeType").map_err(we)?;
                w.write_attribute("typeLabel", m).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(v) = f.video_width {
                w.write_start_element("width").map_err(we)?;
                w.write_text(&v.to_string()).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(v) = f.video_height {
                w.write_start_element("height").map_err(we)?;
                w.write_text(&v.to_string()).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ref fr) = f.video_frame_rate {
                w.write_start_element("frameRate").map_err(we)?;
                w.write_text(fr).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ref vc) = f.video_codec {
                w.write_start_element("videoCodec").map_err(we)?;
                w.write_text(vc).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ch) = f.audio_channels {
                w.write_start_element("channels").map_err(we)?;
                w.write_text(&ch.to_string()).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(sr) = f.audio_sample_rate {
                w.write_start_element("sampleRate").map_err(we)?;
                w.write_text(&sr.to_string()).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            if let Some(ref ac) = f.audio_codec {
                w.write_start_element("audioCodec").map_err(we)?;
                w.write_text(ac).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        for lang in &doc.core_metadata.languages {
            w.write_start_element("language").map_err(we)?;
            w.write_attribute("code", lang).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        if let Some(ref date) = doc.core_metadata.date_created {
            w.write_start_element("date").map_err(we)?;
            w.write_attribute("created", date).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        for r in &doc.core_metadata.rights {
            w.write_start_element("rights").map_err(we)?;
            w.write_text(r).map_err(we)?;
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }
}

pub(crate) fn attr_local<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.local_name == local_name)
        .map(|a| a.value.as_str())
}

pub(crate) fn bump(count: &mut usize, opts: &BroadcastOptions) -> Result<(), BroadcastError> {
    *count = count.saturating_add(1);
    if *count > opts.max_items {
        return Err(BroadcastError::new(
            "BROADCAST_LIMIT_ITEMS",
            "Broadcast document exceeded max_items.",
        ));
    }
    Ok(())
}
