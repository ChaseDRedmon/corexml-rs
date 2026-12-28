//! Streaming SMPTE ST 2021-4 BXF (`<BxfMessage>`) reader and writer.

use corexml_core::{ScrubbedBuf, ScrubbedString, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent};

use crate::ebucore::{attr_local, bump};
use crate::models::{
    BXF_DEFAULT_NS, BroadcastError, BroadcastOptions, BxfAsRunEvent, BxfMessage, BxfSchedule,
    BxfScheduledEvent, make_reader, map_xml_err,
};

/// Streaming UTF-8 codec for SMPTE ST 2021-4 BXF messages.
#[derive(Debug, Default, Clone, Copy)]
pub struct BxfCodec;

impl BxfCodec {
    /// Parses a UTF-8 BXF message enforcing DTD refusal and `options`.
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &BroadcastOptions,
    ) -> Result<BxfMessage, BroadcastError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut msg = BxfMessage::default();
        let mut saw_root = false;
        let mut cur_sched: Option<BxfSchedule> = None;
        let mut cur_ev: Option<BxfScheduledEvent> = None;
        let mut cur_asrun: Option<BxfAsRunEvent> = None;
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
                        if local_name != "BxfMessage" {
                            return Err(BroadcastError::new(
                                "BXF_INVALID_ROOT",
                                format!("Expected <BxfMessage>, found <{local_name}>."),
                            ));
                        }
                        saw_root = true;
                        msg.namespace_uri = namespace_uri
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| BXF_DEFAULT_NS.to_owned());
                        msg.id = attr_local(&attributes, "id").map(str::to_owned);
                        msg.date_time = attr_local(&attributes, "dateTime").map(str::to_owned);
                        if let Some(mt) = attr_local(&attributes, "messageType") {
                            msg.message_type = mt.to_owned();
                        }
                        msg.origin = attr_local(&attributes, "origin").map(str::to_owned);
                        msg.destination = attr_local(&attributes, "destination").map(str::to_owned);
                        msg.user_name = attr_local(&attributes, "userName").map(str::to_owned);
                    } else if local_name == "Schedule" {
                        cur_sched = Some(BxfSchedule {
                            schedule_id: attr_local(&attributes, "scheduleId").map(str::to_owned),
                            channel_name: attr_local(&attributes, "channelName").map(str::to_owned),
                            start_date: attr_local(&attributes, "startDate").map(str::to_owned),
                            end_date: attr_local(&attributes, "endDate").map(str::to_owned),
                            events: Vec::new(),
                        });
                    } else if local_name == "ScheduledEvent" {
                        cur_ev = Some(BxfScheduledEvent {
                            event_id: attr_local(&attributes, "eventId").unwrap_or("").to_owned(),
                            event_type: attr_local(&attributes, "eventType")
                                .unwrap_or("Primary")
                                .to_owned(),
                            title: String::new(),
                            house_number: None,
                            start_mode: attr_local(&attributes, "startMode").map(str::to_owned),
                            start_time: attr_local(&attributes, "startTime").map(str::to_owned),
                            duration: attr_local(&attributes, "duration").map(str::to_owned),
                        });
                    } else if local_name == "AsRunEvent" {
                        cur_asrun = Some(BxfAsRunEvent {
                            event_id: attr_local(&attributes, "eventId").unwrap_or("").to_owned(),
                            title: String::new(),
                            status: attr_local(&attributes, "status")
                                .unwrap_or("Completed")
                                .to_owned(),
                            house_number: None,
                            actual_start_time: attr_local(&attributes, "actualStartTime")
                                .map(str::to_owned),
                            actual_duration: attr_local(&attributes, "actualDuration")
                                .map(str::to_owned),
                            channel_name: attr_local(&attributes, "channelName").map(str::to_owned),
                        });
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "Title" => {
                            if let Some(ref mut e) = cur_ev {
                                e.title = val.to_owned();
                            } else if let Some(ref mut a) = cur_asrun {
                                a.title = val.to_owned();
                            }
                        }
                        "HouseNumber" => {
                            let opt = (!val.is_empty()).then(|| val.to_owned());
                            if let Some(ref mut e) = cur_ev {
                                e.house_number = opt;
                            } else if let Some(ref mut a) = cur_asrun {
                                a.house_number = opt;
                            }
                        }
                        "ScheduledEvent" => {
                            if let Some(e) = cur_ev.take()
                                && let Some(ref mut s) = cur_sched
                            {
                                bump(&mut item_count, options)?;
                                s.events.push(e);
                            }
                        }
                        "Schedule" => {
                            msg.schedule = cur_sched.take();
                        }
                        "AsRunEvent" => {
                            if let Some(a) = cur_asrun.take() {
                                bump(&mut item_count, options)?;
                                msg.as_run_events.push(a);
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
            return Err(BroadcastError::new("BXF_EMPTY", "Empty BXF message."));
        }
        Ok(msg)
    }

    /// Serializes a [`BxfMessage`] to UTF-8 XML inside a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(msg: &BxfMessage) -> Result<ScrubbedBuf, BroadcastError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we =
            |e: corexml_core::XmlProcessingError| BroadcastError::new("BXF_WRITE_ERROR", e.message);
        w.write_start_element_ns(None, "BxfMessage", Some(&msg.namespace_uri))
            .map_err(we)?;
        if let Some(ref v) = msg.id {
            w.write_attribute("id", v).map_err(we)?;
        }
        if let Some(ref v) = msg.date_time {
            w.write_attribute("dateTime", v).map_err(we)?;
        }
        w.write_attribute("messageType", &msg.message_type)
            .map_err(we)?;
        if let Some(ref v) = msg.origin {
            w.write_attribute("origin", v).map_err(we)?;
        }
        if let Some(ref v) = msg.destination {
            w.write_attribute("destination", v).map_err(we)?;
        }
        if let Some(ref v) = msg.user_name {
            w.write_attribute("userName", v).map_err(we)?;
        }
        if let Some(ref s) = msg.schedule {
            w.write_start_element("Schedule").map_err(we)?;
            if let Some(ref v) = s.schedule_id {
                w.write_attribute("scheduleId", v).map_err(we)?;
            }
            if let Some(ref v) = s.channel_name {
                w.write_attribute("channelName", v).map_err(we)?;
            }
            if let Some(ref v) = s.start_date {
                w.write_attribute("startDate", v).map_err(we)?;
            }
            if let Some(ref v) = s.end_date {
                w.write_attribute("endDate", v).map_err(we)?;
            }
            for ev in &s.events {
                w.write_start_element("ScheduledEvent").map_err(we)?;
                w.write_attribute("eventId", &ev.event_id).map_err(we)?;
                w.write_attribute("eventType", &ev.event_type).map_err(we)?;
                if let Some(ref v) = ev.start_mode {
                    w.write_attribute("startMode", v).map_err(we)?;
                }
                if let Some(ref v) = ev.start_time {
                    w.write_attribute("startTime", v).map_err(we)?;
                }
                if let Some(ref v) = ev.duration {
                    w.write_attribute("duration", v).map_err(we)?;
                }
                w.write_start_element("Title").map_err(we)?;
                w.write_text(&ev.title).map_err(we)?;
                w.write_end_element().map_err(we)?;
                if let Some(ref hn) = ev.house_number {
                    w.write_start_element("HouseNumber").map_err(we)?;
                    w.write_text(hn).map_err(we)?;
                    w.write_end_element().map_err(we)?;
                }
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        for ar in &msg.as_run_events {
            w.write_start_element("AsRunEvent").map_err(we)?;
            w.write_attribute("eventId", &ar.event_id).map_err(we)?;
            w.write_attribute("status", &ar.status).map_err(we)?;
            if let Some(ref v) = ar.actual_start_time {
                w.write_attribute("actualStartTime", v).map_err(we)?;
            }
            if let Some(ref v) = ar.actual_duration {
                w.write_attribute("actualDuration", v).map_err(we)?;
            }
            if let Some(ref v) = ar.channel_name {
                w.write_attribute("channelName", v).map_err(we)?;
            }
            w.write_start_element("Title").map_err(we)?;
            w.write_text(&ar.title).map_err(we)?;
            w.write_end_element().map_err(we)?;
            if let Some(ref hn) = ar.house_number {
                w.write_start_element("HouseNumber").map_err(we)?;
                w.write_text(hn).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }
}
