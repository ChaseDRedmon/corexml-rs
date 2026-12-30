//! OASIS ebMS 3.0 `<eb:Messaging>` SOAP 1.2 envelope serializer and bounded parser.

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::constants::{EBBP_SIGNALS20_NS, EBMS3_NS, SOAP12_NS, WSU_NS, XMLDSIG_NS};
use crate::error::{As4Error, As4FailureKind};
use crate::models::{
    As4Limits, EbMs3AgreementRef, EbMs3CollaborationInfo, EbMs3Error, EbMs3MessageInfo,
    EbMs3Messaging, EbMs3NonRepudiationReference, EbMs3PartInfo, EbMs3Party, EbMs3PartyId,
    EbMs3PartyInfo, EbMs3Property, EbMs3PullRequest, EbMs3Receipt, EbMs3Service,
    EbMs3SignalMessage, EbMs3UserMessage,
};

/// Writes a SOAP 1.2 envelope carrying `<eb:Messaging>` (exact single `UserMessage` or
/// `SignalMessage`).
pub fn write_ebms3_soap_envelope(
    messaging: &EbMs3Messaging,
    body_xml_opt: Option<&str>,
    limits: &As4Limits,
) -> Result<ScrubbedBuf, As4Error> {
    limits.validate()?;
    if messaging.user_message.is_some() == messaging.signal_message.is_some() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    }
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("env:Envelope")?;
    w.write_attribute("xmlns:env", SOAP12_NS)?;
    w.write_attribute("xmlns:eb", EBMS3_NS)?;
    w.write_attribute("xmlns:ebbp", EBBP_SIGNALS20_NS)?;
    w.write_attribute("xmlns:ds", XMLDSIG_NS)?;
    w.write_attribute("xmlns:wsu", WSU_NS)?;
    w.write_start_element("env:Header")?;
    w.write_start_element("eb:Messaging")?;
    w.write_attribute("env:mustUnderstand", "true")?;
    if let Some(ref wid) = messaging.wsu_id {
        w.write_attribute("wsu:Id", wid)?;
    }
    if let Some(ref um) = messaging.user_message {
        write_user_message(&mut w, um, limits)?;
    }
    if let Some(ref sm) = messaging.signal_message {
        write_signal_message(&mut w, sm)?;
    }
    w.write_end_element()?;
    w.write_end_element()?;
    w.write_start_element("env:Body")?;
    if let Some(body) = body_xml_opt {
        // corexml-lint: allow(CXML8020) -- splices pre-validated SOAP body XML fragment into envelope
        w.write_raw_xml(body)?;
    }
    w.write_end_element()?;
    w.write_end_element()?;
    let out = w.finish().map_err(As4Error::from)?;
    if out.len() > limits.max_soap_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_SOAP_BYTES",
        ));
    }
    Ok(out)
}

/// Parses a standalone `<eb:Messaging>` element (such as verified canonical bytes from
/// WS-Security signature verification) under bounded limits (DTDs hard-rejected).
pub fn parse_ebms3_messaging_xml(
    messaging_xml: &[u8],
    limits: &As4Limits,
) -> Result<EbMs3Messaging, As4Error> {
    limits.validate()?;
    if messaging_xml.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EMPTY_INPUT",
        ));
    }
    if messaging_xml.len() > limits.max_soap_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_SOAP_BYTES",
        ));
    }
    let doc = XmlDocument::parse(
        messaging_xml,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_soap_bytes,
                max_attributes_per_element: limits.max_attributes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_soap_bytes,
            ..XmlDocumentOptions::default()
        },
    )?;
    let msg = doc.root();
    if msg.namespace_uri() != EBMS3_NS || msg.local_name() != "Messaging" {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    }
    let wsu_id = msg.attribute("Id", WSU_NS).map(str::to_owned);
    let um_el = msg.first_child_element("UserMessage", EBMS3_NS);
    let sm_el = msg.first_child_element("SignalMessage", EBMS3_NS);
    if um_el.is_some() == sm_el.is_some() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    }
    let user_message = match um_el {
        Some(el) => Some(parse_user_message(el, limits)?),
        None => None,
    };
    let signal_message = match sm_el {
        Some(el) => Some(parse_signal_message(el)?),
        None => None,
    };
    Ok(EbMs3Messaging {
        user_message,
        signal_message,
        wsu_id,
    })
}

/// Parses `<eb:Messaging>` from a SOAP 1.2 envelope (DTDs hard-rejected).
pub fn parse_ebms3_soap_envelope(
    soap_xml: &[u8],
    limits: &As4Limits,
) -> Result<EbMs3Messaging, As4Error> {
    limits.validate()?;
    if soap_xml.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EMPTY_INPUT",
        ));
    }
    if soap_xml.len() > limits.max_soap_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_SOAP_BYTES",
        ));
    }
    let doc = XmlDocument::parse(
        soap_xml,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_soap_bytes,
                max_attributes_per_element: limits.max_attributes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_soap_bytes,
            ..XmlDocumentOptions::default()
        },
    )?;
    let root = doc.root();
    if root.namespace_uri() != SOAP12_NS || root.local_name() != "Envelope" {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EXPECTED_SOAP12",
        ));
    }
    let header = root
        .first_child_element("Header", SOAP12_NS)
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_HEADER"))?;
    let msgs: Vec<XmlElementView<'_>> = header
        .child_elements()
        .filter(|e| e.namespace_uri() == EBMS3_NS && e.local_name() == "Messaging")
        .collect();
    if msgs.len() != 1 {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    }
    let Some(msg) = msgs.first().copied() else {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    };
    let wsu_id = msg.attribute("Id", WSU_NS).map(str::to_owned);
    let um_el = msg.first_child_element("UserMessage", EBMS3_NS);
    let sm_el = msg.first_child_element("SignalMessage", EBMS3_NS);
    if um_el.is_some() == sm_el.is_some() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_INVALID_MESSAGING",
        ));
    }
    let user_message = match um_el {
        Some(el) => Some(parse_user_message(el, limits)?),
        None => None,
    };
    let signal_message = match sm_el {
        Some(el) => Some(parse_signal_message(el)?),
        None => None,
    };
    Ok(EbMs3Messaging {
        user_message,
        signal_message,
        wsu_id,
    })
}

fn write_user_message(
    w: &mut Utf8XmlWriter,
    um: &EbMs3UserMessage,
    limits: &As4Limits,
) -> Result<(), As4Error> {
    if um.message_properties.len() > limits.max_properties
        || um.payload_info.len() > limits.max_parts
    {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PROPERTIES",
        ));
    }
    w.write_start_element("eb:UserMessage")?;
    if let Some(ref mpc) = um.mpc {
        w.write_attribute("mpc", mpc)?;
    }
    write_message_info(w, &um.message_info)?;
    w.write_start_element("eb:PartyInfo")?;
    write_party(w, "eb:From", &um.party_info.from)?;
    write_party(w, "eb:To", &um.party_info.to)?;
    w.write_end_element()?;
    w.write_start_element("eb:CollaborationInfo")?;
    if let Some(ref ar) = um.collaboration_info.agreement_ref {
        w.write_start_element("eb:AgreementRef")?;
        if let Some(ref t) = ar.agreement_type {
            w.write_attribute("type", t)?;
        }
        if let Some(ref pm) = ar.pmode {
            w.write_attribute("pmode", pm)?;
        }
        w.write_text(&ar.value)?;
        w.write_end_element()?;
    }
    w.write_start_element("eb:Service")?;
    if let Some(ref t) = um.collaboration_info.service.service_type {
        w.write_attribute("type", t)?;
    }
    w.write_text(&um.collaboration_info.service.value)?;
    w.write_end_element()?;
    w.write_start_element("eb:Action")?;
    w.write_text(&um.collaboration_info.action)?;
    w.write_end_element()?;
    w.write_start_element("eb:ConversationId")?;
    w.write_text(&um.collaboration_info.conversation_id)?;
    w.write_end_element()?;
    w.write_end_element()?;
    if !um.message_properties.is_empty() {
        w.write_start_element("eb:MessageProperties")?;
        for p in &um.message_properties {
            write_property(w, p)?;
        }
        w.write_end_element()?;
    }
    if !um.payload_info.is_empty() {
        w.write_start_element("eb:PayloadInfo")?;
        for pi in &um.payload_info {
            w.write_start_element("eb:PartInfo")?;
            if let Some(ref href) = pi.href {
                w.write_attribute("href", href)?;
            }
            if !pi.part_properties.is_empty() {
                if pi.part_properties.len() > limits.max_properties {
                    return Err(As4Error::new(
                        As4FailureKind::LimitExceeded,
                        "CXML_AS4_LIMIT_PROPERTIES",
                    ));
                }
                w.write_start_element("eb:PartProperties")?;
                for p in &pi.part_properties {
                    write_property(w, p)?;
                }
                w.write_end_element()?;
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    Ok(())
}

fn write_signal_message(w: &mut Utf8XmlWriter, sm: &EbMs3SignalMessage) -> Result<(), As4Error> {
    w.write_start_element("eb:SignalMessage")?;
    write_message_info(w, &sm.message_info)?;
    if let Some(ref pr) = sm.pull_request {
        w.write_start_element("eb:PullRequest")?;
        if let Some(ref mpc) = pr.mpc {
            w.write_attribute("mpc", mpc)?;
        }
        w.write_end_element()?;
    }
    if let Some(ref r) = sm.receipt {
        w.write_start_element("eb:Receipt")?;
        w.write_start_element("ebbp:NonRepudiationInformation")?;
        for nr in &r.references {
            w.write_start_element("ebbp:MessagePartNRInformation")?;
            w.write_start_element("ds:Reference")?;
            w.write_attribute("URI", &nr.uri)?;
            w.write_start_element("ds:DigestMethod")?;
            w.write_attribute("Algorithm", &nr.digest_method_algorithm)?;
            w.write_end_element()?;
            w.write_start_element("ds:DigestValue")?;
            w.write_text(&nr.digest_value_base64)?;
            w.write_end_element()?;
            w.write_end_element()?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
        w.write_end_element()?;
    }
    for err in &sm.errors {
        w.write_start_element("eb:Error")?;
        w.write_attribute("errorCode", &err.error_code)?;
        w.write_attribute("severity", &err.severity)?;
        if let Some(ref r) = err.ref_to_message_in_error {
            w.write_attribute("refToMessageInError", r)?;
        }
        if let Some(ref sd) = err.short_description {
            w.write_start_element("eb:ShortDescription")?;
            w.write_text(sd)?;
            w.write_end_element()?;
        }
        if let Some(ref d) = err.description {
            w.write_start_element("eb:Description")?;
            w.write_text(d)?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    Ok(())
}

fn write_message_info(w: &mut Utf8XmlWriter, mi: &EbMs3MessageInfo) -> Result<(), As4Error> {
    w.write_start_element("eb:MessageInfo")?;
    w.write_start_element("eb:Timestamp")?;
    w.write_text(&format_utc(mi.timestamp_unix))?;
    w.write_end_element()?;
    w.write_start_element("eb:MessageId")?;
    w.write_text(&mi.message_id)?;
    w.write_end_element()?;
    if let Some(ref r) = mi.ref_to_message_id {
        w.write_start_element("eb:RefToMessageId")?;
        w.write_text(r)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    Ok(())
}

fn write_party(w: &mut Utf8XmlWriter, tag: &str, p: &EbMs3Party) -> Result<(), As4Error> {
    w.write_start_element(tag)?;
    for id in &p.party_ids {
        w.write_start_element("eb:PartyId")?;
        if let Some(ref t) = id.party_type {
            w.write_attribute("type", t)?;
        }
        w.write_text(&id.value)?;
        w.write_end_element()?;
    }
    w.write_start_element("eb:Role")?;
    w.write_text(&p.role)?;
    w.write_end_element()?;
    w.write_end_element()?;
    Ok(())
}

fn write_property(w: &mut Utf8XmlWriter, p: &EbMs3Property) -> Result<(), As4Error> {
    w.write_start_element("eb:Property")?;
    w.write_attribute("name", &p.name)?;
    if let Some(ref t) = p.prop_type {
        w.write_attribute("type", t)?;
    }
    w.write_text(&p.value)?;
    w.write_end_element()?;
    Ok(())
}

fn parse_user_message(
    el: XmlElementView<'_>,
    limits: &As4Limits,
) -> Result<EbMs3UserMessage, As4Error> {
    let message_info = parse_message_info(req_child(el, EBMS3_NS, "MessageInfo")?)?;
    let party_el = req_child(el, EBMS3_NS, "PartyInfo")?;
    let party_info = EbMs3PartyInfo {
        from: parse_party(req_child(party_el, EBMS3_NS, "From")?)?,
        to: parse_party(req_child(party_el, EBMS3_NS, "To")?)?,
    };
    let collab_el = req_child(el, EBMS3_NS, "CollaborationInfo")?;
    let svc_el = req_child(collab_el, EBMS3_NS, "Service")?;
    let agreement_ref = collab_el
        .first_child_element("AgreementRef", EBMS3_NS)
        .map(|a| EbMs3AgreementRef {
            value: a.inner_text().as_str().to_owned(),
            agreement_type: a.attribute("type", "").map(str::to_owned),
            pmode: a.attribute("pmode", "").map(str::to_owned),
        });
    let collaboration_info = EbMs3CollaborationInfo {
        service: EbMs3Service {
            value: svc_el.inner_text().as_str().to_owned(),
            service_type: svc_el.attribute("type", "").map(str::to_owned),
        },
        action: req_child(collab_el, EBMS3_NS, "Action")?
            .inner_text()
            .as_str()
            .to_owned(),
        conversation_id: req_child(collab_el, EBMS3_NS, "ConversationId")?
            .inner_text()
            .as_str()
            .to_owned(),
        agreement_ref,
    };
    let message_properties = match el.first_child_element("MessageProperties", EBMS3_NS) {
        Some(mp) => parse_props(mp, limits)?,
        None => Vec::new(),
    };
    let mut payload_info = Vec::new();
    if let Some(pi_el) = el.first_child_element("PayloadInfo", EBMS3_NS) {
        for p in pi_el.child_elements() {
            if p.namespace_uri() == EBMS3_NS && p.local_name() == "PartInfo" {
                if payload_info.len() >= limits.max_parts {
                    return Err(As4Error::new(
                        As4FailureKind::LimitExceeded,
                        "CXML_AS4_LIMIT_PARTS",
                    ));
                }
                let part_properties = match p.first_child_element("PartProperties", EBMS3_NS) {
                    Some(pp) => parse_props(pp, limits)?,
                    None => Vec::new(),
                };
                payload_info.push(EbMs3PartInfo {
                    href: p.attribute("href", "").map(str::to_owned),
                    part_properties,
                });
            }
        }
    }
    Ok(EbMs3UserMessage {
        message_info,
        party_info,
        collaboration_info,
        message_properties,
        payload_info,
        mpc: el.attribute("mpc", "").map(str::to_owned),
    })
}

fn parse_signal_message(el: XmlElementView<'_>) -> Result<EbMs3SignalMessage, As4Error> {
    let message_info = parse_message_info(req_child(el, EBMS3_NS, "MessageInfo")?)?;
    let pull_request = el
        .first_child_element("PullRequest", EBMS3_NS)
        .map(|p| EbMs3PullRequest {
            mpc: p.attribute("mpc", "").map(str::to_owned),
        });
    let mut receipt = None;
    if let Some(r_el) = el.first_child_element("Receipt", EBMS3_NS) {
        let mut references = Vec::new();
        if let Some(nri) = r_el.first_child_element("NonRepudiationInformation", EBBP_SIGNALS20_NS)
        {
            for mp in nri.child_elements() {
                if mp.namespace_uri() == EBBP_SIGNALS20_NS
                    && mp.local_name() == "MessagePartNRInformation"
                    && let Some(rf) = mp.first_child_element("Reference", XMLDSIG_NS)
                {
                    let dm = req_child(rf, XMLDSIG_NS, "DigestMethod")?;
                    let dv = req_child(rf, XMLDSIG_NS, "DigestValue")?;
                    references.push(EbMs3NonRepudiationReference {
                        uri: rf.attribute("URI", "").unwrap_or("").to_owned(),
                        digest_method_algorithm: dm
                            .attribute("Algorithm", "")
                            .unwrap_or("")
                            .to_owned(),
                        digest_value_base64: dv.inner_text().as_str().trim().to_owned(),
                    });
                }
            }
        }
        receipt = Some(EbMs3Receipt { references });
    }
    let mut errors = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() == EBMS3_NS && ch.local_name() == "Error" {
            errors.push(EbMs3Error {
                error_code: ch.attribute("errorCode", "").unwrap_or("").to_owned(),
                severity: ch.attribute("severity", "").unwrap_or("").to_owned(),
                short_description: ch
                    .first_child_element("ShortDescription", EBMS3_NS)
                    .map(|e| e.inner_text().as_str().to_owned()),
                description: ch
                    .first_child_element("Description", EBMS3_NS)
                    .map(|e| e.inner_text().as_str().to_owned()),
                ref_to_message_in_error: ch.attribute("refToMessageInError", "").map(str::to_owned),
            });
        }
    }
    Ok(EbMs3SignalMessage {
        message_info,
        receipt,
        pull_request,
        errors,
    })
}

fn parse_message_info(el: XmlElementView<'_>) -> Result<EbMs3MessageInfo, As4Error> {
    let ts_str = req_child(el, EBMS3_NS, "Timestamp")?
        .inner_text()
        .as_str()
        .trim()
        .to_owned();
    let timestamp_unix = parse_utc(&ts_str)?;
    let message_id = req_child(el, EBMS3_NS, "MessageId")?
        .inner_text()
        .as_str()
        .to_owned();
    let ref_to_message_id = el
        .first_child_element("RefToMessageId", EBMS3_NS)
        .map(|e| e.inner_text().as_str().to_owned());
    Ok(EbMs3MessageInfo {
        timestamp_unix,
        message_id,
        ref_to_message_id,
    })
}

fn parse_party(el: XmlElementView<'_>) -> Result<EbMs3Party, As4Error> {
    let mut party_ids = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() == EBMS3_NS && ch.local_name() == "PartyId" {
            party_ids.push(EbMs3PartyId {
                value: ch.inner_text().as_str().to_owned(),
                party_type: ch.attribute("type", "").map(str::to_owned),
            });
        }
    }
    let role = req_child(el, EBMS3_NS, "Role")?
        .inner_text()
        .as_str()
        .to_owned();
    Ok(EbMs3Party { party_ids, role })
}

fn parse_props(el: XmlElementView<'_>, limits: &As4Limits) -> Result<Vec<EbMs3Property>, As4Error> {
    let mut out = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() == EBMS3_NS && ch.local_name() == "Property" {
            if out.len() >= limits.max_properties {
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PROPERTIES",
                ));
            }
            let name = ch
                .attribute("name", "")
                .ok_or_else(|| {
                    As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_PROP_NAME")
                })?
                .to_owned();
            out.push(EbMs3Property {
                name,
                value: ch.inner_text().as_str().to_owned(),
                prop_type: ch.attribute("type", "").map(str::to_owned),
            });
        }
    }
    Ok(out)
}

fn req_child<'a>(
    parent: XmlElementView<'a>,
    ns: &str,
    local: &str,
) -> Result<XmlElementView<'a>, As4Error> {
    parent
        .first_child_element(local, ns)
        .ok_or_else(|| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_MISSING_ELEMENT"))
}

pub(crate) fn format_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub(crate) fn parse_utc(s: &str) -> Result<i64, As4Error> {
    let bad = || As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_TIMESTAMP");
    let b = s.as_bytes();
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return Err(bad());
    }
    let pd = |start: usize, len: usize| -> Result<i64, As4Error> {
        let sl = b.get(start..start + len).ok_or_else(bad)?;
        let mut v = 0i64;
        for &c in sl {
            if !c.is_ascii_digit() {
                return Err(bad());
            }
            v = v.saturating_mul(10).saturating_add(i64::from(c - b'0'));
        }
        Ok(v)
    };
    let year = pd(0, 4)?;
    let month = pd(5, 2)?;
    let day = pd(8, 2)?;
    let hour = pd(11, 2)?;
    let min = pd(14, 2)?;
    let sec = pd(17, 2)?;
    let mut pos = 19usize;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        while b.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
    }
    if b.get(pos) != Some(&b'Z') || pos + 1 != b.len() {
        return Err(bad());
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3600 + min * 60 + sec)
}
