//! Bounded XML parser and writer codecs for OASIS WS-ReliableMessaging 1.1 and 1.2 headers.

use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlProcessingFailureKind,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::models::{
    SOAP11_NS, SOAP12_NS, WSA_NS, WSRM_NS, WsRmAckRequested, WsRmCloseSequence, WsRmCreateSequence,
    WsRmCreateSequenceResponse, WsRmError, WsRmFailureKind, WsRmHeaderSet, WsRmLimits,
    WsRmMessageRange, WsRmSequenceAcknowledgement, WsRmSequenceHeader, WsRmTerminateSequence,
    WsRmVersion,
};

/// Parses WS-RM 1.1/1.2 elements from either a standalone WS-RM element or a SOAP 1.1/1.2
/// `<Envelope>` containing WS-RM `<Header>` and/or `<Body>` elements.
pub fn parse_wsrm_headers(
    utf8_xml: &[u8],
    limits: &WsRmLimits,
) -> Result<WsRmHeaderSet, WsRmError> {
    limits.validate()?;
    if utf8_xml.len() > limits.max_header_bytes {
        return Err(WsRmError::new(
            WsRmFailureKind::LimitExceeded,
            "CXML_WSRM_LIMIT_BYTES",
        ));
    }
    let reader_opts = Utf8XmlReaderOptions {
        max_depth: limits.max_xml_depth,
        max_document_bytes: limits.max_header_bytes,
        max_attributes_per_element: limits.max_xml_attributes,
        max_namespace_declarations: 32,
        max_name_length: 1024,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };
    let doc_opts = XmlDocumentOptions {
        reader_options: reader_opts,
        max_document_bytes: limits.max_header_bytes,
        max_rows: 16_384,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(|err| {
        if err.kind == XmlProcessingFailureKind::DtdProhibited {
            WsRmError::new(WsRmFailureKind::DtdProhibited, "CXML_WSRM_DTD_PROHIBITED")
        } else if matches!(
            err.kind,
            XmlProcessingFailureKind::MaxDepthExceeded
                | XmlProcessingFailureKind::MaxAttributesExceeded
                | XmlProcessingFailureKind::MaxNameLengthExceeded
                | XmlProcessingFailureKind::MaxSizeExceeded
                | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded
        ) {
            WsRmError::new(WsRmFailureKind::LimitExceeded, "CXML_WSRM_LIMIT_XML")
        } else {
            WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_INVALID_XML")
        }
    })?;

    let root = doc.root();
    let mut set = WsRmHeaderSet::default();
    if root.namespace_uri() == WSRM_NS {
        parse_single_wsrm_element(root, &mut set, limits)?;
        return Ok(set);
    }
    if (root.namespace_uri() == SOAP11_NS || root.namespace_uri() == SOAP12_NS)
        && root.local_name() == "Envelope"
    {
        let soap_ns = root.namespace_uri();
        for child in root.child_elements() {
            if child.namespace_uri() == soap_ns
                && (child.local_name() == "Header" || child.local_name() == "Body")
            {
                for block in child.child_elements() {
                    if block.namespace_uri() == WSRM_NS {
                        parse_single_wsrm_element(block, &mut set, limits)?;
                    }
                }
            }
        }
        return Ok(set);
    }
    Err(WsRmError::new(
        WsRmFailureKind::InvalidMessage,
        "CXML_WSRM_UNEXPECTED_ROOT",
    ))
}

fn parse_single_wsrm_element(
    el: XmlElementView<'_>,
    set: &mut WsRmHeaderSet,
    limits: &WsRmLimits,
) -> Result<(), WsRmError> {
    match el.local_name() {
        "CreateSequence" => {
            if set.create_sequence.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_CREATE",
                ));
            }
            set.create_sequence = Some(parse_create_sequence(el, limits)?);
        }
        "CreateSequenceResponse" => {
            if set.create_sequence_response.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_CREATE_RESP",
                ));
            }
            set.create_sequence_response = Some(parse_create_sequence_response(el, limits)?);
        }
        "Sequence" => {
            if set.sequence.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_SEQ_HEADER",
                ));
            }
            set.sequence = Some(parse_sequence_header(el, limits)?);
        }
        "SequenceAcknowledgement" => {
            if set.sequence_acknowledgements.len() >= limits.max_acknowledgement_ranges {
                return Err(WsRmError::new(
                    WsRmFailureKind::LimitExceeded,
                    "CXML_WSRM_LIMIT_ACKS",
                ));
            }
            set.sequence_acknowledgements
                .push(parse_sequence_acknowledgement(el, limits)?);
        }
        "AckRequested" => {
            if set.ack_requested.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_ACK_REQ",
                ));
            }
            set.ack_requested = Some(parse_ack_requested(el, limits)?);
        }
        "CloseSequence" => {
            if set.close_sequence.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_CLOSE",
                ));
            }
            set.close_sequence = Some(parse_close_sequence(el, limits)?);
        }
        "TerminateSequence" => {
            if set.terminate_sequence.is_some() {
                return Err(WsRmError::new(
                    WsRmFailureKind::InvalidMessage,
                    "CXML_WSRM_DUP_TERMINATE",
                ));
            }
            set.terminate_sequence = Some(parse_terminate_sequence(el, limits)?);
        }
        _ => {
            return Err(WsRmError::new(
                WsRmFailureKind::InvalidMessage,
                "CXML_WSRM_UNKNOWN_ELEMENT",
            ));
        }
    }
    Ok(())
}

fn parse_create_sequence(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmCreateSequence, WsRmError> {
    let mut acks_to = None;
    let mut offer_id = None;
    let mut expires = None;
    for child in el.child_elements() {
        if child.namespace_uri() != WSRM_NS {
            continue;
        }
        match child.local_name() {
            "AcksTo" => acks_to = Some(read_wsa_address(child, limits)?),
            "Offer" => {
                for oc in child.child_elements() {
                    if oc.namespace_uri() == WSRM_NS && oc.local_name() == "Identifier" {
                        offer_id = Some(read_identifier(oc, limits)?);
                    }
                }
            }
            "Expires" => expires = Some(parse_iso_duration_seconds(child.inner_text().trim())?),
            _ => {}
        }
    }
    let acks_to_address = acks_to.ok_or_else(|| {
        WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ACKS_TO")
    })?;
    Ok(WsRmCreateSequence {
        acks_to_address,
        offer_identifier: offer_id,
        expires_seconds: expires,
    })
}

fn parse_create_sequence_response(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmCreateSequenceResponse, WsRmError> {
    let mut id = None;
    let mut expires = None;
    let mut accept_acks_to = None;
    for child in el.child_elements() {
        if child.namespace_uri() != WSRM_NS {
            continue;
        }
        match child.local_name() {
            "Identifier" => id = Some(read_identifier(child, limits)?),
            "Expires" => expires = Some(parse_iso_duration_seconds(child.inner_text().trim())?),
            "Accept" => {
                for ac in child.child_elements() {
                    if ac.namespace_uri() == WSRM_NS && ac.local_name() == "AcksTo" {
                        accept_acks_to = Some(read_wsa_address(ac, limits)?);
                    }
                }
            }
            _ => {}
        }
    }
    let identifier =
        id.ok_or_else(|| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ID"))?;
    Ok(WsRmCreateSequenceResponse {
        identifier,
        expires_seconds: expires,
        accept_acks_to_address: accept_acks_to,
    })
}

fn parse_sequence_header(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmSequenceHeader, WsRmError> {
    let mut id = None;
    let mut msg_num = None;
    for child in el.child_elements() {
        if child.namespace_uri() != WSRM_NS {
            continue;
        }
        match child.local_name() {
            "Identifier" => id = Some(read_identifier(child, limits)?),
            "MessageNumber" => {
                msg_num = Some(parse_message_number(child.inner_text().trim(), limits)?);
            }
            _ => {}
        }
    }
    let identifier =
        id.ok_or_else(|| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ID"))?;
    let message_number = msg_num.ok_or_else(|| {
        WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_MSG_NUM")
    })?;
    WsRmSequenceHeader::new(identifier, message_number, read_must_understand(el))
}

fn parse_sequence_acknowledgement(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmSequenceAcknowledgement, WsRmError> {
    let mut id = None;
    let mut ranges: Vec<WsRmMessageRange> = Vec::new();
    let mut nacks: Vec<u64> = Vec::new();
    let mut is_final = false;
    let mut is_none = false;

    for child in el.child_elements() {
        if child.namespace_uri() != WSRM_NS {
            continue;
        }
        match child.local_name() {
            "Identifier" => id = Some(read_identifier(child, limits)?),
            "AcknowledgementRange" => {
                if ranges.len() >= limits.max_acknowledgement_ranges {
                    return Err(WsRmError::new(
                        WsRmFailureKind::LimitExceeded,
                        "CXML_WSRM_LIMIT_RANGES",
                    ));
                }
                let lower_s = unprefixed_attr(child, "Lower").ok_or_else(|| {
                    WsRmError::new(WsRmFailureKind::InvalidRange, "CXML_WSRM_MISSING_LOWER")
                })?;
                let upper_s = unprefixed_attr(child, "Upper").ok_or_else(|| {
                    WsRmError::new(WsRmFailureKind::InvalidRange, "CXML_WSRM_MISSING_UPPER")
                })?;
                let lower = parse_message_number(lower_s, limits)?;
                let upper = parse_message_number(upper_s, limits)?;
                let range = WsRmMessageRange::new(lower, upper)?;
                if let Some(prev) = ranges.last()
                    && range.lower() <= prev.upper()
                {
                    return Err(WsRmError::new(
                        WsRmFailureKind::InvalidRange,
                        "CXML_WSRM_OVERLAP_RANGE",
                    ));
                }
                ranges.push(range);
            }
            "Nack" => {
                if nacks.len() >= limits.max_nacks {
                    return Err(WsRmError::new(
                        WsRmFailureKind::LimitExceeded,
                        "CXML_WSRM_LIMIT_NACKS",
                    ));
                }
                nacks.push(parse_message_number(child.inner_text().trim(), limits)?);
            }
            "Final" => is_final = true,
            "None" => is_none = true,
            _ => {}
        }
    }
    if is_none && (!ranges.is_empty() || !nacks.is_empty()) {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_NONE_CONFLICT",
        ));
    }
    if !ranges.is_empty() && !nacks.is_empty() {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_RANGE_NACK_CONFLICT",
        ));
    }
    let identifier =
        id.ok_or_else(|| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ID"))?;
    Ok(WsRmSequenceAcknowledgement {
        identifier,
        acknowledgement_ranges: ranges,
        nacks,
        is_final,
        is_none,
    })
}

fn parse_ack_requested(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmAckRequested, WsRmError> {
    let mut id = None;
    for child in el.child_elements() {
        if child.namespace_uri() == WSRM_NS && child.local_name() == "Identifier" {
            id = Some(read_identifier(child, limits)?);
        }
    }
    let identifier =
        id.ok_or_else(|| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ID"))?;
    Ok(WsRmAckRequested {
        identifier,
        must_understand: read_must_understand(el),
    })
}

fn parse_close_sequence(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmCloseSequence, WsRmError> {
    let (identifier, last_message_number) = parse_id_and_optional_last(el, limits)?;
    Ok(WsRmCloseSequence {
        identifier,
        last_message_number,
    })
}

fn parse_terminate_sequence(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<WsRmTerminateSequence, WsRmError> {
    let (identifier, last_message_number) = parse_id_and_optional_last(el, limits)?;
    Ok(WsRmTerminateSequence {
        identifier,
        last_message_number,
    })
}

fn parse_id_and_optional_last(
    el: XmlElementView<'_>,
    limits: &WsRmLimits,
) -> Result<(String, Option<u64>), WsRmError> {
    let mut id = None;
    let mut last = None;
    for child in el.child_elements() {
        if child.namespace_uri() != WSRM_NS {
            continue;
        }
        match child.local_name() {
            "Identifier" => id = Some(read_identifier(child, limits)?),
            "LastMsgNumber" => {
                last = Some(parse_message_number(child.inner_text().trim(), limits)?);
            }
            _ => {}
        }
    }
    let identifier =
        id.ok_or_else(|| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_MISSING_ID"))?;
    Ok((identifier, last))
}

fn read_wsa_address(parent: XmlElementView<'_>, limits: &WsRmLimits) -> Result<String, WsRmError> {
    for child in parent.child_elements() {
        if child.namespace_uri() == WSA_NS && child.local_name() == "Address" {
            return read_identifier(child, limits);
        }
    }
    Err(WsRmError::new(
        WsRmFailureKind::InvalidMessage,
        "CXML_WSRM_MISSING_WSA_ADDRESS",
    ))
}

fn read_identifier(el: XmlElementView<'_>, limits: &WsRmLimits) -> Result<String, WsRmError> {
    let raw = el.inner_text();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_EMPTY_IDENTIFIER",
        ));
    }
    if trimmed.len() > limits.max_identifier_length {
        return Err(WsRmError::new(
            WsRmFailureKind::LimitExceeded,
            "CXML_WSRM_LIMIT_IDENTIFIER",
        ));
    }
    Ok(trimmed.to_owned())
}

fn read_must_understand(el: XmlElementView<'_>) -> bool {
    el.attributes().any(|a| {
        (a.namespace_uri() == SOAP11_NS || a.namespace_uri() == SOAP12_NS)
            && a.local_name() == "mustUnderstand"
            && matches!(a.value().trim(), "1" | "true")
    })
}

fn unprefixed_attr<'a>(el: XmlElementView<'a>, local: &str) -> Option<&'a str> {
    el.attributes()
        .find(|a| a.namespace_uri().is_empty() && a.local_name() == local)
        .map(|a| a.value())
}

fn parse_message_number(s: &str, limits: &WsRmLimits) -> Result<u64, WsRmError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WsRmError::new(
            WsRmFailureKind::MessageNumberOverflow,
            "CXML_WSRM_INVALID_MSG_NUM",
        ));
    }
    let val = s.parse::<u64>().map_err(|_| {
        WsRmError::new(
            WsRmFailureKind::MessageNumberOverflow,
            "CXML_WSRM_MSG_NUM_OVERFLOW",
        )
    })?;
    if val == 0 || val > limits.max_message_number || val == u64::MAX {
        return Err(WsRmError::new(
            WsRmFailureKind::MessageNumberOverflow,
            "CXML_WSRM_MSG_NUM_RANGE",
        ));
    }
    Ok(val)
}

fn parse_iso_duration_seconds(s: &str) -> Result<u64, WsRmError> {
    let Some(rest) = s.strip_prefix("PT").or_else(|| s.strip_prefix("P")) else {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_INVALID_EXPIRES",
        ));
    };
    let is_time = s.starts_with("PT");
    let mut total: u64 = 0;
    let mut cur: u64 = 0;
    let mut has_digit = false;
    let mut in_time = is_time;
    for b in rest.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
            cur = cur
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(b - b'0')))
                .ok_or_else(|| {
                    WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_INVALID_EXPIRES")
                })?;
        } else if b == b'T' && !in_time && !has_digit {
            in_time = true;
        } else if has_digit {
            let mult = match (in_time, b) {
                (false, b'D') => 86_400u64,
                (true, b'H') => 3_600u64,
                (true, b'M') => 60u64,
                (true, b'S') => 1u64,
                _ => {
                    return Err(WsRmError::new(
                        WsRmFailureKind::InvalidMessage,
                        "CXML_WSRM_INVALID_EXPIRES",
                    ));
                }
            };
            let add = cur.checked_mul(mult).ok_or_else(|| {
                WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_INVALID_EXPIRES")
            })?;
            total = total.checked_add(add).ok_or_else(|| {
                WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_INVALID_EXPIRES")
            })?;
            cur = 0;
            has_digit = false;
        } else {
            return Err(WsRmError::new(
                WsRmFailureKind::InvalidMessage,
                "CXML_WSRM_INVALID_EXPIRES",
            ));
        }
    }
    if has_digit || rest.is_empty() {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_INVALID_EXPIRES",
        ));
    }
    Ok(total)
}

fn new_writer() -> Utf8XmlWriter {
    Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        ..Utf8XmlWriterOptions::default()
    })
}

fn finish_writer(w: Utf8XmlWriter) -> Result<ScrubbedBuf, WsRmError> {
    w.finish()
        .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED"))
}

fn check_id_len(s: &str, limits: &WsRmLimits) -> Result<(), WsRmError> {
    if s.is_empty() {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_EMPTY_IDENTIFIER",
        ));
    }
    if s.len() > limits.max_identifier_length {
        return Err(WsRmError::new(
            WsRmFailureKind::LimitExceeded,
            "CXML_WSRM_LIMIT_IDENTIFIER",
        ));
    }
    Ok(())
}

/// Serializes `<wsrm:CreateSequence>`.
pub fn write_create_sequence(
    msg: &WsRmCreateSequence,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    check_id_len(&msg.acks_to_address, limits)?;
    let mut w = new_writer();
    write_create_sequence_into(&mut w, msg, limits, true)?;
    finish_writer(w)
}

fn write_create_sequence_into(
    w: &mut Utf8XmlWriter,
    msg: &WsRmCreateSequence,
    limits: &WsRmLimits,
    declare_ns: bool,
) -> Result<(), WsRmError> {
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("wsrm:CreateSequence")
        .map_err(map_err)?;
    if declare_ns {
        w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
        w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
    }
    w.write_start_element("wsrm:AcksTo").map_err(map_err)?;
    w.write_start_element("wsa:Address").map_err(map_err)?;
    w.write_text(&msg.acks_to_address).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    if let Some(ref offer) = msg.offer_identifier {
        check_id_len(offer, limits)?;
        w.write_start_element("wsrm:Offer").map_err(map_err)?;
        w.write_start_element("wsrm:Identifier").map_err(map_err)?;
        w.write_text(offer).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(secs) = msg.expires_seconds {
        w.write_start_element("wsrm:Expires").map_err(map_err)?;
        w.write_text(&format!("PT{secs}S")).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

/// Serializes `<wsrm:CreateSequenceResponse>`.
pub fn write_create_sequence_response(
    msg: &WsRmCreateSequenceResponse,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    check_id_len(&msg.identifier, limits)?;
    let mut w = new_writer();
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("wsrm:CreateSequenceResponse")
        .map_err(map_err)?;
    w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
    w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
    w.write_start_element("wsrm:Identifier").map_err(map_err)?;
    w.write_text(&msg.identifier).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    if let Some(secs) = msg.expires_seconds {
        w.write_start_element("wsrm:Expires").map_err(map_err)?;
        w.write_text(&format!("PT{secs}S")).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref acks_to) = msg.accept_acks_to_address {
        check_id_len(acks_to, limits)?;
        w.write_start_element("wsrm:Accept").map_err(map_err)?;
        w.write_start_element("wsrm:AcksTo").map_err(map_err)?;
        w.write_start_element("wsa:Address").map_err(map_err)?;
        w.write_text(acks_to).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    finish_writer(w)
}

/// Serializes `<wsrm:Sequence>`.
pub fn write_sequence_header(
    hdr: &WsRmSequenceHeader,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    let mut w = new_writer();
    write_sequence_header_into(&mut w, hdr, limits, true, SOAP12_NS)?;
    finish_writer(w)
}

fn write_sequence_header_into(
    w: &mut Utf8XmlWriter,
    hdr: &WsRmSequenceHeader,
    limits: &WsRmLimits,
    declare_ns: bool,
    soap_ns: &str,
) -> Result<(), WsRmError> {
    check_id_len(&hdr.identifier, limits)?;
    if hdr.message_number == 0 || hdr.message_number > limits.max_message_number {
        return Err(WsRmError::new(
            WsRmFailureKind::MessageNumberOverflow,
            "CXML_WSRM_MSG_NUM_RANGE",
        ));
    }
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("wsrm:Sequence").map_err(map_err)?;
    if declare_ns {
        w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
        w.write_attribute("xmlns:soap", soap_ns).map_err(map_err)?;
    }
    if hdr.must_understand {
        w.write_attribute("soap:mustUnderstand", "1")
            .map_err(map_err)?;
    }
    w.write_start_element("wsrm:Identifier").map_err(map_err)?;
    w.write_text(&hdr.identifier).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_start_element("wsrm:MessageNumber")
        .map_err(map_err)?;
    w.write_text(&hdr.message_number.to_string())
        .map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

/// Serializes `<wsrm:SequenceAcknowledgement>`.
pub fn write_sequence_acknowledgement(
    ack: &WsRmSequenceAcknowledgement,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    let mut w = new_writer();
    write_sequence_ack_into(&mut w, ack, limits, true)?;
    finish_writer(w)
}

fn write_sequence_ack_into(
    w: &mut Utf8XmlWriter,
    ack: &WsRmSequenceAcknowledgement,
    limits: &WsRmLimits,
    declare_ns: bool,
) -> Result<(), WsRmError> {
    check_id_len(&ack.identifier, limits)?;
    if ack.is_none && (!ack.acknowledgement_ranges.is_empty() || !ack.nacks.is_empty()) {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_NONE_CONFLICT",
        ));
    }
    if !ack.acknowledgement_ranges.is_empty() && !ack.nacks.is_empty() {
        return Err(WsRmError::new(
            WsRmFailureKind::InvalidMessage,
            "CXML_WSRM_RANGE_NACK_CONFLICT",
        ));
    }
    if ack.acknowledgement_ranges.len() > limits.max_acknowledgement_ranges {
        return Err(WsRmError::new(
            WsRmFailureKind::LimitExceeded,
            "CXML_WSRM_LIMIT_RANGES",
        ));
    }
    if ack.nacks.len() > limits.max_nacks {
        return Err(WsRmError::new(
            WsRmFailureKind::LimitExceeded,
            "CXML_WSRM_LIMIT_NACKS",
        ));
    }
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("wsrm:SequenceAcknowledgement")
        .map_err(map_err)?;
    if declare_ns {
        w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
    }
    w.write_start_element("wsrm:Identifier").map_err(map_err)?;
    w.write_text(&ack.identifier).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    if ack.is_none {
        w.write_start_element("wsrm:None").map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    for r in &ack.acknowledgement_ranges {
        w.write_start_element("wsrm:AcknowledgementRange")
            .map_err(map_err)?;
        w.write_attribute("Lower", &r.lower().to_string())
            .map_err(map_err)?;
        w.write_attribute("Upper", &r.upper().to_string())
            .map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    for &n in &ack.nacks {
        if n == 0 || n > limits.max_message_number {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_MSG_NUM_RANGE",
            ));
        }
        w.write_start_element("wsrm:Nack").map_err(map_err)?;
        w.write_text(&n.to_string()).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if ack.is_final {
        w.write_start_element("wsrm:Final").map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

/// Serializes `<wsrm:AckRequested>`.
pub fn write_ack_requested(
    req: &WsRmAckRequested,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    let mut w = new_writer();
    write_ack_requested_into(&mut w, req, limits, true, SOAP12_NS)?;
    finish_writer(w)
}

fn write_ack_requested_into(
    w: &mut Utf8XmlWriter,
    req: &WsRmAckRequested,
    limits: &WsRmLimits,
    declare_ns: bool,
    soap_ns: &str,
) -> Result<(), WsRmError> {
    check_id_len(&req.identifier, limits)?;
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("wsrm:AckRequested")
        .map_err(map_err)?;
    if declare_ns {
        w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
        w.write_attribute("xmlns:soap", soap_ns).map_err(map_err)?;
    }
    if req.must_understand {
        w.write_attribute("soap:mustUnderstand", "1")
            .map_err(map_err)?;
    }
    w.write_start_element("wsrm:Identifier").map_err(map_err)?;
    w.write_text(&req.identifier).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

/// Serializes `<wsrm:CloseSequence>`.
pub fn write_close_sequence(
    msg: &WsRmCloseSequence,
    version: WsRmVersion,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    write_id_and_last(
        "wsrm:CloseSequence",
        &msg.identifier,
        msg.last_message_number,
        version,
        limits,
    )
}

/// Serializes `<wsrm:TerminateSequence>`.
pub fn write_terminate_sequence(
    msg: &WsRmTerminateSequence,
    version: WsRmVersion,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    write_id_and_last(
        "wsrm:TerminateSequence",
        &msg.identifier,
        msg.last_message_number,
        version,
        limits,
    )
}

fn write_id_and_last(
    tag: &str,
    id: &str,
    last: Option<u64>,
    version: WsRmVersion,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    check_id_len(id, limits)?;
    let mut w = new_writer();
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element(tag).map_err(map_err)?;
    w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
    w.write_start_element("wsrm:Identifier").map_err(map_err)?;
    w.write_text(id).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    if version == WsRmVersion::Version12
        && let Some(l) = last
    {
        if l == 0 || l > limits.max_message_number {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_MSG_NUM_RANGE",
            ));
        }
        w.write_start_element("wsrm:LastMsgNumber")
            .map_err(map_err)?;
        w.write_text(&l.to_string()).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    finish_writer(w)
}

/// Serializes a SOAP 1.1 or 1.2 envelope carrying a [`WsRmHeaderSet`].
pub fn write_wsrm_soap_envelope(
    headers: &WsRmHeaderSet,
    use_soap12: bool,
    limits: &WsRmLimits,
) -> Result<ScrubbedBuf, WsRmError> {
    limits.validate()?;
    let soap_ns = if use_soap12 { SOAP12_NS } else { SOAP11_NS };
    let mut w = new_writer();
    let map_err = |_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_WRITE_FAILED");
    w.write_start_element("soap:Envelope").map_err(map_err)?;
    w.write_attribute("xmlns:soap", soap_ns).map_err(map_err)?;
    w.write_attribute("xmlns:wsrm", WSRM_NS).map_err(map_err)?;
    w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
    w.write_start_element("soap:Header").map_err(map_err)?;
    if let Some(ref seq) = headers.sequence {
        write_sequence_header_into(&mut w, seq, limits, false, soap_ns)?;
    }
    for ack in &headers.sequence_acknowledgements {
        write_sequence_ack_into(&mut w, ack, limits, false)?;
    }
    if let Some(ref req) = headers.ack_requested {
        write_ack_requested_into(&mut w, req, limits, false, soap_ns)?;
    }
    w.write_end_element().map_err(map_err)?;
    w.write_start_element("soap:Body").map_err(map_err)?;
    if let Some(ref cs) = headers.create_sequence {
        write_create_sequence_into(&mut w, cs, limits, false)?;
    }
    w.write_end_element().map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    finish_writer(w)
}
