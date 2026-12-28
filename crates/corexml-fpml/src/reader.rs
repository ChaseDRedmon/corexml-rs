//! Streaming FpML 5.13/5.14 envelope reader built directly on [`Utf8XmlReader`].

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent, XmlProcessingError, XmlProcessingFailureKind,
};

use crate::error::{
    FpmlError, FpmlFailureKind, FpmlLimits, FpmlVersion, is_fpml_namespace,
    is_valid_lexical_decimal,
};
use crate::models::{
    FpmlHeader, FpmlMessage, FpmlNotional, FpmlParty, FpmlPartyTradeIdentifier, FpmlSwapLeg,
    FpmlTrade,
};

/// Streaming FpML 5.13/5.14 XML message reader (zero DOM materialization).
#[derive(Debug, Clone, Copy)]
pub struct FpmlEnvelopeReader;

impl FpmlEnvelopeReader {
    /// Parses a complete FpML 5.x message envelope, rejecting DTDs and invalid decimals.
    pub fn parse(utf8_xml: &[u8], limits: &FpmlLimits) -> Result<FpmlMessage, FpmlError> {
        let mut trades = Vec::new();
        let (msg_type, ns, version, raw_ver, header, parties) =
            scan_fpml(utf8_xml, limits, Some(&mut |t| trades.push(t)), true)?;
        Ok(FpmlMessage {
            message_type: msg_type,
            namespace_uri: ns,
            version,
            raw_version: raw_ver,
            header,
            parties,
            trades,
        })
    }

    /// Streams FpML trades incrementally via `on_trade` without retaining all trades in memory.
    pub fn stream_trades<F>(
        utf8_xml: &[u8],
        limits: &FpmlLimits,
        mut on_trade: F,
    ) -> Result<(String, String, FpmlVersion, Option<FpmlHeader>), FpmlError>
    where
        F: FnMut(FpmlTrade),
    {
        let (msg_type, ns, version, _raw_ver, header, _parties) =
            scan_fpml(utf8_xml, limits, Some(&mut on_trade), false)?;
        Ok((msg_type, ns, version, header))
    }
}

type ScanOutput = (
    String,
    String,
    FpmlVersion,
    Option<String>,
    Option<FpmlHeader>,
    Vec<FpmlParty>,
);

struct Frame {
    local: String,
    id: Option<String>,
    href: Option<String>,
    scheme: Option<String>,
    text: String,
}

fn scan_fpml(
    utf8_xml: &[u8],
    limits: &FpmlLimits,
    mut on_trade: Option<&mut dyn FnMut(FpmlTrade)>,
    collect_parties: bool,
) -> Result<ScanOutput, FpmlError> {
    limits.validate()?;
    if utf8_xml.len() > limits.max_document_bytes {
        return Err(FpmlError::new(
            FpmlFailureKind::LimitExceeded,
            "CXML_FPML_DOC_TOO_LARGE",
            "FpML document exceeds max_document_bytes.",
        ));
    }

    let reader_opts = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_document_bytes,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_reader_error)?;

    let mut stack: Vec<Frame> = Vec::new();
    let mut message_type: Option<String> = None;
    let mut namespace_uri = String::new();
    let mut raw_version: Option<String> = None;
    let mut header: Option<FpmlHeader> = None;
    let mut current_header: Option<FpmlHeader> = None;
    let mut parties = Vec::new();
    let mut party_count = 0usize;
    let mut trade_count = 0usize;

    let mut current_party: Option<FpmlParty> = None;
    let mut current_trade: Option<FpmlTrade> = None;
    let mut current_pti: Option<FpmlPartyTradeIdentifier> = None;
    let mut current_leg: Option<FpmlSwapLeg> = None;
    let mut current_currency: Option<String> = None;
    let mut current_amount: Option<String> = None;

    while let Some(event) = reader.read_event().map_err(map_reader_error)? {
        match event {
            XmlEvent::StartElement {
                local_name,
                namespace_uri: ns_opt,
                attributes,
                ..
            } => {
                let ns = ns_opt.unwrap_or_default();
                let id_attr = find_attr(&attributes, "id");
                let href_attr = find_attr(&attributes, "href");
                let scheme_attr = find_attr(&attributes, "messageIdScheme")
                    .or_else(|| find_attr(&attributes, "partyIdScheme"))
                    .or_else(|| find_attr(&attributes, "tradeIdScheme"));

                if stack.is_empty() {
                    if !is_fpml_namespace(&ns) {
                        return Err(FpmlError::new(
                            FpmlFailureKind::InvalidEnvelope,
                            "CXML_FPML_BAD_NAMESPACE",
                            "Root element must belong to an http://www.fpml.org/FpML-5/* namespace.",
                        ));
                    }
                    message_type = Some(local_name.clone());
                    namespace_uri = ns;
                    raw_version = find_attr(&attributes, "fpmlVersion");
                } else {
                    match local_name.as_str() {
                        "header" if stack.len() == 1 => {
                            if header.is_some() || current_header.is_some() {
                                return Err(FpmlError::new(
                                    FpmlFailureKind::DuplicateId,
                                    "CXML_FPML_DUP_HEADER",
                                    "FpML message must contain at most one <header>.",
                                ));
                            }
                            current_header = Some(FpmlHeader::default());
                        }
                        "party" => {
                            party_count = party_count.saturating_add(1);
                            if party_count > limits.max_parties {
                                return Err(FpmlError::new(
                                    FpmlFailureKind::LimitExceeded,
                                    "CXML_FPML_MAX_PARTIES",
                                    "FpML document exceeded max_parties.",
                                ));
                            }
                            current_party = Some(FpmlParty {
                                id: id_attr.clone().unwrap_or_default(),
                                party_id: None,
                                party_id_scheme: None,
                                party_name: None,
                            });
                        }
                        "trade" => {
                            trade_count = trade_count.saturating_add(1);
                            if trade_count > limits.max_trades {
                                return Err(FpmlError::new(
                                    FpmlFailureKind::LimitExceeded,
                                    "CXML_FPML_MAX_TRADES",
                                    "FpML document exceeded max_trades.",
                                ));
                            }
                            current_trade = Some(FpmlTrade {
                                id: id_attr.clone(),
                                ..FpmlTrade::default()
                            });
                        }
                        "partyTradeIdentifier" if current_trade.is_some() => {
                            current_pti = Some(FpmlPartyTradeIdentifier {
                                party_reference_href: None,
                                trade_id: None,
                                trade_id_scheme: None,
                            });
                        }
                        "partyReference" if current_pti.is_some() => {
                            if let Some(pti) = current_pti.as_mut() {
                                pti.party_reference_href = href_attr.clone();
                            }
                        }
                        "swap" if current_trade.is_some() => {
                            if let Some(t) = current_trade.as_mut() {
                                t.product_type = Some("swap".to_owned());
                            }
                        }
                        "swapStream" if current_trade.is_some() => {
                            current_leg = Some(FpmlSwapLeg {
                                id: id_attr.clone(),
                                ..FpmlSwapLeg::default()
                            });
                        }
                        "payerPartyReference" if current_leg.is_some() => {
                            if let Some(leg) = current_leg.as_mut() {
                                leg.payer_party_href = href_attr.clone();
                            }
                        }
                        "receiverPartyReference" if current_leg.is_some() => {
                            if let Some(leg) = current_leg.as_mut() {
                                leg.receiver_party_href = href_attr.clone();
                            }
                        }
                        "notionalStepSchedule" | "notional" => {
                            current_currency = None;
                            current_amount = None;
                        }
                        _ => {}
                    }
                }

                stack.push(Frame {
                    local: local_name,
                    id: id_attr,
                    href: href_attr,
                    scheme: scheme_attr,
                    text: String::new(),
                });
            }
            XmlEvent::Text(text) | XmlEvent::CData(text) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(text.as_str());
                }
            }
            XmlEvent::EndElement { local_name, .. } => {
                let Some(frame) = stack.pop() else {
                    continue;
                };
                let parent = stack.last().map(|f| f.local.as_str());
                let val = frame.text.trim().to_owned();
                let _ = (&frame.id, &frame.href);

                if let Some(hdr) = current_header.as_mut() {
                    match local_name.as_str() {
                        "messageId" => {
                            hdr.message_id = Some(val.clone());
                            hdr.message_id_scheme = frame.scheme;
                        }
                        "sentBy" => hdr.sent_by = Some(val.clone()),
                        "sendTo" => hdr.send_to = Some(val.clone()),
                        "creationTimestamp" => hdr.creation_timestamp = Some(val.clone()),
                        "correlationId" => hdr.correlation_id = Some(val.clone()),
                        "conversationId" => hdr.conversation_id = Some(val.clone()),
                        "header" => {
                            header = current_header.take();
                        }
                        _ => {}
                    }
                } else if let Some(party) = current_party.as_mut() {
                    match local_name.as_str() {
                        "partyId" if party.party_id.is_none() => {
                            party.party_id = Some(val);
                            party.party_id_scheme = frame.scheme;
                        }
                        "partyName" if party.party_name.is_none() => {
                            party.party_name = Some(val);
                        }
                        "party" => {
                            if let Some(p) = current_party.take()
                                && collect_parties
                            {
                                parties.push(p);
                            }
                        }
                        _ => {}
                    }
                } else if let Some(trade) = current_trade.as_mut() {
                    match local_name.as_str() {
                        "tradeDate" => trade.trade_date = Some(val),
                        "tradeId" => {
                            if let Some(pti) = current_pti.as_mut() {
                                pti.trade_id = Some(val);
                                pti.trade_id_scheme = frame.scheme;
                            }
                        }
                        "partyTradeIdentifier" => {
                            if let Some(pti) = current_pti.take() {
                                trade.party_trade_identifiers.push(pti);
                            }
                        }
                        "currency" => {
                            current_currency = Some(val);
                        }
                        "initialValue" if parent == Some("notionalStepSchedule") => {
                            ensure_decimal(&val, "notionalStepSchedule/initialValue")?;
                            current_amount = Some(val);
                        }
                        "initialValue" if parent == Some("fixedRateSchedule") => {
                            ensure_decimal(&val, "fixedRateSchedule/initialValue")?;
                            if let Some(leg) = current_leg.as_mut() {
                                leg.raw_fixed_rate = Some(val);
                            }
                        }
                        "amount" if parent == Some("notional") => {
                            ensure_decimal(&val, "notional/amount")?;
                            current_amount = Some(val);
                        }
                        "notionalStepSchedule" | "notional" => {
                            if let Some(amt) = current_amount.take() {
                                let n = FpmlNotional {
                                    currency: current_currency.take(),
                                    raw_amount: amt,
                                };
                                if let Some(leg) = current_leg.as_mut() {
                                    leg.notional = Some(n);
                                } else {
                                    trade.notional = Some(n);
                                }
                            }
                        }
                        "floatingRateIndex" => {
                            if let Some(leg) = current_leg.as_mut() {
                                leg.floating_rate_index = Some(val);
                            }
                        }
                        "unadjustedDate" if parent == Some("effectiveDate") => {
                            if let Some(leg) = current_leg.as_mut() {
                                leg.effective_date = Some(val);
                            } else {
                                trade.effective_date = Some(val);
                            }
                        }
                        "unadjustedDate" if parent == Some("terminationDate") => {
                            if let Some(leg) = current_leg.as_mut() {
                                leg.termination_date = Some(val);
                            } else {
                                trade.termination_date = Some(val);
                            }
                        }
                        "swapStream" => {
                            if let Some(leg) = current_leg.take() {
                                if trade.notional.is_none() {
                                    trade.notional = leg.notional.clone();
                                }
                                trade.swap_streams.push(leg);
                            }
                        }
                        "trade" => {
                            if let Some(t) = current_trade.take()
                                && let Some(cb) = on_trade.as_deref_mut()
                            {
                                cb(t);
                            }
                        }
                        _ => {}
                    }
                }
            }
            XmlEvent::XmlDeclaration(_)
            | XmlEvent::Comment(_)
            | XmlEvent::ProcessingInstruction { .. } => {}
        }
    }

    let msg_type = message_type.ok_or_else(|| {
        FpmlError::new(
            FpmlFailureKind::InvalidEnvelope,
            "CXML_FPML_EMPTY",
            "FpML document is empty.",
        )
    })?;
    let version = FpmlVersion::parse(raw_version.as_deref());
    Ok((
        msg_type,
        namespace_uri,
        version,
        raw_version,
        header,
        parties,
    ))
}

fn find_attr(attrs: &[corexml_core::XmlAttribute], local_name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|a| a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str().to_owned())
}

fn ensure_decimal(lexical: &str, field: &str) -> Result<(), FpmlError> {
    if !is_valid_lexical_decimal(lexical) {
        return Err(FpmlError::new(
            FpmlFailureKind::InvalidDecimal,
            "CXML_FPML_INVALID_DECIMAL",
            format!("Invalid lexical decimal value in '{field}'."),
        ));
    }
    Ok(())
}

fn map_reader_error(err: XmlProcessingError) -> FpmlError {
    match err.kind {
        XmlProcessingFailureKind::DtdProhibited => FpmlError::new(
            FpmlFailureKind::DtdProhibited,
            "CXML_FPML_DTD_PROHIBITED",
            "DTD/DOCTYPE declarations are prohibited in FpML documents.",
        ),
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded
        | XmlProcessingFailureKind::MaxNameLengthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => FpmlError::new(
            FpmlFailureKind::LimitExceeded,
            "CXML_FPML_LIMIT_EXCEEDED",
            "FpML document exceeded a configured parser resource bound.",
        ),
        _ => FpmlError::new(
            FpmlFailureKind::InvalidEnvelope,
            "CXML_FPML_INVALID_XML",
            format!("Failed to parse FpML document: {err}"),
        ),
    }
}
