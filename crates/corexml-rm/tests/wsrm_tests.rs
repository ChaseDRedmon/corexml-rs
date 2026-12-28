//! Integration tests for `corexml-rm` codecs and coalescing sequence manager.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_rm::{
    WsRmAckRequested, WsRmCloseSequence, WsRmCreateSequence, WsRmCreateSequenceResponse,
    WsRmFailureKind, WsRmHeaderSet, WsRmLimits, WsRmMessageRange, WsRmRecordOutcome,
    WsRmSequenceAcknowledgement, WsRmSequenceHeader, WsRmSequenceManager, WsRmSequenceState,
    WsRmTerminateSequence, WsRmVersion, parse_wsrm_headers, write_ack_requested,
    write_close_sequence, write_create_sequence, write_create_sequence_response,
    write_sequence_acknowledgement, write_sequence_header, write_terminate_sequence,
    write_wsrm_soap_envelope,
};

#[test]
fn round_trip_standalone_and_soap_wsrm_headers() {
    let limits = WsRmLimits::default();
    let cs = WsRmCreateSequence {
        acks_to_address: "https://sender.example.org/acks".to_owned(),
        offer_identifier: Some("urn:uuid:offer-1".to_owned()),
        expires_seconds: Some(3600),
    };
    let cs_xml = write_create_sequence(&cs, &limits).unwrap();
    let parsed_cs = parse_wsrm_headers(cs_xml.as_slice(), &limits).unwrap();
    assert_eq!(parsed_cs.create_sequence, Some(cs.clone()));

    let csr = WsRmCreateSequenceResponse {
        identifier: "urn:uuid:seq-1".to_owned(),
        expires_seconds: Some(1800),
        accept_acks_to_address: Some("https://receiver.example.org/acks".to_owned()),
    };
    let csr_xml = write_create_sequence_response(&csr, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(csr_xml.as_slice(), &limits)
            .unwrap()
            .create_sequence_response,
        Some(csr)
    );

    let seq = WsRmSequenceHeader::new("urn:uuid:seq-1".to_owned(), 7, true).unwrap();
    let seq_xml = write_sequence_header(&seq, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(seq_xml.as_slice(), &limits)
            .unwrap()
            .sequence,
        Some(seq.clone())
    );

    let ack = WsRmSequenceAcknowledgement {
        identifier: "urn:uuid:seq-1".to_owned(),
        acknowledgement_ranges: vec![
            WsRmMessageRange::new(1, 3).unwrap(),
            WsRmMessageRange::new(5, 7).unwrap(),
        ],
        nacks: Vec::new(),
        is_final: false,
        is_none: false,
    };
    let ack_xml = write_sequence_acknowledgement(&ack, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(ack_xml.as_slice(), &limits)
            .unwrap()
            .sequence_acknowledgements,
        vec![ack.clone()]
    );

    let req = WsRmAckRequested {
        identifier: "urn:uuid:seq-1".to_owned(),
        must_understand: true,
    };
    let req_xml = write_ack_requested(&req, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(req_xml.as_slice(), &limits)
            .unwrap()
            .ack_requested,
        Some(req.clone())
    );

    let close = WsRmCloseSequence {
        identifier: "urn:uuid:seq-1".to_owned(),
        last_message_number: Some(7),
    };
    let close_xml = write_close_sequence(&close, WsRmVersion::Version12, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(close_xml.as_slice(), &limits)
            .unwrap()
            .close_sequence,
        Some(close)
    );

    let term = WsRmTerminateSequence {
        identifier: "urn:uuid:seq-1".to_owned(),
        last_message_number: Some(7),
    };
    let term_xml = write_terminate_sequence(&term, WsRmVersion::Version12, &limits).unwrap();
    assert_eq!(
        parse_wsrm_headers(term_xml.as_slice(), &limits)
            .unwrap()
            .terminate_sequence,
        Some(term)
    );

    let bundle = WsRmHeaderSet {
        create_sequence: Some(cs),
        create_sequence_response: None,
        sequence: Some(seq),
        sequence_acknowledgements: vec![ack],
        ack_requested: Some(req),
        close_sequence: None,
        terminate_sequence: None,
    };
    let env = write_wsrm_soap_envelope(&bundle, true, &limits).unwrap();
    assert_eq!(parse_wsrm_headers(env.as_slice(), &limits).unwrap(), bundle);
}

#[test]
fn sequence_manager_coalescing_window_duplicates_and_lifecycle() {
    let limits = WsRmLimits {
        max_window_size: 8,
        max_active_sequences: 2,
        ..WsRmLimits::default()
    };
    let mgr = WsRmSequenceManager::new(limits).unwrap();
    mgr.create_sequence("urn:uuid:s1").unwrap();
    assert_eq!(
        mgr.create_sequence("urn:uuid:s1").unwrap_err().kind,
        WsRmFailureKind::DuplicateSequence
    );

    let empty_ack = mgr.build_acknowledgement("urn:uuid:s1", false).unwrap();
    assert!(empty_ack.is_none && !empty_ack.is_final);

    assert_eq!(
        mgr.record_received("urn:uuid:s1", 1).unwrap(),
        WsRmRecordOutcome::Accepted
    );
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 3).unwrap(),
        WsRmRecordOutcome::Accepted
    );
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 5).unwrap(),
        WsRmRecordOutcome::Accepted
    );
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 3).unwrap(),
        WsRmRecordOutcome::Duplicate
    );
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 10).unwrap_err().kind,
        WsRmFailureKind::WindowExceeded
    );

    let nack = mgr.build_acknowledgement("urn:uuid:s1", true).unwrap();
    assert_eq!(nack.nacks, vec![2, 4]);

    // Bridge gaps to coalesce 1..=5.
    mgr.record_received("urn:uuid:s1", 2).unwrap();
    mgr.record_received("urn:uuid:s1", 4).unwrap();
    let coalesced = mgr.build_acknowledgement("urn:uuid:s1", false).unwrap();
    assert_eq!(
        coalesced.acknowledgement_ranges,
        vec![WsRmMessageRange::new(1, 5).unwrap()]
    );

    mgr.close_sequence("urn:uuid:s1", Some(5)).unwrap();
    assert_eq!(
        mgr.snapshot("urn:uuid:s1").unwrap().state,
        WsRmSequenceState::Closed
    );
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 6).unwrap_err().kind,
        WsRmFailureKind::SequenceClosed
    );
    let final_ack = mgr.build_acknowledgement("urn:uuid:s1", false).unwrap();
    assert!(final_ack.is_final);

    mgr.terminate_sequence("urn:uuid:s1", Some(5)).unwrap();
    assert_eq!(
        mgr.record_received("urn:uuid:s1", 6).unwrap_err().kind,
        WsRmFailureKind::SequenceTerminated
    );
    assert_eq!(
        mgr.close_sequence("urn:uuid:s1", None).unwrap_err().kind,
        WsRmFailureKind::SequenceTerminated
    );
}

#[test]
fn rejects_dtd_zero_overflow_and_overlapping_ranges() {
    let limits = WsRmLimits::default();
    let dtd = br#"<!DOCTYPE wsrm:Sequence><wsrm:Sequence xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702"/>"#;
    assert_eq!(
        parse_wsrm_headers(dtd, &limits).unwrap_err().kind,
        WsRmFailureKind::DtdProhibited
    );

    let zero_msg = br#"<wsrm:Sequence xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702"><wsrm:Identifier>urn:1</wsrm:Identifier><wsrm:MessageNumber>0</wsrm:MessageNumber></wsrm:Sequence>"#;
    assert_eq!(
        parse_wsrm_headers(zero_msg, &limits).unwrap_err().kind,
        WsRmFailureKind::MessageNumberOverflow
    );

    let overlap = br#"<wsrm:SequenceAcknowledgement xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702"><wsrm:Identifier>urn:1</wsrm:Identifier><wsrm:AcknowledgementRange Lower="1" Upper="5"/><wsrm:AcknowledgementRange Lower="5" Upper="7"/></wsrm:SequenceAcknowledgement>"#;
    assert_eq!(
        parse_wsrm_headers(overlap, &limits).unwrap_err().kind,
        WsRmFailureKind::InvalidRange
    );

    let overflow = br#"<wsrm:Sequence xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702"><wsrm:Identifier>urn:1</wsrm:Identifier><wsrm:MessageNumber>999999999999999999999</wsrm:MessageNumber></wsrm:Sequence>"#;
    assert_eq!(
        parse_wsrm_headers(overflow, &limits).unwrap_err().kind,
        WsRmFailureKind::MessageNumberOverflow
    );
}
