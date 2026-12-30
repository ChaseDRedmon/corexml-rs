//! M25 adversarial, boundary, and quota tests for `corexml-rm`.

use corexml_rm::{
    WsRmFailureKind, WsRmLimits, WsRmMessageRange, WsRmSequenceManager, parse_wsrm_headers,
};

#[test]
fn rejects_inverted_ranges_range_quota_and_unknown_sequences() {
    // Inverted range Lower > Upper rejected at constructor and parser levels.
    assert_eq!(
        WsRmMessageRange::new(10, 5).err().map(|e| e.kind),
        Some(WsRmFailureKind::InvalidRange)
    );
    assert_eq!(
        WsRmMessageRange::new(0, 1).err().map(|e| e.kind),
        Some(WsRmFailureKind::InvalidRange)
    );

    let limits = WsRmLimits {
        max_acknowledgement_ranges: 2,
        ..WsRmLimits::default()
    };
    let inverted_xml = br#"<wsrm:SequenceAcknowledgement xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702">
      <wsrm:Identifier>urn:uuid:inv</wsrm:Identifier>
      <wsrm:AcknowledgementRange Lower="8" Upper="3"/>
    </wsrm:SequenceAcknowledgement>"#;
    assert_eq!(
        parse_wsrm_headers(inverted_xml, &limits)
            .err()
            .map(|e| e.kind),
        Some(WsRmFailureKind::InvalidRange)
    );

    // Exceeding max_ack_ranges rejected.
    let too_many_ranges = br#"<wsrm:SequenceAcknowledgement xmlns:wsrm="http://docs.oasis-open.org/ws-rx/wsrm/200702">
      <wsrm:Identifier>urn:uuid:many</wsrm:Identifier>
      <wsrm:AcknowledgementRange Lower="1" Upper="1"/>
      <wsrm:AcknowledgementRange Lower="3" Upper="3"/>
      <wsrm:AcknowledgementRange Lower="5" Upper="5"/>
    </wsrm:SequenceAcknowledgement>"#;
    assert_eq!(
        parse_wsrm_headers(too_many_ranges, &limits)
            .err()
            .map(|e| e.kind),
        Some(WsRmFailureKind::LimitExceeded)
    );

    // Sequence manager enforces max_active_sequences and rejects unknown sequences.
    let mgr_limits = WsRmLimits {
        max_active_sequences: 1,
        ..WsRmLimits::default()
    };
    let Ok(mgr) = WsRmSequenceManager::new(mgr_limits) else {
        return;
    };
    assert!(mgr.create_sequence("urn:uuid:first").is_ok());
    assert_eq!(
        mgr.create_sequence("urn:uuid:second").err().map(|e| e.kind),
        Some(WsRmFailureKind::LimitExceeded)
    );
    assert_eq!(
        mgr.record_received("urn:uuid:missing", 1)
            .err()
            .map(|e| e.kind),
        Some(WsRmFailureKind::SequenceNotFound)
    );
    assert_eq!(
        mgr.record_received("urn:uuid:first", 0)
            .err()
            .map(|e| e.kind),
        Some(WsRmFailureKind::MessageNumberOverflow)
    );
}
