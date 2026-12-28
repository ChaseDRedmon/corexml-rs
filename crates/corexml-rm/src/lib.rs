//! Bounded, zero-`unsafe` OASIS WS-ReliableMessaging 1.1 and 1.2 header codecs and
//! coalescing sequence state machine ported from `CoreXml.ReliableMessaging`.

#![forbid(unsafe_code)]

pub mod codec;
pub mod manager;
pub mod models;

pub use codec::{
    parse_wsrm_headers, write_ack_requested, write_close_sequence, write_create_sequence,
    write_create_sequence_response, write_sequence_acknowledgement, write_sequence_header,
    write_terminate_sequence, write_wsrm_soap_envelope,
};
pub use manager::{
    WsRmRecordOutcome, WsRmSequenceManager, WsRmSequenceSnapshot, WsRmSequenceState,
};
pub use models::{
    ACK_REQUESTED_ACTION, CLOSE_SEQUENCE_ACTION, CLOSE_SEQUENCE_RESPONSE_ACTION,
    CREATE_SEQUENCE_ACTION, CREATE_SEQUENCE_RESPONSE_ACTION, SEQUENCE_ACKNOWLEDGEMENT_ACTION,
    SOAP11_NS, SOAP12_NS, TERMINATE_SEQUENCE_ACTION, TERMINATE_SEQUENCE_RESPONSE_ACTION, WSA_NS,
    WSRM_NS, WsRmAckRequested, WsRmCloseSequence, WsRmCreateSequence, WsRmCreateSequenceResponse,
    WsRmError, WsRmFailureKind, WsRmHeaderSet, WsRmLimits, WsRmMessageRange,
    WsRmSequenceAcknowledgement, WsRmSequenceHeader, WsRmTerminateSequence, WsRmVersion,
};
