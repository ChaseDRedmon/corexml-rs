//! Protocol constants, error types, resource limits, and data models for `corexml-rm`.

use thiserror::Error;

/// Shared WS-ReliableMessaging 1.1 / 1.2 XML namespace URI.
pub const WSRM_NS: &str = "http://docs.oasis-open.org/ws-rx/wsrm/200702";
/// WS-Addressing 1.0 XML namespace URI.
pub const WSA_NS: &str = "http://www.w3.org/2005/08/addressing";
/// SOAP 1.1 envelope XML namespace URI.
pub const SOAP11_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// SOAP 1.2 envelope XML namespace URI.
pub const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";

/// `CreateSequence` WS-Addressing action URI.
pub const CREATE_SEQUENCE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/CreateSequence";
/// `CreateSequenceResponse` WS-Addressing action URI.
pub const CREATE_SEQUENCE_RESPONSE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/CreateSequenceResponse";
/// `CloseSequence` WS-Addressing action URI.
pub const CLOSE_SEQUENCE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/CloseSequence";
/// `CloseSequenceResponse` WS-Addressing action URI.
pub const CLOSE_SEQUENCE_RESPONSE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/CloseSequenceResponse";
/// `TerminateSequence` WS-Addressing action URI.
pub const TERMINATE_SEQUENCE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/TerminateSequence";
/// `TerminateSequenceResponse` WS-Addressing action URI.
pub const TERMINATE_SEQUENCE_RESPONSE_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/TerminateSequenceResponse";
/// `SequenceAcknowledgement` WS-Addressing action URI.
pub const SEQUENCE_ACKNOWLEDGEMENT_ACTION: &str =
    "http://docs.oasis-open.org/ws-rx/wsrm/200702/SequenceAcknowledgement";
/// `AckRequested` WS-Addressing action URI.
pub const ACK_REQUESTED_ACTION: &str = "http://docs.oasis-open.org/ws-rx/wsrm/200702/AckRequested";

/// OASIS WS-ReliableMessaging specification version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsRmVersion {
    /// WS-ReliableMessaging 1.1.
    Version11,
    /// WS-ReliableMessaging 1.2.
    Version12,
}

/// Failure category for WS-ReliableMessaging codec and sequence manager operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsRmFailureKind {
    /// Malformed XML or invalid WS-RM message structure.
    InvalidMessage,
    /// DTD declaration or entity expansion rejected.
    DtdProhibited,
    /// Configured byte, depth, sequence, range, Nack, or identifier limit exceeded.
    LimitExceeded,
    /// Referenced sequence identifier does not exist.
    SequenceNotFound,
    /// Sequence is closed and rejects new messages.
    SequenceClosed,
    /// Sequence has been terminated.
    SequenceTerminated,
    /// Sequence identifier already exists.
    DuplicateSequence,
    /// Message number was zero, exceeded `max_message_number`, or would overflow `u64`.
    MessageNumberOverflow,
    /// Message number fell outside the bounded out-of-order receive window.
    WindowExceeded,
    /// Acknowledgement range was zero-based, inverted, overlapping, or unsorted.
    InvalidRange,
}

/// Privacy-safe WS-ReliableMessaging error (never echoes raw XML payloads).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("WS-RM error ({kind:?}): {code}")]
pub struct WsRmError {
    /// Structured failure category.
    pub kind: WsRmFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl WsRmError {
    /// Constructs a new [`WsRmError`].
    #[must_use]
    pub const fn new(kind: WsRmFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

/// DoS-prevention bounds enforced across WS-RM codecs and sequence tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmLimits {
    /// Maximum header payload size in UTF-8 bytes (default 256 KiB).
    pub max_header_bytes: usize,
    /// Maximum XML element nesting depth (default 32).
    pub max_xml_depth: usize,
    /// Maximum XML attributes per start tag (default 32).
    pub max_xml_attributes: usize,
    /// Maximum sequence identifier or endpoint address length in bytes (default 512).
    pub max_identifier_length: usize,
    /// Maximum concurrently tracked sequences (default 1,024).
    pub max_active_sequences: usize,
    /// Maximum out-of-order gap window size per sequence (default 1,024).
    pub max_window_size: usize,
    /// Maximum permitted message number before overflow refusal (default 1,000,000,000).
    pub max_message_number: u64,
    /// Maximum `AcknowledgementRange` elements per acknowledgement (default 256).
    pub max_acknowledgement_ranges: usize,
    /// Maximum `Nack` elements per acknowledgement (default 256).
    pub max_nacks: usize,
}

impl Default for WsRmLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 256 * 1024,
            max_xml_depth: 32,
            max_xml_attributes: 32,
            max_identifier_length: 512,
            max_active_sequences: 1_024,
            max_window_size: 1_024,
            max_message_number: 1_000_000_000,
            max_acknowledgement_ranges: 256,
            max_nacks: 256,
        }
    }
}

impl WsRmLimits {
    /// Validates that all configured limits are positive and overflow-safe.
    pub fn validate(&self) -> Result<(), WsRmError> {
        if self.max_header_bytes == 0
            || self.max_xml_depth == 0
            || self.max_xml_attributes == 0
            || self.max_identifier_length == 0
            || self.max_active_sequences == 0
            || self.max_window_size == 0
            || self.max_acknowledgement_ranges == 0
            || self.max_nacks == 0
        {
            return Err(WsRmError::new(
                WsRmFailureKind::LimitExceeded,
                "CXML_WSRM_INVALID_LIMIT",
            ));
        }
        if self.max_message_number == 0 || self.max_message_number == u64::MAX {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_INVALID_MAX_MSG_NUM",
            ));
        }
        Ok(())
    }
}

/// Inclusive WS-RM `AcknowledgementRange` interval (`1 <= lower <= upper < u64::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WsRmMessageRange {
    lower: u64,
    upper: u64,
}

impl WsRmMessageRange {
    /// Constructs a validated inclusive message range.
    pub fn new(lower: u64, upper: u64) -> Result<Self, WsRmError> {
        if lower == 0 || upper < lower || upper == u64::MAX {
            return Err(WsRmError::new(
                WsRmFailureKind::InvalidRange,
                "CXML_WSRM_INVALID_RANGE",
            ));
        }
        Ok(Self { lower, upper })
    }

    /// Inclusive lower bound.
    #[must_use]
    pub const fn lower(self) -> u64 {
        self.lower
    }

    /// Inclusive upper bound.
    #[must_use]
    pub const fn upper(self) -> u64 {
        self.upper
    }
}

/// `<wsrm:CreateSequence>` request element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmCreateSequence {
    /// `<wsrm:AcksTo>/<wsa:Address>` URI.
    pub acks_to_address: String,
    /// Optional `<wsrm:Offer>/<wsrm:Identifier>`.
    pub offer_identifier: Option<String>,
    /// Optional `<wsrm:Expires>` duration in whole seconds.
    pub expires_seconds: Option<u64>,
}

/// `<wsrm:CreateSequenceResponse>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmCreateSequenceResponse {
    /// Assigned `<wsrm:Identifier>`.
    pub identifier: String,
    /// Optional `<wsrm:Expires>` duration in whole seconds.
    pub expires_seconds: Option<u64>,
    /// Optional `<wsrm:Accept>/<wsrm:AcksTo>/<wsa:Address>`.
    pub accept_acks_to_address: Option<String>,
}

/// `<wsrm:Sequence>` SOAP header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmSequenceHeader {
    /// Sequence identifier URI.
    pub identifier: String,
    /// One-based sequence message number.
    pub message_number: u64,
    /// Emit SOAP `mustUnderstand` attribute when serializing.
    pub must_understand: bool,
}

impl WsRmSequenceHeader {
    /// Constructs a validated sequence header.
    pub fn new(
        identifier: String,
        message_number: u64,
        must_understand: bool,
    ) -> Result<Self, WsRmError> {
        if identifier.is_empty() {
            return Err(WsRmError::new(
                WsRmFailureKind::InvalidMessage,
                "CXML_WSRM_EMPTY_IDENTIFIER",
            ));
        }
        if message_number == 0 || message_number == u64::MAX {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_INVALID_MSG_NUM",
            ));
        }
        Ok(Self {
            identifier,
            message_number,
            must_understand,
        })
    }
}

/// `<wsrm:SequenceAcknowledgement>` SOAP header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmSequenceAcknowledgement {
    /// Sequence identifier URI.
    pub identifier: String,
    /// Disjoint, sorted inclusive acknowledgement ranges.
    pub acknowledgement_ranges: Vec<WsRmMessageRange>,
    /// Optional list of negatively acknowledged message numbers.
    pub nacks: Vec<u64>,
    /// Present when `<wsrm:Final/>` was included.
    pub is_final: bool,
    /// Present when `<wsrm:None/>` was included.
    pub is_none: bool,
}

/// `<wsrm:AckRequested>` SOAP header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmAckRequested {
    /// Sequence identifier URI.
    pub identifier: String,
    /// Emit SOAP `mustUnderstand` attribute when serializing.
    pub must_understand: bool,
}

/// `<wsrm:CloseSequence>` request element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmCloseSequence {
    /// Sequence identifier URI.
    pub identifier: String,
    /// Optional `<wsrm:LastMsgNumber>` (WS-RM 1.2).
    pub last_message_number: Option<u64>,
}

/// `<wsrm:TerminateSequence>` request element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmTerminateSequence {
    /// Sequence identifier URI.
    pub identifier: String,
    /// Optional `<wsrm:LastMsgNumber>` (WS-RM 1.2).
    pub last_message_number: Option<u64>,
}

/// Bundle of WS-RM headers extracted from a standalone fragment or SOAP envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsRmHeaderSet {
    /// Optional `CreateSequence` block.
    pub create_sequence: Option<WsRmCreateSequence>,
    /// Optional `CreateSequenceResponse` block.
    pub create_sequence_response: Option<WsRmCreateSequenceResponse>,
    /// Optional `Sequence` header.
    pub sequence: Option<WsRmSequenceHeader>,
    /// Zero or more `SequenceAcknowledgement` headers.
    pub sequence_acknowledgements: Vec<WsRmSequenceAcknowledgement>,
    /// Optional `AckRequested` header.
    pub ack_requested: Option<WsRmAckRequested>,
    /// Optional `CloseSequence` block.
    pub close_sequence: Option<WsRmCloseSequence>,
    /// Optional `TerminateSequence` block.
    pub terminate_sequence: Option<WsRmTerminateSequence>,
}
