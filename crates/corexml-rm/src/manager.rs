//! Bounded, thread-safe WS-ReliableMessaging sequence state machine with interval coalescing.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::models::{
    WsRmError, WsRmFailureKind, WsRmLimits, WsRmMessageRange, WsRmSequenceAcknowledgement,
};

/// Lifecycle state of a tracked WS-RM sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsRmSequenceState {
    /// Accepting inbound sequence message numbers within the bounded window.
    Open,
    /// Closed; rejects new messages and marks acknowledgements with `Final`.
    Closed,
    /// Terminated; rejects all further message deliveries.
    Terminated,
}

/// Outcome of recording a sequence message number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsRmRecordOutcome {
    /// First time this message number was observed.
    Accepted,
    /// Duplicate delivery of an already acknowledged message number (idempotent).
    Duplicate,
}

/// Snapshot view of a WS-RM sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRmSequenceSnapshot {
    /// Sequence identifier URI.
    pub identifier: String,
    /// Current lifecycle state.
    pub state: WsRmSequenceState,
    /// Highest message number accepted so far (0 if empty).
    pub highest_received: u64,
    /// Optional `LastMsgNumber` recorded on close/terminate.
    pub last_message_number: Option<u64>,
    /// Coalesced inclusive acknowledgement ranges.
    pub ack_ranges: Vec<WsRmMessageRange>,
}

#[derive(Debug)]
struct SequenceEntry {
    state: WsRmSequenceState,
    ranges: Vec<WsRmMessageRange>,
    highest_received: u64,
    last_message_number: Option<u64>,
}

impl SequenceEntry {
    fn new() -> Self {
        Self {
            state: WsRmSequenceState::Open,
            ranges: Vec::new(),
            highest_received: 0,
            last_message_number: None,
        }
    }

    fn contiguous_prefix(&self) -> u64 {
        match self.ranges.first() {
            Some(first) if first.lower() == 1 => first.upper(),
            _ => 0,
        }
    }

    fn contains(&self, msg_num: u64) -> bool {
        self.ranges
            .iter()
            .any(|r| msg_num >= r.lower() && msg_num <= r.upper())
    }

    fn insert_coalesced(&mut self, msg_num: u64) -> Result<(), WsRmError> {
        let mut next: Vec<WsRmMessageRange> =
            Vec::with_capacity(self.ranges.len().saturating_add(1));
        let mut new_low = msg_num;
        let mut new_high = msg_num;
        let mut inserted = false;

        for r in &self.ranges {
            if r.upper().saturating_add(1) < new_low {
                next.push(*r);
            } else if new_high.saturating_add(1) < r.lower() {
                if !inserted {
                    next.push(WsRmMessageRange::new(new_low, new_high)?);
                    inserted = true;
                }
                next.push(*r);
            } else {
                new_low = new_low.min(r.lower());
                new_high = new_high.max(r.upper());
            }
        }
        if !inserted {
            next.push(WsRmMessageRange::new(new_low, new_high)?);
        }
        self.ranges = next;
        if msg_num > self.highest_received {
            self.highest_received = msg_num;
        }
        Ok(())
    }
}

/// Bounded WS-RM sequence lifecycle and acknowledgement tracker.
#[derive(Debug)]
pub struct WsRmSequenceManager {
    limits: WsRmLimits,
    sequences: Mutex<HashMap<String, SequenceEntry>>,
}

impl WsRmSequenceManager {
    /// Creates a new manager enforcing `limits`.
    pub fn new(limits: WsRmLimits) -> Result<Self, WsRmError> {
        limits.validate()?;
        Ok(Self {
            limits,
            sequences: Mutex::new(HashMap::new()),
        })
    }

    /// Creates a new open sequence with `identifier`.
    pub fn create_sequence(&self, identifier: &str) -> Result<(), WsRmError> {
        if identifier.is_empty() {
            return Err(WsRmError::new(
                WsRmFailureKind::InvalidMessage,
                "CXML_WSRM_EMPTY_IDENTIFIER",
            ));
        }
        if identifier.len() > self.limits.max_identifier_length {
            return Err(WsRmError::new(
                WsRmFailureKind::LimitExceeded,
                "CXML_WSRM_LIMIT_IDENTIFIER",
            ));
        }
        let mut map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        if map.contains_key(identifier) {
            return Err(WsRmError::new(
                WsRmFailureKind::DuplicateSequence,
                "CXML_WSRM_DUP_SEQUENCE",
            ));
        }
        if map.len() >= self.limits.max_active_sequences {
            return Err(WsRmError::new(
                WsRmFailureKind::LimitExceeded,
                "CXML_WSRM_LIMIT_SEQUENCES",
            ));
        }
        map.insert(identifier.to_owned(), SequenceEntry::new());
        Ok(())
    }

    /// Records an inbound message number for `identifier`, coalescing adjacent intervals.
    pub fn record_received(
        &self,
        identifier: &str,
        message_number: u64,
    ) -> Result<WsRmRecordOutcome, WsRmError> {
        if message_number == 0
            || message_number > self.limits.max_message_number
            || message_number == u64::MAX
        {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_MSG_NUM_RANGE",
            ));
        }
        let mut map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        let entry = map.get_mut(identifier).ok_or_else(|| {
            WsRmError::new(WsRmFailureKind::SequenceNotFound, "CXML_WSRM_SEQ_NOT_FOUND")
        })?;
        match entry.state {
            WsRmSequenceState::Closed => {
                return Err(WsRmError::new(
                    WsRmFailureKind::SequenceClosed,
                    "CXML_WSRM_SEQ_CLOSED",
                ));
            }
            WsRmSequenceState::Terminated => {
                return Err(WsRmError::new(
                    WsRmFailureKind::SequenceTerminated,
                    "CXML_WSRM_SEQ_TERMINATED",
                ));
            }
            WsRmSequenceState::Open => {}
        }
        if entry.contains(message_number) {
            return Ok(WsRmRecordOutcome::Duplicate);
        }
        let prefix = entry.contiguous_prefix();
        if message_number > prefix.saturating_add(self.limits.max_window_size as u64) {
            return Err(WsRmError::new(
                WsRmFailureKind::WindowExceeded,
                "CXML_WSRM_WINDOW_EXCEEDED",
            ));
        }
        if entry.ranges.len() >= self.limits.max_acknowledgement_ranges {
            let merges_existing = entry.ranges.iter().any(|r| {
                message_number.saturating_add(1) == r.lower()
                    || r.upper().saturating_add(1) == message_number
            });
            if !merges_existing {
                return Err(WsRmError::new(
                    WsRmFailureKind::LimitExceeded,
                    "CXML_WSRM_LIMIT_RANGES",
                ));
            }
        }
        entry.insert_coalesced(message_number)?;
        Ok(WsRmRecordOutcome::Accepted)
    }

    /// Builds a `SequenceAcknowledgement` header for `identifier`.
    /// When `include_nacks` is `true` and gaps exist, emits bounded `Nack` entries instead of ranges.
    pub fn build_acknowledgement(
        &self,
        identifier: &str,
        include_nacks: bool,
    ) -> Result<WsRmSequenceAcknowledgement, WsRmError> {
        let map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        let entry = map.get(identifier).ok_or_else(|| {
            WsRmError::new(WsRmFailureKind::SequenceNotFound, "CXML_WSRM_SEQ_NOT_FOUND")
        })?;
        let is_final = entry.state != WsRmSequenceState::Open;
        if entry.ranges.is_empty() {
            return Ok(WsRmSequenceAcknowledgement {
                identifier: identifier.to_owned(),
                acknowledgement_ranges: Vec::new(),
                nacks: Vec::new(),
                is_final,
                is_none: true,
            });
        }
        if include_nacks {
            let mut nacks = Vec::new();
            let mut cursor = 1u64;
            for r in &entry.ranges {
                while cursor < r.lower() && nacks.len() < self.limits.max_nacks {
                    nacks.push(cursor);
                    cursor = cursor.saturating_add(1);
                }
                cursor = r.upper().saturating_add(1);
            }
            if !nacks.is_empty() {
                return Ok(WsRmSequenceAcknowledgement {
                    identifier: identifier.to_owned(),
                    acknowledgement_ranges: Vec::new(),
                    nacks,
                    is_final,
                    is_none: false,
                });
            }
        }
        Ok(WsRmSequenceAcknowledgement {
            identifier: identifier.to_owned(),
            acknowledgement_ranges: entry.ranges.clone(),
            nacks: Vec::new(),
            is_final,
            is_none: false,
        })
    }

    /// Transitions an open sequence to `Closed`.
    pub fn close_sequence(
        &self,
        identifier: &str,
        last_message_number: Option<u64>,
    ) -> Result<(), WsRmError> {
        if let Some(last) = last_message_number
            && (last == 0 || last > self.limits.max_message_number || last == u64::MAX)
        {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_MSG_NUM_RANGE",
            ));
        }
        let mut map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        let entry = map.get_mut(identifier).ok_or_else(|| {
            WsRmError::new(WsRmFailureKind::SequenceNotFound, "CXML_WSRM_SEQ_NOT_FOUND")
        })?;
        if entry.state == WsRmSequenceState::Terminated {
            return Err(WsRmError::new(
                WsRmFailureKind::SequenceTerminated,
                "CXML_WSRM_SEQ_TERMINATED",
            ));
        }
        entry.state = WsRmSequenceState::Closed;
        if last_message_number.is_some() {
            entry.last_message_number = last_message_number;
        }
        Ok(())
    }

    /// Transitions a sequence to `Terminated`.
    pub fn terminate_sequence(
        &self,
        identifier: &str,
        last_message_number: Option<u64>,
    ) -> Result<(), WsRmError> {
        if let Some(last) = last_message_number
            && (last == 0 || last > self.limits.max_message_number || last == u64::MAX)
        {
            return Err(WsRmError::new(
                WsRmFailureKind::MessageNumberOverflow,
                "CXML_WSRM_MSG_NUM_RANGE",
            ));
        }
        let mut map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        let entry = map.get_mut(identifier).ok_or_else(|| {
            WsRmError::new(WsRmFailureKind::SequenceNotFound, "CXML_WSRM_SEQ_NOT_FOUND")
        })?;
        entry.state = WsRmSequenceState::Terminated;
        if last_message_number.is_some() {
            entry.last_message_number = last_message_number;
        }
        Ok(())
    }

    /// Returns a snapshot of the tracked sequence state.
    pub fn snapshot(&self, identifier: &str) -> Result<WsRmSequenceSnapshot, WsRmError> {
        let map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        let entry = map.get(identifier).ok_or_else(|| {
            WsRmError::new(WsRmFailureKind::SequenceNotFound, "CXML_WSRM_SEQ_NOT_FOUND")
        })?;
        Ok(WsRmSequenceSnapshot {
            identifier: identifier.to_owned(),
            state: entry.state,
            highest_received: entry.highest_received,
            last_message_number: entry.last_message_number,
            ack_ranges: entry.ranges.clone(),
        })
    }

    /// Removes a sequence from tracking, returning `true` if it existed.
    pub fn remove_sequence(&self, identifier: &str) -> Result<bool, WsRmError> {
        let mut map = self
            .sequences
            .lock()
            .map_err(|_| WsRmError::new(WsRmFailureKind::InvalidMessage, "CXML_WSRM_LOCK"))?;
        Ok(map.remove(identifier).is_some())
    }
}
