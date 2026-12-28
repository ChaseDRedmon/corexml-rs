//! Exponential-backoff retry state preventing O(N²) rescanning on slow-drip streaming XML
//! tokens, ported from CoreXml's `XmlStreamingRetryGuard`.

use memchr::{memchr, memchr3, memmem};

/// Minimum unconsumed byte threshold before exponential backoff engages (`4096` bytes).
pub const MIN_BACKOFF_BYTES: usize = 4096;

/// Incomplete multi-byte XML token delimiter awaited during streaming retry backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlIncompleteWaitKind {
    /// No incomplete delimiter is currently awaited.
    #[default]
    None,
    /// Waiting for `--` (or `-->`) to close a comment.
    CommentDoubleDash,
    /// Waiting for `]]>` to close a CDATA section.
    CdataClose,
    /// Waiting for `?>` to close a processing instruction.
    PiClose,
    /// Waiting for `"` to close a double-quoted attribute value.
    DoubleQuote,
    /// Waiting for `'` to close a single-quoted attribute value.
    SingleQuote,
    /// Waiting for `>` to close a tag.
    GreaterThan,
    /// Waiting for `"`, `'`, or `>` while inside a start tag.
    QuoteOrGreaterThan,
}

/// Tracks exponential-backoff retry state for incomplete multi-byte XML tokens across
/// streaming chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XmlStreamingRetryState {
    retry_at: usize,
    scanned_len: usize,
    wait_kind: XmlIncompleteWaitKind,
}

impl XmlStreamingRetryState {
    /// Creates a fresh [`XmlStreamingRetryState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            retry_at: 0,
            scanned_len: 0,
            wait_kind: XmlIncompleteWaitKind::None,
        }
    }

    /// Resets all backoff state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Returns the currently tracked wait kind.
    #[must_use]
    pub const fn wait_kind(&self) -> XmlIncompleteWaitKind {
        self.wait_kind
    }

    /// Returns `true` when re-scanning `unconsumed` should be deferred until more bytes arrive.
    ///
    /// Scans only newly appended bytes (with a 1–2 byte overlap for multi-byte delimiters)
    /// using SIMD-accelerated `memchr` / `memmem`.
    pub fn should_defer(&mut self, unconsumed: &[u8], is_final_block: bool) -> bool {
        if is_final_block
            || self.wait_kind == XmlIncompleteWaitKind::None
            || unconsumed.len() >= self.retry_at
            || unconsumed.len() <= self.scanned_len
        {
            return false;
        }

        if has_closing_delimiter(unconsumed, self.scanned_len, self.wait_kind) {
            return false;
        }

        self.scanned_len = unconsumed.len();
        true
    }

    /// Updates backoff state after a streaming parse pass over `remaining_unconsumed`.
    pub fn update_after_pass(
        &mut self,
        remaining_unconsumed: &[u8],
        made_progress: bool,
        is_final_block: bool,
        max_limit: usize,
    ) {
        if made_progress || is_final_block || remaining_unconsumed.len() < MIN_BACKOFF_BYTES {
            self.reset();
            return;
        }

        self.wait_kind = classify_incomplete_token(remaining_unconsumed);
        self.scanned_len = remaining_unconsumed.len();
        let doubled = remaining_unconsumed.len().saturating_mul(2);
        let floor = MIN_BACKOFF_BYTES.max(max_limit);
        self.retry_at = floor.min(doubled);
    }
}

fn skip_xml_space_and_xml11_space(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
            continue;
        }
        if b == 0xC2 && bytes.get(pos.saturating_add(1)) == Some(&0x85) {
            *pos += 2;
            continue;
        }
        if b == 0xE2
            && bytes.get(pos.saturating_add(1)) == Some(&0x80)
            && bytes.get(pos.saturating_add(2)) == Some(&0xA8)
        {
            *pos += 3;
            continue;
        }
        break;
    }
}

fn classify_incomplete_token(unconsumed: &[u8]) -> XmlIncompleteWaitKind {
    let Some(&first) = unconsumed.first() else {
        return XmlIncompleteWaitKind::None;
    };
    if first == b'<' {
        if unconsumed.starts_with(b"<!--") {
            return XmlIncompleteWaitKind::CommentDoubleDash;
        }
        if unconsumed.starts_with(b"<![CDATA[") {
            return XmlIncompleteWaitKind::CdataClose;
        }
        if unconsumed.starts_with(b"<?") {
            return XmlIncompleteWaitKind::PiClose;
        }
        return XmlIncompleteWaitKind::GreaterThan;
    }

    let mut pos = 0usize;
    skip_xml_space_and_xml11_space(unconsumed, &mut pos);
    if pos >= unconsumed.len() {
        return XmlIncompleteWaitKind::QuoteOrGreaterThan;
    }

    while let Some(&b) = unconsumed.get(pos) {
        if matches!(
            b,
            b'=' | b'"' | b'\'' | b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'
        ) {
            break;
        }
        if b == 0xC2 && unconsumed.get(pos.saturating_add(1)) == Some(&0x85) {
            break;
        }
        if b == 0xE2
            && unconsumed.get(pos.saturating_add(1)) == Some(&0x80)
            && unconsumed.get(pos.saturating_add(2)) == Some(&0xA8)
        {
            break;
        }
        pos += 1;
    }

    skip_xml_space_and_xml11_space(unconsumed, &mut pos);
    if unconsumed.get(pos) == Some(&b'=') {
        pos += 1;
        skip_xml_space_and_xml11_space(unconsumed, &mut pos);
        match unconsumed.get(pos) {
            Some(&b'"') => return XmlIncompleteWaitKind::DoubleQuote,
            Some(&b'\'') => return XmlIncompleteWaitKind::SingleQuote,
            _ => {}
        }
    }

    XmlIncompleteWaitKind::QuoteOrGreaterThan
}

fn has_closing_delimiter(
    unconsumed: &[u8],
    previous_len: usize,
    kind: XmlIncompleteWaitKind,
) -> bool {
    match kind {
        XmlIncompleteWaitKind::None => false,
        XmlIncompleteWaitKind::CommentDoubleDash => {
            let start = previous_len.saturating_sub(2);
            unconsumed
                .get(start..)
                .is_some_and(|s| memmem::find(s, b"--").is_some())
        }
        XmlIncompleteWaitKind::CdataClose => {
            let start = previous_len.saturating_sub(2);
            unconsumed
                .get(start..)
                .is_some_and(|s| memmem::find(s, b"]]>").is_some())
        }
        XmlIncompleteWaitKind::PiClose => {
            let start = previous_len.saturating_sub(1);
            unconsumed
                .get(start..)
                .is_some_and(|s| memmem::find(s, b"?>").is_some())
        }
        XmlIncompleteWaitKind::DoubleQuote => unconsumed
            .get(previous_len..)
            .is_some_and(|s| memchr(b'"', s).is_some()),
        XmlIncompleteWaitKind::SingleQuote => unconsumed
            .get(previous_len..)
            .is_some_and(|s| memchr(b'\'', s).is_some()),
        XmlIncompleteWaitKind::GreaterThan => unconsumed
            .get(previous_len..)
            .is_some_and(|s| memchr(b'>', s).is_some()),
        XmlIncompleteWaitKind::QuoteOrGreaterThan => unconsumed
            .get(previous_len..)
            .is_some_and(|s| memchr3(b'"', b'\'', b'>', s).is_some()),
    }
}
