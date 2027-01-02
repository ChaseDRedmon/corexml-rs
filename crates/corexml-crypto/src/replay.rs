//! Unified sync and async replay-protection caches (`XmlReplayCache`, `XmlAsyncReplayCache`,
//! `BoundedXmlReplayCache`) storing SHA-256-hashed keys (never retaining raw message/assertion IDs
//! in heap memory) ported from `CoreXml.Cryptography`.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use aws_lc_rs::digest::{SHA256, digest};

use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// Boxed `Send` future returned by [`XmlAsyncReplayCache::check_and_record_async`].
pub type ReplayBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome of an atomic replay check-and-record operation.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlReplayCheckOutcome {
    /// Key had not been observed (or had expired) and has now been recorded.
    Accepted,
    /// Key was already recorded and has not yet expired (replay detected).
    Replayed,
}

/// Computes a domain-separated, length-prefixed SHA-256 digest over `(namespace, key_parts)`.
///
/// Length-prefixing prevents cross-boundary collisions between distinct tuples such as
/// `("a", "bc")` vs `("ab", "c")`.
#[must_use]
pub fn compute_replay_key_sha256(namespace: &str, key_parts: &[&str]) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&SHA256);
    ctx.update(&(namespace.len() as u64).to_be_bytes());
    ctx.update(namespace.as_bytes());
    ctx.update(&(key_parts.len() as u64).to_be_bytes());
    for part in key_parts {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part.as_bytes());
    }
    let dig = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(dig.as_ref());
    out
}

/// Computes an uppercase hexadecimal SHA-256 replay key fingerprint suitable for privacy-safe
/// structured security audit telemetry (never echoing raw message or assertion IDs).
#[must_use]
pub fn compute_replay_key_hash_hex(namespace: &str, key_parts: &[&str]) -> String {
    let bytes = compute_replay_key_sha256(namespace, key_parts);
    encode_upper_hex(&bytes)
}

/// Computes an uppercase hexadecimal SHA-256 digest of `raw` bytes (utility helper).
#[must_use]
pub fn sha256_hex_upper(raw: &[u8]) -> String {
    let dig = digest(&SHA256, raw);
    encode_upper_hex(dig.as_ref())
}

fn encode_upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            out.push(char::from(lo));
        }
    }
    out
}

/// Synchronous atomic replay-prevention cache keyed by SHA-256 digests.
pub trait XmlReplayCache: fmt::Debug + Send + Sync {
    /// Atomically checks whether `key_sha256` is currently active at `now_unix`, recording it until
    /// `expires_at_unix` if not yet observed.
    ///
    /// **Parameter order:** `(key_sha256, expires_at_unix, now_unix)` — `expires_at_unix` comes
    /// **before** `now_unix`.
    ///
    /// # Example
    /// ```
    /// use corexml_crypto::{
    ///     BoundedXmlReplayCache, XmlReplayCache, XmlReplayCheckOutcome, compute_replay_key_sha256,
    /// };
    ///
    /// let cache = BoundedXmlReplayCache::new(1024);
    /// let key = compute_replay_key_sha256("soap:msg", &["urn:uuid:example-1"]);
    /// let now_unix = 1_750_000_000;
    /// let expires_at_unix = now_unix + 300;
    ///
    /// // Note: `expires_at_unix` precedes `now_unix`.
    /// let first = cache.check_and_record(key, expires_at_unix, now_unix).unwrap();
    /// assert_eq!(first, XmlReplayCheckOutcome::Accepted);
    ///
    /// let second = cache.check_and_record(key, expires_at_unix, now_unix + 1).unwrap();
    /// assert_eq!(second, XmlReplayCheckOutcome::Replayed);
    /// ```
    fn check_and_record(
        &self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<XmlReplayCheckOutcome, XmlSecurityError>;
}

/// Runtime-agnostic asynchronous atomic replay-prevention cache keyed by SHA-256 digests.
///
/// Suitable for distributed backends (Redis `SET NX EX`, PostgreSQL unique index, etc.) without
/// requiring any specific async runtime dependency in `corexml-crypto`.
pub trait XmlAsyncReplayCache: fmt::Debug + Send + Sync {
    /// Atomically checks whether `key_sha256` is currently active at `now_unix`, recording it until
    /// `expires_at_unix` if not yet observed.
    fn check_and_record_async<'a>(
        &'a self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> ReplayBoxFuture<'a, Result<XmlReplayCheckOutcome, XmlSecurityError>>;
}

impl<T: XmlReplayCache + ?Sized> XmlAsyncReplayCache for T {
    fn check_and_record_async<'a>(
        &'a self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> ReplayBoxFuture<'a, Result<XmlReplayCheckOutcome, XmlSecurityError>> {
        let res = self.check_and_record(key_sha256, expires_at_unix, now_unix);
        Box::pin(async move { res })
    }
}

const AMORTIZED_EXPIRY_POP_LIMIT: usize = 8;

#[derive(Debug)]
struct ReplayState {
    entries: HashMap<[u8; 32], i64>,
    expiries: BinaryHeap<Reverse<(i64, [u8; 32])>>,
}

impl ReplayState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            expiries: BinaryHeap::new(),
        }
    }

    fn purge_expired(&mut self, now_unix: i64, limit: usize) {
        let mut popped = 0usize;
        while popped < limit {
            let Some(&Reverse((exp, key))) = self.expiries.peek() else {
                break;
            };
            if exp > now_unix {
                break;
            }
            let _ = self.expiries.pop();
            popped = popped.saturating_add(1);
            if let Entry::Occupied(o) = self.entries.entry(key)
                && *o.get() == exp
            {
                let _ = o.remove();
            }
        }
    }

    fn maybe_compact_heap(&mut self, max_entries: usize) {
        if self.expiries.len() > max_entries.saturating_mul(2) {
            self.expiries = self
                .entries
                .iter()
                .map(|(&k, &exp)| Reverse((exp, k)))
                .collect();
        }
    }
}

/// Thread-safe, bounded in-memory [`XmlReplayCache`] (and [`XmlAsyncReplayCache`]) storing only
/// 32-byte SHA-256 key digests and purging expired entries in $O(\log N)$ amortized time before
/// enforcing capacity bounds.
#[derive(Debug)]
pub struct BoundedXmlReplayCache {
    max_entries: usize,
    state: Mutex<ReplayState>,
}

impl Default for BoundedXmlReplayCache {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl BoundedXmlReplayCache {
    /// Creates a bounded replay cache retaining at most `max_entries` active SHA-256 entries.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            state: Mutex::new(ReplayState::new()),
        }
    }

    /// Returns the configured maximum active entry count.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the number of entries currently stored in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }

    /// Returns `true` when no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl XmlReplayCache for BoundedXmlReplayCache {
    fn check_and_record(
        &self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<XmlReplayCheckOutcome, XmlSecurityError> {
        let effective_expiry = if expires_at_unix > now_unix {
            expires_at_unix
        } else {
            now_unix.saturating_add(300)
        };
        let mut state = self.state.lock().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_REPLAY_LOCK",
            )
        })?;
        state.purge_expired(now_unix, AMORTIZED_EXPIRY_POP_LIMIT);

        match state.entries.entry(key_sha256) {
            Entry::Occupied(mut occupied) => {
                if *occupied.get() > now_unix {
                    return Ok(XmlReplayCheckOutcome::Replayed);
                }
                *occupied.get_mut() = effective_expiry;
                state.expiries.push(Reverse((effective_expiry, key_sha256)));
                state.maybe_compact_heap(self.max_entries);
                Ok(XmlReplayCheckOutcome::Accepted)
            }
            Entry::Vacant(_) => {
                if state.entries.len() >= self.max_entries {
                    state.purge_expired(now_unix, usize::MAX);
                    if state.entries.len() >= self.max_entries {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_SEC_REPLAY_CACHE_FULL",
                        ));
                    }
                }
                state.entries.insert(key_sha256, effective_expiry);
                state.expiries.push(Reverse((effective_expiry, key_sha256)));
                state.maybe_compact_heap(self.max_entries);
                Ok(XmlReplayCheckOutcome::Accepted)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn bounded_replay_cache_accepts_rejects_expires_and_caps() {
        let cache = BoundedXmlReplayCache::new(2);
        let k1 = compute_replay_key_sha256("saml2", &["https://idp.example", "_id1"]);
        let k2 = compute_replay_key_sha256("saml2", &["https://idp.example", "_id2"]);
        let k3 = compute_replay_key_sha256("saml2", &["https://idp.example", "_id3"]);

        assert_eq!(
            cache.check_and_record(k1, 1100, 1000),
            Ok(XmlReplayCheckOutcome::Accepted)
        );
        assert_eq!(
            cache.check_and_record(k1, 1100, 1050),
            Ok(XmlReplayCheckOutcome::Replayed)
        );
        assert_eq!(
            cache.check_and_record(k2, 1200, 1050),
            Ok(XmlReplayCheckOutcome::Accepted)
        );
        // Full at max_entries == 2.
        assert_eq!(
            cache.check_and_record(k3, 1200, 1050).map_err(|e| e.kind),
            Err(XmlSecurityFailureKind::LimitExceeded)
        );
        // After k1 expires at t=1100, k3 is accepted and k1 can be re-accepted.
        assert_eq!(
            cache.check_and_record(k3, 1200, 1100),
            Ok(XmlReplayCheckOutcome::Accepted)
        );
        assert_eq!(cache.len(), 2);

        // Domain separation prevents boundary collisions.
        assert_ne!(
            compute_replay_key_sha256("ns", &["a", "bc"]),
            compute_replay_key_sha256("ns", &["ab", "c"])
        );
        assert_eq!(compute_replay_key_hash_hex("as4", &["msg-1"]).len(), 64);
    }

    #[test]
    fn bounded_replay_cache_bounds_stale_heap_and_handles_concurrent_churn() {
        let cache = BoundedXmlReplayCache::new(4);
        let k = compute_replay_key_sha256("soap", &["msg-churn"]);
        // Repeatedly re-insert same key after expiry so stale heap entries accumulate and compact.
        for step in 0..50i64 {
            let now = 1_000 + step * 100;
            assert_eq!(
                cache.check_and_record(k, now + 50, now),
                Ok(XmlReplayCheckOutcome::Accepted)
            );
            assert_eq!(
                cache.check_and_record(k, now + 50, now + 10),
                Ok(XmlReplayCheckOutcome::Replayed)
            );
        }
        if let Ok(state) = cache.state.lock() {
            assert!(
                state.expiries.len() <= cache.max_entries() * 2,
                "stale expiry heap exceeded 2x max_entries bound: {}",
                state.expiries.len()
            );
        }

        // Multi-threaded unique-key concurrency check (exactly 1 Accepted, rest Replayed).
        let shared = Arc::new(BoundedXmlReplayCache::new(128));
        let contested_key = compute_replay_key_sha256("soap", &["contested-1"]);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&shared);
            handles.push(std::thread::spawn(move || {
                c.check_and_record(contested_key, 2_000, 1_500)
            }));
        }
        let mut accepted = 0usize;
        let mut replayed = 0usize;
        for h in handles {
            if let Ok(Ok(outcome)) = h.join() {
                match outcome {
                    XmlReplayCheckOutcome::Accepted => accepted += 1,
                    XmlReplayCheckOutcome::Replayed => replayed += 1,
                }
            }
        }
        assert_eq!(accepted, 1);
        assert_eq!(replayed, 7);
    }
}
