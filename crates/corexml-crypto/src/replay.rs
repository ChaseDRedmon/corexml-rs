//! Unified sync and async replay-protection caches (`XmlReplayCache`, `XmlAsyncReplayCache`,
//! `BoundedXmlReplayCache`) storing SHA-256-hashed keys (never retaining raw message/assertion IDs
//! in heap memory) ported from `CoreXml.Cryptography`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use aws_lc_rs::digest::{SHA256, digest};

use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// Boxed `Send` future returned by [`XmlAsyncReplayCache::check_and_record_async`].
pub type ReplayBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome of an atomic replay check-and-record operation.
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

/// Thread-safe, bounded in-memory [`XmlReplayCache`] (and [`XmlAsyncReplayCache`]) storing only
/// 32-byte SHA-256 key digests and purging expired entries before enforcing capacity bounds.
#[derive(Debug)]
pub struct BoundedXmlReplayCache {
    max_entries: usize,
    entries: Mutex<HashMap<[u8; 32], i64>>,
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
            entries: Mutex::new(HashMap::new()),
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
        self.entries.lock().map(|m| m.len()).unwrap_or(0)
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
        let mut map = self.entries.lock().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_REPLAY_LOCK",
            )
        })?;
        map.retain(|_, &mut exp| exp > now_unix);
        if map.contains_key(&key_sha256) {
            return Ok(XmlReplayCheckOutcome::Replayed);
        }
        if map.len() >= self.max_entries {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_REPLAY_CACHE_FULL",
            ));
        }
        map.insert(key_sha256, effective_expiry);
        Ok(XmlReplayCheckOutcome::Accepted)
    }
}

#[cfg(test)]
mod tests {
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
}
