//! Immutable precompressed Zstandard XML directory store with RFC 9110 §12.5.3 and RFC 9842
//! `dcz` HTTP content-encoding negotiation.

use std::collections::HashMap;
use std::hash::Hash;

use aws_lc_rs::constant_time;
use corexml_core::ScrubbedBuf;

use crate::codec::{compress_zstd_xml, decompress_zstd_xml};
use crate::dictionary::ZstdXmlDictionary;
use crate::error::{CompressionError, CompressionFailureKind};
use crate::limits::ZstdXmlLimits;

/// Result of HTTP `Accept-Encoding` negotiation against a [`ZstdXmlDirectoryStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEncodingSelection {
    /// Selected `Content-Encoding` header value (`None` for `identity`).
    pub content_encoding: Option<&'static str>,
    /// `Vary` header value(s) required for caching safety.
    pub vary: &'static str,
}

/// Builder for an immutable precompressed [`ZstdXmlDirectoryStore`].
#[derive(Debug)]
pub struct ZstdXmlDirectoryBuilder<K> {
    header_frame: ScrubbedBuf,
    footer_frame: ScrubbedBuf,
    empty_frame: Option<ScrubbedBuf>,
    entries: HashMap<K, ScrubbedBuf>,
    dictionary: Option<ZstdXmlDictionary>,
    limits: ZstdXmlLimits,
    staged_bytes: u64,
}

impl<K: Eq + Hash> ZstdXmlDirectoryBuilder<K> {
    /// Creates a new builder with precompressed UTF-8 wrapper header and footer fragments.
    pub fn new(
        header_utf8: &[u8],
        footer_utf8: &[u8],
        dictionary: Option<ZstdXmlDictionary>,
        limits: ZstdXmlLimits,
    ) -> Result<Self, CompressionError> {
        limits.validate()?;
        let header_frame = compress_raw_fragment(header_utf8, dictionary.as_ref(), &limits)?;
        let footer_frame = compress_raw_fragment(footer_utf8, dictionary.as_ref(), &limits)?;
        let staged_bytes = u64::try_from(header_frame.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(footer_frame.len()).unwrap_or(u64::MAX));
        if staged_bytes > limits.max_compressed_bytes {
            return Err(CompressionError::new(
                CompressionFailureKind::LimitExceeded,
                "CXML_ZSTD_LIMIT_COMPRESSED",
            ));
        }
        Ok(Self {
            header_frame,
            footer_frame,
            empty_frame: None,
            entries: HashMap::new(),
            dictionary,
            limits,
            staged_bytes,
        })
    }

    /// Sets an exact precompressed empty-document frame returned when no keys are selected.
    pub fn set_empty_document(&mut self, empty_utf8: &[u8]) -> Result<(), CompressionError> {
        let frame = compress_raw_fragment(empty_utf8, self.dictionary.as_ref(), &self.limits)?;
        let prev_len = self
            .empty_frame
            .as_ref()
            .map_or(0u64, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
        let new_len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        let next_total = self
            .staged_bytes
            .saturating_sub(prev_len)
            .checked_add(new_len)
            .ok_or_else(|| {
                CompressionError::new(
                    CompressionFailureKind::LimitExceeded,
                    "CXML_ZSTD_LIMIT_COMPRESSED",
                )
            })?;
        if next_total > self.limits.max_compressed_bytes {
            return Err(CompressionError::new(
                CompressionFailureKind::LimitExceeded,
                "CXML_ZSTD_LIMIT_COMPRESSED",
            ));
        }
        self.staged_bytes = next_total;
        self.empty_frame = Some(frame);
        Ok(())
    }

    /// Compresses and stores an entry or page fragment under `key`.
    pub fn add(&mut self, key: K, fragment_utf8: &[u8]) -> Result<(), CompressionError> {
        let frame = compress_raw_fragment(fragment_utf8, self.dictionary.as_ref(), &self.limits)?;
        let prev_len = self
            .entries
            .get(&key)
            .map_or(0u64, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
        let new_len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        let next_total = self
            .staged_bytes
            .saturating_sub(prev_len)
            .checked_add(new_len)
            .ok_or_else(|| {
                CompressionError::new(
                    CompressionFailureKind::LimitExceeded,
                    "CXML_ZSTD_LIMIT_COMPRESSED",
                )
            })?;
        if next_total > self.limits.max_compressed_bytes {
            return Err(CompressionError::new(
                CompressionFailureKind::LimitExceeded,
                "CXML_ZSTD_LIMIT_COMPRESSED",
            ));
        }
        self.staged_bytes = next_total;
        self.entries.insert(key, frame);
        Ok(())
    }

    /// Seals this builder into an immutable [`ZstdXmlDirectoryStore`].
    #[must_use]
    pub fn build(self, version: u64) -> ZstdXmlDirectoryStore<K> {
        ZstdXmlDirectoryStore {
            version,
            header_frame: self.header_frame,
            footer_frame: self.footer_frame,
            empty_frame: self.empty_frame,
            entries: self.entries,
            dictionary: self.dictionary,
            limits: self.limits,
        }
    }
}

/// Immutable, thread-safe precompressed Zstandard XML directory snapshot.
#[derive(Debug)]
pub struct ZstdXmlDirectoryStore<K> {
    version: u64,
    header_frame: ScrubbedBuf,
    footer_frame: ScrubbedBuf,
    empty_frame: Option<ScrubbedBuf>,
    entries: HashMap<K, ScrubbedBuf>,
    dictionary: Option<ZstdXmlDictionary>,
    limits: ZstdXmlLimits,
}

impl<K: Eq + Hash> ZstdXmlDirectoryStore<K> {
    /// Snapshot version number.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Emits concatenated RFC 8878 Zstandard frames (prefixed with one RFC 9842 §5 header when
    /// configured with an HTTP `dcz` dictionary). Preserves `keys` order and repetitions.
    pub fn write_concatenated_frames(&self, keys: &[K]) -> ScrubbedBuf {
        let mut out = ScrubbedBuf::with_capacity(1024);
        if let Some(hdr) = self
            .dictionary
            .as_ref()
            .and_then(ZstdXmlDictionary::rfc9842_header)
        {
            out.extend_from_slice(hdr);
        }
        if keys.is_empty()
            && let Some(ref empty) = self.empty_frame
        {
            out.extend_from_slice(empty.as_slice());
            return out;
        }
        out.extend_from_slice(self.header_frame.as_slice());
        for k in keys {
            if let Some(frame) = self.entries.get(k) {
                out.extend_from_slice(frame.as_slice());
            }
        }
        out.extend_from_slice(self.footer_frame.as_slice());
        out
    }

    /// Emits the decompressed `identity` representation for `keys`.
    pub fn write_decompressed(&self, keys: &[K]) -> Result<ScrubbedBuf, CompressionError> {
        let frames = self.write_concatenated_frames(keys);
        decompress_zstd_xml(frames.as_slice(), self.dictionary.as_ref(), &self.limits)
    }

    /// Negotiates HTTP `Content-Encoding` per RFC 9110 §12.5.3 and RFC 9842 (`dcz`).
    ///
    /// Trained Zstandard dictionaries never advertise over HTTP and offer `identity` only.
    pub fn select_http_encoding(
        &self,
        accept_encoding: Option<&str>,
        available_dictionary: Option<&str>,
        allow_dictionary: bool,
    ) -> Result<Option<HttpEncodingSelection>, CompressionError> {
        let has_http_dcz = self
            .dictionary
            .as_ref()
            .is_some_and(|d| d.rfc9842_header().is_some());
        let has_trained = self.dictionary.as_ref().is_some_and(|d| d.id().is_some());

        let vary = if has_http_dcz && allow_dictionary {
            "Accept-Encoding, Available-Dictionary"
        } else {
            "Accept-Encoding"
        };

        let Some(raw) = accept_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Some(HttpEncodingSelection {
                content_encoding: None,
                vary,
            }));
        };
        let (q_identity, q_zstd, q_dcz) = parse_accept_encoding(raw)?;

        if allow_dictionary
            && has_http_dcz
            && q_dcz > 0.0
            && q_dcz >= q_zstd
            && q_dcz >= q_identity
            && let Some(expected_avail) = self
                .dictionary
                .as_ref()
                .and_then(ZstdXmlDictionary::available_dictionary)
            && available_dictionary.is_some_and(|a| fixed_time_eq_header(a, expected_avail))
        {
            return Ok(Some(HttpEncodingSelection {
                content_encoding: Some("dcz"),
                vary,
            }));
        }
        if !has_http_dcz && !has_trained && q_zstd > 0.0 && q_zstd >= q_identity {
            return Ok(Some(HttpEncodingSelection {
                content_encoding: Some("zstd"),
                vary,
            }));
        }
        if q_identity > 0.0 {
            return Ok(Some(HttpEncodingSelection {
                content_encoding: None,
                vary,
            }));
        }
        Ok(None)
    }
}

/// Constant-time comparison for HTTP `Available-Dictionary` headers using `aws-lc-rs`, avoiding
/// timing side channels and heap allocation.
fn fixed_time_eq_header(actual: &str, expected: &str) -> bool {
    let trimmed = actual.trim().as_bytes();
    let expected_bytes = expected.as_bytes();
    if trimmed.len() != expected_bytes.len() {
        return false;
    }
    constant_time::verify_slices_are_equal(trimmed, expected_bytes).is_ok()
}

fn compress_raw_fragment(
    fragment: &[u8],
    dictionary: Option<&ZstdXmlDictionary>,
    limits: &ZstdXmlLimits,
) -> Result<ScrubbedBuf, CompressionError> {
    if fragment.is_empty() || fragment.len() > limits.max_fragment_bytes {
        return Err(CompressionError::new(
            CompressionFailureKind::LimitExceeded,
            "CXML_ZSTD_FRAGMENT_LEN",
        ));
    }
    // Strip RFC 9842 prefix on individual frames so the store emits exactly ONE prefix header.
    let raw = compress_zstd_xml(fragment, dictionary, limits)?;
    if dictionary
        .and_then(ZstdXmlDictionary::rfc9842_header)
        .is_some()
    {
        let sliced = raw
            .as_slice()
            .get(crate::dictionary::RFC9842_HEADER_LEN..)
            .unwrap_or(&[]);
        let mut out = ScrubbedBuf::with_capacity(sliced.len());
        out.extend_from_slice(sliced);
        Ok(out)
    } else {
        Ok(raw)
    }
}

fn parse_accept_encoding(header: &str) -> Result<(f32, f32, f32), CompressionError> {
    let mut identity: Option<f32> = None;
    let mut zstd_q: Option<f32> = None;
    let mut dcz_q: Option<f32> = None;
    let mut wildcard: Option<f32> = None;

    for item in header.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidAcceptEncoding,
                "CXML_ZSTD_BAD_AE",
            ));
        }
        let mut parts = trimmed.split(';');
        let coding = parts
            .next()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if coding.is_empty() {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidAcceptEncoding,
                "CXML_ZSTD_BAD_AE",
            ));
        }
        let mut q = 1.0f32;
        for p in parts {
            let pt = p.trim();
            if pt.is_empty() {
                continue;
            }
            let Some((k, v)) = pt.split_once('=') else {
                return Err(CompressionError::new(
                    CompressionFailureKind::InvalidAcceptEncoding,
                    "CXML_ZSTD_BAD_AE",
                ));
            };
            if !k.trim().eq_ignore_ascii_case("q") {
                return Err(CompressionError::new(
                    CompressionFailureKind::InvalidAcceptEncoding,
                    "CXML_ZSTD_BAD_AE",
                ));
            }
            q = parse_q(v.trim())?;
        }
        let slot = match coding.as_str() {
            "identity" => &mut identity,
            "zstd" => &mut zstd_q,
            "dcz" => &mut dcz_q,
            "*" => &mut wildcard,
            _ => continue,
        };
        // Conflicting duplicate weights pick the lower value.
        *slot = Some(match *slot {
            Some(prev) => prev.min(q),
            None => q,
        });
    }
    let wc = wildcard.unwrap_or(0.0);
    Ok((
        identity.unwrap_or(wildcard.unwrap_or(1.0)),
        zstd_q.unwrap_or(wc),
        dcz_q.unwrap_or(0.0),
    ))
}

fn parse_q(s: &str) -> Result<f32, CompressionError> {
    if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
        return Ok(1.0);
    }
    if s == "0" {
        return Ok(0.0);
    }
    let Some(frac) = s.strip_prefix("0.") else {
        return Err(CompressionError::new(
            CompressionFailureKind::InvalidAcceptEncoding,
            "CXML_ZSTD_BAD_Q",
        ));
    };
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CompressionError::new(
            CompressionFailureKind::InvalidAcceptEncoding,
            "CXML_ZSTD_BAD_Q",
        ));
    }
    s.parse::<f32>().map_err(|_| {
        CompressionError::new(
            CompressionFailureKind::InvalidAcceptEncoding,
            "CXML_ZSTD_BAD_Q",
        )
    })
}
