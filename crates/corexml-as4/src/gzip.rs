//! Bomb-safe RFC 1952 GZip compression/decompression backed by pure-Rust `flate2` (`miniz_oxide`).

use std::io::{Read, Write};

use corexml_core::ScrubbedBuf;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::error::{As4Error, As4FailureKind};
use crate::models::As4Limits;

const CHUNK_BYTES: usize = 4096;

/// Compresses `payload` with RFC 1952 GZip under bounded limits.
pub fn gzip_compress(payload: &[u8], limits: &As4Limits) -> Result<Vec<u8>, As4Error> {
    limits.validate()?;
    if payload.len() > limits.max_decompressed_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        ));
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)
        .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_GZIP_FAILED"))?;
    let out = enc
        .finish()
        .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_GZIP_FAILED"))?;
    if out.len() > limits.max_payload_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        ));
    }
    Ok(out)
}

/// Decompresses RFC 1952 GZip bytes while enforcing BOTH `max_decompressed_bytes` AND
/// `max_compression_ratio` incrementally in 4 KiB chunks.
pub fn gzip_decompress(compressed: &[u8], limits: &As4Limits) -> Result<ScrubbedBuf, As4Error> {
    limits.validate()?;
    if compressed.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EMPTY_GZIP",
        ));
    }
    if compressed.len() > limits.max_payload_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        ));
    }
    let max_by_ratio = compressed
        .len()
        .saturating_mul(limits.max_compression_ratio);
    let mut dec = GzDecoder::new(compressed);
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut out = ScrubbedBuf::with_capacity(
        compressed
            .len()
            .saturating_mul(4)
            .min(limits.max_decompressed_bytes),
    );
    let mut total = 0usize;
    loop {
        let n = dec
            .read(&mut chunk)
            .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_GZIP"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > limits.max_decompressed_bytes {
            return Err(As4Error::new(
                As4FailureKind::DecompressionBomb,
                "CXML_AS4_GZIP_BOMB_SIZE",
            ));
        }
        if total > max_by_ratio {
            return Err(As4Error::new(
                As4FailureKind::DecompressionBomb,
                "CXML_AS4_GZIP_BOMB_RATIO",
            ));
        }
        if let Some(sl) = chunk.get(..n) {
            out.extend_from_slice(sl);
        }
    }
    Ok(out)
}
