//! Strict single-member RFC 1952 streaming GZip codec enforcing BOTH `max_decompressed_bytes`
//! AND `max_compression_ratio` incrementally during inflation, backed by pure-Rust `flate2`
//! (`miniz_oxide`) and [`crate::crc32`].
//!
//! Rejects concatenated multi-member GZip payloads, trailing garbage, reserved header flags,
//! oversized optional header fields, invalid `FHCRC`, and `CRC32` / `ISIZE` trailer mismatches
//! fail-closed.

use std::io::{self, Read, Write};

use corexml_core::ScrubbedBuf;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use zeroize::Zeroize;

use crate::crc32::crc32_update;
use crate::error::{As4Error, As4FailureKind};
use crate::models::As4Limits;

const GZIP_ID1: u8 = 0x1F;
const GZIP_ID2: u8 = 0x8B;
const GZIP_METHOD_DEFLATE: u8 = 8;
const FLAG_FTEXT: u8 = 0x01;
const FLAG_FHCRC: u8 = 0x02;
const FLAG_FEXTRA: u8 = 0x04;
const FLAG_FNAME: u8 = 0x08;
const FLAG_FCOMMENT: u8 = 0x10;
const ALLOWED_FLAGS_MASK: u8 = FLAG_FTEXT | FLAG_FHCRC | FLAG_FEXTRA | FLAG_FNAME | FLAG_FCOMMENT;
const MAX_HEADER_FIELD_BYTES: usize = 16 * 1024;
const MIN_BYTES_FOR_STREAM_RATIO_CHECK: usize = 256;
const CHUNK_BYTES: usize = 4096;
const TRAILER_BYTES: usize = 8;

/// Compresses `payload` into a canonical single-member RFC 1952 GZip byte vector under `limits`.
pub fn gzip_compress(payload: &[u8], limits: &As4Limits) -> Result<Vec<u8>, As4Error> {
    limits.validate()?;
    if payload.len() > limits.max_decompressed_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        ));
    }
    let mut out = Vec::with_capacity(payload.len() / 2 + 32);
    let mut cursor = io::Cursor::new(payload);
    let _ = gzip_compress_stream(&mut cursor, &mut out, limits)?;
    Ok(out)
}

/// Stream-compresses `input` into `output` as a single canonical RFC 1952 GZip member while
/// bounding input (`max_decompressed_bytes`) and compressed output (`max_payload_bytes`).
/// Returns the total compressed bytes written.
pub fn gzip_compress_stream<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    limits: &As4Limits,
) -> Result<usize, As4Error> {
    limits.validate()?;
    let mut bounded = BoundedWriter {
        inner: output,
        written: 0,
        max_bytes: limits.max_payload_bytes,
    };

    let header: [u8; 10] = [
        GZIP_ID1,
        GZIP_ID2,
        GZIP_METHOD_DEFLATE,
        0,
        0,
        0,
        0,
        0,
        0,
        0xFF,
    ];
    bounded.write_all_checked(&header)?;

    let mut crc = 0u32;
    let mut total_in = 0usize;
    let mut chunk = [0u8; CHUNK_BYTES];
    let deflate_res = {
        let mut enc = DeflateEncoder::new(&mut bounded, Compression::default());
        loop {
            let read_res = input.read(&mut chunk);
            let n = match read_res {
                Ok(n) => n,
                Err(_) => {
                    chunk.zeroize();
                    return Err(As4Error::new(
                        As4FailureKind::InvalidInput,
                        "CXML_AS4_GZIP_FAILED",
                    ));
                }
            };
            if n == 0 {
                break;
            }
            total_in = total_in.saturating_add(n);
            if total_in > limits.max_decompressed_bytes {
                chunk.zeroize();
                return Err(As4Error::new(
                    As4FailureKind::LimitExceeded,
                    "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                ));
            }
            if let Some(sl) = chunk.get(..n) {
                crc = crc32_update(crc, sl);
                if let Err(err) = enc.write_all(sl) {
                    chunk.zeroize();
                    return Err(map_write_error(err));
                }
            }
        }
        enc.finish().map_err(map_write_error)
    };
    chunk.zeroize();
    let _ = deflate_res?;

    let mut trailer = [0u8; TRAILER_BYTES];
    if let Some(dst) = trailer.get_mut(..4) {
        dst.copy_from_slice(&crc.to_le_bytes());
    }
    if let Some(dst) = trailer.get_mut(4..8) {
        dst.copy_from_slice(&(total_in as u32).to_le_bytes());
    }
    bounded.write_all_checked(&trailer)?;
    Ok(bounded.written)
}

/// Decompresses a single RFC 1952 GZip member while enforcing `max_decompressed_bytes`,
/// `max_compression_ratio`, RFC 1952 header validity, exact `CRC32` + `ISIZE`, and zero trailing
/// bytes (rejecting concatenated multi-member GZip tricks).
pub fn gzip_decompress(compressed: &[u8], limits: &As4Limits) -> Result<ScrubbedBuf, As4Error> {
    limits.validate()?;
    if compressed.is_empty() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_EMPTY_GZIP",
        ));
    }
    if compressed.len() < 18 {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_GZIP_TOO_SHORT",
        ));
    }
    if compressed.len() > limits.max_payload_bytes {
        return Err(As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(
        compressed
            .len()
            .saturating_mul(4)
            .min(limits.max_decompressed_bytes),
    );
    let mut cursor = io::Cursor::new(compressed);
    let mut sink = ScrubbedWriter { buf: &mut out };
    let _ = gzip_decompress_core(&mut cursor, &mut sink, limits, Some(compressed.len()))?;
    Ok(out)
}

/// Stream-decompresses a single RFC 1952 GZip member from `input` into `output`, enforcing
/// `max_payload_bytes`, `max_decompressed_bytes`, `max_compression_ratio`, RFC 1952 header rules,
/// exact `CRC32` + `ISIZE`, and zero trailing bytes. Returns total decompressed bytes written.
pub fn gzip_decompress_stream<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    limits: &As4Limits,
) -> Result<usize, As4Error> {
    limits.validate()?;
    gzip_decompress_core(input, output, limits, None)
}

fn gzip_decompress_core<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    limits: &As4Limits,
    known_compressed_len: Option<usize>,
) -> Result<usize, As4Error> {
    let mut holdback = TrailerHoldbackReader::new(input, limits.max_payload_bytes);
    let header_bytes = read_and_validate_gzip_header(&mut holdback)?;

    let mut crc = 0u32;
    let mut total_out = 0usize;
    let mut chunk = [0u8; CHUNK_BYTES];

    let inflate_res: Result<u64, As4Error> = (|| {
        let mut dec = DeflateDecoder::new(&mut holdback);
        loop {
            let n = dec.read(&mut chunk).map_err(|err| {
                if err.kind() == io::ErrorKind::FileTooLarge {
                    As4Error::new(
                        As4FailureKind::LimitExceeded,
                        "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                    )
                } else {
                    As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_GZIP")
                }
            })?;
            if n == 0 {
                break;
            }
            total_out = total_out.saturating_add(n);
            if total_out > limits.max_decompressed_bytes {
                return Err(As4Error::new(
                    As4FailureKind::DecompressionBomb,
                    "CXML_AS4_GZIP_BOMB_SIZE",
                ));
            }
            let ratio_exceeded = if let Some(comp_len) = known_compressed_len {
                total_out > comp_len.saturating_mul(limits.max_compression_ratio)
            } else if total_out > MIN_BYTES_FOR_STREAM_RATIO_CHECK {
                let comp_so_far = header_bytes
                    .saturating_add(dec.get_ref().total_read_from_underlying())
                    .max(1);
                total_out > comp_so_far.saturating_mul(limits.max_compression_ratio)
            } else {
                false
            };
            if ratio_exceeded {
                return Err(As4Error::new(
                    As4FailureKind::DecompressionBomb,
                    "CXML_AS4_GZIP_BOMB_RATIO",
                ));
            }
            if let Some(sl) = chunk.get(..n) {
                crc = crc32_update(crc, sl);
                output.write_all(sl).map_err(|_| {
                    As4Error::new(As4FailureKind::LimitExceeded, "CXML_AS4_GZIP_BOMB_SIZE")
                })?;
            }
        }
        Ok(dec.total_in())
    })();
    chunk.zeroize();
    let deflate_consumed = inflate_res?;
    if deflate_consumed != holdback.deflate_bytes_fed() {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_GZIP_TRAILING_DATA",
        ));
    }

    holdback.verify_exact_eof_trailer(crc, total_out as u32)?;
    Ok(total_out)
}

fn read_and_validate_gzip_header<R: Read>(
    stream: &mut TrailerHoldbackReader<'_, R>,
) -> Result<usize, As4Error> {
    let mut fixed = [0u8; 10];
    if !stream.read_exact_raw(&mut fixed)? {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_GZIP_TRUNCATED_HEADER",
        ));
    }
    let id1 = fixed.first().copied().unwrap_or(0);
    let id2 = fixed.get(1).copied().unwrap_or(0);
    let cm = fixed.get(2).copied().unwrap_or(0);
    let flg = fixed.get(3).copied().unwrap_or(0);
    if id1 != GZIP_ID1 || id2 != GZIP_ID2 || cm != GZIP_METHOD_DEFLATE {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_GZIP_INVALID_MAGIC",
        ));
    }
    if (flg & !ALLOWED_FLAGS_MASK) != 0 {
        return Err(As4Error::new(
            As4FailureKind::InvalidInput,
            "CXML_AS4_GZIP_RESERVED_FLAGS",
        ));
    }

    let mut header_crc = crc32_update(0, &fixed);
    let mut header_bytes = 10usize;

    if (flg & FLAG_FEXTRA) != 0 {
        let mut xlen_buf = [0u8; 2];
        if !stream.read_exact_raw(&mut xlen_buf)? {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRUNCATED_FEXTRA",
            ));
        }
        header_crc = crc32_update(header_crc, &xlen_buf);
        let xlen = usize::from(u16::from_le_bytes(xlen_buf));
        if xlen > MAX_HEADER_FIELD_BYTES {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_FEXTRA_TOO_LARGE",
            ));
        }
        header_bytes = header_bytes.saturating_add(2).saturating_add(xlen);
        let mut scratch = [0u8; 256];
        let mut remaining = xlen;
        while remaining > 0 {
            let step = remaining.min(scratch.len());
            if let Some(dst) = scratch.get_mut(..step) {
                if !stream.read_exact_raw(dst)? {
                    scratch.zeroize();
                    return Err(As4Error::new(
                        As4FailureKind::InvalidInput,
                        "CXML_AS4_GZIP_TRUNCATED_HEADER",
                    ));
                }
                header_crc = crc32_update(header_crc, dst);
            }
            remaining -= step;
        }
        scratch.zeroize();
    }

    if (flg & FLAG_FNAME) != 0 {
        header_bytes = header_bytes.saturating_add(skip_nul_terminated(stream, &mut header_crc)?);
    }
    if (flg & FLAG_FCOMMENT) != 0 {
        header_bytes = header_bytes.saturating_add(skip_nul_terminated(stream, &mut header_crc)?);
    }
    if (flg & FLAG_FHCRC) != 0 {
        let mut crc16_buf = [0u8; 2];
        if !stream.read_exact_raw(&mut crc16_buf)? {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRUNCATED_FHCRC",
            ));
        }
        let expected_crc16 = (header_crc & 0xFFFF) as u16;
        let actual_crc16 = u16::from_le_bytes(crc16_buf);
        if actual_crc16 != expected_crc16 {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_FHCRC_MISMATCH",
            ));
        }
        header_bytes = header_bytes.saturating_add(2);
    }

    Ok(header_bytes)
}

fn skip_nul_terminated<R: Read>(
    stream: &mut TrailerHoldbackReader<'_, R>,
    header_crc: &mut u32,
) -> Result<usize, As4Error> {
    let mut single = [0u8; 1];
    for count in 1..=MAX_HEADER_FIELD_BYTES {
        if !stream.read_exact_raw(&mut single)? {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRUNCATED_HEADER",
            ));
        }
        *header_crc = crc32_update(*header_crc, &single);
        if single.first() == Some(&0) {
            return Ok(count);
        }
    }
    Err(As4Error::new(
        As4FailureKind::InvalidInput,
        "CXML_AS4_GZIP_HEADER_FIELD_TOO_LARGE",
    ))
}

struct TrailerHoldbackReader<'a, R: Read> {
    inner: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    eof: bool,
    total_read: usize,
    deflate_fed: u64,
    max_input_bytes: usize,
}

impl<'a, R: Read> TrailerHoldbackReader<'a, R> {
    fn new(inner: &'a mut R, max_input_bytes: usize) -> Self {
        Self {
            inner,
            buf: vec![0u8; CHUNK_BYTES + TRAILER_BYTES],
            pos: 0,
            filled: 0,
            eof: false,
            total_read: 0,
            deflate_fed: 0,
            max_input_bytes,
        }
    }

    fn total_read_from_underlying(&self) -> usize {
        self.total_read
    }

    fn deflate_bytes_fed(&self) -> u64 {
        self.deflate_fed
    }

    fn fill(&mut self, min_bytes: usize) -> Result<bool, io::Error> {
        if self.eof {
            return Ok(self.filled > self.pos);
        }
        if self.pos > 0 {
            let rem = self.filled.saturating_sub(self.pos);
            if rem > 0 {
                self.buf.copy_within(self.pos..self.filled, 0);
            }
            self.pos = 0;
            self.filled = rem;
        }
        while self.filled.saturating_sub(self.pos) < min_bytes && !self.eof {
            let cap = self.buf.len();
            if self.filled >= cap {
                break;
            }
            let Some(dst) = self.buf.get_mut(self.filled..cap) else {
                break;
            };
            let n = self.inner.read(dst)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.filled = self.filled.saturating_add(n);
                self.total_read = self.total_read.saturating_add(n);
                if self.total_read > self.max_input_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "compressed input limit exceeded",
                    ));
                }
            }
        }
        Ok(self.filled > self.pos)
    }

    fn read_exact_raw(&mut self, dest: &mut [u8]) -> Result<bool, As4Error> {
        let mut offset = 0usize;
        while offset < dest.len() {
            let mut avail = self.filled.saturating_sub(self.pos);
            if avail == 0 {
                let got = self.fill(1).map_err(|err| {
                    if err.kind() == io::ErrorKind::FileTooLarge {
                        As4Error::new(
                            As4FailureKind::LimitExceeded,
                            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                        )
                    } else {
                        As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_GZIP")
                    }
                })?;
                if !got {
                    return Ok(false);
                }
                avail = self.filled.saturating_sub(self.pos);
            }
            let take = avail.min(dest.len().saturating_sub(offset));
            if let (Some(src), Some(dst)) = (
                self.buf.get(self.pos..self.pos + take),
                dest.get_mut(offset..offset + take),
            ) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(take);
            offset = offset.saturating_add(take);
        }
        Ok(true)
    }

    fn verify_exact_eof_trailer(
        &mut self,
        expected_crc: u32,
        expected_isize: u32,
    ) -> Result<(), As4Error> {
        let mut remaining = self.filled.saturating_sub(self.pos);
        if remaining > TRAILER_BYTES {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRAILING_DATA",
            ));
        }
        while remaining <= TRAILER_BYTES && !self.eof {
            let _ = self.fill(TRAILER_BYTES + 1).map_err(|err| {
                if err.kind() == io::ErrorKind::FileTooLarge {
                    As4Error::new(
                        As4FailureKind::LimitExceeded,
                        "CXML_AS4_LIMIT_PAYLOAD_BYTES",
                    )
                } else {
                    As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_INVALID_GZIP")
                }
            })?;
            remaining = self.filled.saturating_sub(self.pos);
            if remaining > TRAILER_BYTES {
                return Err(As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_GZIP_TRAILING_DATA",
                ));
            }
        }
        if remaining < TRAILER_BYTES {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRUNCATED_TRAILER",
            ));
        }
        if remaining > TRAILER_BYTES {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_TRAILING_DATA",
            ));
        }
        let trailer = self
            .buf
            .get(self.pos..self.pos + TRAILER_BYTES)
            .ok_or_else(|| {
                As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_GZIP_TRUNCATED_TRAILER",
                )
            })?;
        let crc_bytes: [u8; 4] = trailer
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_GZIP_TRUNCATED_TRAILER",
                )
            })?;
        let isize_bytes: [u8; 4] = trailer
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                As4Error::new(
                    As4FailureKind::InvalidInput,
                    "CXML_AS4_GZIP_TRUNCATED_TRAILER",
                )
            })?;
        self.pos = self.filled;
        let actual_crc = u32::from_le_bytes(crc_bytes);
        let actual_isize = u32::from_le_bytes(isize_bytes);
        if actual_crc != expected_crc {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_CRC_MISMATCH",
            ));
        }
        if actual_isize != expected_isize {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_GZIP_ISIZE_MISMATCH",
            ));
        }
        Ok(())
    }
}

impl<R: Read> Read for TrailerHoldbackReader<'_, R> {
    fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
        if dest.is_empty() {
            return Ok(0);
        }
        let mut avail = self.filled.saturating_sub(self.pos);
        while avail <= TRAILER_BYTES && !self.eof {
            let _ = self.fill(TRAILER_BYTES + 1)?;
            avail = self.filled.saturating_sub(self.pos);
        }
        let releasable = avail.saturating_sub(TRAILER_BYTES);
        if releasable == 0 {
            return Ok(0);
        }
        let take = releasable.min(dest.len());
        if let (Some(src), Some(dst)) = (
            self.buf.get(self.pos..self.pos + take),
            dest.get_mut(..take),
        ) {
            dst.copy_from_slice(src);
        }
        self.pos = self.pos.saturating_add(take);
        self.deflate_fed = self.deflate_fed.saturating_add(take as u64);
        Ok(take)
    }
}

impl<R: Read> Drop for TrailerHoldbackReader<'_, R> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

struct BoundedWriter<'a, W: Write> {
    inner: &'a mut W,
    written: usize,
    max_bytes: usize,
}

impl<W: Write> BoundedWriter<'_, W> {
    fn write_all_checked(&mut self, data: &[u8]) -> Result<(), As4Error> {
        let next = self.written.checked_add(data.len()).ok_or_else(|| {
            As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PAYLOAD_BYTES",
            )
        })?;
        if next > self.max_bytes {
            return Err(As4Error::new(
                As4FailureKind::LimitExceeded,
                "CXML_AS4_LIMIT_PAYLOAD_BYTES",
            ));
        }
        self.inner
            .write_all(data)
            .map_err(|_| As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_GZIP_FAILED"))?;
        self.written = next;
        Ok(())
    }
}

impl<W: Write> Write for BoundedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self
            .written
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::FileTooLarge, "limit exceeded"))?;
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "compressed output limit exceeded",
            ));
        }
        self.inner.write_all(buf)?;
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ScrubbedWriter<'a> {
    buf: &'a mut ScrubbedBuf,
}

impl Write for ScrubbedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn map_write_error(err: io::Error) -> As4Error {
    if err.kind() == io::ErrorKind::FileTooLarge {
        As4Error::new(
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
        )
    } else {
        As4Error::new(As4FailureKind::InvalidInput, "CXML_AS4_GZIP_FAILED")
    }
}
