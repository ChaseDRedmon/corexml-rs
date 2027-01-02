//! Streaming RFC 8878 Zstandard encoder/decoder with incremental byte/ratio caps, window-log
//! bounds, scrubbed 16 KiB scratch buffers, and RFC 9842 `dcz` support.

use std::io::{Cursor, Read, Write};

use corexml_core::ScrubbedBuf;
use corexml_serialization::{
    XmlDeserialize, XmlSerialize, XmlSerializerOptions, from_xml_bytes, to_xml_bytes,
};
use zeroize::Zeroizing;

use crate::dictionary::ZstdXmlDictionary;
use crate::error::{CompressionError, CompressionFailureKind};
use crate::limits::ZstdXmlLimits;

const SCRATCH_LEN: usize = 16 * 1024;
const RATIO_MIN_BYTES: u64 = 1024;

/// Compresses `plaintext` into a single RFC 8878 Zstandard frame (or RFC 9842 `dcz` stream when
/// an HTTP dictionary is supplied).
pub fn compress_zstd_xml(
    plaintext: &[u8],
    dictionary: Option<&ZstdXmlDictionary>,
    limits: &ZstdXmlLimits,
) -> Result<ScrubbedBuf, CompressionError> {
    limits.validate()?;
    if plaintext.is_empty() {
        return Err(CompressionError::new(
            CompressionFailureKind::InvalidInput,
            "CXML_ZSTD_EMPTY_INPUT",
        ));
    }
    if u64::try_from(plaintext.len()).unwrap_or(u64::MAX) > limits.max_decompressed_bytes {
        return Err(CompressionError::new(
            CompressionFailureKind::LimitExceeded,
            "CXML_ZSTD_LIMIT_INPUT",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(plaintext.len().min(4096));
    if let Some(hdr) = dictionary.and_then(ZstdXmlDictionary::rfc9842_header) {
        out.extend_from_slice(hdr);
    }
    let mut writer = ZstdXmlStreamWriter::new(&mut out, dictionary, limits)?;
    writer.write_all(plaintext).map_err(|_| {
        CompressionError::new(CompressionFailureKind::CorruptStream, "CXML_ZSTD_WRITE")
    })?;
    let _ = writer.finish()?;
    Ok(out)
}

/// Decompresses single or concatenated RFC 8878 Zstandard frames (or RFC 9842 `dcz` stream when
/// an HTTP dictionary is supplied) into zero-on-drop memory under `limits`.
pub fn decompress_zstd_xml(
    compressed: &[u8],
    dictionary: Option<&ZstdXmlDictionary>,
    limits: &ZstdXmlLimits,
) -> Result<ScrubbedBuf, CompressionError> {
    limits.validate()?;
    if compressed.is_empty() {
        return Err(CompressionError::new(
            CompressionFailureKind::CorruptStream,
            "CXML_ZSTD_EMPTY_FRAME",
        ));
    }
    let comp_len = u64::try_from(compressed.len()).unwrap_or(u64::MAX);
    if comp_len > limits.max_compressed_bytes {
        return Err(CompressionError::new(
            CompressionFailureKind::LimitExceeded,
            "CXML_ZSTD_LIMIT_COMPRESSED",
        ));
    }
    let payload = if let Some(dict) = dictionary
        && dict.rfc9842_header().is_some()
    {
        dict.strip_and_verify_rfc9842_header(compressed)?
    } else {
        compressed
    };
    if payload.is_empty() {
        return Err(CompressionError::new(
            CompressionFailureKind::CorruptStream,
            "CXML_ZSTD_EMPTY_FRAME",
        ));
    }
    let mut reader =
        ZstdXmlStreamReader::new(Cursor::new(payload), dictionary, comp_len, limits.clone())?;
    reader.read_to_scrubbed_buf()
}

/// Serializes and compresses a [`XmlSerialize`] value.
pub fn compress_typed_xml<T: XmlSerialize>(
    value: &T,
    serializer_opts: &XmlSerializerOptions,
    dictionary: Option<&ZstdXmlDictionary>,
    limits: &ZstdXmlLimits,
) -> Result<ScrubbedBuf, CompressionError> {
    let xml = to_xml_bytes(value, serializer_opts)?;
    compress_zstd_xml(xml.as_slice(), dictionary, limits)
}

/// Decompresses and deserializes a [`XmlDeserialize`] value.
pub fn decompress_typed_xml<T: XmlDeserialize>(
    compressed: &[u8],
    serializer_opts: &XmlSerializerOptions,
    dictionary: Option<&ZstdXmlDictionary>,
    limits: &ZstdXmlLimits,
) -> Result<T, CompressionError> {
    let xml = decompress_zstd_xml(compressed, dictionary, limits)?;
    from_xml_bytes::<T>(xml.as_slice(), serializer_opts).map_err(CompressionError::from)
}

/// Streaming Zstandard XML encoder writing directly into `W`.
pub struct ZstdXmlStreamWriter<W: Write> {
    inner: zstd::stream::write::Encoder<'static, W>,
    faulted: bool,
}

impl<W: Write> std::fmt::Debug for ZstdXmlStreamWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstdXmlStreamWriter")
            .field("faulted", &self.faulted)
            .finish()
    }
}

impl<W: Write> ZstdXmlStreamWriter<W> {
    /// Creates a streaming Zstandard encoder with optional dictionary.
    pub fn new(
        writer: W,
        dictionary: Option<&ZstdXmlDictionary>,
        limits: &ZstdXmlLimits,
    ) -> Result<Self, CompressionError> {
        limits.validate()?;
        let inner = if let Some(dict) = dictionary {
            zstd::stream::write::Encoder::with_dictionary(
                writer,
                limits.compression_level,
                dict.as_bytes(),
            )
        } else {
            zstd::stream::write::Encoder::new(writer, limits.compression_level)
        }
        .map_err(|_| {
            CompressionError::new(CompressionFailureKind::InvalidInput, "CXML_ZSTD_ENC_INIT")
        })?;
        Ok(Self {
            inner,
            faulted: false,
        })
    }

    /// Returns `true` if an earlier write or flush failed and latched this encoder.
    #[must_use]
    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Completes the Zstandard frame and returns the inner writer.
    pub fn finish(self) -> Result<W, CompressionError> {
        if self.faulted {
            return Err(CompressionError::new(
                CompressionFailureKind::CorruptStream,
                "CXML_ZSTD_ENC_FINISH",
            ));
        }
        self.inner.finish().map_err(|_| {
            CompressionError::new(
                CompressionFailureKind::CorruptStream,
                "CXML_ZSTD_ENC_FINISH",
            )
        })
    }
}

impl<W: Write> Write for ZstdXmlStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.faulted {
            return Err(std::io::Error::other("ZstdXmlStreamWriter is faulted"));
        }
        match self.inner.write(buf) {
            Ok(n) => Ok(n),
            Err(err) => {
                self.faulted = true;
                Err(err)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.faulted {
            return Err(std::io::Error::other("ZstdXmlStreamWriter is faulted"));
        }
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(err) => {
                self.faulted = true;
                Err(err)
            }
        }
    }
}

struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
    max_bytes: u64,
    limit_exceeded: bool,
}

impl<R> CountingReader<R> {
    const fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_bytes,
            limit_exceeded: false,
        }
    }

    const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    const fn limit_exceeded(&self) -> bool {
        self.limit_exceeded
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let next = self
                .bytes_read
                .checked_add(u64::try_from(n).unwrap_or(u64::MAX));
            if next.is_none_or(|total| total > self.max_bytes) {
                self.limit_exceeded = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "compressed stream exceeded max_compressed_bytes",
                ));
            }
            if let Some(total) = next {
                self.bytes_read = total;
            }
        }
        Ok(n)
    }
}

/// Bounded streaming Zstandard XML decoder reading through 16 KiB zeroized scratch buffers.
pub struct ZstdXmlStreamReader<R: Read> {
    inner: zstd::stream::read::Decoder<'static, std::io::BufReader<CountingReader<R>>>,
    limits: ZstdXmlLimits,
    compressed_hint: Option<u64>,
    total_out: u64,
}

impl<R: Read> std::fmt::Debug for ZstdXmlStreamReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstdXmlStreamReader")
            .field("total_out", &self.total_out)
            .field(
                "compressed_read",
                &self.inner.get_ref().get_ref().bytes_read(),
            )
            .finish()
    }
}

impl<R: Read> ZstdXmlStreamReader<R> {
    /// Creates a bounded streaming decoder honoring `limits.max_window_log2`,
    /// `limits.max_compressed_bytes`, and live compression-ratio caps based on actual compressed
    /// bytes read from `reader`.
    pub fn new(
        reader: R,
        dictionary: Option<&ZstdXmlDictionary>,
        compressed_hint: u64,
        limits: ZstdXmlLimits,
    ) -> Result<Self, CompressionError> {
        limits.validate()?;
        let counting = CountingReader::new(reader, limits.max_compressed_bytes);
        let mut inner = if let Some(dict) = dictionary {
            zstd::stream::read::Decoder::with_dictionary(
                std::io::BufReader::new(counting),
                dict.as_bytes(),
            )
        } else {
            zstd::stream::read::Decoder::new(counting)
        }
        .map_err(|_| {
            CompressionError::new(CompressionFailureKind::InvalidInput, "CXML_ZSTD_DEC_INIT")
        })?;
        inner.window_log_max(limits.max_window_log2).map_err(|_| {
            CompressionError::new(CompressionFailureKind::InvalidInput, "CXML_ZSTD_WINDOW_LOG")
        })?;
        Ok(Self {
            inner,
            limits,
            compressed_hint: (compressed_hint > 0).then_some(compressed_hint),
            total_out: 0,
        })
    }

    /// Reads the entire stream (including concatenated frames) into a [`ScrubbedBuf`],
    /// aborting immediately if compressed-byte, decompressed-byte, or live compression ratio
    /// limits are exceeded.
    pub fn read_to_scrubbed_buf(&mut self) -> Result<ScrubbedBuf, CompressionError> {
        let mut out = ScrubbedBuf::with_capacity(
            usize::try_from(self.limits.max_decompressed_bytes.min(16 * 1024)).unwrap_or(4096),
        );
        let mut scratch = Zeroizing::new([0u8; SCRATCH_LEN]);
        loop {
            let n = match self.inner.read(&mut scratch[..]) {
                Ok(n) => n,
                Err(_) => {
                    if self.inner.get_ref().get_ref().limit_exceeded() {
                        return Err(CompressionError::new(
                            CompressionFailureKind::LimitExceeded,
                            "CXML_ZSTD_LIMIT_COMPRESSED",
                        ));
                    }
                    return Err(CompressionError::new(
                        CompressionFailureKind::CorruptStream,
                        "CXML_ZSTD_DECODE",
                    ));
                }
            };
            if n == 0 {
                break;
            }
            let chunk = scratch.get(..n).unwrap_or(&[]);
            self.total_out = self.total_out.checked_add(n as u64).ok_or_else(|| {
                CompressionError::new(
                    CompressionFailureKind::DecompressionBomb,
                    "CXML_ZSTD_BOMB_SIZE",
                )
            })?;
            if self.total_out > self.limits.max_decompressed_bytes {
                return Err(CompressionError::new(
                    CompressionFailureKind::DecompressionBomb,
                    "CXML_ZSTD_BOMB_SIZE",
                ));
            }
            let actual_compressed = self.inner.get_ref().get_ref().bytes_read().max(1);
            let ratio_denom = match self.compressed_hint {
                Some(hint) => actual_compressed.min(hint).max(1),
                None => actual_compressed,
            };
            if self.total_out > RATIO_MIN_BYTES
                && (self.total_out as f64)
                    > (ratio_denom as f64) * self.limits.max_compression_ratio
            {
                return Err(CompressionError::new(
                    CompressionFailureKind::DecompressionBomb,
                    "CXML_ZSTD_BOMB_RATIO",
                ));
            }
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
}
