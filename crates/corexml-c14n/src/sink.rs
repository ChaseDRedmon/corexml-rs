//! Bounded zero-on-reuse streaming sink abstraction for canonical UTF-8 byte output.

use corexml_core::{ScrubbedBuf, XmlProcessingError, XmlProcessingFailureKind};

const CHUNK_CAPACITY: usize = 4096;

/// Streaming destination receiving canonical UTF-8 XML bytes (such as a buffer or digest hasher).
pub trait CanonicalSink {
    /// Writes a contiguous chunk of canonical UTF-8 bytes into the sink.
    fn write_canonical_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError>;
}

impl CanonicalSink for ScrubbedBuf {
    fn write_canonical_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Chunk-buffered, byte-capped wrapper that scrubs its staging buffer on every flush and on drop.
#[derive(Debug)]
pub(crate) struct BoundedCanonicalSink<'a, S: CanonicalSink> {
    inner: &'a mut S,
    chunk: ScrubbedBuf,
    max_bytes: usize,
    total_written: usize,
}

impl<'a, S: CanonicalSink> BoundedCanonicalSink<'a, S> {
    #[must_use]
    pub(crate) fn new(inner: &'a mut S, max_bytes: usize) -> Self {
        Self {
            inner,
            chunk: ScrubbedBuf::with_capacity(CHUNK_CAPACITY),
            max_bytes,
            total_written: 0,
        }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), XmlProcessingError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let next_total = self.total_written.checked_add(bytes.len()).ok_or_else(|| {
            XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MaxSizeExceeded,
                "Maximum expanded canonical byte output exceeded.",
            )
        })?;
        if next_total > self.max_bytes {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MaxSizeExceeded,
                "Maximum expanded canonical byte output exceeded.",
            ));
        }
        self.total_written = next_total;

        if self.chunk.len().saturating_add(bytes.len()) > CHUNK_CAPACITY {
            self.flush_chunk()?;
        }
        if bytes.len() >= CHUNK_CAPACITY {
            self.inner.write_canonical_bytes(bytes)?;
        } else {
            self.chunk.extend_from_slice(bytes);
        }
        Ok(())
    }

    pub(crate) fn write_byte(&mut self, b: u8) -> Result<(), XmlProcessingError> {
        self.write_bytes(&[b])
    }

    pub(crate) fn flush(&mut self) -> Result<usize, XmlProcessingError> {
        self.flush_chunk()?;
        Ok(self.total_written)
    }

    fn flush_chunk(&mut self) -> Result<(), XmlProcessingError> {
        if !self.chunk.is_empty() {
            let res = self.inner.write_canonical_bytes(self.chunk.as_slice());
            self.chunk.scrub_clear();
            res?;
        }
        Ok(())
    }
}

impl<S: CanonicalSink> Drop for BoundedCanonicalSink<'_, S> {
    fn drop(&mut self) {
        self.chunk.scrub_clear();
    }
}
