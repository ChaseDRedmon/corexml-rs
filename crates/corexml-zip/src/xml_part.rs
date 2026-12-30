//! Bounded XML part reader & writer over ZIP/OPC entries (`XmlZipXmlPartReader` and
//! `XmlZipXmlPartWriter`) ported from `CoreXml.Packaging.Zip`.

use std::fmt;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use zeroize::Zeroizing;

use crate::error::{ZipError, ZipFailureKind};
use crate::zip_reader::BoundedZipEntryReader;
use crate::zip_writer::XmlZipPackageWriter;

const STREAM_CHUNK_LEN: usize = 16 * 1024;

/// Bounded UTF-8 XML part reader backed by [`BoundedZipEntryReader`] and zero-on-drop memory.
///
/// Enforces live decompression ratio & byte caps, verifies IEEE CRC-32 before exposing XML
/// tokens, and unconditionally disables DTD processing (`allow_dtd = false`).
pub struct XmlZipXmlPartReader<'a> {
    _marker: std::marker::PhantomData<&'a [u8]>,
    xml_buf: ScrubbedBuf,
    events: Vec<XmlEvent>,
    cursor: usize,
    bytes_decompressed: u64,
}

impl fmt::Debug for XmlZipXmlPartReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlZipXmlPartReader")
            .field("bytes_decompressed", &self.bytes_decompressed)
            .field("cursor", &self.cursor)
            .field("event_count", &self.events.len())
            .finish()
    }
}

impl<'a> XmlZipXmlPartReader<'a> {
    pub(crate) fn new(
        mut entry_reader: BoundedZipEntryReader<'a>,
        mut reader_opts: Utf8XmlReaderOptions,
        max_entry_bytes: u64,
    ) -> Result<Self, ZipError> {
        reader_opts.allow_dtd = false;
        reader_opts.zero_buffers_on_drop = true;
        let cap_bytes = usize::try_from(max_entry_bytes)
            .unwrap_or(usize::MAX)
            .min(reader_opts.max_document_bytes);

        let mut xml_buf = ScrubbedBuf::with_capacity(cap_bytes.min(64 * 1024));
        let mut scratch = Zeroizing::new([0u8; STREAM_CHUNK_LEN]);
        loop {
            let n = entry_reader.read_chunk(&mut scratch[..])?;
            if n == 0 {
                break;
            }
            if xml_buf.len().saturating_add(n) > cap_bytes {
                return Err(ZipError::new(
                    ZipFailureKind::LimitExceeded,
                    "CXML_ZIP_XML_PART_LIMIT",
                ));
            }
            if let Some(chunk) = scratch.get(..n) {
                xml_buf.extend_from_slice(chunk);
            }
        }
        let bytes_decompressed = entry_reader.bytes_read();

        let mut reader = Utf8XmlReader::new(xml_buf.as_slice(), reader_opts)?;
        let mut events = Vec::new();
        while let Some(ev) = reader.read_event()? {
            events.push(ev);
        }

        Ok(Self {
            _marker: std::marker::PhantomData,
            xml_buf,
            events,
            cursor: 0,
            bytes_decompressed,
        })
    }

    /// Returns the next validated [`XmlEvent`], or `None` at end of part.
    pub fn read_event(&mut self) -> Result<Option<XmlEvent>, ZipError> {
        let Some(ev) = self.events.get(self.cursor).cloned() else {
            return Ok(None);
        };
        self.cursor = self.cursor.saturating_add(1);
        Ok(Some(ev))
    }

    /// Returns total decompressed UTF-8 bytes verified from the ZIP entry.
    #[must_use]
    pub const fn bytes_decompressed(&self) -> u64 {
        self.bytes_decompressed
    }

    /// Returns the verified raw UTF-8 XML bytes (scrubbed on drop).
    #[must_use]
    pub fn raw_xml_bytes(&self) -> &[u8] {
        self.xml_buf.as_slice()
    }

    /// Consumes the reader after CRC-32 and XML well-formedness verification.
    pub fn finish_verify(self) -> Result<u64, ZipError> {
        Ok(self.bytes_decompressed)
    }
}

/// Bounded UTF-8 XML part writer wrapping [`Utf8XmlWriter`] directly into an
/// [`XmlZipPackageWriter`] entry with zero-on-drop staging memory.
pub struct XmlZipXmlPartWriter<'a> {
    zip: &'a mut XmlZipPackageWriter,
    entry_name: String,
    deflate: bool,
    writer: Utf8XmlWriter,
}

impl fmt::Debug for XmlZipXmlPartWriter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlZipXmlPartWriter")
            .field("entry_name", &self.entry_name)
            .field("deflate", &self.deflate)
            .finish()
    }
}

impl<'a> XmlZipXmlPartWriter<'a> {
    pub(crate) fn new(
        zip: &'a mut XmlZipPackageWriter,
        entry_name: String,
        mut writer_opts: Utf8XmlWriterOptions,
        deflate: bool,
    ) -> Self {
        writer_opts.zero_buffers_on_drop = true;
        writer_opts.validate_names = true;
        writer_opts.prevent_breakouts = true;
        Self {
            zip,
            entry_name,
            deflate,
            writer: Utf8XmlWriter::new(writer_opts),
        }
    }

    /// Writes an XML 1.0 UTF-8 declaration (`<?xml version="1.0" encoding="utf-8"?>`).
    pub fn write_xml_decl(&mut self) -> Result<(), ZipError> {
        self.writer
            .write_xml_declaration(Some("utf-8"), None)
            .map_err(ZipError::from)
    }

    /// Writes a start element tag.
    pub fn write_start_element(&mut self, name: &str) -> Result<(), ZipError> {
        self.writer
            .write_start_element(name)
            .map_err(ZipError::from)
    }

    /// Writes an attribute on the currently open start element.
    pub fn write_attribute(&mut self, name: &str, value: &str) -> Result<(), ZipError> {
        self.writer
            .write_attribute(name, value)
            .map_err(ZipError::from)
    }

    /// Writes escaped text content.
    pub fn write_text(&mut self, text: &str) -> Result<(), ZipError> {
        self.writer.write_text(text).map_err(ZipError::from)
    }

    /// Writes an XML comment (with breakout protection).
    pub fn write_comment(&mut self, comment: &str) -> Result<(), ZipError> {
        self.writer.write_comment(comment).map_err(ZipError::from)
    }

    /// Writes a processing instruction (with breakout protection).
    pub fn write_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> Result<(), ZipError> {
        self.writer
            .write_processing_instruction(target, data)
            .map_err(ZipError::from)
    }

    /// Closes the current element.
    pub fn write_end_element(&mut self) -> Result<(), ZipError> {
        self.writer.write_end_element().map_err(ZipError::from)
    }

    /// Completes XML well-formedness checks, compresses/writes the entry into the parent
    /// [`XmlZipPackageWriter`], and returns the uncompressed UTF-8 byte count.
    pub fn finish(self) -> Result<u64, ZipError> {
        let buf = self.writer.finish().map_err(ZipError::from)?;
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        self.zip
            .write_xml_entry(&self.entry_name, buf.as_slice(), self.deflate)?;
        Ok(len)
    }
}
