//! Bounded pure-Rust ZIP writer supporting stored-first `mimetype` (OCF/ODF/ASiC) and raw Deflate.

use std::collections::HashSet;
use std::io::Write as _;

use corexml_core::{ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriterOptions};
use flate2::Compression;
use flate2::write::DeflateEncoder;

use crate::crc32::crc32_ieee;
use crate::error::{ZipError, ZipFailureKind};
use crate::limits::XmlZipPackageLimits;
use crate::path::{validate_zip_entry_path, zip_collision_key};
use crate::xml_part::XmlZipXmlPartWriter;

const LFH_SIG: u32 = 0x0403_4B50;
const CDH_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const VERSION_NEEDED: u16 = 20;
const VERSION_MADE_BY: u16 = 0x0314;

#[derive(Debug)]
struct WrittenEntry {
    name: String,
    method: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    local_offset: u32,
}

/// Hardened ZIP writer enforcing path validation, duplicate/case-collision rejection, and
/// spec-compliant stored-first `mimetype` emission.
#[derive(Debug)]
pub struct XmlZipPackageWriter {
    limits: XmlZipPackageLimits,
    buf: ScrubbedBuf,
    entries: Vec<WrittenEntry>,
    seen_keys: HashSet<String>,
}

impl XmlZipPackageWriter {
    /// Creates a new writer enforcing `limits`.
    pub fn new(limits: XmlZipPackageLimits) -> Result<Self, ZipError> {
        limits.validate()?;
        Ok(Self {
            limits,
            buf: ScrubbedBuf::with_capacity(4096),
            entries: Vec::new(),
            seen_keys: HashSet::new(),
        })
    }

    /// Writes entry `#0` at local header offset `0`, compression method `0` (stored), zero extra
    /// fields, and no data descriptor (OCF / ODF / ASiC `mimetype` requirement).
    pub fn write_stored_first_entry(&mut self, name: &str, content: &[u8]) -> Result<(), ZipError> {
        if !self.entries.is_empty() || !self.buf.is_empty() {
            return Err(ZipError::new(
                ZipFailureKind::InvalidStoredFirstEntry,
                "CXML_ZIP_STORED_NOT_FIRST",
            ));
        }
        self.write_entry(name, content, false)
    }

    /// Writes an entry using either Stored (`deflate = false`) or Raw Deflate (`deflate = true`).
    pub fn write_entry(
        &mut self,
        name: &str,
        content: &[u8],
        deflate: bool,
    ) -> Result<(), ZipError> {
        let is_dir = validate_zip_entry_path(name, &self.limits)?;
        if is_dir && !content.is_empty() {
            return Err(ZipError::new(
                ZipFailureKind::InvalidArchive,
                "CXML_ZIP_NONEMPTY_DIR",
            ));
        }
        if self.entries.len() >= self.limits.max_entries {
            return Err(ZipError::new(
                ZipFailureKind::LimitExceeded,
                "CXML_ZIP_LIMIT_ENTRIES",
            ));
        }
        let ckey = zip_collision_key(name);
        if !self.seen_keys.insert(ckey) {
            return Err(ZipError::new(
                ZipFailureKind::DuplicateEntry,
                "CXML_ZIP_DUP_ENTRY",
            ));
        }
        if u64::try_from(content.len()).unwrap_or(u64::MAX) > self.limits.max_entry_bytes {
            return Err(ZipError::new(
                ZipFailureKind::LimitExceeded,
                "CXML_ZIP_LIMIT_ENTRY",
            ));
        }
        let local_offset = u32::try_from(self.buf.len()).map_err(|_| {
            ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_ARCHIVE_TOO_LARGE")
        })?;
        let crc = crc32_ieee(content);
        let (method, payload) = if deflate && !is_dir {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(content).map_err(|_| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DEFLATE_ERR")
            })?;
            let compressed = enc.finish().map_err(|_| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DEFLATE_ERR")
            })?;
            (METHOD_DEFLATE, compressed)
        } else {
            (METHOD_STORED, content.to_vec())
        };
        let comp_size = u32::try_from(payload.len()).map_err(|_| {
            ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_ENTRY_TOO_LARGE")
        })?;
        let uncomp_size = u32::try_from(content.len()).map_err(|_| {
            ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_ENTRY_TOO_LARGE")
        })?;
        let name_len = u16::try_from(name.len())
            .map_err(|_| ZipError::new(ZipFailureKind::InvalidPath, "CXML_ZIP_PATH_LEN"))?;

        push_u32_le(&mut self.buf, LFH_SIG);
        push_u16_le(&mut self.buf, VERSION_NEEDED);
        push_u16_le(&mut self.buf, 0x0800); // UTF-8 filename flag (no data descriptor)
        push_u16_le(&mut self.buf, method);
        push_u16_le(&mut self.buf, 0); // mod time
        push_u16_le(&mut self.buf, 0x5421); // mod date
        push_u32_le(&mut self.buf, crc);
        push_u32_le(&mut self.buf, comp_size);
        push_u32_le(&mut self.buf, uncomp_size);
        push_u16_le(&mut self.buf, name_len);
        push_u16_le(&mut self.buf, 0); // zero extra field bytes
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.extend_from_slice(&payload);

        self.entries.push(WrittenEntry {
            name: name.to_owned(),
            method,
            crc32: crc,
            comp_size,
            uncomp_size,
            local_offset,
        });
        Ok(())
    }

    /// Opens a streaming [`XmlZipXmlPartWriter`] targeting entry `name` (validates path up front).
    pub fn open_xml_part_writer(
        &mut self,
        name: &str,
        writer_opts: Utf8XmlWriterOptions,
        deflate: bool,
    ) -> Result<XmlZipXmlPartWriter<'_>, ZipError> {
        let is_dir = validate_zip_entry_path(name, &self.limits)?;
        if is_dir {
            return Err(ZipError::new(
                ZipFailureKind::InvalidPath,
                "CXML_ZIP_XML_DIR_PATH",
            ));
        }
        Ok(XmlZipXmlPartWriter::new(
            self,
            name.to_owned(),
            writer_opts,
            deflate,
        ))
    }

    /// Validates DTD-prohibited well-formedness and writes an XML entry.
    pub fn write_xml_entry(
        &mut self,
        name: &str,
        xml_utf8: &[u8],
        deflate: bool,
    ) -> Result<(), ZipError> {
        let opts = Utf8XmlReaderOptions {
            allow_dtd: false,
            max_document_bytes: usize::try_from(self.limits.max_entry_bytes)
                .unwrap_or(16 * 1024 * 1024),
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(xml_utf8, opts)?;
        while reader.read_event()?.is_some() {}
        self.write_entry(name, xml_utf8, deflate)
    }

    /// Finalizes the Central Directory and EOCD record, returning the archive in zero-on-drop memory.
    pub fn finish(mut self) -> Result<ScrubbedBuf, ZipError> {
        let cd_offset = u32::try_from(self.buf.len()).map_err(|_| {
            ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_ARCHIVE_TOO_LARGE")
        })?;
        for e in &self.entries {
            let name_len = u16::try_from(e.name.len())
                .map_err(|_| ZipError::new(ZipFailureKind::InvalidPath, "CXML_ZIP_PATH_LEN"))?;
            let ext_attr = if e.name.ends_with('/') {
                0x41ED_0010u32
            } else {
                0x81A4_0000u32
            };
            push_u32_le(&mut self.buf, CDH_SIG);
            push_u16_le(&mut self.buf, VERSION_MADE_BY);
            push_u16_le(&mut self.buf, VERSION_NEEDED);
            push_u16_le(&mut self.buf, 0x0800);
            push_u16_le(&mut self.buf, e.method);
            push_u16_le(&mut self.buf, 0);
            push_u16_le(&mut self.buf, 0x5421);
            push_u32_le(&mut self.buf, e.crc32);
            push_u32_le(&mut self.buf, e.comp_size);
            push_u32_le(&mut self.buf, e.uncomp_size);
            push_u16_le(&mut self.buf, name_len);
            push_u16_le(&mut self.buf, 0);
            push_u16_le(&mut self.buf, 0);
            push_u16_le(&mut self.buf, 0);
            push_u16_le(&mut self.buf, 0);
            push_u32_le(&mut self.buf, ext_attr);
            push_u32_le(&mut self.buf, e.local_offset);
            self.buf.extend_from_slice(e.name.as_bytes());
        }
        let cd_size = u32::try_from(self.buf.len().saturating_sub(cd_offset as usize))
            .map_err(|_| ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_CD_TOO_LARGE"))?;
        let count = u16::try_from(self.entries.len())
            .map_err(|_| ZipError::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_LIMIT_ENTRIES"))?;
        push_u32_le(&mut self.buf, EOCD_SIG);
        push_u16_le(&mut self.buf, 0);
        push_u16_le(&mut self.buf, 0);
        push_u16_le(&mut self.buf, count);
        push_u16_le(&mut self.buf, count);
        push_u32_le(&mut self.buf, cd_size);
        push_u32_le(&mut self.buf, cd_offset);
        push_u16_le(&mut self.buf, 0);
        Ok(self.buf)
    }
}

fn push_u16_le(buf: &mut ScrubbedBuf, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_le(buf: &mut ScrubbedBuf, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
