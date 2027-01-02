//! Hardened pure-Rust ZIP reader enforcing ZIP64 parsing, span disjointness, CD overlap checks,
//! path confinement, symlink checks, duplicate/case-collision rejection, stored-first `mimetype`
//! validation, live bomb defenses, and streaming [`BoundedZipEntryReader`] extraction.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read as _};

use corexml_core::{ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions};
use flate2::read::DeflateDecoder;
use zeroize::Zeroizing;

use crate::crc32::Crc32Hasher;
use crate::error::{ZipError, ZipFailureKind};
use crate::limits::XmlZipPackageLimits;
use crate::path::{validate_zip_entry_path, zip_collision_key};
use crate::xml_part::XmlZipXmlPartReader;

const EOCD_SIG: u32 = 0x0605_4B50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4B50;
const CDH_SIG: u32 = 0x0201_4B50;
const LFH_SIG: u32 = 0x0403_4B50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const UNIX_FILE_TYPE_MASK: u32 = 0xF000;
const UNIX_SYMLINK_MODE: u32 = 0xA000;
const MAX_EOCD_SEARCH: usize = 65_557;
const ZIP64_LOCATOR_SIZE: usize = 20;
const ZIP64_EOCD_MIN_SIZE: usize = 56;
const CHUNK_LEN: usize = 16 * 1024;
const RATIO_MIN_BYTES: u64 = 1024;

/// Metadata describing a validated ZIP archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    /// Entry index in central directory order.
    pub index: usize,
    /// Validated UTF-8 entry path.
    pub name: String,
    /// Compression method (`0` = stored, `8` = deflate).
    pub compression_method: u16,
    /// General-purpose bit flag from the central directory and local header.
    pub general_purpose_flag: u16,
    /// CRC-32 checksum recorded in central directory.
    pub crc32: u32,
    /// Compressed byte size recorded in central directory (including ZIP64 override).
    pub compressed_size: u64,
    /// Uncompressed byte size recorded in central directory (never trusted alone).
    pub declared_uncompressed_size: u64,
    /// Byte offset of the local file header (including ZIP64 override).
    pub local_header_offset: u64,
    /// Extra-field length from the local file header.
    pub local_extra_field_len: u16,
    /// True when the entry represents a zero-byte directory ending with `'/'`.
    pub is_directory: bool,
    data_start: usize,
    data_end: usize,
}

enum EntryStreamInner<'a> {
    Stored { slice: &'a [u8], pos: usize },
    Deflate(Box<DeflateDecoder<&'a [u8]>>),
}

/// Streaming bounded ZIP entry reader enforcing live per-entry byte caps, compression-ratio bomb
/// guards, and incremental IEEE CRC-32 verification at EOF without full-entry buffering.
pub struct BoundedZipEntryReader<'a> {
    inner: EntryStreamInner<'a>,
    crc: Crc32Hasher,
    expected_crc: u32,
    compressed_size: u64,
    max_entry_bytes: u64,
    max_compression_ratio: f64,
    bytes_read: u64,
    eof_verified: bool,
}

impl fmt::Debug for BoundedZipEntryReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedZipEntryReader")
            .field("bytes_read", &self.bytes_read)
            .field("max_entry_bytes", &self.max_entry_bytes)
            .field("eof_verified", &self.eof_verified)
            .finish()
    }
}

impl<'a> BoundedZipEntryReader<'a> {
    fn new(entry: &ZipEntryInfo, comp: &'a [u8], limits: &XmlZipPackageLimits) -> Self {
        let inner = if entry.compression_method == METHOD_STORED {
            EntryStreamInner::Stored {
                slice: comp,
                pos: 0,
            }
        } else {
            EntryStreamInner::Deflate(Box::new(DeflateDecoder::new(comp)))
        };
        Self {
            inner,
            crc: Crc32Hasher::new(),
            expected_crc: entry.crc32,
            compressed_size: entry.compressed_size,
            max_entry_bytes: limits.max_entry_bytes,
            max_compression_ratio: limits.max_compression_ratio,
            bytes_read: 0,
            eof_verified: false,
        }
    }

    /// Returns total decompressed bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Reads up to `dst.len()` decompressed bytes while enforcing byte caps, ratio caps, and
    /// verifying CRC-32 upon reaching EOF. Returns `Ok(0)` once EOF and CRC verification succeed.
    pub fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, ZipError> {
        if self.eof_verified || dst.is_empty() {
            return Ok(0);
        }

        let n = match &mut self.inner {
            EntryStreamInner::Stored { slice, pos } => {
                let rem = slice.get(*pos..).unwrap_or(&[]);
                let to_copy = rem.len().min(dst.len());
                if let (Some(src), Some(out)) = (rem.get(..to_copy), dst.get_mut(..to_copy)) {
                    out.copy_from_slice(src);
                }
                *pos = pos.saturating_add(to_copy);
                to_copy
            }
            EntryStreamInner::Deflate(decoder) => decoder.read(dst).map_err(|_| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DEFLATE_ERR")
            })?,
        };

        if n == 0 {
            if self.crc.finalize() != self.expected_crc {
                return Err(ZipError::new(
                    ZipFailureKind::CrcMismatch,
                    "CXML_ZIP_CRC_MISMATCH",
                ));
            }
            self.eof_verified = true;
            return Ok(0);
        }

        self.bytes_read = self
            .bytes_read
            .checked_add(n as u64)
            .ok_or_else(|| ZipError::new(ZipFailureKind::ZipBomb, "CXML_ZIP_BOMB_ENTRY"))?;
        if self.bytes_read > self.max_entry_bytes {
            return Err(ZipError::new(
                ZipFailureKind::ZipBomb,
                "CXML_ZIP_BOMB_ENTRY",
            ));
        }
        let comp_denom = self.compressed_size.max(1) as f64;
        if self.bytes_read > RATIO_MIN_BYTES
            && (self.bytes_read as f64) > comp_denom * self.max_compression_ratio
        {
            return Err(ZipError::new(
                ZipFailureKind::ZipBomb,
                "CXML_ZIP_BOMB_RATIO",
            ));
        }
        if let Some(chunk) = dst.get(..n) {
            self.crc.update(chunk);
        }
        Ok(n)
    }

    /// Drains any unread bytes and verifies the entry's CRC-32 and decompression limits.
    pub fn finish_verify(mut self) -> Result<u64, ZipError> {
        let mut scratch = Zeroizing::new([0u8; CHUNK_LEN]);
        while !self.eof_verified {
            let n = self.read_chunk(&mut scratch[..])?;
            if n == 0 {
                break;
            }
        }
        Ok(self.bytes_read)
    }
}

impl io::Read for BoundedZipEntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Hardened ZIP reader operating over caller-supplied archive bytes.
#[derive(Debug)]
pub struct XmlZipPackageReader<'a> {
    data: &'a [u8],
    limits: XmlZipPackageLimits,
    entries: Vec<ZipEntryInfo>,
    index_by_name: HashMap<String, usize>,
    total_read_bytes: u64,
}

impl<'a> XmlZipPackageReader<'a> {
    /// Parses and validates EOCD (including ZIP64 EOCD/Locator & extra fields), Central Directory,
    /// Local File Headers, entry paths, symlinks, duplicates/case-collisions, and byte-span
    /// disjointness.
    pub fn open(data: &'a [u8], limits: XmlZipPackageLimits) -> Result<Self, ZipError> {
        limits.validate()?;
        let (cd_offset, cd_size, entry_count) = find_and_parse_eocd(data)?;
        if entry_count > limits.max_entries {
            return Err(ZipError::new(
                ZipFailureKind::LimitExceeded,
                "CXML_ZIP_LIMIT_ENTRIES",
            ));
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CD_OVERFLOW"))?;
        let cd_slice = data
            .get(cd_offset..cd_end)
            .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CD_BOUNDS"))?;

        let mut cursor = 0usize;
        let mut entries = Vec::with_capacity(entry_count.min(256));
        let mut index_by_name = HashMap::with_capacity(entry_count.min(256));
        let mut collision_keys = HashSet::with_capacity(entry_count.min(256));
        let mut spans: Vec<(usize, usize)> =
            Vec::with_capacity(entry_count.min(256).saturating_add(1));
        spans.push((cd_offset, data.len()));

        for idx in 0..entry_count {
            if read_u32_le(cd_slice, cursor)? != CDH_SIG {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_BAD_CDH_SIG",
                ));
            }
            let version_made_by = read_u16_le(cd_slice, cursor.saturating_add(4))?;
            let gp_flag = read_u16_le(cd_slice, cursor.saturating_add(8))?;
            let method = read_u16_le(cd_slice, cursor.saturating_add(10))?;
            let crc32 = read_u32_le(cd_slice, cursor.saturating_add(16))?;
            let comp_size32 = read_u32_le(cd_slice, cursor.saturating_add(20))?;
            let uncomp_size32 = read_u32_le(cd_slice, cursor.saturating_add(24))?;
            let name_len = usize::from(read_u16_le(cd_slice, cursor.saturating_add(28))?);
            let extra_len = usize::from(read_u16_le(cd_slice, cursor.saturating_add(30))?);
            let comment_len = usize::from(read_u16_le(cd_slice, cursor.saturating_add(32))?);
            let ext_attrs = read_u32_le(cd_slice, cursor.saturating_add(38))?;
            let lfh_offset32 = read_u32_le(cd_slice, cursor.saturating_add(42))?;

            if gp_flag & FLAG_ENCRYPTED != 0 {
                return Err(ZipError::new(
                    ZipFailureKind::UnsupportedFeature,
                    "CXML_ZIP_ENCRYPTED",
                ));
            }
            if method != METHOD_STORED && method != METHOD_DEFLATE {
                return Err(ZipError::new(
                    ZipFailureKind::UnsupportedFeature,
                    "CXML_ZIP_BAD_METHOD",
                ));
            }

            let host_system = version_made_by >> 8;
            let unix_mode = ext_attrs >> 16;
            if (host_system == 3 || unix_mode != 0)
                && (unix_mode & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE
            {
                return Err(ZipError::new(
                    ZipFailureKind::SymlinkProhibited,
                    "CXML_ZIP_SYMLINK",
                ));
            }

            let name_start = cursor.saturating_add(46);
            let name_end = name_start.checked_add(name_len).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_NAME_OVERFLOW")
            })?;
            let extra_end = name_end.checked_add(extra_len).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CDH_OVERFLOW")
            })?;
            let next_cursor = extra_end.checked_add(comment_len).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CDH_OVERFLOW")
            })?;
            let name_bytes = cd_slice.get(name_start..name_end).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_NAME_BOUNDS")
            })?;
            let extra_bytes = cd_slice.get(name_end..extra_end).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_EXTRA_BOUNDS")
            })?;

            let mut comp_size = u64::from(comp_size32);
            let mut uncomp_size = u64::from(uncomp_size32);
            let mut lfh_offset = u64::from(lfh_offset32);
            if extra_len > 0
                && (comp_size32 == u32::MAX
                    || uncomp_size32 == u32::MAX
                    || lfh_offset32 == u32::MAX)
            {
                parse_zip64_extra_field(
                    extra_bytes,
                    &mut uncomp_size,
                    &mut comp_size,
                    &mut lfh_offset,
                )?;
            }

            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| ZipError::new(ZipFailureKind::InvalidPath, "CXML_ZIP_BAD_UTF8"))?
                .to_owned();
            let is_directory = validate_zip_entry_path(&name, &limits)?;
            let ckey = zip_collision_key(&name);
            if !collision_keys.insert(ckey) {
                return Err(ZipError::new(
                    ZipFailureKind::DuplicateEntry,
                    "CXML_ZIP_DUP_ENTRY",
                ));
            }
            if is_directory
                && (method != METHOD_STORED
                    || comp_size != 0
                    || uncomp_size != 0
                    || (gp_flag & FLAG_DATA_DESCRIPTOR) != 0)
            {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_NONEMPTY_DIR",
                ));
            }
            if comp_size > limits.max_total_bytes || uncomp_size > limits.max_entry_bytes {
                return Err(ZipError::new(
                    ZipFailureKind::LimitExceeded,
                    "CXML_ZIP_LIMIT_ENTRY",
                ));
            }

            let lfh_off = usize::try_from(lfh_offset).map_err(|_| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_LFH_OFFSET")
            })?;
            if read_u32_le(data, lfh_off)? != LFH_SIG {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_BAD_LFH_SIG",
                ));
            }
            let lfh_flag = read_u16_le(data, lfh_off.saturating_add(6))?;
            let lfh_method = read_u16_le(data, lfh_off.saturating_add(8))?;
            if lfh_flag & FLAG_ENCRYPTED != 0 || lfh_method != method {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_LFH_MISMATCH",
                ));
            }
            if is_directory && (lfh_flag & FLAG_DATA_DESCRIPTOR) != 0 {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_DIR_DATA_DESC",
                ));
            }
            let lfh_name_len = usize::from(read_u16_le(data, lfh_off.saturating_add(26))?);
            let lfh_extra_len = read_u16_le(data, lfh_off.saturating_add(28))?;
            let lfh_name_start = lfh_off.saturating_add(30);
            let lfh_name_end = lfh_name_start.checked_add(lfh_name_len).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_LFH_OVERFLOW")
            })?;
            if data.get(lfh_name_start..lfh_name_end) != Some(name_bytes) {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_LFH_NAME_MISMATCH",
                ));
            }
            let data_start = lfh_name_end
                .checked_add(usize::from(lfh_extra_len))
                .ok_or_else(|| {
                    ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DATA_OVERFLOW")
                })?;
            let comp_usize = usize::try_from(comp_size).map_err(|_| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_SIZE_OVERFLOW")
            })?;
            let data_end = data_start.checked_add(comp_usize).ok_or_else(|| {
                ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DATA_OVERFLOW")
            })?;
            if data_end > data.len() {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidArchive,
                    "CXML_ZIP_DATA_BOUNDS",
                ));
            }
            if lfh_off < cd_end && data_end > cd_offset {
                return Err(ZipError::new(
                    ZipFailureKind::OverlappingEntrySpan,
                    "CXML_ZIP_CD_OVERLAP",
                ));
            }
            spans.push((lfh_off, data_end));
            if index_by_name.insert(name.clone(), idx).is_some() {
                return Err(ZipError::new(
                    ZipFailureKind::DuplicateEntry,
                    "CXML_ZIP_DUP_ENTRY",
                ));
            }
            entries.push(ZipEntryInfo {
                index: idx,
                name,
                compression_method: method,
                general_purpose_flag: gp_flag | lfh_flag,
                crc32,
                compressed_size: comp_size,
                declared_uncompressed_size: uncomp_size,
                local_header_offset: lfh_offset,
                local_extra_field_len: lfh_extra_len,
                is_directory,
                data_start,
                data_end,
            });
            cursor = next_cursor;
        }
        if cursor != cd_slice.len() {
            return Err(ZipError::new(
                ZipFailureKind::InvalidArchive,
                "CXML_ZIP_CD_TRAILING",
            ));
        }
        // Enforce strict span disjointness across all entries and central directory.
        spans.sort_unstable_by_key(|&(start, _)| start);
        for pair in spans.windows(2) {
            if let (Some(&(_, prev_end)), Some(&(cur_start, _))) = (pair.first(), pair.get(1))
                && cur_start < prev_end
            {
                return Err(ZipError::new(
                    ZipFailureKind::OverlappingEntrySpan,
                    "CXML_ZIP_OVERLAPPING_SPAN",
                ));
            }
        }

        Ok(Self {
            data,
            limits,
            entries,
            index_by_name,
            total_read_bytes: 0,
        })
    }

    /// Returns all validated entry descriptors in central directory order.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntryInfo] {
        &self.entries
    }

    /// Returns all validated directory entry paths (ending in `'/'`).
    #[must_use]
    pub fn directory_entries(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|e| e.is_directory)
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Returns the configured [`XmlZipPackageLimits`].
    #[must_use]
    pub const fn limits(&self) -> &XmlZipPackageLimits {
        &self.limits
    }

    /// Looks up metadata for `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&ZipEntryInfo> {
        let &idx = self.index_by_name.get(name)?;
        self.entries.get(idx)
    }

    /// Opens a streaming [`BoundedZipEntryReader`] for `name` enforcing live per-entry byte caps,
    /// compression-ratio bomb defenses, and incremental CRC-32 verification at EOF.
    pub fn open_entry_reader(&self, name: &str) -> Result<BoundedZipEntryReader<'a>, ZipError> {
        let entry = self
            .entry(name)
            .ok_or_else(|| ZipError::new(ZipFailureKind::EntryNotFound, "CXML_ZIP_NOT_FOUND"))?;
        let comp = self
            .data
            .get(entry.data_start..entry.data_end)
            .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_DATA_BOUNDS"))?;
        Ok(BoundedZipEntryReader::new(entry, comp, &self.limits))
    }

    /// Opens a streaming [`XmlZipXmlPartReader`] over `name` with DTDs hard-prohibited.
    pub fn open_xml_part_reader(
        &self,
        name: &str,
        reader_opts: Utf8XmlReaderOptions,
    ) -> Result<XmlZipXmlPartReader<'a>, ZipError> {
        let entry_reader = self.open_entry_reader(name)?;
        XmlZipXmlPartReader::new(entry_reader, reader_opts, self.limits.max_entry_bytes)
    }

    /// Validates OCF / ODF / ASiC stored-first `mimetype` entry at index 0, local header offset 0,
    /// compression method `0` (stored), zero extra field bytes, and no data descriptor.
    pub fn validate_stored_first_entry(
        &mut self,
        expected_media_type: Option<&str>,
    ) -> Result<String, ZipError> {
        let Some(first) = self.entries.first().cloned() else {
            return Err(ZipError::new(
                ZipFailureKind::InvalidStoredFirstEntry,
                "CXML_ZIP_EMPTY_ARCHIVE",
            ));
        };
        if first.name != "mimetype"
            || first.local_header_offset != 0
            || first.compression_method != METHOD_STORED
            || first.local_extra_field_len != 0
            || (first.general_purpose_flag & FLAG_DATA_DESCRIPTOR) != 0
        {
            return Err(ZipError::new(
                ZipFailureKind::InvalidStoredFirstEntry,
                "CXML_ZIP_BAD_MIMETYPE_ENTRY",
            ));
        }
        let bytes = self.read_entry_bytes("mimetype")?;
        if !bytes
            .as_slice()
            .iter()
            .all(|b| b.is_ascii() && *b >= 0x20 && *b < 0x7F)
        {
            return Err(ZipError::new(
                ZipFailureKind::InvalidStoredFirstEntry,
                "CXML_ZIP_BAD_MIMETYPE_ASCII",
            ));
        }
        let mt = std::str::from_utf8(bytes.as_slice())
            .map_err(|_| {
                ZipError::new(
                    ZipFailureKind::InvalidStoredFirstEntry,
                    "CXML_ZIP_BAD_MIMETYPE_ASCII",
                )
            })?
            .to_owned();
        if let Some(expected) = expected_media_type
            && mt != expected
        {
            return Err(ZipError::new(
                ZipFailureKind::InvalidStoredFirstEntry,
                "CXML_ZIP_MIMETYPE_MISMATCH",
            ));
        }
        Ok(mt)
    }

    /// Reads and verifies `name` with dynamic streaming bomb defenses and IEEE CRC-32 validation.
    pub fn read_entry_bytes(&mut self, name: &str) -> Result<ScrubbedBuf, ZipError> {
        let entry = self
            .entry(name)
            .cloned()
            .ok_or_else(|| ZipError::new(ZipFailureKind::EntryNotFound, "CXML_ZIP_NOT_FOUND"))?;
        let mut reader = self.open_entry_reader(name)?;
        let mut out = ScrubbedBuf::with_capacity(
            usize::try_from(entry.declared_uncompressed_size.min(64 * 1024)).unwrap_or(1024),
        );
        let mut scratch = Zeroizing::new([0u8; CHUNK_LEN]);
        loop {
            let n = reader.read_chunk(&mut scratch[..])?;
            if n == 0 {
                break;
            }
            let next_total = self
                .total_read_bytes
                .checked_add(n as u64)
                .ok_or_else(|| ZipError::new(ZipFailureKind::ZipBomb, "CXML_ZIP_BOMB_TOTAL"))?;
            if next_total > self.limits.max_total_bytes {
                return Err(ZipError::new(
                    ZipFailureKind::ZipBomb,
                    "CXML_ZIP_BOMB_TOTAL",
                ));
            }
            if let Some(chunk) = scratch.get(..n) {
                out.extend_from_slice(chunk);
            }
            self.total_read_bytes = next_total;
        }
        Ok(out)
    }

    /// Reads an XML entry and verifies strict DTD-prohibited well-formedness via `Utf8XmlReader`.
    pub fn read_xml_part(
        &mut self,
        name: &str,
        mut reader_opts: Utf8XmlReaderOptions,
    ) -> Result<ScrubbedBuf, ZipError> {
        reader_opts.allow_dtd = false;
        let bytes = self.read_entry_bytes(name)?;
        let mut reader = Utf8XmlReader::new(bytes.as_slice(), reader_opts)?;
        while reader.read_event()?.is_some() {}
        Ok(bytes)
    }
}

fn find_and_parse_eocd(data: &[u8]) -> Result<(usize, usize, usize), ZipError> {
    if data.len() < 22 {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP_TRUNCATED",
        ));
    }
    let search_start = data.len().saturating_sub(MAX_EOCD_SEARCH);
    let mut found = None;
    let mut pos = data.len().saturating_sub(22);
    loop {
        if read_u32_le(data, pos).ok() == Some(EOCD_SIG) {
            let comment_len = usize::from(read_u16_le(data, pos.saturating_add(20))?);
            if pos.saturating_add(22).saturating_add(comment_len) == data.len() {
                found = Some(pos);
                break;
            }
        }
        if pos == search_start || pos == 0 {
            break;
        }
        pos -= 1;
    }
    let Some(eocd_pos) = found else {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP_NO_EOCD",
        ));
    };
    let disk = read_u16_le(data, eocd_pos.saturating_add(4))?;
    let cd_disk = read_u16_le(data, eocd_pos.saturating_add(6))?;
    let entries_on_disk = read_u16_le(data, eocd_pos.saturating_add(8))?;
    let entry_count16 = read_u16_le(data, eocd_pos.saturating_add(10))?;
    if disk != 0 || cd_disk != 0 || entries_on_disk != entry_count16 {
        return Err(ZipError::new(
            ZipFailureKind::UnsupportedFeature,
            "CXML_ZIP_MULTIDISK",
        ));
    }
    let cd_size32 = read_u32_le(data, eocd_pos.saturating_add(12))?;
    let cd_offset32 = read_u32_le(data, eocd_pos.saturating_add(16))?;

    let (entry_count64, cd_size64, cd_offset64, cd_upper_bound) =
        if entry_count16 == u16::MAX || cd_size32 == u32::MAX || cd_offset32 == u32::MAX {
            parse_zip64_eocd(data, eocd_pos)?
        } else {
            (
                u64::from(entry_count16),
                u64::from(cd_size32),
                u64::from(cd_offset32),
                eocd_pos,
            )
        };

    let entry_count = usize::try_from(entry_count64)
        .map_err(|_| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_COUNT_OVERFLOW"))?;
    let cd_size = usize::try_from(cd_size64)
        .map_err(|_| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CD_SIZE"))?;
    let cd_offset = usize::try_from(cd_offset64)
        .map_err(|_| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CD_OFFSET"))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_CD_OVERFLOW"))?;
    if cd_end > cd_upper_bound {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP_CD_BOUNDS",
        ));
    }
    Ok((cd_offset, cd_size, entry_count))
}

fn parse_zip64_eocd(data: &[u8], eocd_pos: usize) -> Result<(u64, u64, u64, usize), ZipError> {
    let locator_pos = eocd_pos
        .checked_sub(ZIP64_LOCATOR_SIZE)
        .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP64_NO_LOCATOR"))?;
    if read_u32_le(data, locator_pos)? != ZIP64_LOCATOR_SIG {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP64_BAD_LOCATOR",
        ));
    }
    let disk_with_z64 = read_u32_le(data, locator_pos.saturating_add(4))?;
    let z64_eocd_offset_u64 = read_u64_le(data, locator_pos.saturating_add(8))?;
    let total_disks = read_u32_le(data, locator_pos.saturating_add(16))?;
    if disk_with_z64 != 0 || total_disks > 1 {
        return Err(ZipError::new(
            ZipFailureKind::UnsupportedFeature,
            "CXML_ZIP64_MULTIDISK",
        ));
    }
    let z64_pos = usize::try_from(z64_eocd_offset_u64)
        .map_err(|_| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP64_OFFSET"))?;
    if z64_pos.saturating_add(ZIP64_EOCD_MIN_SIZE) > locator_pos {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP64_BOUNDS",
        ));
    }
    if read_u32_le(data, z64_pos)? != ZIP64_EOCD_SIG {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP64_BAD_SIG",
        ));
    }
    let disk = read_u32_le(data, z64_pos.saturating_add(16))?;
    let cd_disk = read_u32_le(data, z64_pos.saturating_add(20))?;
    let entries_on_disk = read_u64_le(data, z64_pos.saturating_add(24))?;
    let total_entries = read_u64_le(data, z64_pos.saturating_add(32))?;
    if disk != 0 || cd_disk != 0 || entries_on_disk != total_entries {
        return Err(ZipError::new(
            ZipFailureKind::UnsupportedFeature,
            "CXML_ZIP64_MULTIDISK",
        ));
    }
    let cd_size = read_u64_le(data, z64_pos.saturating_add(40))?;
    let cd_offset = read_u64_le(data, z64_pos.saturating_add(48))?;
    Ok((total_entries, cd_size, cd_offset, z64_pos))
}

fn parse_zip64_extra_field(
    extra: &[u8],
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    lfh_offset: &mut u64,
) -> Result<(), ZipError> {
    let mut p = 0usize;
    while p.saturating_add(4) <= extra.len() {
        let header_id = read_u16_le(extra, p)?;
        let field_size = usize::from(read_u16_le(extra, p.saturating_add(2))?);
        p = p.saturating_add(4);
        let field_end = p
            .checked_add(field_size)
            .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP64_EXTRA"))?;
        if field_end > extra.len() {
            return Err(ZipError::new(
                ZipFailureKind::InvalidArchive,
                "CXML_ZIP64_EXTRA_TRUNCATED",
            ));
        }
        if header_id == 0x0001 {
            let mut q = p;
            if *uncomp_size == u64::from(u32::MAX) && q.saturating_add(8) <= field_end {
                *uncomp_size = read_u64_le(extra, q)?;
                q = q.saturating_add(8);
            }
            if *comp_size == u64::from(u32::MAX) && q.saturating_add(8) <= field_end {
                *comp_size = read_u64_le(extra, q)?;
                q = q.saturating_add(8);
            }
            if *lfh_offset == u64::from(u32::MAX) && q.saturating_add(8) <= field_end {
                *lfh_offset = read_u64_le(extra, q)?;
            }
            return Ok(());
        }
        p = field_end;
    }
    Ok(())
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, ZipError> {
    let sl = bytes
        .get(off..off.saturating_add(2))
        .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_EOF"))?;
    let (Some(&a), Some(&b)) = (sl.first(), sl.get(1)) else {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP_EOF",
        ));
    };
    Ok(u16::from_le_bytes([a, b]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, ZipError> {
    let sl = bytes
        .get(off..off.saturating_add(4))
        .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_EOF"))?;
    let (Some(&a), Some(&b), Some(&c), Some(&d)) = (sl.first(), sl.get(1), sl.get(2), sl.get(3))
    else {
        return Err(ZipError::new(
            ZipFailureKind::InvalidArchive,
            "CXML_ZIP_EOF",
        ));
    };
    Ok(u32::from_le_bytes([a, b, c, d]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, ZipError> {
    let sl = bytes
        .get(off..off.saturating_add(8))
        .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidArchive, "CXML_ZIP_EOF"))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(sl);
    Ok(u64::from_le_bytes(arr))
}
