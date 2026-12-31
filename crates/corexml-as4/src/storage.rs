//! Spill-backed bounded attachment storage for `corexml-as4`.
//!
//! Small attachments live in zero-on-drop [`ScrubbedBuf`] memory; payloads exceeding
//! `in_memory_threshold_bytes` transparently spill to an ephemeral chunk-encrypted AES-256-GCM
//! temp file (`0o600` on Unix) whose key is wiped and file unlinked on [`Drop`].

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use corexml_core::ScrubbedBuf;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{As4Error, As4FailureKind};

const SPILL_CHUNK_SIZE: usize = 64 * 1024;
const SPILL_MAGIC: [u8; 4] = *b"CXA4";
const SPILL_VERSION: u8 = 0x01;
const SPILL_HEADER_LEN: usize = 18; // magic(4) + ver(1) + is_final(1) + chunk_idx(8) + ct_len(4)
const SPILL_KEY_LEN: usize = 32;
const SPILL_NONCE_PREFIX_LEN: usize = 4;
const SPILL_TAG_LEN: usize = 16;

struct EncryptedSpillFile {
    path: PathBuf,
    file: File,
    key_bytes: Zeroizing<[u8; SPILL_KEY_LEN]>,
    nonce_prefix: [u8; SPILL_NONCE_PREFIX_LEN],
    pending: Vec<u8>,
    chunk_index: u64,
    finalized: bool,
}

impl fmt::Debug for EncryptedSpillFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedSpillFile")
            .field("path", &self.path)
            .field("chunk_index", &self.chunk_index)
            .field("finalized", &self.finalized)
            .finish_non_exhaustive()
    }
}

impl EncryptedSpillFile {
    fn create(staging_dir: Option<&Path>) -> Result<Self, As4Error> {
        let rng = SystemRandom::new();
        let mut key_bytes = Zeroizing::new([0u8; SPILL_KEY_LEN]);
        rng.fill(key_bytes.as_mut())
            .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_RNG"))?;
        let mut nonce_prefix = [0u8; SPILL_NONCE_PREFIX_LEN];
        rng.fill(&mut nonce_prefix)
            .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_RNG"))?;

        let dir = staging_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);

        let mut last_err_exists = false;
        for _ in 0..16 {
            let mut name_rand = [0u8; 16];
            rng.fill(&mut name_rand).map_err(|_| {
                As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_RNG")
            })?;
            let hex_name = encode_hex(&name_rand);
            let path = dir.join(format!("corexml-as4-spill-{hex_name}.enc"));
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file,
                        key_bytes,
                        nonce_prefix,
                        pending: Vec::with_capacity(SPILL_CHUNK_SIZE),
                        chunk_index: 0,
                        finalized: false,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    last_err_exists = true;
                }
                Err(_) => {
                    return Err(As4Error::new(
                        As4FailureKind::SecurityViolation,
                        "CXML_AS4_SPILL_IO",
                    ));
                }
            }
        }
        let _ = last_err_exists;
        Err(As4Error::new(
            As4FailureKind::SecurityViolation,
            "CXML_AS4_SPILL_IO",
        ))
    }

    fn write_bytes(&mut self, mut data: &[u8]) -> Result<(), As4Error> {
        while !data.is_empty() {
            let space = SPILL_CHUNK_SIZE.saturating_sub(self.pending.len());
            let take = space.min(data.len());
            if let Some(sl) = data.get(..take) {
                self.pending.extend_from_slice(sl);
            }
            data = data.get(take..).unwrap_or(&[]);
            if self.pending.len() >= SPILL_CHUNK_SIZE {
                self.flush_chunk(false)?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), As4Error> {
        if !self.finalized {
            self.flush_chunk(true)?;
            self.file.flush().map_err(|_| {
                As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO")
            })?;
            self.finalized = true;
        }
        Ok(())
    }

    fn flush_chunk(&mut self, is_final: bool) -> Result<(), As4Error> {
        let key = make_aead_key(&self.key_bytes)?;
        let nonce = make_chunk_nonce(&self.nonce_prefix, self.chunk_index);
        let ct_len = self.pending.len().saturating_add(SPILL_TAG_LEN);
        let header = build_header(is_final, self.chunk_index, ct_len as u32);

        let mut buf = Vec::with_capacity(ct_len);
        buf.extend_from_slice(&self.pending);
        self.pending.zeroize();
        self.pending = Vec::with_capacity(SPILL_CHUNK_SIZE);

        key.seal_in_place_append_tag(nonce, Aad::from(&header), &mut buf)
            .map_err(|_| {
                buf.zeroize();
                As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_CRYPTO")
            })?;

        self.file
            .write_all(&header)
            .and_then(|()| self.file.write_all(&buf))
            .map_err(|_| {
                buf.zeroize();
                As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO")
            })?;
        buf.zeroize();
        self.chunk_index = self.chunk_index.saturating_add(1);
        Ok(())
    }

    fn open_reader(&self) -> Result<SpillDecryptReader, As4Error> {
        if !self.finalized {
            return Err(As4Error::new(
                As4FailureKind::InvalidInput,
                "CXML_AS4_SPILL_NOT_FINALIZED",
            ));
        }
        let mut reader_file = File::open(&self.path)
            .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO"))?;
        reader_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO"))?;
        Ok(SpillDecryptReader {
            file: reader_file,
            key_bytes: self.key_bytes.clone(),
            nonce_prefix: self.nonce_prefix,
            expected_chunk: 0,
            eof: false,
            plain_buf: Vec::new(),
            plain_pos: 0,
        })
    }
}

impl Drop for EncryptedSpillFile {
    fn drop(&mut self) {
        const MAX_WIPE_BYTES: u64 = 64 * 1024 * 1024;
        self.pending.zeroize();
        self.nonce_prefix.zeroize();
        if let Ok(meta) = self.file.metadata() {
            let to_wipe = meta.len().min(MAX_WIPE_BYTES);
            if to_wipe > 0 && self.file.seek(SeekFrom::Start(0)).is_ok() {
                let zeros = [0u8; SPILL_CHUNK_SIZE];
                let mut remaining = to_wipe;
                while remaining > 0 {
                    let step = usize::try_from(remaining.min(SPILL_CHUNK_SIZE as u64))
                        .unwrap_or(SPILL_CHUNK_SIZE);
                    let Some(slice) = zeros.get(..step) else {
                        break;
                    };
                    if self.file.write_all(slice).is_err() {
                        break;
                    }
                    remaining = remaining.saturating_sub(step as u64);
                }
                let _ = self.file.flush();
            }
        }
        let _ = self.file.set_len(0);
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SpillDecryptReader {
    file: File,
    key_bytes: Zeroizing<[u8; SPILL_KEY_LEN]>,
    nonce_prefix: [u8; SPILL_NONCE_PREFIX_LEN],
    expected_chunk: u64,
    eof: bool,
    plain_buf: Vec<u8>,
    plain_pos: usize,
}

impl SpillDecryptReader {
    fn read_next_chunk(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut header = [0u8; SPILL_HEADER_LEN];
        self.file.read_exact(&mut header)?;
        if header.get(..4) != Some(&SPILL_MAGIC) || header.get(4) != Some(&SPILL_VERSION) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid AS4 spill header",
            ));
        }
        let is_final = header.get(5).copied().unwrap_or(0) != 0;
        let idx_bytes: [u8; 8] = header
            .get(6..14)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk idx"))?;
        let chunk_idx = u64::from_be_bytes(idx_bytes);
        if chunk_idx != self.expected_chunk {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reordered AS4 spill chunk",
            ));
        }
        let ct_len_bytes: [u8; 4] = header
            .get(14..18)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid ct len"))?;
        let ct_len = usize::try_from(u32::from_be_bytes(ct_len_bytes)).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid spill chunk length")
        })?;
        if !(SPILL_TAG_LEN..=SPILL_CHUNK_SIZE + SPILL_TAG_LEN).contains(&ct_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "out-of-bounds AS4 spill chunk",
            ));
        }

        let mut ct = vec![0u8; ct_len];
        self.file.read_exact(&mut ct)?;

        let key = make_aead_key(&self.key_bytes)
            .map_err(|_| io::Error::other("spill key initialization failed"))?;
        let nonce = make_chunk_nonce(&self.nonce_prefix, chunk_idx);
        let plain_len = match key.open_in_place(nonce, Aad::from(&header), &mut ct) {
            Ok(plain) => plain.len(),
            Err(_) => {
                ct.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AS4 spill auth tag failed",
                ));
            }
        };

        self.plain_buf.zeroize();
        self.plain_buf = ct.get(..plain_len).unwrap_or(&[]).to_vec();
        ct.zeroize();
        self.plain_pos = 0;
        self.expected_chunk = self.expected_chunk.saturating_add(1);
        if is_final {
            self.eof = true;
        }
        Ok(true)
    }
}

impl Read for SpillDecryptReader {
    fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
        if dest.is_empty() {
            return Ok(0);
        }
        while self.plain_pos >= self.plain_buf.len() {
            if !self.read_next_chunk()? {
                return Ok(0);
            }
        }
        let avail = self.plain_buf.len().saturating_sub(self.plain_pos);
        let take = avail.min(dest.len());
        if let (Some(src), Some(dst)) = (
            self.plain_buf.get(self.plain_pos..self.plain_pos + take),
            dest.get_mut(..take),
        ) {
            dst.copy_from_slice(src);
        }
        self.plain_pos = self.plain_pos.saturating_add(take);
        Ok(take)
    }
}

impl Drop for SpillDecryptReader {
    fn drop(&mut self) {
        self.plain_buf.zeroize();
        self.nonce_prefix.zeroize();
    }
}

enum BufferBackend {
    Memory(ScrubbedBuf),
    Spilled(EncryptedSpillFile),
}

impl fmt::Debug for BufferBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(buf) => f.debug_tuple("Memory").field(&buf.len()).finish(),
            Self::Spilled(file) => f.debug_tuple("Spilled").field(file).finish(),
        }
    }
}

/// Bounded attachment payload buffer that keeps small payloads in zero-on-drop memory and
/// transparently spills payloads exceeding `in_memory_threshold_bytes` to an ephemeral
/// AES-256-GCM encrypted temp file deleted on [`Drop`].
#[derive(Debug)]
pub struct As4PayloadBuffer {
    in_memory_threshold: usize,
    max_bytes: usize,
    limit_kind: As4FailureKind,
    limit_code: &'static str,
    staging_dir: Option<PathBuf>,
    backend: BufferBackend,
    length: usize,
}

impl As4PayloadBuffer {
    /// Creates a new bounded [`As4PayloadBuffer`].
    #[must_use]
    pub fn new(in_memory_threshold: usize, max_bytes: usize, staging_dir: Option<PathBuf>) -> Self {
        Self::with_limit_error(
            in_memory_threshold,
            max_bytes,
            As4FailureKind::LimitExceeded,
            "CXML_AS4_LIMIT_PAYLOAD_BYTES",
            staging_dir,
        )
    }

    /// Creates a new [`As4PayloadBuffer`] with a custom limit error kind and diagnostic code.
    #[must_use]
    pub fn with_limit_error(
        in_memory_threshold: usize,
        max_bytes: usize,
        limit_kind: As4FailureKind,
        limit_code: &'static str,
        staging_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            in_memory_threshold,
            max_bytes,
            limit_kind,
            limit_code,
            staging_dir,
            backend: BufferBackend::Memory(ScrubbedBuf::with_capacity(
                in_memory_threshold.min(4096),
            )),
            length: 0,
        }
    }

    /// Creates and finalizes a buffer populated from `bytes`.
    pub fn from_bytes(
        bytes: &[u8],
        in_memory_threshold: usize,
        max_bytes: usize,
        staging_dir: Option<PathBuf>,
    ) -> Result<Self, As4Error> {
        let mut buf = Self::new(in_memory_threshold, max_bytes, staging_dir);
        buf.write_all_checked(bytes)?;
        buf.finish()?;
        Ok(buf)
    }

    /// Appends `data` while enforcing `max_bytes` and spilling to encrypted disk if needed.
    pub fn write_all_checked(&mut self, data: &[u8]) -> Result<(), As4Error> {
        if data.is_empty() {
            return Ok(());
        }
        let next_len = self
            .length
            .checked_add(data.len())
            .ok_or_else(|| As4Error::new(self.limit_kind, self.limit_code))?;
        if next_len > self.max_bytes {
            return Err(As4Error::new(self.limit_kind, self.limit_code));
        }

        match &mut self.backend {
            BufferBackend::Spilled(spill) => {
                spill.write_bytes(data)?;
            }
            BufferBackend::Memory(mem) => {
                if next_len > self.in_memory_threshold {
                    let mut spill = EncryptedSpillFile::create(self.staging_dir.as_deref())?;
                    if !mem.is_empty() {
                        spill.write_bytes(mem.as_slice())?;
                    }
                    spill.write_bytes(data)?;
                    self.backend = BufferBackend::Spilled(spill);
                } else {
                    mem.extend_from_slice(data);
                }
            }
        }
        self.length = next_len;
        Ok(())
    }

    /// Finalizes the buffer (sealing the final encrypted spill chunk if spilled to disk).
    pub fn finish(&mut self) -> Result<(), As4Error> {
        if let BufferBackend::Spilled(spill) = &mut self.backend {
            spill.finish()?;
        }
        Ok(())
    }

    /// Returns total plaintext payload length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Returns `true` when the buffer holds zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Returns `true` when the payload spilled to an encrypted temporary file on disk.
    #[must_use]
    pub fn is_spilled_to_disk(&self) -> bool {
        matches!(self.backend, BufferBackend::Spilled(_))
    }

    /// Returns the encrypted temp file path when spilled to disk.
    #[must_use]
    pub fn spill_file_path(&self) -> Option<&Path> {
        match &self.backend {
            BufferBackend::Spilled(spill) => Some(&spill.path),
            BufferBackend::Memory(_) => None,
        }
    }

    /// Opens a fresh streaming reader over the plaintext payload starting at byte 0.
    pub fn open_reader(&self) -> Result<Box<dyn Read + '_>, As4Error> {
        match &self.backend {
            BufferBackend::Memory(mem) => Ok(Box::new(io::Cursor::new(mem.as_slice()))),
            BufferBackend::Spilled(spill) => Ok(Box::new(spill.open_reader()?)),
        }
    }

    /// Reads the entire payload into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_scrubbed_buf(&self) -> Result<ScrubbedBuf, As4Error> {
        match &self.backend {
            BufferBackend::Memory(mem) => Ok(mem.clone()),
            BufferBackend::Spilled(spill) => {
                let mut rdr = spill.open_reader()?;
                let mut out = ScrubbedBuf::with_capacity(self.length);
                let mut chunk = [0u8; 4096];
                loop {
                    let n = rdr.read(&mut chunk).map_err(|_| {
                        chunk.zeroize();
                        As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_IO")
                    })?;
                    if n == 0 {
                        break;
                    }
                    if let Some(sl) = chunk.get(..n) {
                        out.extend_from_slice(sl);
                    }
                }
                chunk.zeroize();
                Ok(out)
            }
        }
    }
}

impl Write for As4PayloadBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all_checked(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::FileTooLarge, "AS4 payload limit"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Verified, spill-backed AS4 attachment exposed only after ALL signatures, digests, decryption,
/// decompression, and PMode checks succeed. Dropping releases memory and deletes any spill file.
#[derive(Debug)]
pub struct As4VerifiedAttachment {
    /// Normalized MIME `Content-ID` (without angle brackets or `cid:` prefix).
    pub content_id: String,
    /// Verified logical MIME `Content-Type` of the uncompressed payload.
    pub content_type: String,
    /// Whether the wire attachment was GZip-compressed.
    pub was_compressed: bool,
    /// Whether the wire attachment was encrypted.
    pub was_encrypted: bool,
    storage: As4PayloadBuffer,
}

impl As4VerifiedAttachment {
    pub(crate) fn new(
        content_id: String,
        content_type: String,
        was_compressed: bool,
        was_encrypted: bool,
        storage: As4PayloadBuffer,
    ) -> Self {
        Self {
            content_id,
            content_type,
            was_compressed,
            was_encrypted,
            storage,
        }
    }

    /// Returns the uncompressed, verified payload length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.storage.len()
    }

    /// Returns `true` when the payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    /// Returns `true` when the payload spilled to an encrypted temp file on disk.
    #[must_use]
    pub fn is_spilled_to_disk(&self) -> bool {
        self.storage.is_spilled_to_disk()
    }

    /// Returns the encrypted temp file path when spilled to disk.
    #[must_use]
    pub fn spill_file_path(&self) -> Option<&Path> {
        self.storage.spill_file_path()
    }

    /// Opens a fresh streaming reader positioned at byte 0 over the verified plaintext payload.
    pub fn open_reader(&self) -> Result<Box<dyn Read + '_>, As4Error> {
        self.storage.open_reader()
    }

    /// Materializes the verified plaintext payload into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_scrubbed_buf(&self) -> Result<ScrubbedBuf, As4Error> {
        self.storage.to_scrubbed_buf()
    }
}

fn make_aead_key(raw: &[u8; SPILL_KEY_LEN]) -> Result<LessSafeKey, As4Error> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw)
        .map_err(|_| As4Error::new(As4FailureKind::SecurityViolation, "CXML_AS4_SPILL_CRYPTO"))?;
    Ok(LessSafeKey::new(unbound))
}

fn make_chunk_nonce(prefix: &[u8; SPILL_NONCE_PREFIX_LEN], chunk_index: u64) -> Nonce {
    let mut bytes = [0u8; NONCE_LEN];
    if let Some(p) = bytes.get_mut(..4) {
        p.copy_from_slice(prefix);
    }
    if let Some(c) = bytes.get_mut(4..12) {
        c.copy_from_slice(&chunk_index.to_be_bytes());
    }
    Nonce::assume_unique_for_key(bytes)
}

fn build_header(is_final: bool, chunk_index: u64, ct_len: u32) -> [u8; SPILL_HEADER_LEN] {
    let mut hdr = [0u8; SPILL_HEADER_LEN];
    if let Some(m) = hdr.get_mut(..4) {
        m.copy_from_slice(&SPILL_MAGIC);
    }
    if let Some(v) = hdr.get_mut(4) {
        *v = SPILL_VERSION;
    }
    if let Some(f) = hdr.get_mut(5) {
        *f = u8::from(is_final);
    }
    if let Some(idx) = hdr.get_mut(6..14) {
        idx.copy_from_slice(&chunk_index.to_be_bytes());
    }
    if let Some(len) = hdr.get_mut(14..18) {
        len.copy_from_slice(&ct_len.to_be_bytes());
    }
    hdr
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
        let lo = HEX.get(usize::from(b & 0x0F)).copied().unwrap_or(b'0');
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}
