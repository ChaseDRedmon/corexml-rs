//! Attachment sink/source traits and storage backends (encrypted temp files and in-memory).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tempfile::TempDir;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::warn;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::error::MtomError;

/// Boxed `Send` future used by the object-safe [`AttachmentStore`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Streaming write destination for an inbound binary XOP attachment.
pub trait AttachmentSink: AsyncWrite + Unpin + Send {}
impl<T: AsyncWrite + Unpin + Send> AttachmentSink for T {}

/// Streaming read source for an outbound binary XOP attachment.
pub trait AttachmentSource: AsyncRead + Unpin + Send {}
impl<T: AsyncRead + Unpin + Send> AttachmentSource for T {}

/// Storage key and streaming write sink returned by [`AttachmentStore::create_sink`].
pub type CreatedSink = (String, Box<dyn AttachmentSink>);

/// Object-safe asynchronous store for streaming binary attachments.
pub trait AttachmentStore: Send + Sync {
    /// Creates a new sink for an inbound attachment and returns `(storage_key, sink)`.
    ///
    /// Callers must call `AsyncWriteExt::shutdown` on the returned sink after writing all
    /// bytes so backends can finalize trailers or commit buffered data.
    fn create_sink(
        &self,
        content_id: &str,
        content_type: &str,
    ) -> BoxFuture<'_, Result<CreatedSink, MtomError>>;

    /// Opens a previously finalized attachment for streaming reads.
    fn open_source(
        &self,
        storage_key: &str,
    ) -> BoxFuture<'_, Result<Box<dyn AttachmentSource>, MtomError>>;

    /// Deletes an attachment by its opaque `storage_key`.
    ///
    /// Implementations should treat deleting an already-absent key as `Ok(())`.
    fn delete(&self, storage_key: &str) -> BoxFuture<'_, Result<(), MtomError>>;
}

// ============================================================================
// EncryptedTempFileStore (chunked AES-256-GCM with deterministic unlink on drop)
// ============================================================================

/// Fixed plaintext chunk size (64 KiB) for encrypted temp-file streaming.
const ENC_CHUNK_SIZE: usize = 64 * 1024;
/// File format magic bytes authenticating record framing.
const ENC_MAGIC: [u8; 4] = *b"TMCM";
/// File format version byte.
const ENC_VERSION: u8 = 0x01;
/// Framed header length per record: magic (4) + version (1) + is_final (1) + chunk_index (8) + ct_len (4).
const ENC_HEADER_LEN: usize = 18;
/// Random per-file nonce prefix length combined with an 8-byte BE chunk counter.
const ENC_NONCE_PREFIX_LEN: usize = 4;
/// AES-256 key length in bytes.
const ENC_KEY_LEN: usize = 32;
/// AES-256-GCM authentication tag length in bytes.
const ENC_TAG_LEN: usize = 16;

/// Maximum bytes overwritten per temp file during best-effort SC-4 Drop cleanup (`64 MiB`).
const MAX_ZERO_OVERWRITE_BYTES: u64 = 64 * 1024 * 1024;
/// Stack chunk size used for best-effort zero-overwrite before unlink (`64 KiB`).
const ZERO_OVERWRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Best-effort NIST SP 800-53 SC-4 zero-overwrite of a regular temp file before unlinking.
///
/// Checks `symlink_metadata` first so symlinks are never followed, caps overwrite to
/// `MAX_ZERO_OVERWRITE_BYTES`, truncates to `0`, and always proceeds to unlink on error.
fn best_effort_zero_overwrite_regular_file(path: &Path) {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_file() {
        return;
    }
    let to_wipe = meta.len().min(MAX_ZERO_OVERWRITE_BYTES);
    let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) else {
        return;
    };
    if to_wipe > 0 && file.seek(SeekFrom::Start(0)).is_ok() {
        let zeros = [0u8; ZERO_OVERWRITE_CHUNK_BYTES];
        let mut remaining = to_wipe;
        while remaining > 0 {
            let step = usize::try_from(remaining.min(ZERO_OVERWRITE_CHUNK_BYTES as u64))
                .unwrap_or(ZERO_OVERWRITE_CHUNK_BYTES);
            let Some(slice) = zeros.get(..step) else {
                break;
            };
            if file.write_all(slice).is_err() {
                break;
            }
            remaining = remaining.saturating_sub(step as u64);
        }
        let _ = file.flush();
    }
    let _ = file.set_len(0);
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        best_effort_zero_overwrite_regular_file(&self.path);
        if let Err(err) = std::fs::remove_file(&self.path)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(error = %err, "failed to unlink encrypted MTOM temp file on drop");
        }
    }
}

#[derive(Default)]
struct EntryMeta {
    plaintext_len: u64,
    finalized: bool,
}

struct EncryptedEntry {
    guard: TempFileGuard,
    key_bytes: Zeroizing<[u8; ENC_KEY_LEN]>,
    nonce_prefix: [u8; ENC_NONCE_PREFIX_LEN],
    meta: Mutex<EntryMeta>,
}

impl EncryptedEntry {
    fn make_aead_key(&self) -> Result<LessSafeKey, MtomError> {
        let unbound = UnboundKey::new(&AES_256_GCM, &*self.key_bytes)
            .map_err(|_| MtomError::Crypto("failed to initialize AES-256-GCM key".to_owned()))?;
        Ok(LessSafeKey::new(unbound))
    }

    fn make_nonce(&self, chunk_index: u64) -> Nonce {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..ENC_NONCE_PREFIX_LEN].copy_from_slice(&self.nonce_prefix);
        nonce[ENC_NONCE_PREFIX_LEN..].copy_from_slice(&chunk_index.to_be_bytes());
        Nonce::assume_unique_for_key(nonce)
    }
}

/// Spools attachments to local temp files encrypted with per-object random AES-256-GCM keys.
///
/// Each attachment uses a fresh 256-bit key and 4-byte random nonce prefix. Data is framed in
/// fixed 64 KiB chunks with AAD binding magic, version, `is_final`, `chunk_index`, and
/// ciphertext length to prevent truncation, reordering, duplication, or tampering while
/// keeping memory constant. Files are created with `0600` permissions on Unix and unlinked
/// deterministically on [`AttachmentStore::delete`] and on drop.
#[derive(Clone)]
pub struct EncryptedTempFileStore {
    dir: PathBuf,
    _owned_temp_dir: Option<Arc<TempDir>>,
    entries: Arc<Mutex<HashMap<String, Arc<EncryptedEntry>>>>,
    rng: SystemRandom,
}

impl std::fmt::Debug for EncryptedTempFileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.entries.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("EncryptedTempFileStore")
            .field("dir", &self.dir)
            .field("entry_count", &count)
            .finish()
    }
}

impl EncryptedTempFileStore {
    /// Creates a store backed by a dedicated private temporary directory that is removed on drop.
    pub fn new() -> Result<Self, MtomError> {
        let temp_dir = TempDir::new()?;
        let dir = temp_dir.path().to_path_buf();
        Ok(Self {
            dir,
            _owned_temp_dir: Some(Arc::new(temp_dir)),
            entries: Arc::new(Mutex::new(HashMap::new())),
            rng: SystemRandom::new(),
        })
    }

    /// Creates a store writing encrypted temp files inside `dir`.
    ///
    /// Individual spool files are unlinked on delete/drop; `dir` itself is left intact.
    pub fn with_dir(dir: impl Into<PathBuf>) -> Result<Self, MtomError> {
        let dir = dir.into();
        if !dir.is_dir() {
            return Err(MtomError::Storage(
                "spool directory does not exist".to_owned(),
            ));
        }
        Ok(Self {
            dir,
            _owned_temp_dir: None,
            entries: Arc::new(Mutex::new(HashMap::new())),
            rng: SystemRandom::new(),
        })
    }

    /// Returns the on-disk path for a stored object key (for tests inspecting ciphertext).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn path_for(&self, storage_key: &str) -> Option<PathBuf> {
        self.entries
            .lock()
            .ok()
            .and_then(|map| map.get(storage_key).map(|entry| entry.guard.path.clone()))
    }

    fn lock_entries(
        entries: &Mutex<HashMap<String, Arc<EncryptedEntry>>>,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<String, Arc<EncryptedEntry>>>, MtomError> {
        entries
            .lock()
            .map_err(|_| MtomError::Storage("attachment store lock poisoned".to_owned()))
    }
}

impl AttachmentStore for EncryptedTempFileStore {
    fn create_sink(
        &self,
        _content_id: &str,
        _content_type: &str,
    ) -> BoxFuture<'_, Result<CreatedSink, MtomError>> {
        let dir = self.dir.clone();
        let entries = Arc::clone(&self.entries);
        let rng = self.rng.clone();

        Box::pin(async move {
            let mut key_bytes = Zeroizing::new([0u8; ENC_KEY_LEN]);
            rng.fill(&mut *key_bytes).map_err(|_| {
                MtomError::Crypto("failed to generate random AES-256 key".to_owned())
            })?;
            let mut nonce_prefix = [0u8; ENC_NONCE_PREFIX_LEN];
            rng.fill(&mut nonce_prefix).map_err(|_| {
                MtomError::Crypto("failed to generate random nonce prefix".to_owned())
            })?;

            // Never derive the filesystem path from untrusted Content-ID values.
            let storage_key = Uuid::new_v4().to_string();
            let path = dir.join(format!("{storage_key}.mtom.enc"));

            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            let file = opts.open(&path).await?;

            let entry = Arc::new(EncryptedEntry {
                guard: TempFileGuard { path },
                key_bytes,
                nonce_prefix,
                meta: Mutex::new(EntryMeta::default()),
            });
            let aead_key = entry.make_aead_key()?;

            {
                let mut map = Self::lock_entries(&entries)?;
                map.insert(storage_key.clone(), Arc::clone(&entry));
            }

            let sink = EncryptedSink {
                file,
                entry: Some(entry),
                entries,
                storage_key: storage_key.clone(),
                aead_key,
                plain_buf: Vec::with_capacity(ENC_CHUNK_SIZE),
                pending_ct: Vec::with_capacity(ENC_HEADER_LEN + ENC_CHUNK_SIZE + ENC_TAG_LEN),
                pending_offset: 0,
                chunk_index: 0,
                total_plaintext: 0,
                final_chunk_queued: false,
                file_shutdown_done: false,
                committed: false,
                failed: false,
            };

            Ok((storage_key, Box::new(sink) as Box<dyn AttachmentSink>))
        })
    }

    fn open_source(
        &self,
        storage_key: &str,
    ) -> BoxFuture<'_, Result<Box<dyn AttachmentSource>, MtomError>> {
        let storage_key = storage_key.to_owned();
        let entries = Arc::clone(&self.entries);

        Box::pin(async move {
            let entry = {
                let map = Self::lock_entries(&entries)?;
                map.get(&storage_key)
                    .cloned()
                    .ok_or_else(|| MtomError::AttachmentNotFound(storage_key.clone()))?
            };

            let expected_plaintext_len = {
                let meta = entry.meta.lock().map_err(|_| {
                    MtomError::Storage("attachment metadata lock poisoned".to_owned())
                })?;
                if !meta.finalized {
                    return Err(MtomError::Storage(
                        "attachment sink was not finalized".to_owned(),
                    ));
                }
                meta.plaintext_len
            };

            let aead_key = entry.make_aead_key()?;
            let file = File::open(&entry.guard.path).await?;

            let source = EncryptedSource {
                file,
                entry,
                aead_key,
                expected_plaintext_len,
                header_buf: [0u8; ENC_HEADER_LEN],
                ct_buf: Vec::with_capacity(ENC_CHUNK_SIZE + ENC_TAG_LEN),
                next_chunk_index: 0,
                total_plaintext: 0,
                state: ReadState::ReadHeader { filled: 0 },
            };

            Ok(Box::new(source) as Box<dyn AttachmentSource>)
        })
    }

    fn delete(&self, storage_key: &str) -> BoxFuture<'_, Result<(), MtomError>> {
        let storage_key = storage_key.to_owned();
        let entries = Arc::clone(&self.entries);

        Box::pin(async move {
            let removed = {
                let mut map = Self::lock_entries(&entries)?;
                map.remove(&storage_key)
            };
            // Dropping `removed` unlinks the file immediately if no reader/writer still holds it.
            drop(removed);
            Ok(())
        })
    }
}

struct EncryptedSink {
    file: File,
    entry: Option<Arc<EncryptedEntry>>,
    entries: Arc<Mutex<HashMap<String, Arc<EncryptedEntry>>>>,
    storage_key: String,
    aead_key: LessSafeKey,
    plain_buf: Vec<u8>,
    pending_ct: Vec<u8>,
    pending_offset: usize,
    chunk_index: u64,
    total_plaintext: u64,
    final_chunk_queued: bool,
    file_shutdown_done: bool,
    committed: bool,
    failed: bool,
}

impl Drop for EncryptedSink {
    fn drop(&mut self) {
        self.plain_buf.zeroize();
        self.pending_ct.zeroize();
        if !self.committed
            && let Ok(mut map) = self.entries.lock()
        {
            map.remove(&self.storage_key);
        }
        // Dropping `self.entry` after removing it from `entries` unlinks the temp file promptly.
        self.entry.take();
    }
}

impl EncryptedSink {
    fn encode_chunk(&mut self, is_final: bool) -> io::Result<()> {
        let entry = self
            .entry
            .as_ref()
            .ok_or_else(|| io::Error::other("encrypted sink already closed"))?;
        let chunk_index = self.chunk_index;
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("encrypted chunk counter overflow"))?;

        let plain_len = self.plain_buf.len();
        let ct_len = plain_len
            .checked_add(ENC_TAG_LEN)
            .ok_or_else(|| io::Error::other("ciphertext length overflow"))?;
        let ct_len_u32 =
            u32::try_from(ct_len).map_err(|_| io::Error::other("ciphertext length exceeds u32"))?;

        let header = build_enc_header(is_final, chunk_index, ct_len_u32);
        let nonce = entry.make_nonce(chunk_index);

        let mut work = Zeroizing::new(Vec::with_capacity(ct_len));
        work.extend_from_slice(&self.plain_buf);
        self.plain_buf.zeroize();

        self.aead_key
            .seal_in_place_append_tag(nonce, Aad::from(&header), &mut *work)
            .map_err(|_| io::Error::other("AES-256-GCM encryption failed"))?;

        self.pending_ct.zeroize();
        self.pending_ct.reserve(ENC_HEADER_LEN + work.len());
        self.pending_ct.extend_from_slice(&header);
        self.pending_ct.extend_from_slice(&work);
        self.pending_offset = 0;

        self.total_plaintext = self
            .total_plaintext
            .checked_add(u64::try_from(plain_len).unwrap_or(u64::MAX))
            .ok_or_else(|| io::Error::other("attachment length overflow"))?;

        Ok(())
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(remaining) = self.pending_ct.get(self.pending_offset..) {
            if remaining.is_empty() {
                break;
            }
            match Pin::new(&mut self.file).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write encrypted attachment chunk",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_offset += n;
                }
                Poll::Ready(Err(err)) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_ct.zeroize();
        self.pending_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for EncryptedSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::other("encrypted sink previously failed")));
        }
        if self.final_chunk_queued {
            return Poll::Ready(Err(io::Error::other(
                "cannot write to finalized encrypted sink",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut accepted = 0usize;
        while accepted < buf.len() {
            if self.pending_offset < self.pending_ct.len() {
                match self.poll_drain_pending(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        return if accepted > 0 {
                            Poll::Ready(Ok(accepted))
                        } else {
                            Poll::Pending
                        };
                    }
                }
            }

            let space = ENC_CHUNK_SIZE - self.plain_buf.len();
            let to_copy = (buf.len() - accepted).min(space);
            if let Some(chunk) = buf.get(accepted..accepted + to_copy) {
                self.plain_buf.extend_from_slice(chunk);
            }
            accepted += to_copy;

            if self.plain_buf.len() == ENC_CHUNK_SIZE
                && let Err(err) = self.encode_chunk(false)
            {
                self.failed = true;
                return Poll::Ready(Err(err));
            }
        }

        if self.pending_offset < self.pending_ct.len()
            && let Poll::Ready(Err(err)) = self.poll_drain_pending(cx)
        {
            return Poll::Ready(Err(err));
        }

        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::other("encrypted sink previously failed")));
        }
        match self.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.file).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::other("encrypted sink previously failed")));
        }
        if self.committed {
            return Poll::Ready(Ok(()));
        }

        match self.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }

        if !self.final_chunk_queued {
            if let Err(err) = self.encode_chunk(true) {
                self.failed = true;
                return Poll::Ready(Err(err));
            }
            self.final_chunk_queued = true;
        }

        match self.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }

        if !self.file_shutdown_done {
            match Pin::new(&mut self.file).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => self.file_shutdown_done = true,
                Poll::Ready(Err(err)) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        let total = self.total_plaintext;
        let entry = self
            .entry
            .as_ref()
            .ok_or_else(|| io::Error::other("encrypted sink already closed"))?;
        let mut meta = entry
            .meta
            .lock()
            .map_err(|_| io::Error::other("attachment metadata lock poisoned"))?;
        meta.plaintext_len = total;
        meta.finalized = true;
        drop(meta);
        self.committed = true;
        Poll::Ready(Ok(()))
    }
}

enum ReadState {
    ReadHeader {
        filled: usize,
    },
    ReadCiphertext {
        filled: usize,
        is_final: bool,
    },
    VerifyEof {
        plain_len: usize,
    },
    Serving {
        offset: usize,
        len: usize,
        is_final: bool,
    },
    Done,
}

struct EncryptedSource {
    file: File,
    entry: Arc<EncryptedEntry>,
    aead_key: LessSafeKey,
    expected_plaintext_len: u64,
    header_buf: [u8; ENC_HEADER_LEN],
    ct_buf: Vec<u8>,
    next_chunk_index: u64,
    total_plaintext: u64,
    state: ReadState,
}

impl Drop for EncryptedSource {
    fn drop(&mut self) {
        self.ct_buf.zeroize();
        self.header_buf.zeroize();
    }
}

impl AsyncRead for EncryptedSource {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        loop {
            match this.state {
                ReadState::ReadHeader { filled } => {
                    let Some(hdr_slice) = this.header_buf.get_mut(filled..) else {
                        this.state = ReadState::Done;
                        return Poll::Ready(Err(io::Error::other(
                            "encrypted attachment header offset out of bounds",
                        )));
                    };
                    let mut read_buf = ReadBuf::new(hdr_slice);
                    match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated encrypted attachment before final chunk",
                                )));
                            }
                            let new_filled = filled + n;
                            if new_filled < ENC_HEADER_LEN {
                                this.state = ReadState::ReadHeader { filled: new_filled };
                                continue;
                            }

                            let (is_final, chunk_index, ct_len) =
                                match parse_enc_header(&this.header_buf) {
                                    Ok(parsed) => parsed,
                                    Err(err) => {
                                        this.ct_buf.zeroize();
                                        this.header_buf.zeroize();
                                        this.state = ReadState::Done;
                                        return Poll::Ready(Err(err));
                                    }
                                };
                            if chunk_index != this.next_chunk_index {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "encrypted attachment chunk index mismatch",
                                )));
                            }

                            this.ct_buf.zeroize();
                            this.ct_buf.resize(ct_len, 0);
                            this.state = ReadState::ReadCiphertext {
                                filled: 0,
                                is_final,
                            };
                        }
                        Poll::Ready(Err(err)) => {
                            this.ct_buf.zeroize();
                            this.header_buf.zeroize();
                            this.state = ReadState::Done;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadState::ReadCiphertext { filled, is_final } => {
                    let target = this.ct_buf.len();
                    let Some(ct_slice) = this.ct_buf.get_mut(filled..target) else {
                        this.state = ReadState::Done;
                        return Poll::Ready(Err(io::Error::other(
                            "encrypted attachment ciphertext offset out of bounds",
                        )));
                    };
                    let mut read_buf = ReadBuf::new(ct_slice);
                    match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated encrypted attachment ciphertext",
                                )));
                            }
                            let new_filled = filled + n;
                            if new_filled < target {
                                this.state = ReadState::ReadCiphertext {
                                    filled: new_filled,
                                    is_final,
                                };
                                continue;
                            }

                            let nonce = this.entry.make_nonce(this.next_chunk_index);
                            let plaintext_len = match this.aead_key.open_in_place(
                                nonce,
                                Aad::from(&this.header_buf),
                                &mut this.ct_buf,
                            ) {
                                Ok(plaintext) => plaintext.len(),
                                Err(_) => {
                                    this.ct_buf.zeroize();
                                    this.header_buf.zeroize();
                                    this.state = ReadState::Done;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "encrypted attachment authentication failed",
                                    )));
                                }
                            };

                            this.next_chunk_index = match this.next_chunk_index.checked_add(1) {
                                Some(next) => next,
                                None => {
                                    this.ct_buf.zeroize();
                                    this.header_buf.zeroize();
                                    this.state = ReadState::Done;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "encrypted attachment chunk counter overflow",
                                    )));
                                }
                            };
                            this.total_plaintext = this
                                .total_plaintext
                                .saturating_add(u64::try_from(plaintext_len).unwrap_or(u64::MAX));
                            if this.total_plaintext > this.expected_plaintext_len {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "encrypted attachment exceeded expected length",
                                )));
                            }

                            if is_final {
                                this.state = ReadState::VerifyEof {
                                    plain_len: plaintext_len,
                                };
                            } else {
                                this.state = ReadState::Serving {
                                    offset: 0,
                                    len: plaintext_len,
                                    is_final: false,
                                };
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            this.ct_buf.zeroize();
                            this.header_buf.zeroize();
                            this.state = ReadState::Done;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadState::VerifyEof { plain_len } => {
                    let mut extra = [0u8; 1];
                    let mut read_buf = ReadBuf::new(&mut extra);
                    match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            if !read_buf.filled().is_empty() {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "unexpected trailing data after final encrypted chunk",
                                )));
                            }
                            if this.total_plaintext != this.expected_plaintext_len {
                                this.ct_buf.zeroize();
                                this.header_buf.zeroize();
                                this.state = ReadState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "encrypted attachment length mismatch",
                                )));
                            }
                            this.state = ReadState::Serving {
                                offset: 0,
                                len: plain_len,
                                is_final: true,
                            };
                        }
                        Poll::Ready(Err(err)) => {
                            this.ct_buf.zeroize();
                            this.header_buf.zeroize();
                            this.state = ReadState::Done;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadState::Serving {
                    offset,
                    len,
                    is_final,
                } => {
                    if offset < len {
                        let avail = len - offset;
                        let to_copy = dst.remaining().min(avail);
                        if let Some(chunk) = this.ct_buf.get(offset..offset + to_copy) {
                            dst.put_slice(chunk);
                        }
                        let new_offset = offset + to_copy;
                        this.state = if new_offset == len {
                            this.ct_buf.zeroize();
                            if is_final {
                                this.header_buf.zeroize();
                                ReadState::Done
                            } else {
                                ReadState::ReadHeader { filled: 0 }
                            }
                        } else {
                            ReadState::Serving {
                                offset: new_offset,
                                len,
                                is_final,
                            }
                        };
                        return Poll::Ready(Ok(()));
                    }

                    this.ct_buf.zeroize();
                    if is_final {
                        this.header_buf.zeroize();
                        this.state = ReadState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    this.state = ReadState::ReadHeader { filled: 0 };
                }
                ReadState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn build_enc_header(is_final: bool, chunk_index: u64, ct_len: u32) -> [u8; ENC_HEADER_LEN] {
    let mut header = [0u8; ENC_HEADER_LEN];
    header[0..4].copy_from_slice(&ENC_MAGIC);
    header[4] = ENC_VERSION;
    header[5] = u8::from(is_final);
    header[6..14].copy_from_slice(&chunk_index.to_be_bytes());
    header[14..18].copy_from_slice(&ct_len.to_be_bytes());
    header
}

fn parse_enc_header(header: &[u8; ENC_HEADER_LEN]) -> io::Result<(bool, u64, usize)> {
    if header[0..4] != ENC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid encrypted attachment magic",
        ));
    }
    if header[4] != ENC_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported encrypted attachment version",
        ));
    }
    let is_final = match header[5] {
        0 => false,
        1 => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid encrypted attachment final flag",
            ));
        }
    };
    let mut idx_bytes = [0u8; 8];
    idx_bytes.copy_from_slice(&header[6..14]);
    let chunk_index = u64::from_be_bytes(idx_bytes);

    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&header[14..18]);
    let ct_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk length"))?;
    if !(ENC_TAG_LEN..=ENC_CHUNK_SIZE + ENC_TAG_LEN).contains(&ct_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted attachment chunk length out of bounds",
        ));
    }
    Ok((is_final, chunk_index, ct_len))
}

// ============================================================================
// InMemoryAttachmentStore (unit tests and small fixtures)
// ============================================================================

/// In-memory [`AttachmentStore`] suitable for unit tests and small fixtures.
///
/// Stored payloads and in-flight sink buffers are wrapped in [`Zeroizing`] so bytes are
/// volatile-zeroized on delete, uncommitted sink abort, and drop.
#[derive(Debug, Default, Clone)]
pub struct InMemoryAttachmentStore {
    entries: Arc<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>>,
}

impl InMemoryAttachmentStore {
    /// Creates an empty in-memory attachment store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned copy of the bytes stored under `storage_key`, if finalized.
    #[must_use]
    pub fn get_bytes(&self, storage_key: &str) -> Option<Vec<u8>> {
        self.entries
            .lock()
            .ok()
            .and_then(|map| map.get(storage_key).map(|v| (**v).clone()))
    }

    /// Returns the number of finalized objects currently held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map(|map| map.len()).unwrap_or(0)
    }

    /// Returns `true` if no finalized objects are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AttachmentStore for InMemoryAttachmentStore {
    fn create_sink(
        &self,
        _content_id: &str,
        _content_type: &str,
    ) -> BoxFuture<'_, Result<CreatedSink, MtomError>> {
        let entries = Arc::clone(&self.entries);
        Box::pin(async move {
            let storage_key = Uuid::new_v4().to_string();
            let sink = InMemorySink {
                entries,
                storage_key: storage_key.clone(),
                buf: Zeroizing::new(Vec::new()),
                committed: false,
            };
            Ok((storage_key, Box::new(sink) as Box<dyn AttachmentSink>))
        })
    }

    fn open_source(
        &self,
        storage_key: &str,
    ) -> BoxFuture<'_, Result<Box<dyn AttachmentSource>, MtomError>> {
        let storage_key = storage_key.to_owned();
        let entries = Arc::clone(&self.entries);
        Box::pin(async move {
            let data = {
                let map = entries
                    .lock()
                    .map_err(|_| MtomError::Storage("in-memory store lock poisoned".to_owned()))?;
                map.get(&storage_key)
                    .cloned()
                    .ok_or(MtomError::AttachmentNotFound(storage_key))?
            };
            Ok(Box::new(std::io::Cursor::new(data)) as Box<dyn AttachmentSource>)
        })
    }

    fn delete(&self, storage_key: &str) -> BoxFuture<'_, Result<(), MtomError>> {
        let storage_key = storage_key.to_owned();
        let entries = Arc::clone(&self.entries);
        Box::pin(async move {
            let mut map = entries
                .lock()
                .map_err(|_| MtomError::Storage("in-memory store lock poisoned".to_owned()))?;
            map.remove(&storage_key);
            Ok(())
        })
    }
}

/// Summary returned by [`sweep_expired_staging_blobs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StagingSweepReport {
    /// Total directory entries inspected (non-recursive).
    pub scanned: usize,
    /// Number of expired `*.mtom.enc` staging blobs removed.
    pub removed: usize,
    /// Number of entries skipped (symlinks, directories, non-matching names, or non-expired blobs).
    pub skipped: usize,
    /// Total bytes reclaimed from removed staging blobs.
    pub bytes_reclaimed: u64,
}

/// Scans `dir` non-recursively and deletes expired `*.mtom.enc` encrypted staging blobs
/// whose modification timestamp is at least `max_age` old.
///
/// Symlinks, subdirectories, and files that do not end in `.mtom.enc` are skipped without
/// following links. Missing `dir` returns an empty report rather than failing startup.
pub fn sweep_expired_staging_blobs(
    dir: &Path,
    max_age: Duration,
) -> Result<StagingSweepReport, MtomError> {
    let mut report = StagingSweepReport::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(report),
        Err(err) => return Err(MtomError::Io(err)),
    };
    let now = SystemTime::now();

    for entry_res in entries {
        report.scanned = report.scanned.saturating_add(1);
        let entry = entry_res?;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                report.skipped = report.skipped.saturating_add(1);
                continue;
            }
            Err(err) => return Err(MtomError::Io(err)),
        };

        if meta.file_type().is_symlink() || !meta.is_file() {
            report.skipped = report.skipped.saturating_add(1);
            continue;
        }
        let is_staging_blob = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".mtom.enc"));
        if !is_staging_blob {
            report.skipped = report.skipped.saturating_add(1);
            continue;
        }

        let modified = match meta.modified() {
            Ok(m) => m,
            Err(_) => {
                report.skipped = report.skipped.saturating_add(1);
                continue;
            }
        };
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age < max_age {
            report.skipped = report.skipped.saturating_add(1);
            continue;
        }

        let len = meta.len();
        best_effort_zero_overwrite_regular_file(&path);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                report.removed = report.removed.saturating_add(1);
                report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(len);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                report.skipped = report.skipped.saturating_add(1);
            }
            Err(err) => return Err(MtomError::Io(err)),
        }
    }

    Ok(report)
}

struct InMemorySink {
    entries: Arc<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>>,
    storage_key: String,
    buf: Zeroizing<Vec<u8>>,
    committed: bool,
}

impl AsyncWrite for InMemorySink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.committed {
            return Poll::Ready(Err(io::Error::other("in-memory sink already finalized")));
        }
        self.buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.committed {
            return Poll::Ready(Ok(()));
        }
        let data = std::mem::take(&mut self.buf);
        let mut map = self
            .entries
            .lock()
            .map_err(|_| io::Error::other("in-memory store lock poisoned"))?;
        map.insert(self.storage_key.clone(), data);
        drop(map);
        self.committed = true;
        Poll::Ready(Ok(()))
    }
}
