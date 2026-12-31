//! Scrubbed buffer types, allocator-aware storage, transactional [`DropGuard`] helpers, and
//! bounded reusable buffer pools implementing object-reuse zeroing (NIST SP 800-53 SC-4).

use core::alloc::Allocator;
use core::fmt;
use core::mem::DropGuard;
use std::alloc::Global;
use std::ops::{Deref, DerefMut};
use std::sync::Mutex;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default maximum number of cached buffers retained by [`ScrubbedBufPool::default`].
pub const DEFAULT_POOL_MAX_BUFFERS: usize = 32;
/// Default maximum byte capacity of any single buffer retained by [`ScrubbedBufPool::default`]
/// (`256 KiB`). Larger buffers are scrubbed and returned to the OS/allocator instead of pooled.
pub const DEFAULT_POOL_MAX_BUFFER_CAPACITY: usize = 256 * 1024;

/// Transactional [`DropGuard`] wrapping a mutable byte slice so early `?` exits volatile-zeroize
/// the slice unless disarmed with [`DropGuard::dismiss`].
pub type ScrubSliceGuard<'a> = DropGuard<&'a mut [u8], fn(&'a mut [u8])>;

/// Transactional [`DropGuard`] wrapping a [`ScrubbedBuf`] so early `?` exits call
/// [`ScrubbedBuf::scrub_clear`] unless disarmed with [`DropGuard::dismiss`].
pub type ScrubBufGuard<'a, A = Global> =
    DropGuard<&'a mut ScrubbedBuf<A>, fn(&'a mut ScrubbedBuf<A>)>;

/// Transactional [`DropGuard`] wrapping a [`ScrubbedString`] so early `?` exits call
/// [`ScrubbedString::scrub_clear`] unless disarmed with [`DropGuard::dismiss`].
pub type ScrubStringGuard<'a> = DropGuard<&'a mut ScrubbedString, fn(&'a mut ScrubbedString)>;

fn zeroize_slice_guard(slice: &mut [u8]) {
    slice.zeroize();
}

fn zeroize_buf_guard<A: Allocator>(buf: &mut ScrubbedBuf<A>) {
    buf.scrub_clear();
}

fn zeroize_string_guard(buf: &mut ScrubbedString) {
    buf.scrub_clear();
}

/// Wraps `slice` in a [`core::mem::DropGuard`] that volatile-zeroizes `slice` on drop unless
/// disarmed via [`DropGuard::dismiss`].
#[must_use]
pub fn scrub_slice_guard(slice: &mut [u8]) -> ScrubSliceGuard<'_> {
    DropGuard::new(slice, zeroize_slice_guard)
}

/// Wraps `buf` in a [`core::mem::DropGuard`] that calls [`ScrubbedBuf::scrub_clear`] on drop
/// unless disarmed via [`DropGuard::dismiss`].
#[must_use]
pub fn scrub_buf_guard<A: Allocator>(buf: &mut ScrubbedBuf<A>) -> ScrubBufGuard<'_, A> {
    DropGuard::new(buf, zeroize_buf_guard::<A>)
}

/// Wraps `buf` in a [`core::mem::DropGuard`] that calls [`ScrubbedString::scrub_clear`] on drop
/// unless disarmed via [`DropGuard::dismiss`].
#[must_use]
pub fn scrub_string_guard(buf: &mut ScrubbedString) -> ScrubStringGuard<'_> {
    DropGuard::new(buf, zeroize_string_guard)
}

/// Reusable, allocator-aware byte buffer backed by [`Vec<u8, A>`] that volatile-zeroizes written
/// bytes on reallocation growth, on reuse (`scrub_clear` / `scrub_truncate`), and on `Drop`.
///
/// Defaults to the global allocator ([`Global`]) so callers can use `ScrubbedBuf` without type
/// parameters, or pass any custom [`Allocator`] (such as [`std::alloc::System`] or a per-request
/// scrubbing arena) via [`ScrubbedBuf::new_in`] and [`ScrubbedBuf::with_capacity_in`].
pub struct ScrubbedBuf<A: Allocator = Global> {
    inner: Vec<u8, A>,
}

impl ScrubbedBuf<Global> {
    /// Creates an empty [`ScrubbedBuf`] using the global allocator.
    #[must_use]
    pub fn new() -> Self {
        Self { inner: Vec::new() }
    }

    /// Creates an empty [`ScrubbedBuf`] with the requested initial capacity using the global
    /// allocator.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Vec::with_capacity(capacity),
        }
    }

    /// Wraps an existing byte vector so its contents are scrubbed on reallocation, reuse, and
    /// drop.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }
}

impl Default for ScrubbedBuf<Global> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Allocator> ScrubbedBuf<A> {
    /// Creates an empty [`ScrubbedBuf`] backed by `alloc`.
    #[must_use]
    pub fn new_in(alloc: A) -> Self {
        Self {
            inner: Vec::new_in(alloc),
        }
    }

    /// Creates an empty [`ScrubbedBuf`] with the requested initial capacity backed by `alloc`.
    #[must_use]
    pub fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        Self {
            inner: Vec::with_capacity_in(capacity, alloc),
        }
    }

    /// Wraps an existing allocator-backed byte vector so its contents are scrubbed on
    /// reallocation, reuse, and drop.
    #[must_use]
    pub fn from_vec_in(bytes: Vec<u8, A>) -> Self {
        Self { inner: bytes }
    }

    /// Returns a reference to the underlying [`Allocator`].
    #[must_use]
    pub fn allocator(&self) -> &A {
        self.inner.allocator()
    }

    /// Returns the number of initialized bytes currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if no bytes are currently held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns the allocated capacity in bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Appends `byte` only if spare capacity already exists, avoiding any reallocation.
    ///
    /// Returns `Err(byte)` without modifying the buffer if `len() == capacity()`.
    #[inline]
    pub fn try_push_within_capacity(&mut self, byte: u8) -> Result<(), u8> {
        if self.inner.len() < self.inner.capacity() {
            self.inner.push(byte);
            Ok(())
        } else {
            Err(byte)
        }
    }

    /// Appends `slice` only if spare capacity already exists, avoiding any reallocation.
    ///
    /// Returns `Err(())` without modifying the buffer if `capacity() - len() < slice.len()`.
    #[inline]
    #[allow(clippy::result_unit_err)]
    pub fn try_extend_within_capacity(&mut self, slice: &[u8]) -> Result<(), ()> {
        if self.inner.capacity().saturating_sub(self.inner.len()) >= slice.len() {
            self.inner.extend_from_slice(slice);
            Ok(())
        } else {
            Err(())
        }
    }

    /// Truncates the buffer to `len` bytes, volatile-zeroizing any discarded tail bytes first.
    #[allow(clippy::disallowed_methods)]
    pub fn scrub_truncate(&mut self, len: usize) {
        if let Some(tail) = self.inner.get_mut(len..) {
            tail.zeroize();
            self.inner.truncate(len);
        }
    }

    /// Performs a single-pass volatile wipe over the written bytes (`0..len`), then resets
    /// `len` to `0` while retaining capacity for reuse.
    #[allow(clippy::disallowed_methods)]
    pub fn scrub_clear(&mut self) {
        self.inner.as_mut_slice().zeroize();
        self.inner.clear();
    }

    /// Returns a transactional [`ScrubBufGuard`] that invokes [`Self::scrub_clear`] on drop
    /// unless disarmed via [`DropGuard::dismiss`].
    #[must_use]
    pub fn scoped_scrub(&mut self) -> ScrubBufGuard<'_, A> {
        scrub_buf_guard(self)
    }

    /// Returns the contents as an immutable byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Returns the contents as a mutable byte slice.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.inner.as_mut_slice()
    }
}

impl<A: Allocator + Clone> ScrubbedBuf<A> {
    #[cold]
    #[optimize(size)]
    fn grow_scrubbed(&mut self, additional: usize) {
        let required = self.inner.len().saturating_add(additional);
        let new_cap = self
            .inner
            .capacity()
            .saturating_mul(2)
            .max(required)
            .max(16);
        let mut next = Vec::with_capacity_in(new_cap, self.inner.allocator().clone());
        next.extend_from_slice(self.inner.as_slice());
        let mut old = core::mem::replace(&mut self.inner, next);
        old.as_mut_slice().zeroize();
    }

    /// Reserves capacity for at least `additional` more bytes, volatile-zeroizing the previous
    /// backing allocation before freeing it whenever reallocation occurs.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        if self.inner.capacity().saturating_sub(self.inner.len()) < additional {
            self.grow_scrubbed(additional);
        }
    }

    /// Appends a single byte into the buffer, scrubbing the old allocation if growth occurs.
    #[inline]
    pub fn push(&mut self, byte: u8) {
        if self.inner.len() == self.inner.capacity() {
            self.grow_scrubbed(1);
        }
        self.inner.push(byte);
    }

    /// Appends `slice` into the buffer, scrubbing the old allocation if growth occurs.
    #[inline]
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        if self.inner.capacity().saturating_sub(self.inner.len()) < slice.len() {
            self.grow_scrubbed(slice.len());
        }
        self.inner.extend_from_slice(slice);
    }
}

impl<A: Allocator + Clone> std::io::Write for ScrubbedBuf<A> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.extend_from_slice(buf);
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<A: Allocator> Drop for ScrubbedBuf<A> {
    fn drop(&mut self) {
        self.inner.as_mut_slice().zeroize();
    }
}

impl<A: Allocator> Zeroize for ScrubbedBuf<A> {
    fn zeroize(&mut self) {
        self.scrub_clear();
    }
}

impl<A: Allocator> ZeroizeOnDrop for ScrubbedBuf<A> {}

impl<A: Allocator> fmt::Debug for ScrubbedBuf<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubbedBuf")
            .field("len", &self.inner.len())
            .field("capacity", &self.inner.capacity())
            .finish()
    }
}

impl<A: Allocator + Clone> Clone for ScrubbedBuf<A> {
    fn clone(&self) -> Self {
        let mut next = Vec::with_capacity_in(self.inner.len(), self.inner.allocator().clone());
        next.extend_from_slice(self.inner.as_slice());
        Self { inner: next }
    }
}

impl<A: Allocator, B: Allocator> PartialEq<ScrubbedBuf<B>> for ScrubbedBuf<A> {
    fn eq(&self, other: &ScrubbedBuf<B>) -> bool {
        self.inner.as_slice() == other.inner.as_slice()
    }
}

impl<A: Allocator> Eq for ScrubbedBuf<A> {}

impl<A: Allocator> Deref for ScrubbedBuf<A> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.inner.as_slice()
    }
}

impl<A: Allocator> DerefMut for ScrubbedBuf<A> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner.as_mut_slice()
    }
}

impl<A: Allocator> From<Vec<u8, A>> for ScrubbedBuf<A> {
    fn from(value: Vec<u8, A>) -> Self {
        Self::from_vec_in(value)
    }
}

/// Reusable UTF-8 string buffer backed by [`Zeroizing<String>`] that volatile-zeroizes written
/// bytes on reallocation growth, on reuse (`scrub_clear` / `scrub_truncate`), and on `Drop`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ScrubbedString {
    inner: Zeroizing<String>,
}

impl ScrubbedString {
    /// Creates an empty [`ScrubbedString`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Zeroizing::new(String::new()),
        }
    }

    /// Creates an empty [`ScrubbedString`] with the requested initial byte capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Zeroizing::new(String::with_capacity(capacity)),
        }
    }

    /// Wraps an existing `String` so its contents are scrubbed on reallocation, reuse, and drop.
    #[must_use]
    pub fn from_string(value: String) -> Self {
        Self {
            inner: Zeroizing::new(value),
        }
    }

    /// Returns the byte length of the string.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns the allocated byte capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[cold]
    #[optimize(size)]
    fn grow_scrubbed(&mut self, additional: usize) {
        let required = self.inner.len().saturating_add(additional);
        let new_cap = self
            .inner
            .capacity()
            .saturating_mul(2)
            .max(required)
            .max(16);
        let mut next = Zeroizing::new(String::with_capacity(new_cap));
        next.push_str(self.inner.as_str());
        let mut old = core::mem::replace(&mut self.inner, next);
        old.zeroize();
    }

    /// Reserves capacity for at least `additional` more bytes, scrubbing the old allocation
    /// before freeing it whenever reallocation occurs.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        if self.inner.capacity().saturating_sub(self.inner.len()) < additional {
            self.grow_scrubbed(additional);
        }
    }

    /// Appends a string slice to the end of the buffer, scrubbing the old allocation if growth
    /// occurs.
    #[inline]
    pub fn push_str(&mut self, value: &str) {
        if self.inner.capacity().saturating_sub(self.inner.len()) < value.len() {
            self.grow_scrubbed(value.len());
        }
        self.inner.push_str(value);
    }

    /// Appends a character to the end of the buffer, scrubbing the old allocation if growth
    /// occurs.
    #[inline]
    pub fn push(&mut self, ch: char) {
        let needed = ch.len_utf8();
        if self.inner.capacity().saturating_sub(self.inner.len()) < needed {
            self.grow_scrubbed(needed);
        }
        self.inner.push(ch);
    }

    /// Truncates the string to UTF-8 byte boundary `len`, volatile-zeroizing discarded tail bytes.
    ///
    /// If `len == 0`, performs an in-place [`Self::scrub_clear`]. If `len >= self.len()` or `len`
    /// is not a valid UTF-8 character boundary, this method is a no-op.
    pub fn scrub_truncate(&mut self, len: usize) {
        if len == 0 {
            self.scrub_clear();
            return;
        }
        if len < self.inner.len()
            && let Some(prefix) = self.inner.as_str().get(..len)
        {
            let mut next = Zeroizing::new(String::with_capacity(self.inner.capacity()));
            next.push_str(prefix);
            let mut old = core::mem::replace(&mut self.inner, next);
            old.zeroize();
        }
    }

    /// Performs a single-pass volatile wipe over the written bytes (`0..len`), then resets
    /// `len` to `0` while retaining capacity for reuse.
    #[allow(clippy::disallowed_methods)]
    pub fn scrub_clear(&mut self) {
        self.inner.zeroize();
        self.inner.clear();
    }

    /// Returns a transactional [`ScrubStringGuard`] that invokes [`Self::scrub_clear`] on drop
    /// unless disarmed via [`DropGuard::dismiss`].
    #[must_use]
    pub fn scoped_scrub(&mut self) -> ScrubStringGuard<'_> {
        scrub_string_guard(self)
    }

    /// Returns the contents as an immutable `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl Zeroize for ScrubbedString {
    fn zeroize(&mut self) {
        self.scrub_clear();
    }
}

impl ZeroizeOnDrop for ScrubbedString {}

impl fmt::Debug for ScrubbedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubbedString")
            .field("len", &self.inner.len())
            .field("capacity", &self.inner.capacity())
            .finish()
    }
}

impl Deref for ScrubbedString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.inner.as_str()
    }
}

impl From<String> for ScrubbedString {
    fn from(value: String) -> Self {
        Self::from_string(value)
    }
}

/// Bounded, thread-safe pool of [`ScrubbedBuf`] instances separating **zero-before-reuse** (when a
/// [`PooledScrubbedBuf`] returns to the pool) from **zero-before-OS-return** (when an oversized or
/// excess buffer is dropped).
pub struct ScrubbedBufPool {
    max_buffers: usize,
    max_buffer_capacity: usize,
    buffers: Mutex<Vec<ScrubbedBuf>>,
}

impl ScrubbedBufPool {
    /// Creates a bounded pool retaining at most `max_buffers` buffers, each with capacity at most
    /// `max_buffer_capacity` bytes.
    #[must_use]
    pub fn new(max_buffers: usize, max_buffer_capacity: usize) -> Self {
        Self {
            max_buffers,
            max_buffer_capacity,
            buffers: Mutex::new(Vec::with_capacity(max_buffers.min(64))),
        }
    }

    /// Checks out a cleared [`PooledScrubbedBuf`] with at least `min_capacity` bytes of capacity.
    #[must_use]
    pub fn checkout(&self, min_capacity: usize) -> PooledScrubbedBuf<'_> {
        let mut buf = self
            .buffers
            .lock()
            .ok()
            .and_then(|mut list| list.pop())
            .unwrap_or_else(|| ScrubbedBuf::with_capacity(min_capacity));
        if buf.capacity() < min_capacity {
            buf.reserve(min_capacity);
        }
        PooledScrubbedBuf {
            pool: self,
            buf,
            return_to_pool: true,
        }
    }

    /// Returns the number of scrubbed buffers currently cached in the pool.
    #[must_use]
    pub fn pooled_count(&self) -> usize {
        self.buffers.lock().map(|list| list.len()).unwrap_or(0)
    }

    /// Drops all cached buffers currently held in the pool.
    #[allow(clippy::disallowed_methods)]
    pub fn clear(&self) {
        if let Ok(mut list) = self.buffers.lock() {
            list.clear();
        }
    }

    fn recycle(&self, mut buf: ScrubbedBuf) {
        // Always volatile-zeroize before either pooling (reuse hygiene) or dropping (OS hygiene).
        buf.scrub_clear();
        if self.max_buffers == 0 || buf.capacity() > self.max_buffer_capacity {
            return;
        }
        if let Ok(mut list) = self.buffers.lock()
            && list.len() < self.max_buffers
        {
            list.push(buf);
        }
    }
}

impl Default for ScrubbedBufPool {
    fn default() -> Self {
        Self::new(DEFAULT_POOL_MAX_BUFFERS, DEFAULT_POOL_MAX_BUFFER_CAPACITY)
    }
}

impl fmt::Debug for ScrubbedBufPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubbedBufPool")
            .field("max_buffers", &self.max_buffers)
            .field("max_buffer_capacity", &self.max_buffer_capacity)
            .field("pooled_count", &self.pooled_count())
            .finish()
    }
}

/// RAII lease for a [`ScrubbedBuf`] checked out from a [`ScrubbedBufPool`].
///
/// On drop, written bytes are deterministically volatile-zeroized before the buffer is either
/// recycled into the pool or freed. Call [`Self::take_owned`] to detach the buffer on a success
/// path while keeping automatic scrub-and-return on early `?` exits.
pub struct PooledScrubbedBuf<'a> {
    pool: &'a ScrubbedBufPool,
    buf: ScrubbedBuf,
    return_to_pool: bool,
}

impl PooledScrubbedBuf<'_> {
    /// Detaches the underlying [`ScrubbedBuf`] from the pool, transferring ownership to the
    /// caller without recycling it.
    #[must_use]
    pub fn take_owned(mut self) -> ScrubbedBuf {
        self.return_to_pool = false;
        core::mem::take(&mut self.buf)
    }
}

impl Deref for PooledScrubbedBuf<'_> {
    type Target = ScrubbedBuf;

    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PooledScrubbedBuf<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl fmt::Debug for PooledScrubbedBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledScrubbedBuf")
            .field("len", &self.buf.len())
            .field("capacity", &self.buf.capacity())
            .finish()
    }
}

impl Drop for PooledScrubbedBuf<'_> {
    fn drop(&mut self) {
        let taken = core::mem::take(&mut self.buf);
        if self.return_to_pool {
            self.pool.recycle(taken);
        }
    }
}
