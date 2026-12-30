//! Scrubbed buffer types implementing object-reuse zeroing (NIST SP 800-53 SC-4).

use std::ops::{Deref, DerefMut};

use zeroize::{Zeroize, Zeroizing};

/// Reusable byte buffer backed by [`Zeroizing<Vec<u8>>`] that scrubs written bytes with volatile
/// writes before clearing (`scrub_clear`) and on `Drop`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScrubbedBuf {
    inner: Zeroizing<Vec<u8>>,
}

impl ScrubbedBuf {
    /// Creates an empty [`ScrubbedBuf`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Zeroizing::new(Vec::new()),
        }
    }

    /// Creates an empty [`ScrubbedBuf`] with the requested initial capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    /// Wraps an existing byte vector so its contents are scrubbed on reuse and drop.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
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

    /// Appends a single byte into the buffer.
    #[inline]
    pub fn push(&mut self, byte: u8) {
        self.inner.push(byte);
    }

    /// Reserves capacity for at least `additional` more bytes.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }

    /// Appends `slice` into the buffer.
    #[inline]
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        self.inner.extend_from_slice(slice);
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

impl Deref for ScrubbedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.inner.as_slice()
    }
}

impl DerefMut for ScrubbedBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner.as_mut_slice()
    }
}

impl From<Vec<u8>> for ScrubbedBuf {
    fn from(value: Vec<u8>) -> Self {
        Self::from_vec(value)
    }
}

/// Reusable UTF-8 string buffer backed by [`Zeroizing<String>`] that scrubs written bytes with
/// volatile writes before clearing (`scrub_clear`) and on `Drop`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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

    /// Wraps an existing `String` so its contents are scrubbed on reuse and drop.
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

    /// Reserves capacity for at least `additional` more bytes.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }

    /// Appends a string slice to the end of the buffer.
    #[inline]
    pub fn push_str(&mut self, value: &str) {
        self.inner.push_str(value);
    }

    /// Appends a character to the end of the buffer.
    #[inline]
    pub fn push(&mut self, ch: char) {
        self.inner.push(ch);
    }

    /// Performs a single-pass volatile wipe over the written bytes (`0..len`), then resets
    /// `len` to `0` while retaining capacity for reuse.
    #[allow(clippy::disallowed_methods)]
    pub fn scrub_clear(&mut self) {
        self.inner.zeroize();
        self.inner.clear();
    }

    /// Returns the contents as an immutable `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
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
