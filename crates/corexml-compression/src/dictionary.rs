//! Raw HTTP RFC 9842 `dcz` dictionaries and trained private Zstandard dictionaries.

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use zeroize::Zeroizing;

use crate::error::{CompressionError, CompressionFailureKind};

/// Byte length of an RFC 9842 §5 skippable dictionary header frame (`8 + 32`).
pub const RFC9842_HEADER_LEN: usize = 40;
/// RFC 9842 §5 skippable frame prefix (`0x5E 0x2A 0x4D 0x18`, payload length `32`).
pub const RFC9842_HEADER_MAGIC: [u8; 8] = [0x5E, 0x2A, 0x4D, 0x18, 0x20, 0x00, 0x00, 0x00];
const TRAINED_DICT_MAGIC: [u8; 4] = [0x37, 0xA4, 0x30, 0xEC];
const MAX_HTTP_DICT_BYTES: usize = 4 * 1024 * 1024;

/// Private zero-on-drop copy of a raw HTTP `dcz` dictionary or trained service dictionary.
#[derive(Clone)]
pub struct ZstdXmlDictionary {
    bytes: Zeroizing<Vec<u8>>,
    id: Option<String>,
    header: Option<[u8; RFC9842_HEADER_LEN]>,
    available_dictionary: Option<String>,
}

impl std::fmt::Debug for ZstdXmlDictionary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstdXmlDictionary")
            .field("id", &self.id)
            .field("len", &self.bytes.len())
            .field("is_http_dcz", &self.header.is_some())
            .finish()
    }
}

impl ZstdXmlDictionary {
    /// Creates a raw dictionary for HTTP `dcz` (`8..=4 MiB`), rejecting formatted trained magics.
    pub fn for_http(bytes: &[u8]) -> Result<Self, CompressionError> {
        if bytes.len() < 8 || bytes.len() > MAX_HTTP_DICT_BYTES {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_DICT_LEN",
            ));
        }
        if bytes.starts_with(&TRAINED_DICT_MAGIC) {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_DICT_TRAINED_FOR_HTTP",
            ));
        }
        let hash = digest(&SHA256, bytes);
        let mut header = [0u8; RFC9842_HEADER_LEN];
        if let Some(prefix) = header.get_mut(..8) {
            prefix.copy_from_slice(&RFC9842_HEADER_MAGIC);
        }
        if let Some(dig_slot) = header.get_mut(8..) {
            dig_slot.copy_from_slice(hash.as_ref());
        }
        let avail = format!(":{}:", BASE64_STD.encode(hash.as_ref()));
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
            id: None,
            header: Some(header),
            available_dictionary: Some(avail),
        })
    }

    /// Trains a 32–64 KiB Zstandard dictionary from concatenated samples for a private service.
    pub fn train(
        id: &str,
        samples: &[u8],
        sample_sizes: &[usize],
        capacity: usize,
    ) -> Result<Self, CompressionError> {
        if id.trim().is_empty() || !(32_768..=65_536).contains(&capacity) || sample_sizes.is_empty()
        {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_DICT_TRAIN_ARGS",
            ));
        }
        let mut total = 0usize;
        for &sz in sample_sizes {
            if sz == 0 {
                return Err(CompressionError::new(
                    CompressionFailureKind::InvalidInput,
                    "CXML_ZSTD_DICT_SAMPLE_SIZE",
                ));
            }
            total = total.checked_add(sz).ok_or_else(|| {
                CompressionError::new(
                    CompressionFailureKind::InvalidInput,
                    "CXML_ZSTD_DICT_SAMPLE_SIZE",
                )
            })?;
        }
        if total != samples.len() {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_DICT_SAMPLE_SIZE",
            ));
        }
        let trained =
            zstd::dict::from_continuous(samples, sample_sizes, capacity).map_err(|_| {
                CompressionError::new(
                    CompressionFailureKind::InvalidInput,
                    "CXML_ZSTD_DICT_TRAIN_FAIL",
                )
            })?;
        Ok(Self {
            bytes: Zeroizing::new(trained),
            id: Some(id.to_owned()),
            header: None,
            available_dictionary: None,
        })
    }

    /// Out-of-band identifier for trained dictionaries (`None` for HTTP `dcz`).
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// RFC 9842 `Available-Dictionary` structured field value (`:<base64>:` for HTTP `dcz`).
    #[must_use]
    pub fn available_dictionary(&self) -> Option<&str> {
        self.available_dictionary.as_deref()
    }

    /// Returns the 40-byte RFC 9842 §5 header frame if this is an HTTP `dcz` dictionary.
    #[must_use]
    pub fn rfc9842_header(&self) -> Option<&[u8; RFC9842_HEADER_LEN]> {
        self.header.as_ref()
    }

    /// Raw dictionary byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Dictionary length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Verifies and strips an RFC 9842 §5 header prefix from `stream` in constant time.
    pub fn strip_and_verify_rfc9842_header<'a>(
        &self,
        stream: &'a [u8],
    ) -> Result<&'a [u8], CompressionError> {
        let Some(expected) = self.header.as_ref() else {
            return Err(CompressionError::new(
                CompressionFailureKind::InvalidInput,
                "CXML_ZSTD_NOT_HTTP_DICT",
            ));
        };
        let Some(got) = stream.get(..RFC9842_HEADER_LEN) else {
            return Err(CompressionError::new(
                CompressionFailureKind::CorruptStream,
                "CXML_ZSTD_TRUNCATED_DCZ",
            ));
        };
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(got.iter()) {
            diff |= *a ^ *b;
        }
        if diff != 0 {
            return Err(CompressionError::new(
                CompressionFailureKind::DictionaryMismatch,
                "CXML_ZSTD_DCZ_HASH_MISMATCH",
            ));
        }
        Ok(stream.get(RFC9842_HEADER_LEN..).unwrap_or(&[]))
    }
}
