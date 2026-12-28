//! Bounded, zero-`unsafe` streaming Zstandard (RFC 8878) XML framing, RFC 9842 HTTP `dcz`
//! dictionaries, trained private dictionaries, and precompressed immutable XML directory stores
//! ported from `CoreXml.Compression`.
//!
//! **BREACH / CRIME guidance:** Never compress attacker-controlled text together with secrets,
//! session tokens, cookies, or sensitive ePHI in the same TLS response or encrypted frame.

#![forbid(unsafe_code)]

pub mod codec;
pub mod dictionary;
pub mod directory;
pub mod error;
pub mod limits;

pub use codec::{
    ZstdXmlStreamReader, ZstdXmlStreamWriter, compress_typed_xml, compress_zstd_xml,
    decompress_typed_xml, decompress_zstd_xml,
};
pub use dictionary::{RFC9842_HEADER_LEN, ZstdXmlDictionary};
pub use directory::{HttpEncodingSelection, ZstdXmlDirectoryBuilder, ZstdXmlDirectoryStore};
pub use error::{CompressionError, CompressionFailureKind};
pub use limits::ZstdXmlLimits;
