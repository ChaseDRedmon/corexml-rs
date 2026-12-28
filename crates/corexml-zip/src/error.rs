//! Privacy-safe error types for `corexml-zip`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use thiserror::Error;

/// Failure category for ZIP and ECMA-376 OPC container operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipFailureKind {
    /// Malformed ZIP structure, EOCD, central directory, or local header.
    InvalidArchive,
    /// Invalid or unsafe entry path (`..`, leading `/`, backslash, drive letter, control char).
    InvalidPath,
    /// Duplicate or ASCII case-colliding entry name.
    DuplicateEntry,
    /// Two entries' byte spans overlap inside the archive.
    OverlappingEntrySpan,
    /// Entry uses encryption or an unsupported compression method.
    UnsupportedFeature,
    /// Entry carries Unix symlink mode bits (`0xA000`).
    SymlinkProhibited,
    /// Entry uses a nested archive extension while disallowed.
    NestedArchiveProhibited,
    /// Entry count, per-entry byte, total byte, or path-length quota exceeded.
    LimitExceeded,
    /// Decompressed byte count or live compression ratio exceeded safe limits.
    ZipBomb,
    /// Stored-first `mimetype` entry failed OCF/ODF/ASiC offset/method/extra/content checks.
    InvalidStoredFirstEntry,
    /// CRC-32 checksum mismatch.
    CrcMismatch,
    /// Requested entry or OPC part does not exist.
    EntryNotFound,
    /// DTD declaration rejected fail-closed inside an XML/OPC part.
    DtdProhibited,
    /// Malformed XML or invalid OPC `[Content_Types].xml` / `.rels` structure.
    InvalidOpc,
    /// External OPC relationship target rejected while disallowed.
    ExternalRelationshipProhibited,
    /// Interleaved `[0].piece` OPC part rejected while disallowed.
    InterleavedPartProhibited,
}

/// Privacy-safe ZIP/OPC error (never echoes raw archive bytes or payload contents).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("ZIP/OPC error ({kind:?}): {code}")]
pub struct ZipError {
    /// Structured failure kind.
    pub kind: ZipFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl ZipError {
    /// Constructs a new [`ZipError`].
    #[must_use]
    pub const fn new(kind: ZipFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlProcessingError> for ZipError {
    fn from(err: XmlProcessingError) -> Self {
        match err.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                Self::new(ZipFailureKind::DtdProhibited, "CXML_ZIP_DTD_PROHIBITED")
            }
            XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                Self::new(ZipFailureKind::LimitExceeded, "CXML_ZIP_LIMIT_XML")
            }
            _ => Self::new(ZipFailureKind::InvalidOpc, "CXML_ZIP_INVALID_XML"),
        }
    }
}
