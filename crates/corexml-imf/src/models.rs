//! Typed SMPTE IMF models, errors, options, and verification report structs.

use std::collections::BTreeMap;
use std::path::PathBuf;

use corexml_crypto::VerifiedXmlSelection;
use thiserror::Error;

/// Error returned by SMPTE IMF package reading, confinement, fixity, or trust verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct ImfError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
}

impl ImfError {
    /// Constructs a new [`ImfError`].
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded options controlling SMPTE IMF parsing and streaming fixity hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfOptions {
    /// Maximum UTF-8 XML bytes per IMF metadata file (default 16 MiB).
    pub max_xml_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum asset entries accepted in `ASSETMAP` / `PKL` (default 50,000).
    pub max_assets: usize,
    /// Streaming digest read buffer size in bytes (clamped to `[4096, 16 MiB]`, default 64 KiB).
    pub hash_buffer_bytes: usize,
    /// Opt-in flag allowing isolated legacy SHA-1 non-cryptographic bit-rot checks (default `false`).
    pub allow_legacy_sha1_bit_rot_check: bool,
}

impl Default for ImfOptions {
    fn default() -> Self {
        Self {
            max_xml_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_assets: 50_000,
            hash_buffer_bytes: 64 * 1024,
            allow_legacy_sha1_bit_rot_check: false,
        }
    }
}

/// Cryptographic digest algorithms permitted for IMF fixity verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImfHashAlgorithm {
    /// SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`).
    Sha256,
    /// SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#sha384`).
    Sha384,
    /// SHA-512 (`http://www.w3.org/2001/04/xmlenc#sha512`).
    Sha512,
}

/// IMF `VOLINDEX` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfVolumeIndex {
    /// 1-based volume index.
    pub index: i32,
    /// Optional root path text.
    pub root_path: String,
}

/// Physical file chunk referenced inside an `ASSETMAP` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfChunk {
    /// Relative asset path inside the IMP root.
    pub path: String,
    /// 1-based volume index (defaults to `1`).
    pub volume_index: i32,
    /// Optional byte offset.
    pub offset: Option<u64>,
    /// Optional byte length.
    pub length: Option<u64>,
}

/// Single asset mapping inside an IMF `ASSETMAP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfAssetEntry {
    /// Asset UUID URN (`urn:uuid:...`).
    pub id: String,
    /// `true` when marked `<PackingList>true</PackingList>`.
    pub is_packing_list: bool,
    /// Physical chunks forming this asset.
    pub chunks: Vec<ImfChunk>,
}

/// Parsed IMF `ASSETMAP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfAssetMap {
    /// AssetMap UUID URN.
    pub id: String,
    /// Optional annotation text.
    pub annotation_text: Option<String>,
    /// Creator string.
    pub creator: String,
    /// Volume count (defaults to `1`).
    pub volume_count: i32,
    /// Optional ISO 8601 issue date string.
    pub issue_date: Option<String>,
    /// Issuer string.
    pub issuer: String,
    /// Mapped asset entries.
    pub assets: Vec<ImfAssetEntry>,
}

/// Asset digest entry inside an IMF `PKL` (`PackingList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfPackingListAsset {
    /// Asset UUID URN.
    pub id: String,
    /// Optional annotation text.
    pub annotation_text: Option<String>,
    /// Expected Base64-encoded digest.
    pub hash_base64: String,
    /// Digest algorithm URI.
    pub hash_algorithm_uri: String,
    /// Expected exact asset byte size.
    pub size: u64,
    /// Media MIME type.
    pub mime_type: String,
    /// Optional original filename.
    pub original_file_name: Option<String>,
}

/// Parsed IMF `PKL` (`PackingList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfPackingList {
    /// PackingList UUID URN.
    pub id: String,
    /// Optional annotation text.
    pub annotation_text: Option<String>,
    /// Optional ISO 8601 issue date string.
    pub issue_date: Option<String>,
    /// Issuer string.
    pub issuer: String,
    /// Creator string.
    pub creator: String,
    /// Assets declared in the packing list.
    pub assets: Vec<ImfPackingListAsset>,
    /// `true` when an XMLDSig `<ds:Signature>` was detected or verified.
    pub has_xml_signature: bool,
}

/// Timeline resource reference inside an IMF CPL sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfResource {
    /// Resource UUID URN.
    pub id: String,
    /// Optional referenced MXF track file UUID URN.
    pub track_file_id: Option<String>,
    /// Intrinsic duration in edit units.
    pub intrinsic_duration: i64,
    /// Entry point in edit units.
    pub entry_point: i64,
    /// Source duration in edit units.
    pub source_duration: i64,
    /// Optional rational edit rate string (e.g., `"24000 1001"`).
    pub edit_rate: Option<String>,
}

/// Track sequence inside a CPL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfSequence {
    /// Track UUID URN.
    pub track_id: String,
    /// Sequence element kind (e.g., `MainImageSequence`, `MainAudioSequence`).
    pub kind: String,
    /// Ordered timeline resources.
    pub resources: Vec<ImfResource>,
}

/// Segment inside a CPL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfSegment {
    /// Segment UUID URN.
    pub id: String,
    /// Sequences belonging to this segment.
    pub sequences: Vec<ImfSequence>,
}

/// Parsed IMF `CPL` (`CompositionPlaylist`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfCompositionPlaylist {
    /// CPL UUID URN.
    pub id: String,
    /// Optional annotation text.
    pub annotation_text: Option<String>,
    /// Optional ISO 8601 issue date string.
    pub issue_date: Option<String>,
    /// Issuer string.
    pub issuer: String,
    /// Creator string.
    pub creator: String,
    /// Content title.
    pub content_title: String,
    /// Optional content originator.
    pub content_originator: Option<String>,
    /// Composition edit rate string.
    pub edit_rate: String,
    /// Timeline segments.
    pub segments: Vec<ImfSegment>,
    /// `true` when an XMLDSig `<ds:Signature>` was detected or verified.
    pub has_xml_signature: bool,
}

/// Macro entry inside an IMF `OPL` (`OutputProfileList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfOplMacro {
    /// Macro name.
    pub name: String,
    /// Macro kind.
    pub kind: String,
    /// Macro key/value parameters.
    pub parameters: BTreeMap<String, String>,
}

/// Parsed IMF `OPL` (`OutputProfileList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfOutputProfileList {
    /// OPL UUID URN.
    pub id: String,
    /// Optional annotation text.
    pub annotation_text: Option<String>,
    /// Target CPL UUID URN.
    pub composition_playlist_id: String,
    /// Optional ISO 8601 issue date string.
    pub issue_date: Option<String>,
    /// Issuer string.
    pub issuer: String,
    /// Creator string.
    pub creator: String,
    /// Processing macros.
    pub macros: Vec<ImfOplMacro>,
}

/// Complete parsed Interoperable Master Package (IMP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfPackage {
    /// Canonicalized IMP root directory.
    pub root_directory: PathBuf,
    /// Parsed `VOLINDEX`.
    pub volume_index: ImfVolumeIndex,
    /// Parsed `ASSETMAP`.
    pub asset_map: ImfAssetMap,
    /// Parsed packing lists.
    pub packing_lists: Vec<ImfPackingList>,
    /// Parsed composition playlists.
    pub composition_playlists: Vec<ImfCompositionPlaylist>,
    /// Parsed output profile lists.
    pub output_profile_lists: Vec<ImfOutputProfileList>,
}

/// Result of computing a streaming asset digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfDigestResult {
    /// Hash algorithm used.
    pub algorithm: ImfHashAlgorithm,
    /// Raw digest bytes.
    pub digest: Vec<u8>,
    /// Standard Base64-encoded digest.
    pub base64_digest: String,
    /// Exact total bytes hashed.
    pub bytes_hashed: u64,
}

/// Fixity verification result for a single PKL asset entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfAssetVerificationResult {
    /// Asset UUID URN.
    pub asset_id: String,
    /// `true` iff file size and digest matched.
    pub is_valid: bool,
    /// `true` iff the isolated legacy SHA-1 non-cryptographic check was used.
    pub is_legacy_non_cryptographic_check: bool,
    /// Optional failure explanation.
    pub failure_reason: Option<String>,
    /// Exact total bytes read across chunks.
    pub bytes_hashed: u64,
    /// Expected Base64 digest from the PKL.
    pub expected_base64: String,
    /// Actual computed Base64 digest, if computed.
    pub actual_base64: Option<String>,
}

/// Aggregate fixity verification report for an entire packing list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfPackageVerificationReport {
    /// PackingList UUID URN.
    pub packing_list_id: String,
    /// Per-asset verification results.
    pub results: Vec<ImfAssetVerificationResult>,
}

impl ImfPackageVerificationReport {
    /// Returns `true` iff every verified asset matched size and digest.
    #[must_use]
    pub fn all_valid(&self) -> bool {
        self.results.iter().all(|r| r.is_valid)
    }

    /// Returns `true` if any asset used the isolated legacy SHA-1 non-cryptographic check.
    #[must_use]
    pub fn used_legacy_non_cryptographic_hash(&self) -> bool {
        self.results
            .iter()
            .any(|r| r.is_legacy_non_cryptographic_check)
    }
}

/// Parsed IMF XML document strictly paired with its cryptographically verified selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImfVerifiedDocument<T> {
    /// Parsed model derived exclusively from `selection`.
    pub document: T,
    /// Underlying anti-XSW [`VerifiedXmlSelection`].
    pub selection: VerifiedXmlSelection,
}
