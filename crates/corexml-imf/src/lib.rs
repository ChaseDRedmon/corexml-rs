//! Zero-`unsafe` SMPTE IMF package reader (`VOLINDEX`, `ASSETMAP`, `PKL`, `CPL`, `OPL`),
//! canonical root/symlink confinement, O(1)-heap streaming MXF fixity verifier, and
//! SMPTE ST 430-2 RSA-SHA256+ [`corexml_crypto::XmlTrustPolicy`] adapter.

#![forbid(unsafe_code)]

pub mod integrity;
pub mod models;
pub mod path;
pub mod reader;
pub mod trust;

pub use integrity::ImfIntegrityVerifier;
pub use models::{
    ImfAssetEntry, ImfAssetMap, ImfAssetVerificationResult, ImfChunk, ImfCompositionPlaylist,
    ImfDigestResult, ImfError, ImfHashAlgorithm, ImfOplMacro, ImfOptions, ImfOutputProfileList,
    ImfPackage, ImfPackageVerificationReport, ImfPackingList, ImfPackingListAsset, ImfResource,
    ImfSegment, ImfSequence, ImfVerifiedDocument, ImfVolumeIndex,
};
pub use path::resolve_asset_path;
pub use reader::ImfPackageReader;
pub use trust::SmpteSt4302TrustPolicy;
