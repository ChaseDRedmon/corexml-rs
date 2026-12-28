//! Zero-`unsafe`, SSRF-hardened KML 2.2/2.3 (with `gx:` extensions) and KMZ reader/writer backed
//! by `corexml-core`, `corexml-dom`, `corexml-linking`, and `corexml-zip`.

#![forbid(unsafe_code)]

pub mod codec;
pub mod error;
pub mod kmz;
pub mod models;

pub use codec::{KmlReader, KmlWriter};
pub use error::{
    GX_NAMESPACE, KML_22_NAMESPACE, KmlError, KmlFailureKind, KmlLinkPolicy, KmlOptions,
    MAIN_KML_ENTRY_PATH,
};
pub use kmz::{KmzPackageOptions, KmzPackageReader, KmzPackageWriter};
pub use models::{
    KmlCoordinate, KmlDataItem, KmlDocument, KmlFeature, KmlFeatureKind, KmlGeometry,
};
