//! Zero-`unsafe` GPX 1.1 reader and writer with strict latitude/longitude/elevation validation,
//! DTD refusal, and lossless `<extensions>` subtree preservation.

#![forbid(unsafe_code)]

pub mod error;
pub mod models;
pub mod reader;
pub mod writer;

pub use error::{
    GPX_NAMESPACE, GPX_VERSION_11, GpxError, GpxFailureKind, GpxOptions, MAX_LATITUDE,
    MAX_LONGITUDE, MIN_LATITUDE, MIN_LONGITUDE, validate_coordinate,
};
pub use models::{
    GpxBounds, GpxDocument, GpxLink, GpxMetadata, GpxPoint, GpxRoute, GpxTrack, GpxTrackSegment,
};
pub use reader::{GpxItem, GpxItemKind, GpxReader, GpxStreamReader};
pub use writer::{GpxStreamWriter, GpxWriter};
