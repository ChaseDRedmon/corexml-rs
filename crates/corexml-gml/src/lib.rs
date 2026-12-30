//! Zero-`unsafe`, chunked GML 3.1/3.2/3.3 coordinate stream parser, bounded `gml:id` /
//! `xlink:href` reference resolver (with cycle & diamond-DAG guards), and CityGML / OWS bindings.

#![forbid(unsafe_code)]

pub mod citygml_ows;
pub mod coordinates;
pub mod error;
pub mod references;

pub use citygml_ows::{
    CityGmlBuilding, CityGmlModel, CityGmlOwsBindings, OwsBoundingBox, OwsExceptionEntry,
    OwsExceptionReport,
};
pub use coordinates::{
    GmlCoordinateOptions, GmlCoordinateStreamReader, GmlPosListChunkDecoder, GmlPosListStream,
};
pub use error::{
    CITYGML_20_NS, CITYGML_30_NS, GML_31_NS, GML_32_NS, GML_33_NS, GmlError, GmlFailureKind,
    GmlSrsMetadata, OWS_11_NS, OWS_20_NS, XLINK_NS, is_gml_namespace,
};
pub use references::{GmlIdIndex, GmlReferenceOptions, GmlReferenceResolver, GmlTraversalResult};
