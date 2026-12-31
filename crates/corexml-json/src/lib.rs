//! Bounded, zero-`unsafe` XML↔JSON transcoder with convention, schema, and FHIR R4
//! (Directory, Core, Clinical, and Metadata) profiles backed by `corexml-core`.

#![forbid(unsafe_code)]

pub mod convention;
pub mod error;
pub mod fhir;
pub mod json_codec;
pub mod options;
pub mod schema_profile;

pub use convention::{json_to_xml, xml_to_json};
pub use error::{XmlJsonError, XmlJsonErrorKind};
pub use fhir::{FHIR_NAMESPACE, XHTML_NAMESPACE, fhir_json_to_xml, fhir_xml_to_json};
pub use json_codec::{
    JsonValue, is_valid_json_number, parse_json, validate_xml10_text, write_json,
};
pub use options::XmlJsonTranscodeOptions;
pub use schema_profile::{
    JsonScalarKind, XmlJsonElementRule, XmlJsonFieldRule, XmlJsonSchema, json_to_xml_with_schema,
    xml_to_json_with_schema,
};
