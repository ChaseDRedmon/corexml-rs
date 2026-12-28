//! Zero-`unsafe` Axum / Tower streaming XML extractors & formatters, RFC 9457 Appendix B
//! `application/problem+xml` responses, and stateless FHIR R4 Directory XML↔JSON bridge.

#![forbid(unsafe_code)]

pub mod extractor;
pub mod fhir_bridge;
pub mod problem;

pub use extractor::{CoreXml, CoreXmlConfig, SerdeXml};
pub use fhir_bridge::{FhirBridgeOptions, FhirDirectoryBridge, negotiate_fhir_accept};
pub use problem::{PROBLEM_XML_MEDIA_TYPE, PROBLEM_XML_NS, ProblemValidationError, ProblemXml};
