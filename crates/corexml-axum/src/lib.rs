//! Zero-`unsafe` Axum / Tower streaming XML extractors & formatters, RFC 9457 Appendix B
//! `application/problem+xml` responses, and stateless FHIR R4 Directory XML↔JSON bridge.

#![forbid(unsafe_code)]

pub mod extractor;
pub mod fhir_bridge;
pub mod problem;
#[cfg(feature = "soap")]
pub mod soap;
pub mod telemetry;

#[cfg(feature = "serde")]
pub use extractor::SerdeXml;
pub use extractor::{CoreXml, CoreXmlConfig};
pub use fhir_bridge::{
    COREXML_FHIR_BRIDGE_TELEMETRY_TARGET, CollectingFhirDirectoryAuditSink, FhirBridgeOptions,
    FhirDirectoryAuditEvent, FhirDirectoryAuditSink, FhirDirectoryBridge, negotiate_fhir_accept,
};
pub use problem::{PROBLEM_XML_MEDIA_TYPE, PROBLEM_XML_NS, ProblemValidationError, ProblemXml};
#[cfg(feature = "soap")]
pub use soap::{
    AuthenticatedSoap, FramedSoap, ParsedSoap, SoapFault, SoapMtomResponse, SoapPipelineResponse,
    SoapXmlResponse,
};
pub use telemetry::{AxumXmlTelemetry, AxumXmlTelemetrySnapshot, COREXML_AXUM_TELEMETRY_TARGET};
