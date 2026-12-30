//! Zero-`unsafe`, bounded W3C XSD 1.0 schema compiler and streaming validator.

#![forbid(unsafe_code)]

pub mod compiler;
pub mod datatypes;
pub mod error;
pub mod model;
pub mod options;
pub mod regex_xsd;
pub mod resolver;
pub mod validator;

pub use compiler::XmlSchemaSet;
pub use datatypes::{XsdBuiltInType, XsdFacets, XsdWhiteSpace};
pub use error::{
    XmlSchemaError, XmlSchemaErrorCode, XmlSchemaSeverity, XmlSchemaValidationDiagnostic,
    XmlSchemaValidationResult,
};
pub use model::{QNameKey, XSD_NS_URI, XSI_NS_URI, XmlCompiledSchema};
pub use options::{XmlSchemaCompilationOptions, XmlSchemaValidationOptions};
pub use regex_xsd::{
    compile_xsd_regex, translate_xsd_pattern, translate_xsd_pattern_checked,
    validate_xsd_regex_bounds,
};
pub use resolver::{CatalogSchemaResolver, InMemorySchemaResolver, XmlSchemaResolver};
