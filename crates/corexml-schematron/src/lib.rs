//! Bounded, zero-`unsafe` ISO Schematron compiler and SVRL validator with pluggable query bindings.

#![forbid(unsafe_code)]

pub mod binding;
pub mod error;
pub mod options;
pub mod report;
pub mod schema;

pub use binding::{
    SchematronCompiledExpression, SchematronQueryBinding, SchematronQueryScope,
    SchematronVariableValue, XPath1QueryBinding, normalize_context_pattern,
};
pub use error::{SchematronError, SchematronFailureKind};
pub use options::{
    CatalogSchematronIncludeResolver, InMemorySchematronIncludeResolver,
    SchematronCompilationOptions, SchematronIncludeResolver, SchematronValidationOptions,
};
pub use report::{
    SCHEMATRON_NS_URI, SVRL_NS_URI, SchematronFinding, SchematronFindingKind, SchematronReport,
    SchematronSeverity,
};
pub use schema::SchematronSchema;
