//! Zero-`unsafe`, streaming ISO/IEC 19757-2 RELAX NG (`.rng` and `.rnc`) validator and
//! ISO/IEC 19757-4 NVDL multi-namespace dispatcher.

#![forbid(unsafe_code)]

mod ast;
mod compact_parser;
mod compiler;
mod datatypes;
mod derivative;
pub mod error;
pub mod nvdl;
pub mod options;
mod xml_parser;

pub use ast::{
    NVDL_NS_URI, RELAXNG_COMPAT_ANNOTATIONS_NS_URI, RELAXNG_NS_URI, XSD_DATATYPES_NS_URI,
};
pub use compiler::RelaxNgSchema;
pub use error::{
    RelaxNgDefaultAttribute, RelaxNgDiagnostic, RelaxNgError, RelaxNgErrorCode, RelaxNgSeverity,
    RelaxNgValidationResult,
};
pub use nvdl::{
    NvdlCompilationOptions, NvdlDiagnostic, NvdlDispatcher, NvdlSchema, NvdlValidationOptions,
    NvdlValidationResult, NvdlValidatorKind,
};
pub use options::{
    CatalogRelaxNgResolver, InMemoryRelaxNgResolver, RelaxNgCompilationOptions,
    RelaxNgResourceResolver, RelaxNgSyntax, RelaxNgValidationOptions,
};
