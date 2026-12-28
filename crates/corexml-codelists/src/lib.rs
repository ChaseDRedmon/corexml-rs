//! Zero-`unsafe` OASIS genericode 1.0 (`.gc`) streaming reader and Context/Value Association
//! (`CVA`) 1.0 compiler/validator built on `corexml-core`, `corexml-dom`, `corexml-xpath`, and
//! `corexml-xpath2` with zero XSLT dependency.

#![forbid(unsafe_code)]

pub mod cva;
pub mod error;
pub mod genericode;
pub mod models;

pub use cva::{
    CVA_NAMESPACE, CvaCompiledDocument, CvaCompiler, CvaContext, CvaOptions, CvaValidationOptions,
    CvaValidationResult, CvaValidator, CvaValueList, CvaViolation, CvaXPathVersion,
};
pub use error::{CodeListOptions, CodeListsError, CodeListsFailureKind};
pub use genericode::{GENERICODE_NAMESPACE, GenericodeReader};
pub use models::{
    CodeListColumn, CodeListColumnUse, CodeListIdentification, CodeListRow, CodeListTable,
};
