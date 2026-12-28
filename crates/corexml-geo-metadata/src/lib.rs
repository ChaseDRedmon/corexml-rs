//! Zero-`unsafe` ISO 19115-3 (2023 and legacy, `mdb/1.0` and `mdb/2.0`) and ISO 19139 (`gmd`)
//! metadata reader and validator supporting offline catalog XSD 1.0 schemas and INSPIRE-aligned
//! XPath 2.0 Schematron rules.

#![forbid(unsafe_code)]

pub mod models;
pub mod namespaces;
pub mod reader;
pub mod validator;

pub use models::{
    Iso19115Error, Iso19115FailureKind, Iso19115GeographicBoundingBox, Iso19115MetadataRecord,
    Iso19115ValidationIssue, Iso19115ValidationOptions, Iso19115ValidationResult,
};
pub use namespaces::{
    CIT_2023, CIT_LEGACY, GCO_2023, GCO_19139, GCO_LEGACY, GEX_2023, GEX_LEGACY, GMD, GMX,
    Iso19115Profile, MCC_2023, MCC_LEGACY, MDB_2023, MDB_2023_20, MDB_LEGACY_10, MDB_LEGACY_20,
    MRD_2023, MRD_LEGACY, MRI_2023, MRI_LEGACY, MRL_2023, MRL_LEGACY, MRS_2023, MRS_LEGACY, SRV,
    detect_profile,
};
pub use reader::Iso19115MetadataReader;
pub use validator::Iso19115MetadataValidator;
