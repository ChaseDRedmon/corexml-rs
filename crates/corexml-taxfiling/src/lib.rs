//! Zero-`unsafe`, bounded streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC
//! v2.0, SAF-T 2.0, and IRS MeF manifests and ZIP submissions ported from `CoreXml.TaxFiling`.

#![forbid(unsafe_code)]

pub mod models;
pub mod scanner;
pub mod validators;

pub use models::{
    CBC_V1_NS, CBC_V2_NS, CRS_V1_NS, CRS_V2_NS, CRS_V3_NS, FATCA_V2_NS, IRS_MEF_NS, SAFT_V2_NS,
    TaxDecimal, TaxDiagnosticSeverity, TaxFilingDiagnostic, TaxFilingFormat,
    TaxFilingValidationOptions, TaxFilingValidationResult,
};
pub use validators::{
    CbcV2Validator, CrsV3Validator, FatcaV201Validator, IrsMefValidator, SaftV2Validator,
};
