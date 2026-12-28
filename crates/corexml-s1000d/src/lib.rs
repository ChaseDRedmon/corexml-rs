//! Air-gapped, zero-`unsafe` S1000D (Issues 4.1–6.0) companion library covering DMC/PMC/ICN
//! identifiers, ACT/CCT/PCT applicability evaluation, layered BREX validation (`xpath`/`xpath2` +
//! optional Schematron), and ZIP/directory CSDB package loading.

#![forbid(unsafe_code)]

pub mod applicability;
pub mod brex;
pub mod csdb;
pub mod error;
pub mod identifiers;

pub use applicability::{
    ActPropertyDefinition, ActTable, ApplicabilityEvaluationOptions, ApplicabilityEvaluationResult,
    ApplicabilityEvaluator, ApplicabilityNode, ApplicabilityOperator, ApplicabilityPropertyType,
    CctCondition, CctConditionType, CctTable, PctProduct, PctTable,
};
pub use brex::{
    BrexDocument, BrexObjectValueForm, BrexObjectValueRule, BrexRule, BrexValidationOptions,
    BrexValidationResult, BrexValidator, BrexXPathVersion,
};
pub use csdb::{
    CsdbDtdDocumentResult, CsdbDtdEntityInfo, CsdbIcnReference, CsdbPackageOptions,
    CsdbPackageReader, SanitizedIcnResult,
};
pub use error::{S1000DDiagnostic, S1000DError, S1000DFailureKind};
pub use identifiers::{DmcCode, DmcParser, IcnCode, IcnParser, PmcCode, PmcParser, S1000DIssue};
