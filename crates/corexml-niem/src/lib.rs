//! Zero-`unsafe`, offline NIEM 5.2 / 6.0 (`NDR 5.0` / `6.0`) Conformance Target Attribute
//! Specification (`CTAS`) validator and Information Exchange Package Documentation (`IEPD`)
//! ZIP/directory loader.

#![forbid(unsafe_code)]

pub mod ctas;
pub mod iepd;
pub mod models;

pub use ctas::NiemConformanceTargetValidator;
pub use iepd::{NiemIepdPackage, NiemIepdReader};
pub use models::{
    CTAS_30_NAMESPACE, CTAS_60_NAMESPACE, CTAS_TARGET_EXT_52, CTAS_TARGET_EXT_60,
    CTAS_TARGET_REF_52, CTAS_TARGET_REF_60, CTAS_TARGET_SUBSET_52, CTAS_TARGET_SUBSET_60,
    NIEM_52_CORE_NAMESPACE, NIEM_52_STRUCTURES_NAMESPACE, NIEM_60_CORE_NAMESPACE,
    NIEM_60_STRUCTURES_NAMESPACE, NiemDiagnostic, NiemDiagnosticSeverity, NiemError,
    NiemIepdOptions, NiemValidationResult, NiemVersion, XSD_NAMESPACE,
};
