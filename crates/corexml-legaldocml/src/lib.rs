//! Zero-`unsafe` OASIS LegalDocML / Akoma Ntoso 3.0 parser, FRBR URI validator, temporal
//! consolidation helper, and minimal-diff redliner over `corexml-trivia` ported from
//! `CoreXml.LegalDocML`.

#![forbid(unsafe_code)]

pub mod document;
pub mod frbr;
pub mod redliner;

pub use document::{
    AkomaNtosoDiagnostic, AkomaNtosoDocument, AkomaNtosoInlineSpan, AkomaNtosoOptions,
    AkomaNtosoProvision, AkomaNtosoTemporalAmendment, LegalDocMlError, TemporalAmendmentKind,
};
pub use frbr::{AKOMA_NTOSO_NS, AKOMA_NTOSO_ROOT, FrbrLevel, FrbrUri};
pub use redliner::{AkomaNtosoAmendmentEdit, AkomaNtosoRedliner};
