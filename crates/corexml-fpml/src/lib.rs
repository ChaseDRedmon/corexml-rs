//! Zero-`unsafe` FpML 5.13/5.14 derivatives XML messaging reader, bounded `id`/`href` reference
//! graph validator, XPath 2.0 rule packs, and offline catalog-backed XSD validation ported from
//! `CoreXml.Fpml`.

#![forbid(unsafe_code)]

pub mod error;
pub mod models;
pub mod reader;
pub mod references;
pub mod rules;

pub use error::{
    FPML_CONFIRMATION_NS, FPML_LEGAL_NS, FPML_MASTER_NS, FPML_PRETRADE_NS, FPML_RECORDKEEPING_NS,
    FPML_REPORTING_NS, FPML_TRANSPARENCY_NS, FpmlError, FpmlFailureKind, FpmlLimits, FpmlVersion,
    XML_NS, is_fpml_namespace, is_safe_fragment_href, is_valid_lexical_decimal,
};
pub use models::{
    FpmlHeader, FpmlMessage, FpmlNotional, FpmlParty, FpmlPartyTradeIdentifier, FpmlSwapLeg,
    FpmlTrade,
};
pub use reader::FpmlEnvelopeReader;
pub use references::{FpmlReferenceGraph, FpmlReferenceValidationResult};
pub use rules::{
    FpmlRule, FpmlRulePack, FpmlRuleSeverity, FpmlRuleValidationResult, FpmlRuleViolation,
};
