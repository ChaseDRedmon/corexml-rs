//! Zero-`unsafe` XBRL 2.1, Taxonomy Package 1.0, Discoverable Taxonomy Set (DTS), Dimensions
//! 1.0 (XDT), Inline XBRL 1.1 (iXBRL), Open Information Model 1.0 (xBRL-JSON / xBRL-CSV), Formula
//! 1.0, and Table Linkbase 1.0 processor ported from `CoreXml.Xbrl`.

#![forbid(unsafe_code)]

pub mod dts;
pub mod error;
pub mod formula;
pub mod instance;
pub mod ixbrl;
pub mod model;
pub mod oim;
pub mod package;
pub mod xdt;

pub use dts::{
    XbrlConceptInfo, XbrlDts, XbrlDtsLoader, XbrlLinkbaseRef, XbrlResolvedDefinitionArc,
};
pub use error::{
    ARCROLE_ALL, ARCROLE_CONCEPT_LABEL, ARCROLE_CONCEPT_REFERENCE, ARCROLE_DIMENSION_DEFAULT,
    ARCROLE_DIMENSION_DOMAIN, ARCROLE_DOMAIN_MEMBER, ARCROLE_FACT_FOOTNOTE,
    ARCROLE_HYPERCUBE_DIMENSION, ARCROLE_NOT_ALL, ARCROLE_PARENT_CHILD, ARCROLE_SUMMATION_ITEM,
    ARCROLE_VARIABLE_FILTER, ARCROLE_VARIABLE_SET, NS_CATALOG, NS_CONCEPT_FILTER,
    NS_CONSISTENCY_ASSERTION, NS_EXISTENCE_ASSERTION, NS_ISO4217, NS_IX10, NS_IX11, NS_IXT3,
    NS_IXT4, NS_IXT5, NS_LINK, NS_OIM_CSV_DOCUMENT_TYPE, NS_OIM_JSON_DOCUMENT_TYPE, NS_TABLE,
    NS_TAXONOMY_PACKAGE, NS_VALUE_ASSERTION, NS_VARIABLE, NS_XBRLDI, NS_XBRLDT, NS_XBRLI, NS_XHTML,
    NS_XLINK, NS_XML, NS_XSD, NS_XSI, XbrlDecimal, XbrlError, XbrlFailureKind, XbrlLimits,
};
pub use formula::{
    XbrlAssertionKind, XbrlFormulaAssertion, XbrlFormulaEvaluator, XbrlFormulaResult,
    XbrlTableBreakdown, XbrlTableCell, XbrlTableDefinition, XbrlTableNode, XbrlTableRenderer,
    XbrlTableResult, XbrlTableRuleNode, extract_table_linkbases,
};
pub use instance::{XbrlInstanceReader, write_xbrl_xml};
pub use ixbrl::InlineXbrlExtractor;
pub use model::{
    XbrlContext, XbrlDimensionMember, XbrlEntity, XbrlExpandedName, XbrlFact, XbrlFactKind,
    XbrlFootnote, XbrlInstance, XbrlPeriod, XbrlPeriodKind, XbrlUnit,
};
pub use oim::{OimConverter, XbrlCsvPackage};
pub use package::{XbrlTaxonomyEntryPoint, XbrlTaxonomyPackageMetadata, XbrlTaxonomyPackageReader};
pub use xdt::{
    XdtDimensionDefinition, XdtDimensionValidator, XdtHypercube, XdtPrimaryItemRule, XdtSchema,
    XdtValidationFinding, XdtValidationResult,
};
