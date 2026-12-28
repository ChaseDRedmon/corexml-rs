//! Zero-`unsafe`, bounded XML publishing companion library covering ONIX 3.0/3.1 (+ Codelist 196
//! EAA), DITA 1.3 / pre-release 2.0, DocBook 5.1/5.2 assembly + RELAX NG/NVDL, and scholarly
//! publishing profiles (JATS 1.4, BITS 2.2, Crossref 5.5.0, DataCite 4.6).

#![forbid(unsafe_code)]

pub mod dita;
pub mod docbook;
pub mod error;
pub mod onix;
pub mod profiles;

pub use dita::{
    DitaElementClassifier, DitaKeyDefinition, DitaMapOptions, DitaMapResolver, DitaResolvedMap,
    DitaResolvedTopic, DitavalAction, DitavalFilter, DitavalRule,
};
pub use docbook::{
    DOCBOOK_NAMESPACE, DocBookAssemblyProcessor, DocBookProcessOptions, DocBookProcessResult,
    MINIMAL_DOCBOOK_COMPACT_SCHEMA,
};
pub use error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
};
pub use onix::{
    OnixAccessibilitySummary, OnixFeedReader, OnixFeedReaderOptions, OnixFeedSummary, OnixHeader,
    OnixProductFormFeature, OnixProductIdentifier, OnixProductRecord,
};
pub use profiles::{
    PublishingProfileKind, PublishingProfileValidationResult, PublishingProfileValidator,
};
