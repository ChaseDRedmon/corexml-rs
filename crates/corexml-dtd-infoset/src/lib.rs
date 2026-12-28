//! Opt-in, catalog-jailed DTD Infoset adapter over `corexml-core`, `corexml-dom`, and
//! `corexml-catalogs`.
//!
//! `corexml-core::Utf8XmlReader` keeps `allow_dtd = false` unconditionally by default; callers
//! that require legacy DITA defaults, `NDATA`/`NOTATION` metadata, or MathML/JATS named character
//! entities opt into this isolated crate explicitly.

#![forbid(unsafe_code)]

mod dtd_parser;
pub mod entities;
pub mod error;
pub mod model;
pub mod options;
pub mod reader;
pub mod resolver;

pub use entities::{DtdNamedEntityTable, is_predefined_xml_entity, resolve_predefined_xml_entity};
pub use error::{DtdInfosetError, DtdInfosetFailureKind};
pub use model::{
    DtdAttDef, DtdAttDefault, DtdDefaultedAttribute, DtdInfosetDocument, DtdMetadata, DtdNotation,
    DtdProcessingInstruction, DtdUnparsedEntity, is_non_cdata_type,
};
pub use options::{DtdInfosetOptions, ExternalDtdLimits};
pub use reader::DtdInfosetReader;
pub use resolver::{CatalogJailedDtdResolver, ExternalDtdRequest, ExternalDtdResolver};
