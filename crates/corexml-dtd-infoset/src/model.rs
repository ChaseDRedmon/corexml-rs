//! Parsed DTD metadata, defaulted attributes, notations, unparsed entities, and output document.

use std::collections::HashMap;

use corexml_core::ScrubbedBuf;
use corexml_dom::XmlDocument;

/// Processing instruction recorded inside an internal DTD subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdProcessingInstruction {
    /// Processing instruction target NCName.
    pub target: String,
    /// Processing instruction data (empty if none; leading separator whitespace stripped).
    pub data: String,
}

/// Returns `true` when `att_type` is not `CDATA` and therefore requires XML 1.0 §3.3.3
/// leading/trailing space trimming and space-run collapsing during normalization.
#[must_use]
pub fn is_non_cdata_type(att_type: &str) -> bool {
    att_type != "CDATA"
}

/// Declared `<!NOTATION>` record exposed without executing external viewers or fetches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdNotation {
    /// Notation name.
    pub name: String,
    /// Optional `PUBLIC` identifier.
    pub public_id: Option<String>,
    /// Optional `SYSTEM` identifier.
    pub system_id: Option<String>,
}

/// Declared unparsed `<!ENTITY ... NDATA notation>` record exposed without fetching external data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdUnparsedEntity {
    /// Entity name.
    pub name: String,
    /// Optional `PUBLIC` identifier.
    pub public_id: Option<String>,
    /// Optional `SYSTEM` identifier.
    pub system_id: Option<String>,
    /// Associated notation name.
    pub notation_name: String,
}

/// Defaulting policy from `<!ATTLIST>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtdAttDefault {
    /// `#REQUIRED` attribute.
    Required,
    /// `#IMPLIED` optional attribute.
    Implied,
    /// Plain default value `"..."`.
    Default(String),
    /// `#FIXED "..."` invariant value.
    Fixed(String),
}

/// Attribute declaration recorded from `<!ATTLIST>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdAttDef {
    /// Attribute raw QName.
    pub name: String,
    /// Declared type token (`CDATA`, `ID`, `NMTOKEN`, etc.).
    pub att_type: String,
    /// Defaulting policy.
    pub default: DtdAttDefault,
    /// `true` when declared in the external DTD subset (used for `standalone="yes"` checks).
    pub from_external: bool,
}

/// Summary metadata parsed from the `<!DOCTYPE>` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdMetadata {
    /// Root element name declared by `<!DOCTYPE name ...>`.
    pub root_name: String,
    /// Optional `PUBLIC` identifier.
    pub public_id: Option<String>,
    /// Optional `SYSTEM` identifier.
    pub system_id: Option<String>,
    /// `true` if an internal subset `[...]` was present.
    pub has_internal_subset: bool,
    /// `true` if an external subset was loaded and parsed.
    pub has_external_subset: bool,
}

/// Defaulted or `#FIXED` attribute injected from `<!ATTLIST>` declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdDefaultedAttribute {
    /// Element path receiving the defaulted attribute.
    pub element_path: String,
    /// Element local name.
    pub element_local_name: String,
    /// Element namespace URI (empty when unqualified).
    pub element_namespace_uri: String,
    /// Attribute local name.
    pub attribute_local_name: String,
    /// Attribute namespace URI (empty when unqualified).
    pub attribute_namespace_uri: String,
    /// Materialized attribute value.
    pub value: String,
}

/// Materialized DTD-free XML infoset output produced by [`crate::DtdInfosetReader`].
#[derive(Debug)]
pub struct DtdInfosetDocument {
    document: XmlDocument,
    utf8_bytes: ScrubbedBuf,
    dtd_metadata: Option<DtdMetadata>,
    defaulted_attributes: Vec<DtdDefaultedAttribute>,
    unparsed_entities: HashMap<String, DtdUnparsedEntity>,
    notations: HashMap<String, DtdNotation>,
    internal_subset_pis: Vec<DtdProcessingInstruction>,
}

impl DtdInfosetDocument {
    pub(crate) fn new(
        document: XmlDocument,
        utf8_bytes: ScrubbedBuf,
        dtd_metadata: Option<DtdMetadata>,
        defaulted_attributes: Vec<DtdDefaultedAttribute>,
        unparsed_entities: HashMap<String, DtdUnparsedEntity>,
        notations: HashMap<String, DtdNotation>,
        internal_subset_pis: Vec<DtdProcessingInstruction>,
    ) -> Self {
        Self {
            document,
            utf8_bytes,
            dtd_metadata,
            defaulted_attributes,
            unparsed_entities,
            notations,
            internal_subset_pis,
        }
    }

    /// Returns the parsed, DTD-free [`XmlDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlDocument {
        &self.document
    }

    /// Returns the materialized, DTD-free UTF-8 XML bytes in a zero-on-drop buffer.
    #[must_use]
    pub fn utf8_bytes(&self) -> &[u8] {
        self.utf8_bytes.as_slice()
    }

    /// Returns the parsed `<!DOCTYPE>` metadata if a DTD was present.
    #[must_use]
    pub const fn dtd_metadata(&self) -> Option<&DtdMetadata> {
        self.dtd_metadata.as_ref()
    }

    /// Returns defaulted and `#FIXED` attributes injected during infoset materialization.
    #[must_use]
    pub fn defaulted_attributes(&self) -> &[DtdDefaultedAttribute] {
        &self.defaulted_attributes
    }

    /// Returns all declared unparsed (`NDATA`) entities.
    #[must_use]
    pub const fn unparsed_entities(&self) -> &HashMap<String, DtdUnparsedEntity> {
        &self.unparsed_entities
    }

    /// Looks up an unparsed entity by name.
    #[must_use]
    pub fn get_unparsed_entity(&self, name: &str) -> Option<&DtdUnparsedEntity> {
        self.unparsed_entities.get(name)
    }

    /// Returns all declared `<!NOTATION>` records.
    #[must_use]
    pub const fn notations(&self) -> &HashMap<String, DtdNotation> {
        &self.notations
    }

    /// Looks up a notation by name.
    #[must_use]
    pub fn get_notation(&self, name: &str) -> Option<&DtdNotation> {
        self.notations.get(name)
    }

    /// Returns processing instructions encountered inside the internal DTD subset.
    #[must_use]
    pub fn internal_subset_pis(&self) -> &[DtdProcessingInstruction] {
        &self.internal_subset_pis
    }
}
