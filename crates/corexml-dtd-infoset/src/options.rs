//! Bounded configuration options for the opt-in `corexml-dtd-infoset` adapter.

use std::sync::Arc;

use corexml_core::{
    DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT, DEFAULT_MAX_NAME_LENGTH,
    DEFAULT_MAX_NAMESPACE_DECLARATIONS, Xml10Edition, XmlVersion,
};

use crate::entities::DtdNamedEntityTable;
use crate::resolver::ExternalDtdResolver;

/// Resource limits enforced on external DTD subsets and parameter/general entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalDtdLimits {
    /// Maximum external DTD/entity fetches allowed per document (default 16).
    pub max_external_resources: usize,
    /// Maximum external parameter-entity nesting depth (default 8).
    pub max_external_entity_depth: usize,
    /// Maximum cumulative bytes read across all external DTD resources (default 4 MiB).
    pub max_external_bytes_total: usize,
    /// Maximum DTD markup declarations (`<!ENTITY>`, `<!ATTLIST>`, `<!ELEMENT>`, `<!NOTATION>`).
    pub max_dtd_declarations: usize,
}

impl Default for ExternalDtdLimits {
    fn default() -> Self {
        Self {
            max_external_resources: 16,
            max_external_entity_depth: 8,
            max_external_bytes_total: 4 * 1024 * 1024,
            max_dtd_declarations: 16_384,
        }
    }
}

/// Configuration options for [`crate::DtdInfosetReader`].
#[derive(Debug, Clone)]
pub struct DtdInfosetOptions {
    /// XML 1.0 edition governing `NameStartChar` / `NameChar` rules (default [`Xml10Edition::Fifth`]).
    pub edition: Xml10Edition,
    /// XML specification version governing character/EOL/namespace rules (default [`XmlVersion::Xml10`]).
    pub version: XmlVersion,
    /// Permit internal DTD subset declarations (default `true`).
    pub allow_internal_subset: bool,
    /// Optional catalog-jailed external DTD resolver (default `None` — fails closed).
    pub external_dtd_resolver: Option<Arc<dyn ExternalDtdResolver>>,
    /// Budgets enforced on external DTD resource resolution and declarations.
    pub external_dtd_limits: ExternalDtdLimits,
    /// Optional pre-compiled named character entity table (e.g., [`DtdNamedEntityTable::mathml_and_jats`]).
    pub named_entity_table: Option<Arc<DtdNamedEntityTable>>,
    /// Inject omitted default and `#FIXED` attributes from `<!ATTLIST>` (default `true`).
    pub include_default_attributes: bool,
    /// Maximum input XML byte/character count (default 16 MiB).
    pub max_characters_in_document: usize,
    /// Maximum cumulative characters produced by entity expansion (default 1 MiB).
    pub max_characters_from_entities: usize,
    /// Maximum nested general entity expansion depth (default 16).
    pub max_entity_expansion_depth: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes permitted on a single element (default `64`).
    pub max_attributes_per_element: usize,
    /// Maximum active namespace declarations (default `64`).
    pub max_namespace_declarations: usize,
    /// Maximum XML element/attribute/prefix/DTD name length in bytes (default `4096`).
    pub max_name_length: usize,
    /// Maximum materialized DTD-free UTF-8 output byte count (default 16 MiB).
    pub max_output_bytes: usize,
    /// Maximum recorded [`crate::DtdDefaultedAttribute`] entries (default 65,536).
    pub max_recorded_default_attributes: usize,
    /// Optional logical base URI passed to [`ExternalDtdResolver`].
    pub base_uri: Option<String>,
}

impl Default for DtdInfosetOptions {
    fn default() -> Self {
        Self {
            edition: Xml10Edition::Fifth,
            version: XmlVersion::Xml10,
            allow_internal_subset: true,
            external_dtd_resolver: None,
            external_dtd_limits: ExternalDtdLimits::default(),
            named_entity_table: None,
            include_default_attributes: true,
            max_characters_in_document: 16 * 1024 * 1024,
            max_characters_from_entities: 1024 * 1024,
            max_entity_expansion_depth: 16,
            max_depth: 64,
            max_attributes_per_element: DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT,
            max_namespace_declarations: DEFAULT_MAX_NAMESPACE_DECLARATIONS,
            max_name_length: DEFAULT_MAX_NAME_LENGTH,
            max_output_bytes: 16 * 1024 * 1024,
            max_recorded_default_attributes: 65_536,
            base_uri: None,
        }
    }
}
