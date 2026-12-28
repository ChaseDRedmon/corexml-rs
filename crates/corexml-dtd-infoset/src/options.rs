//! Bounded configuration options for the opt-in `corexml-dtd-infoset` adapter.

use std::sync::Arc;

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
            allow_internal_subset: true,
            external_dtd_resolver: None,
            external_dtd_limits: ExternalDtdLimits::default(),
            named_entity_table: None,
            include_default_attributes: true,
            max_characters_in_document: 16 * 1024 * 1024,
            max_characters_from_entities: 1024 * 1024,
            max_entity_expansion_depth: 16,
            max_depth: 64,
            max_output_bytes: 16 * 1024 * 1024,
            max_recorded_default_attributes: 65_536,
            base_uri: None,
        }
    }
}
