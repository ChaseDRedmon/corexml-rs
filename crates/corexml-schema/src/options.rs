//! Bounded compilation and validation options for W3C XSD 1.0 processing.

use corexml_core::Utf8XmlReaderOptions;

use crate::error::{XmlSchemaError, XmlSchemaErrorCode};
use crate::resolver::XmlSchemaResolver;

/// Bounded options controlling XSD 1.0 schema parsing and compilation.
#[derive(Default)]
pub struct XmlSchemaCompilationOptions<'a> {
    /// Maximum UTF-8 byte length per schema document (`16 MiB`).
    pub max_schema_bytes: Option<usize>,
    /// Maximum number of schema documents compiled in one set (`64`).
    pub max_schema_documents: Option<usize>,
    /// Maximum nesting depth for `xs:include` / `xs:import` (`16`).
    pub max_include_depth: Option<usize>,
    /// Maximum global & local schema components (`65_536`).
    pub max_components: Option<usize>,
    /// Maximum content-model particles (`16_384`).
    pub max_particles: Option<usize>,
    /// Maximum derivation / reference resolution recursion depth (`64`).
    pub max_compilation_depth: Option<usize>,
    /// Maximum `xs:pattern` length in bytes (`4_096`).
    pub max_pattern_length: Option<usize>,
    /// Maximum finite quantifier or `maxOccurs` bound (`10_000`).
    pub max_quantifier_bound: Option<u64>,
    /// Enforce Unique Particle Attribution (default `true`).
    pub enforce_upa: Option<bool>,
    /// Optional offline schema resolver for `xs:include` / `xs:import`.
    pub resolver: Option<&'a dyn XmlSchemaResolver>,
}

impl std::fmt::Debug for XmlSchemaCompilationOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmlSchemaCompilationOptions")
            .field("max_schema_bytes", &self.eff_max_schema_bytes())
            .field("max_schema_documents", &self.eff_max_schema_documents())
            .field("max_include_depth", &self.eff_max_include_depth())
            .field("max_components", &self.eff_max_components())
            .field("max_particles", &self.eff_max_particles())
            .field("max_compilation_depth", &self.eff_max_compilation_depth())
            .field("max_pattern_length", &self.eff_max_pattern_length())
            .field("max_quantifier_bound", &self.eff_max_quantifier_bound())
            .field("enforce_upa", &self.eff_enforce_upa())
            .field("has_resolver", &self.resolver.is_some())
            .finish()
    }
}

impl XmlSchemaCompilationOptions<'_> {
    pub(crate) fn eff_max_schema_bytes(&self) -> usize {
        self.max_schema_bytes.unwrap_or(16 * 1024 * 1024)
    }
    pub(crate) fn eff_max_schema_documents(&self) -> usize {
        self.max_schema_documents.unwrap_or(64)
    }
    pub(crate) fn eff_max_include_depth(&self) -> usize {
        self.max_include_depth.unwrap_or(16)
    }
    pub(crate) fn eff_max_components(&self) -> usize {
        self.max_components.unwrap_or(65_536)
    }
    pub(crate) fn eff_max_particles(&self) -> usize {
        self.max_particles.unwrap_or(16_384)
    }
    pub(crate) fn eff_max_compilation_depth(&self) -> usize {
        self.max_compilation_depth.unwrap_or(64)
    }
    pub(crate) fn eff_max_pattern_length(&self) -> usize {
        self.max_pattern_length.unwrap_or(4_096)
    }
    pub(crate) fn eff_max_quantifier_bound(&self) -> u64 {
        self.max_quantifier_bound.unwrap_or(10_000)
    }
    pub(crate) fn eff_enforce_upa(&self) -> bool {
        self.enforce_upa.unwrap_or(true)
    }

    pub(crate) fn validate(&self) -> Result<(), XmlSchemaError> {
        if self.eff_max_schema_bytes() == 0
            || self.eff_max_schema_documents() == 0
            || self.eff_max_components() == 0
            || self.eff_max_particles() == 0
            || self.eff_max_compilation_depth() == 0
            || self.eff_max_pattern_length() == 0
            || self.eff_max_quantifier_bound() == 0
        {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "XSD compilation quotas must be greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Bounded options controlling streaming XSD 1.0 instance validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlSchemaValidationOptions {
    /// Maximum UTF-8 byte length of the validated XML instance (`16 MiB`).
    pub max_document_bytes: usize,
    /// Maximum element nesting depth (`64`).
    pub max_depth: usize,
    /// Maximum diagnostics emitted before truncating (`128`).
    pub max_diagnostics: usize,
    /// Maximum accumulated character data bytes per element (`1_048_576`).
    pub max_element_text_chars: usize,
    /// Maximum attribute value bytes (`65_536`).
    pub max_attribute_value_chars: usize,
    /// Maximum tracked identity-constraint / ID entries (`65_536`).
    pub max_identity_key_count: usize,
    /// Validate `xs:ID`, `xs:IDREF`, `xs:unique`, `xs:key`, `xs:keyref` (default `true`).
    pub validate_id_constraints: bool,
    /// Underlying strict UTF-8 XML reader options (`allow_dtd` is always forced `false`).
    pub reader_options: Utf8XmlReaderOptions,
}

impl Default for XmlSchemaValidationOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_diagnostics: 128,
            max_element_text_chars: 1_048_576,
            max_attribute_value_chars: 65_536,
            max_identity_key_count: 65_536,
            validate_id_constraints: true,
            reader_options: Utf8XmlReaderOptions::default(),
        }
    }
}
