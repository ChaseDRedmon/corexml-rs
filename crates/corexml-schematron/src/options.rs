//! Bounded compilation/validation options and offline `<include>` resolvers.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::ScrubbedBuf;
use corexml_xpath::XmlXPathOptions;

use crate::binding::SchematronQueryBinding;

/// Caller-supplied offline resolver for ISO Schematron `<include href="..."/>` elements.
///
/// Zero filesystem or network I/O is performed unless the caller explicitly provides a resolver.
pub trait SchematronIncludeResolver {
    /// Attempts to load UTF-8 Schematron bytes for `href`.
    fn resolve_include(&self, href: &str) -> Option<ScrubbedBuf>;
}

/// In-memory map-backed offline `<include>` resolver.
#[derive(Debug, Default)]
pub struct InMemorySchematronIncludeResolver {
    entries: HashMap<String, Vec<u8>>,
}

impl InMemorySchematronIncludeResolver {
    /// Creates an empty resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a Schematron fragment under `href`.
    pub fn add(&mut self, href: &str, utf8_xml: &[u8]) -> &mut Self {
        self.entries.insert(href.to_owned(), utf8_xml.to_vec());
        self
    }
}

impl SchematronIncludeResolver for InMemorySchematronIncludeResolver {
    fn resolve_include(&self, href: &str) -> Option<ScrubbedBuf> {
        let bytes = self.entries.get(href)?;
        let mut buf = ScrubbedBuf::with_capacity(bytes.len());
        buf.extend_from_slice(bytes);
        Some(buf)
    }
}

/// Offline `<include>` resolver strictly confined to a [`CatalogRestrictedResolver`].
#[derive(Debug)]
pub struct CatalogSchematronIncludeResolver<'a> {
    resolver: &'a CatalogRestrictedResolver,
}

impl<'a> CatalogSchematronIncludeResolver<'a> {
    /// Wraps an existing confined [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn new(resolver: &'a CatalogRestrictedResolver) -> Self {
        Self { resolver }
    }
}

impl SchematronIncludeResolver for CatalogSchematronIncludeResolver<'_> {
    fn resolve_include(&self, href: &str) -> Option<ScrubbedBuf> {
        match self.resolver.resolve_uri_or_system_bytes(href) {
            Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) => Some(buf),
            _ => None,
        }
    }
}

/// Bounded options governing ISO Schematron compilation.
pub struct SchematronCompilationOptions<'a> {
    /// Maximum UTF-8 bytes per schema document (`16 MiB`).
    pub max_schema_bytes: usize,
    /// Maximum nesting depth for `<include href="..."/>` (`16`).
    pub max_include_depth: usize,
    /// Maximum total patterns (`1_024`).
    pub max_patterns: usize,
    /// Maximum rules per pattern (`4_096`).
    pub max_rules_per_pattern: usize,
    /// Maximum assertions/reports per rule (`4_096`).
    pub max_assertions_per_rule: usize,
    /// Maximum `<let>` variable declarations across the schema (`1_024`).
    pub max_variables: usize,
    /// Maximum nesting depth for abstract `<extends rule="..."/>` (`16`).
    pub max_abstract_depth: usize,
    /// Maximum expanded string length after abstract pattern `<param>` substitution (`16_384`).
    pub max_param_expansion_len: usize,
    /// XPath compilation/evaluation quotas.
    pub xpath_options: XmlXPathOptions,
    /// Optional offline `<include>` resolver.
    pub include_resolver: Option<&'a dyn SchematronIncludeResolver>,
    /// Optional pluggable query binding override (e.g. `xpath2` / `xpath3`).
    pub query_binding: Option<Arc<dyn SchematronQueryBinding>>,
}

impl fmt::Debug for SchematronCompilationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchematronCompilationOptions")
            .field("max_schema_bytes", &self.max_schema_bytes)
            .field("max_include_depth", &self.max_include_depth)
            .field("max_patterns", &self.max_patterns)
            .field("max_rules_per_pattern", &self.max_rules_per_pattern)
            .field("max_assertions_per_rule", &self.max_assertions_per_rule)
            .field("max_variables", &self.max_variables)
            .field("max_abstract_depth", &self.max_abstract_depth)
            .field("max_param_expansion_len", &self.max_param_expansion_len)
            .field("has_include_resolver", &self.include_resolver.is_some())
            .field("has_query_binding", &self.query_binding.is_some())
            .finish()
    }
}

impl Default for SchematronCompilationOptions<'_> {
    fn default() -> Self {
        Self {
            max_schema_bytes: 16 * 1024 * 1024,
            max_include_depth: 16,
            max_patterns: 1_024,
            max_rules_per_pattern: 4_096,
            max_assertions_per_rule: 4_096,
            max_variables: 1_024,
            max_abstract_depth: 16,
            max_param_expansion_len: 16_384,
            xpath_options: XmlXPathOptions::default(),
            include_resolver: None,
            query_binding: None,
        }
    }
}

/// Bounded options governing ISO Schematron instance validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchematronValidationOptions {
    /// Active phase ID (`None` selects schema `defaultPhase` or `"#ALL"`; supports `"#ALL"`, `"#DEFAULT"`).
    pub phase: Option<String>,
    /// Maximum UTF-8 bytes of the instance document (`16 MiB`).
    pub max_document_bytes: usize,
    /// Maximum emitted findings before truncating (`1_024`).
    pub max_findings: usize,
    /// Maximum rule firings evaluated before truncating (`100_000`).
    pub max_rules_evaluated: u64,
    /// Maximum assert/report tests evaluated before truncating (`500_000`).
    pub max_assertions_evaluated: u64,
    /// Maximum shared XPath evaluation steps across the entire validation run (`5_000_000`).
    pub max_xpath_steps: u64,
    /// Maximum rendered UTF-8 bytes per finding message (`4_096`).
    pub max_message_chars: usize,
    /// XPath options applied per expression evaluation.
    pub xpath_options: XmlXPathOptions,
}

impl Default for SchematronValidationOptions {
    fn default() -> Self {
        Self {
            phase: None,
            max_document_bytes: 16 * 1024 * 1024,
            max_findings: 1_024,
            max_rules_evaluated: 100_000,
            max_assertions_evaluated: 500_000,
            max_xpath_steps: 5_000_000,
            max_message_chars: 4_096,
            xpath_options: XmlXPathOptions::default(),
        }
    }
}
