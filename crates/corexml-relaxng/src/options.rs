//! Compilation, validation, and fail-closed resource resolution options for `corexml-relaxng`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions};

use crate::error::{RelaxNgError, RelaxNgErrorCode};

/// Input syntax for RELAX NG schema compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RelaxNgSyntax {
    /// Automatically detect XML (`.rng`) vs. Compact (`.rnc`) syntax from leading content.
    #[default]
    Auto,
    /// ISO/IEC 19757-2 XML syntax (`.rng`).
    Xml,
    /// ISO/IEC 19757-2 Annex C Compact syntax (`.rnc`).
    Compact,
}

/// Fail-closed resolver invoked for RELAX NG `<include>`, `<externalRef>`, and NVDL schemas.
pub trait RelaxNgResourceResolver: Send + Sync + fmt::Debug {
    /// Resolves `href` relative to optional `base_uri` strictly offline.
    ///
    /// Returning `Ok(None)` indicates the resource was not found; returning `Err(_)`
    /// signals a policy, traversal, cycle, or I/O violation.
    fn resolve_resource(
        &self,
        href: &str,
        base_uri: Option<&str>,
    ) -> Result<Option<ScrubbedBuf>, RelaxNgError>;
}

/// In-memory allowlisted resource resolver for offline compilation and testing.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRelaxNgResolver {
    entries: HashMap<String, Vec<u8>>,
}

impl InMemoryRelaxNgResolver {
    /// Creates an empty allowlist resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers UTF-8 content under `href`.
    pub fn add_str(&mut self, href: impl Into<String>, content: &str) -> &mut Self {
        self.entries
            .insert(href.into(), content.as_bytes().to_vec());
        self
    }

    /// Registers raw UTF-8 bytes under `href`.
    pub fn add_bytes(&mut self, href: impl Into<String>, content: &[u8]) -> &mut Self {
        self.entries.insert(href.into(), content.to_vec());
        self
    }
}

impl RelaxNgResourceResolver for InMemoryRelaxNgResolver {
    fn resolve_resource(
        &self,
        href: &str,
        base_uri: Option<&str>,
    ) -> Result<Option<ScrubbedBuf>, RelaxNgError> {
        let lookup = self.entries.get(href).or_else(|| {
            let resolved = resolve_simple_relative(base_uri, href);
            self.entries.get(&resolved)
        });
        Ok(lookup.map(|bytes| {
            let mut buf = ScrubbedBuf::with_capacity(bytes.len());
            buf.extend_from_slice(bytes);
            buf
        }))
    }
}

/// Fail-closed resolver backed by an OASIS XML Catalog (`corexml-catalogs`).
#[derive(Debug, Clone)]
pub struct CatalogRelaxNgResolver {
    resolver: Arc<CatalogRestrictedResolver>,
}

impl CatalogRelaxNgResolver {
    /// Wraps a confined [`CatalogRestrictedResolver`].
    #[must_use]
    pub fn new(resolver: Arc<CatalogRestrictedResolver>) -> Self {
        Self { resolver }
    }

    /// Returns the underlying catalog resolver.
    #[must_use]
    pub fn resolver(&self) -> &CatalogRestrictedResolver {
        &self.resolver
    }
}

impl RelaxNgResourceResolver for CatalogRelaxNgResolver {
    fn resolve_resource(
        &self,
        href: &str,
        base_uri: Option<&str>,
    ) -> Result<Option<ScrubbedBuf>, RelaxNgError> {
        if has_forbidden_scheme(href) {
            // Only allow if explicitly remapped by the catalog to a confined relative target.
            let (status, _uri, bytes) =
                self.resolver
                    .resolve_uri_or_system_bytes(href)
                    .map_err(|err| {
                        RelaxNgError::new(
                            RelaxNgErrorCode::UnresolvedResource,
                            format!("Catalog policy rejected RELAX NG resource: {err}"),
                        )
                    })?;
            return match status {
                CatalogResolutionStatus::Resolved => Ok(bytes),
                CatalogResolutionStatus::NotMapped | CatalogResolutionStatus::MappedNotFound => {
                    Err(RelaxNgError::new(
                        RelaxNgErrorCode::UnresolvedResource,
                        "Network or absolute URI scheme is forbidden unless catalog-mapped.",
                    ))
                }
            };
        }

        let (status, _uri, bytes) =
            self.resolver
                .resolve_uri_or_system_bytes(href)
                .map_err(|err| {
                    RelaxNgError::new(
                        RelaxNgErrorCode::UnresolvedResource,
                        format!("Catalog policy rejected RELAX NG resource: {err}"),
                    )
                })?;
        if status == CatalogResolutionStatus::Resolved {
            return Ok(bytes);
        }

        let candidate = resolve_simple_relative(base_uri, href);
        if candidate != href {
            let (s2, _u2, b2) = self
                .resolver
                .resolve_uri_or_system_bytes(&candidate)
                .map_err(|err| {
                    RelaxNgError::new(
                        RelaxNgErrorCode::UnresolvedResource,
                        format!("Catalog policy rejected RELAX NG resource: {err}"),
                    )
                })?;
            if s2 == CatalogResolutionStatus::Resolved {
                return Ok(b2);
            }
        }

        match self.resolver.resolve_resource(&candidate) {
            Ok(buf) => Ok(Some(buf)),
            Err(err) => {
                if err.kind == corexml_catalogs::XmlCatalogFailureKind::ResourceNotFound {
                    Ok(None)
                } else {
                    Err(RelaxNgError::new(
                        RelaxNgErrorCode::UnresolvedResource,
                        format!("Catalog policy rejected RELAX NG resource: {err}"),
                    ))
                }
            }
        }
    }
}

pub(crate) fn has_forbidden_scheme(href: &str) -> bool {
    let lower = href.trim_start().to_ascii_lowercase();
    lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("ftp:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("gopher:")
}

pub(crate) fn resolve_simple_relative(base_uri: Option<&str>, href: &str) -> String {
    if has_forbidden_scheme(href) || href.starts_with('/') {
        return href.to_owned();
    }
    let Some(base) = base_uri else {
        return href.to_owned();
    };
    match base.rfind('/') {
        Some(idx) => {
            let dir = base.get(..=idx).unwrap_or("");
            format!("{dir}{href}")
        }
        None => href.to_owned(),
    }
}

/// Bounded compilation options for RELAX NG schemas.
#[derive(Debug, Clone)]
pub struct RelaxNgCompilationOptions {
    /// Optional base URI for resolving relative `<include>` / `<externalRef>` links.
    pub base_uri: Option<String>,
    /// Optional offline resource resolver (default `None` — zero ambient I/O).
    pub resource_resolver: Option<Arc<dyn RelaxNgResourceResolver>>,
    /// Maximum byte length of any single schema document (default 4 MiB).
    pub max_schema_bytes: usize,
    /// Maximum nesting depth of `<include>` / `<externalRef>` chains (default 16).
    pub max_include_depth: usize,
    /// Maximum total resolved schema documents per compilation (default 64).
    pub max_include_documents: usize,
    /// Maximum compiled pattern nodes in the arena (default 65,536).
    pub max_patterns: usize,
    /// Maximum pattern expansion / restriction check steps (default 200,000).
    pub max_pattern_expansion_steps: usize,
    /// Maximum parser/compiler recursion depth (default 128).
    pub max_recursion_depth: usize,
    /// Maximum allowed length for regex `pattern` datatype facets (default 4,096).
    pub max_regex_pattern_length: usize,
    /// Emit [`crate::RelaxNgErrorCode::AmbiguousGrammar`] warnings for overlapping `<choice>` branches.
    pub detect_ambiguity: bool,
}

impl Default for RelaxNgCompilationOptions {
    fn default() -> Self {
        Self {
            base_uri: None,
            resource_resolver: None,
            max_schema_bytes: 4 * 1024 * 1024,
            max_include_depth: 16,
            max_include_documents: 64,
            max_patterns: 65_536,
            max_pattern_expansion_steps: 200_000,
            max_recursion_depth: 128,
            max_regex_pattern_length: 4_096,
            detect_ambiguity: false,
        }
    }
}

/// Bounded runtime options for streaming RELAX NG instance validation.
#[derive(Debug, Clone)]
pub struct RelaxNgValidationOptions {
    /// Underlying strict UTF-8 reader options (`allow_dtd` is always forced `false`).
    pub reader_options: Utf8XmlReaderOptions,
    /// Maximum XML instance size in bytes (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum memoized derivative pattern nodes (default 8,192).
    pub max_active_derivative_states: usize,
    /// Maximum uncached derivative transition steps (default 500,000).
    pub max_derivative_steps: usize,
    /// Maximum emitted diagnostics before truncating (default 100).
    pub max_diagnostics: usize,
    /// Maximum buffered text characters inside a single element (default 1 MiB).
    pub max_element_text_chars: usize,
    /// Collect omitted attributes carrying `a:defaultValue` annotations (default `false`).
    pub collect_infoset_annotations: bool,
}

impl Default for RelaxNgValidationOptions {
    fn default() -> Self {
        Self {
            reader_options: Utf8XmlReaderOptions::default(),
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_active_derivative_states: 8_192,
            max_derivative_steps: 500_000,
            max_diagnostics: 100,
            max_element_text_chars: 1024 * 1024,
            collect_infoset_annotations: false,
        }
    }
}
