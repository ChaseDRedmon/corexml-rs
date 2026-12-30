//! Offline schema resolvers (`InMemorySchemaResolver` and `CatalogSchemaResolver`).

use std::collections::HashMap;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::ScrubbedBuf;

/// Offline resolver invoked for `xs:include` and `xs:import` during schema compilation.
///
/// Instance-level `xsi:schemaLocation` hints are never passed to this resolver.
pub trait XmlSchemaResolver {
    /// Attempts to load schema UTF-8 bytes for `(target_namespace, schema_location)`.
    fn resolve_schema(
        &self,
        target_namespace: Option<&str>,
        schema_location: Option<&str>,
    ) -> Option<ScrubbedBuf>;
}

/// In-memory map-backed offline schema resolver.
#[derive(Debug, Default)]
pub struct InMemorySchemaResolver {
    by_location: HashMap<String, Vec<u8>>,
    by_namespace: HashMap<String, Vec<u8>>,
}

impl InMemorySchemaResolver {
    /// Creates an empty in-memory schema resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers schema bytes under an explicit `schema_location` and optional `target_namespace`.
    pub fn add(
        &mut self,
        schema_location: Option<&str>,
        xsd_bytes: &[u8],
        target_namespace: Option<&str>,
    ) -> &mut Self {
        if let Some(loc) = schema_location {
            self.by_location.insert(loc.to_owned(), xsd_bytes.to_vec());
        }
        if let Some(ns) = target_namespace {
            self.by_namespace.insert(ns.to_owned(), xsd_bytes.to_vec());
        }
        self
    }
}

impl XmlSchemaResolver for InMemorySchemaResolver {
    fn resolve_schema(
        &self,
        target_namespace: Option<&str>,
        schema_location: Option<&str>,
    ) -> Option<ScrubbedBuf> {
        let bytes = schema_location
            .and_then(|loc| self.by_location.get(loc))
            .or_else(|| target_namespace.and_then(|ns| self.by_namespace.get(ns)))?;
        let mut buf = ScrubbedBuf::with_capacity(bytes.len());
        buf.extend_from_slice(bytes);
        Some(buf)
    }
}

/// Offline schema resolver delegating strictly to a confined [`CatalogRestrictedResolver`].
#[derive(Debug)]
pub struct CatalogSchemaResolver<'a> {
    resolver: &'a CatalogRestrictedResolver,
}

impl<'a> CatalogSchemaResolver<'a> {
    /// Wraps an existing confined [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn new(resolver: &'a CatalogRestrictedResolver) -> Self {
        Self { resolver }
    }

    /// Returns the underlying [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn inner(&self) -> &'a CatalogRestrictedResolver {
        self.resolver
    }
}

impl XmlSchemaResolver for CatalogSchemaResolver<'_> {
    fn resolve_schema(
        &self,
        target_namespace: Option<&str>,
        schema_location: Option<&str>,
    ) -> Option<ScrubbedBuf> {
        if let Some(loc) = schema_location.filter(|s| !s.is_empty()) {
            match self.resolver.resolve_uri_or_system_bytes(loc) {
                Ok((CatalogResolutionStatus::Resolved, _, Some(bytes))) => return Some(bytes),
                Ok((CatalogResolutionStatus::MappedNotFound, _, _)) => return None,
                _ => {}
            }
        }
        if let Some(ns) = target_namespace.filter(|s| !s.is_empty()) {
            match self.resolver.resolve_uri_or_system_bytes(ns) {
                Ok((CatalogResolutionStatus::Resolved, _, Some(bytes))) => return Some(bytes),
                Ok((CatalogResolutionStatus::MappedNotFound, _, _)) => return None,
                _ => {}
            }
            if let Ok((CatalogResolutionStatus::Resolved, _, Some(bytes))) =
                self.resolver.resolve_public_bytes(ns)
            {
                return Some(bytes);
            }
        }
        None
    }
}
