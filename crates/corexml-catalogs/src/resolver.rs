//! Offline directory-jailed and virtual-provider OASIS XML Catalogs 1.1 resource resolver.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use corexml_core::ScrubbedBuf;

use crate::catalog::XmlCatalog;
use crate::error::{XmlCatalogError, XmlCatalogFailureKind};
use crate::options::XmlCatalogOptions;
use crate::path_guard::{confine_filesystem_path, read_bounded_file, resolve_relative_uri};

/// Outcome of a confined catalog resource resolution lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogResolutionStatus {
    /// No catalog entry matched the requested identifier.
    NotMapped,
    /// A catalog entry matched, but the target resource did not exist inside the jail.
    MappedNotFound,
    /// The target resource was successfully resolved and loaded within byte limits.
    Resolved,
}

type VirtualProvider = Arc<dyn Fn(&str) -> Option<ScrubbedBuf> + Send + Sync>;

enum BackingStore {
    Directory(PathBuf),
    Virtual(VirtualProvider),
}

/// Offline confined resolver backed by either a canonicalized root directory or virtual provider.
pub struct CatalogRestrictedResolver {
    catalog: XmlCatalog,
    options: XmlCatalogOptions,
    store: BackingStore,
}

impl fmt::Debug for CatalogRestrictedResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogRestrictedResolver")
            .field("is_virtual", &self.is_virtual())
            .field("entry_count", &self.catalog.entry_count())
            .finish()
    }
}

impl CatalogRestrictedResolver {
    /// Creates a directory-jailed resolver confined to `root_directory`.
    pub fn from_directory(
        catalog: XmlCatalog,
        root_directory: &Path,
        options: XmlCatalogOptions,
    ) -> Result<Self, XmlCatalogError> {
        let canonical = fs::canonicalize(root_directory).map_err(|_| {
            XmlCatalogError::new(
                XmlCatalogFailureKind::IoError,
                "CXML_CAT_ROOT_OPEN",
                "Failed to open confined catalog root directory.",
            )
        })?;
        Ok(Self {
            catalog,
            options,
            store: BackingStore::Directory(canonical),
        })
    }

    /// Creates a virtual in-memory resolver invoking `provider` with normalized relative URIs.
    pub fn from_provider<F>(catalog: XmlCatalog, provider: F, options: XmlCatalogOptions) -> Self
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        Self {
            catalog,
            options,
            store: BackingStore::Virtual(Arc::new(provider)),
        }
    }

    /// Returns `true` when backed by an in-memory provider rather than a filesystem directory.
    #[must_use]
    pub const fn is_virtual(&self) -> bool {
        matches!(self.store, BackingStore::Virtual(_))
    }

    /// Returns the underlying compiled [`XmlCatalog`].
    #[must_use]
    pub const fn catalog(&self) -> &XmlCatalog {
        &self.catalog
    }

    /// Resolves and loads bytes for a `uri` entry.
    pub fn resolve_uri_bytes(
        &self,
        uri: &str,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        match self.catalog.resolve_uri(uri) {
            Some(target) => self.load_mapped(&target),
            None => Ok((CatalogResolutionStatus::NotMapped, None, None)),
        }
    }

    /// Resolves and loads bytes for a `publicId` entry.
    pub fn resolve_public_bytes(
        &self,
        public_id: &str,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        match self.catalog.resolve_public(public_id) {
            Some(target) => self.load_mapped(&target),
            None => Ok((CatalogResolutionStatus::NotMapped, None, None)),
        }
    }

    /// Resolves and loads bytes for a `systemId` entry.
    pub fn resolve_system_bytes(
        &self,
        system_id: &str,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        match self.catalog.resolve_system(system_id) {
            Some(target) => self.load_mapped(&target),
            None => Ok((CatalogResolutionStatus::NotMapped, None, None)),
        }
    }

    /// Resolves and loads bytes for an external `(public_id, system_id)` pair.
    pub fn resolve_external_bytes(
        &self,
        public_id: Option<&str>,
        system_id: Option<&str>,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        match self.catalog.resolve_external(public_id, system_id) {
            Some(target) => self.load_mapped(&target),
            None => Ok((CatalogResolutionStatus::NotMapped, None, None)),
        }
    }

    /// Resolves `uri` via `<uri>` entries first, falling back to `<system>` entries.
    pub fn resolve_uri_or_system_bytes(
        &self,
        uri: &str,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        let (status, resolved, bytes) = self.resolve_uri_bytes(uri)?;
        if status != CatalogResolutionStatus::NotMapped {
            return Ok((status, resolved, bytes));
        }
        self.resolve_system_bytes(uri)
    }

    /// Loads a confined relative resource directly without catalog remapping.
    pub fn resolve_resource(&self, target_uri: &str) -> Result<ScrubbedBuf, XmlCatalogError> {
        let (status, _uri, bytes) = self.load_mapped(target_uri)?;
        match (status, bytes) {
            (CatalogResolutionStatus::Resolved, Some(buf)) => Ok(buf),
            _ => Err(XmlCatalogError::with_uri(
                XmlCatalogFailureKind::ResourceNotFound,
                "CXML_CAT_RESOURCE_MISSING",
                "Catalog target resource was not found inside confined root.",
                self.options.sanitize_uri(Some(target_uri)),
            )),
        }
    }

    fn load_mapped(
        &self,
        target: &str,
    ) -> Result<(CatalogResolutionStatus, Option<String>, Option<ScrubbedBuf>), XmlCatalogError>
    {
        let normalized = resolve_relative_uri(None, target)?;
        let sanitized = self.options.sanitize_uri(Some(normalized.as_str()));
        match &self.store {
            BackingStore::Directory(root) => {
                let Some(path) = confine_filesystem_path(root, &normalized)? else {
                    return Ok((CatalogResolutionStatus::MappedNotFound, sanitized, None));
                };
                let bytes = read_bounded_file(&path, self.options.max_catalog_bytes)?;
                Ok((CatalogResolutionStatus::Resolved, sanitized, Some(bytes)))
            }
            BackingStore::Virtual(provider) => match provider(&normalized) {
                Some(buf) => {
                    if buf.len() > self.options.max_catalog_bytes {
                        return Err(XmlCatalogError::new(
                            XmlCatalogFailureKind::LimitExceeded,
                            "CXML_CAT_LIMIT_BYTES",
                            "Virtual catalog resource exceeds max_catalog_bytes.",
                        ));
                    }
                    Ok((CatalogResolutionStatus::Resolved, sanitized, Some(buf)))
                }
                None => Ok((CatalogResolutionStatus::MappedNotFound, sanitized, None)),
            },
        }
    }
}
