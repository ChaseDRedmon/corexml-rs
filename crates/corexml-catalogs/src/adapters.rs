//! Restricted resolver adapters backed by [`CatalogRestrictedResolver`] for offline XInclude
//! (`CatalogIncludeResolver`) and offline external DTD/entity resolution
//! (`CatalogExternalResourceResolver`) ported from `CoreXml.Catalogs`.

use std::path::Path;

use corexml_core::{ScrubbedBuf, XmlIncludeRequest, XmlIncludeResolver, XmlIncludeResource};

use crate::catalog::XmlCatalog;
use crate::error::XmlCatalogError;
use crate::options::XmlCatalogOptions;
use crate::path_guard::resolve_base_uri;
use crate::resolver::{CatalogResolutionStatus, CatalogRestrictedResolver};

/// [`XmlIncludeResolver`] adapter backed by a fail-closed [`CatalogRestrictedResolver`]
/// for offline W3C XInclude 1.0 / 1.1 resolution through [`corexml_core::XmlIncludeProcessor`].
#[derive(Debug)]
pub struct CatalogIncludeResolver {
    resolver: CatalogRestrictedResolver,
}

impl CatalogIncludeResolver {
    /// Wraps an existing [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn new(resolver: CatalogRestrictedResolver) -> Self {
        Self { resolver }
    }

    /// Creates a directory-jailed XInclude resolver confined to `root_directory`.
    pub fn from_directory(
        catalog: XmlCatalog,
        root_directory: &Path,
        options: XmlCatalogOptions,
    ) -> Result<Self, XmlCatalogError> {
        let resolver = CatalogRestrictedResolver::from_directory(catalog, root_directory, options)?;
        Ok(Self { resolver })
    }

    /// Creates a virtual in-memory XInclude resolver with zero filesystem access.
    pub fn from_provider<F>(catalog: XmlCatalog, provider: F, options: XmlCatalogOptions) -> Self
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        Self {
            resolver: CatalogRestrictedResolver::from_provider(catalog, provider, options),
        }
    }

    /// Returns the underlying [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn resolver(&self) -> &CatalogRestrictedResolver {
        &self.resolver
    }
}

impl XmlIncludeResolver for CatalogIncludeResolver {
    fn resolve(&self, request: &XmlIncludeRequest) -> Option<XmlIncludeResource> {
        if !request.resolved_uri.is_empty() {
            match self.resolver.resolve_uri_bytes(&request.resolved_uri) {
                Ok((CatalogResolutionStatus::Resolved, resolved_uri, Some(bytes))) => {
                    let mut res = XmlIncludeResource::from_bytes(bytes.as_slice());
                    if let Some(uri) = resolved_uri {
                        res = res.with_resolved_uri(uri);
                    }
                    return Some(res);
                }
                Ok((CatalogResolutionStatus::MappedNotFound, _, _)) | Err(_) => return None,
                Ok((CatalogResolutionStatus::NotMapped, _, _)) => {}
                Ok((CatalogResolutionStatus::Resolved, _, None)) => return None,
            }
        }

        if !request.href.is_empty()
            && request.href != request.resolved_uri
            && let Ok((CatalogResolutionStatus::Resolved, resolved_uri, Some(bytes))) =
                self.resolver.resolve_uri_bytes(&request.href)
        {
            let mut res = XmlIncludeResource::from_bytes(bytes.as_slice());
            if let Some(uri) = resolved_uri {
                res = res.with_resolved_uri(uri);
            }
            return Some(res);
        }

        None
    }
}

/// Request describing an offline external DTD or entity lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogExternalResourceRequest {
    /// Optional `PUBLIC` identifier.
    pub public_id: Option<String>,
    /// Optional `SYSTEM` identifier.
    pub system_id: Option<String>,
    /// Optional base URI for resolving relative `system_id` values.
    pub base_uri: Option<String>,
}

/// Resolved external resource bytes and sanitized URI returned by [`CatalogExternalResourceResolver`].
#[derive(Debug)]
pub struct CatalogExternalResource {
    /// Bounded resource bytes in zero-on-drop memory.
    pub bytes: ScrubbedBuf,
    /// Resolved relative/sanitized URI.
    pub resolved_uri: String,
}

/// Fail-closed external DTD/entity resolver backed by [`CatalogRestrictedResolver`].
#[derive(Debug)]
pub struct CatalogExternalResourceResolver {
    resolver: CatalogRestrictedResolver,
}

impl CatalogExternalResourceResolver {
    /// Wraps an existing [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn new(resolver: CatalogRestrictedResolver) -> Self {
        Self { resolver }
    }

    /// Creates a directory-jailed resolver confined to `root_directory`.
    pub fn from_directory(
        catalog: XmlCatalog,
        root_directory: &Path,
        options: XmlCatalogOptions,
    ) -> Result<Self, XmlCatalogError> {
        let resolver = CatalogRestrictedResolver::from_directory(catalog, root_directory, options)?;
        Ok(Self { resolver })
    }

    /// Creates a virtual in-memory resolver with zero filesystem access.
    pub fn from_provider<F>(catalog: XmlCatalog, provider: F, options: XmlCatalogOptions) -> Self
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        Self {
            resolver: CatalogRestrictedResolver::from_provider(catalog, provider, options),
        }
    }

    /// Returns the underlying [`CatalogRestrictedResolver`].
    #[must_use]
    pub const fn resolver(&self) -> &CatalogRestrictedResolver {
        &self.resolver
    }

    /// Resolves `request` offline via the confined catalog, merging `base_uri` + `system_id`
    /// first, stopping immediately on `MappedNotFound`, and falling back to raw `system_id` only
    /// when `NotMapped`.
    pub fn resolve(
        &self,
        request: &CatalogExternalResourceRequest,
    ) -> Result<Option<CatalogExternalResource>, XmlCatalogError> {
        let merged_system = match (request.base_uri.as_deref(), request.system_id.as_deref()) {
            (Some(base), Some(sys)) if !base.is_empty() && !sys.is_empty() => {
                Some(resolve_base_uri(Some(base), sys))
            }
            (_, Some(sys)) if !sys.is_empty() => Some(sys.to_owned()),
            _ => None,
        };

        let (status, uri_opt, bytes_opt) = self
            .resolver
            .resolve_external_bytes(request.public_id.as_deref(), merged_system.as_deref())?;
        match status {
            CatalogResolutionStatus::Resolved => {
                if let Some(bytes) = bytes_opt {
                    return Ok(Some(CatalogExternalResource {
                        bytes,
                        resolved_uri: uri_opt.unwrap_or_default(),
                    }));
                }
                return Ok(None);
            }
            CatalogResolutionStatus::MappedNotFound => return Ok(None),
            CatalogResolutionStatus::NotMapped => {}
        }

        if let Some(raw_sys) = request.system_id.as_deref().filter(|s| !s.is_empty())
            && merged_system.as_deref() != Some(raw_sys)
        {
            let (st2, uri2, bytes2) = self
                .resolver
                .resolve_external_bytes(request.public_id.as_deref(), Some(raw_sys))?;
            if st2 == CatalogResolutionStatus::Resolved
                && let Some(bytes) = bytes2
            {
                return Ok(Some(CatalogExternalResource {
                    bytes,
                    resolved_uri: uri2.unwrap_or_default(),
                }));
            }
        }

        Ok(None)
    }
}
