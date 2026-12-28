//! Catalog-jailed offline external DTD and entity resolver wrapping `corexml-catalogs`.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use corexml_catalogs::{
    CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions,
};
use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};

use crate::error::{DtdInfosetError, DtdInfosetFailureKind};

/// External DTD subset or entity resolution request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalDtdRequest {
    /// Optional `PUBLIC` identifier.
    pub public_id: Option<String>,
    /// Optional `SYSTEM` identifier.
    pub system_id: Option<String>,
    /// Optional logical base URI.
    pub base_uri: Option<String>,
}

/// Trait implemented by strictly offline, allowlisted external DTD resolvers.
pub trait ExternalDtdResolver: Send + Sync + fmt::Debug {
    /// Resolves an external DTD subset or parameter/general entity offline.
    ///
    /// Returns `Ok(None)` when not mapped/found; returns `Err(_)` on policy, cycle,
    /// traversal, symlink, or quota failures.
    fn resolve(&self, request: &ExternalDtdRequest)
    -> Result<Option<ScrubbedBuf>, DtdInfosetError>;
}

/// Fail-closed external DTD resolver strictly jailed via OASIS XML Catalogs 1.1.
#[derive(Debug, Clone)]
pub struct CatalogJailedDtdResolver {
    resolver: Arc<CatalogRestrictedResolver>,
}

impl CatalogJailedDtdResolver {
    /// Wraps an already-configured [`CatalogRestrictedResolver`].
    #[must_use]
    pub fn from_resolver(resolver: CatalogRestrictedResolver) -> Self {
        Self {
            resolver: Arc::new(resolver),
        }
    }

    /// Creates a directory-jailed resolver from a compiled [`XmlCatalog`] and root directory.
    pub fn from_catalog_dir(
        catalog: XmlCatalog,
        jail_root: &Path,
        options: XmlCatalogOptions,
    ) -> Result<Self, DtdInfosetError> {
        let mut opts = options;
        opts.privacy_safe_diagnostics = true;
        let resolver = CatalogRestrictedResolver::from_directory(catalog, jail_root, opts)
            .map_err(map_catalog_error)?;
        Ok(Self::from_resolver(resolver))
    }

    /// Loads an OASIS XML Catalog file confined inside `jail_root` and builds a jailed resolver.
    pub fn from_catalog_file(
        jail_root: &Path,
        catalog_relative_path: &str,
        options: XmlCatalogOptions,
    ) -> Result<Self, DtdInfosetError> {
        let mut opts = options;
        opts.privacy_safe_diagnostics = true;
        let catalog = XmlCatalog::load_from_directory(jail_root, catalog_relative_path, &opts)
            .map_err(map_catalog_error)?;
        Self::from_catalog_dir(catalog, jail_root, opts)
    }

    /// Creates a virtual in-memory catalog-jailed resolver with zero filesystem access.
    pub fn from_in_memory_catalog(
        catalog_utf8: &[u8],
        resources: HashMap<String, Vec<u8>>,
        options: XmlCatalogOptions,
    ) -> Result<Self, DtdInfosetError> {
        let mut opts = options;
        opts.privacy_safe_diagnostics = true;
        let catalog = XmlCatalog::parse(catalog_utf8, &opts, None).map_err(map_catalog_error)?;
        let provider = move |key: &str| {
            resources.get(key).map(|bytes| {
                let mut buf = ScrubbedBuf::with_capacity(bytes.len());
                buf.extend_from_slice(bytes);
                buf
            })
        };
        Ok(Self::from_resolver(
            CatalogRestrictedResolver::from_provider(catalog, provider, opts),
        ))
    }

    /// Builds a directory-jailed resolver from explicit `SYSTEM` and `PUBLIC` allowlist mappings.
    pub fn from_directory_mappings(
        jail_root: &Path,
        system_mappings: &[(String, String)],
        public_mappings: &[(String, String)],
        options: XmlCatalogOptions,
    ) -> Result<Self, DtdInfosetError> {
        let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        writer
            .write_start_element_ns(None, "catalog", Some(corexml_catalogs::CATALOG_NAMESPACE))
            .map_err(|e| {
                DtdInfosetError::new(
                    DtdInfosetFailureKind::CatalogError,
                    "CXML_DTD_CAT_GEN",
                    e.message,
                )
            })?;
        for (sys_id, uri) in system_mappings {
            writer
                .write_start_element_ns(None, "system", Some(corexml_catalogs::CATALOG_NAMESPACE))
                .and_then(|()| writer.write_attribute("systemId", sys_id))
                .and_then(|()| writer.write_attribute("uri", uri))
                .and_then(|()| writer.write_end_element())
                .map_err(|e| {
                    DtdInfosetError::new(
                        DtdInfosetFailureKind::CatalogError,
                        "CXML_DTD_CAT_GEN",
                        e.message,
                    )
                })?;
        }
        for (pub_id, uri) in public_mappings {
            writer
                .write_start_element_ns(None, "public", Some(corexml_catalogs::CATALOG_NAMESPACE))
                .and_then(|()| writer.write_attribute("publicId", pub_id))
                .and_then(|()| writer.write_attribute("uri", uri))
                .and_then(|()| writer.write_end_element())
                .map_err(|e| {
                    DtdInfosetError::new(
                        DtdInfosetFailureKind::CatalogError,
                        "CXML_DTD_CAT_GEN",
                        e.message,
                    )
                })?;
        }
        writer.write_end_element().map_err(|e| {
            DtdInfosetError::new(
                DtdInfosetFailureKind::CatalogError,
                "CXML_DTD_CAT_GEN",
                e.message,
            )
        })?;
        let xml = writer.finish().map_err(|e| {
            DtdInfosetError::new(
                DtdInfosetFailureKind::CatalogError,
                "CXML_DTD_CAT_GEN",
                e.message,
            )
        })?;
        let mut opts = options;
        opts.privacy_safe_diagnostics = true;
        let catalog = XmlCatalog::parse(xml.as_slice(), &opts, None).map_err(map_catalog_error)?;
        Self::from_catalog_dir(catalog, jail_root, opts)
    }

    /// Returns the underlying [`CatalogRestrictedResolver`].
    #[must_use]
    pub fn resolver(&self) -> &CatalogRestrictedResolver {
        &self.resolver
    }
}

impl ExternalDtdResolver for CatalogJailedDtdResolver {
    fn resolve(
        &self,
        request: &ExternalDtdRequest,
    ) -> Result<Option<ScrubbedBuf>, DtdInfosetError> {
        if let Some(sys) = request.system_id.as_deref()
            && sys.contains('\0')
        {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::ExternalResourceRejected,
                "CXML_DTD_NULL_URI",
                "External DTD system identifier contains NUL byte.",
            ));
        }

        let (status, _uri, bytes) = self
            .resolver
            .resolve_external_bytes(request.public_id.as_deref(), request.system_id.as_deref())
            .map_err(map_catalog_error)?;

        match status {
            CatalogResolutionStatus::Resolved => Ok(bytes),
            CatalogResolutionStatus::NotMapped | CatalogResolutionStatus::MappedNotFound => {
                // Unmapped network schemes are explicitly rejected.
                if let Some(sys) = request.system_id.as_deref()
                    && has_forbidden_scheme(sys)
                {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::ExternalResourceRejected,
                        "CXML_DTD_FORBIDDEN_SCHEME",
                        "Unmapped network/file URI scheme is forbidden in external DTD resolution.",
                    ));
                }
                Ok(None)
            }
        }
    }
}

fn has_forbidden_scheme(uri: &str) -> bool {
    let lower = uri.trim_start().to_ascii_lowercase();
    lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("ftp:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("gopher:")
}

fn map_catalog_error(err: corexml_catalogs::XmlCatalogError) -> DtdInfosetError {
    DtdInfosetError::new(
        DtdInfosetFailureKind::CatalogError,
        "CXML_DTD_CATALOG_ERR",
        format!(
            "Catalog resolver rejected external DTD resource: {}",
            err.message
        ),
    )
}
