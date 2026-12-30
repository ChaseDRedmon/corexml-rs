//! Zero-`unsafe`, offline, directory-jailed OASIS XML Catalogs 1.1 parser, resolver, and
//! restricted XInclude / external-resource adapters ported from `CoreXml.Catalogs`.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod catalog;
pub mod error;
pub mod options;
mod path_guard;
pub mod resolver;

pub use adapters::{
    CatalogExternalResource, CatalogExternalResourceRequest, CatalogExternalResourceResolver,
    CatalogIncludeResolver,
};
pub use catalog::{CATALOG_NAMESPACE, XmlCatalog, normalize_public_id, normalize_uri};
pub use error::{XmlCatalogError, XmlCatalogFailureKind};
pub use options::{XmlCatalogOptions, XmlCatalogPrefer};
pub use path_guard::resolve_base_uri;
pub use resolver::{CatalogResolutionStatus, CatalogRestrictedResolver};
