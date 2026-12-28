//! Zero-`unsafe`, offline, directory-jailed OASIS XML Catalogs 1.1 parser and resolver.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod error;
pub mod options;
mod path_guard;
pub mod resolver;

pub use catalog::{CATALOG_NAMESPACE, XmlCatalog, normalize_public_id, normalize_uri};
pub use error::{XmlCatalogError, XmlCatalogFailureKind};
pub use options::{XmlCatalogOptions, XmlCatalogPrefer};
pub use resolver::{CatalogResolutionStatus, CatalogRestrictedResolver};
