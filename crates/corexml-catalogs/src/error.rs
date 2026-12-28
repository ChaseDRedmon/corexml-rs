//! Privacy-safe error types for OASIS XML Catalogs 1.1 parsing and confined resolution.

use thiserror::Error;

/// Classification of OASIS XML Catalogs 1.1 parsing, compilation, and resolution errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlCatalogFailureKind {
    /// Catalog XML syntax is invalid.
    SyntaxError,
    /// A DTD declaration was encountered in a catalog document.
    DtdProhibited,
    /// A configured catalog byte or entry count limit was exceeded.
    LimitExceeded,
    /// A catalog element or attribute was malformed or missing.
    InvalidEntry,
    /// A URI identifier or target was invalid.
    InvalidUri,
    /// A relative URI attempted to escape the confined root directory via `..`.
    PathTraversal,
    /// A symlink target escaped the confined root directory.
    SymlinkEscape,
    /// A UNC or Windows drive path was rejected.
    UncPathProhibited,
    /// A remote or network URI scheme (`http:`, `https:`, `ftp:`, etc.) was rejected.
    NetworkSchemeProhibited,
    /// A `nextCatalog` or `delegate*` graph contained a cycle.
    CyclicReference,
    /// Maximum `delegate*` recursion depth was exceeded.
    MaxDelegationDepthExceeded,
    /// Maximum `nextCatalog` recursion depth was exceeded.
    MaxNextCatalogDepthExceeded,
    /// A mapped catalog target resource could not be found.
    ResourceNotFound,
    /// An underlying filesystem read error occurred.
    IoError,
}

/// Privacy-safe error returned by `corexml-catalogs`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}", self.format_display())]
pub struct XmlCatalogError {
    /// Failure classification.
    pub kind: XmlCatalogFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Privacy-safe static diagnostic message.
    pub message: &'static str,
    /// Optional sanitized catalog URI (omitted when privacy-safe mode strips local paths).
    pub catalog_uri: Option<String>,
}

impl XmlCatalogError {
    /// Creates an [`XmlCatalogError`] without a catalog URI.
    #[must_use]
    pub const fn new(
        kind: XmlCatalogFailureKind,
        code: &'static str,
        message: &'static str,
    ) -> Self {
        Self {
            kind,
            code,
            message,
            catalog_uri: None,
        }
    }

    /// Creates an [`XmlCatalogError`] carrying an optional sanitized catalog URI.
    #[must_use]
    pub fn with_uri(
        kind: XmlCatalogFailureKind,
        code: &'static str,
        message: &'static str,
        catalog_uri: Option<String>,
    ) -> Self {
        Self {
            kind,
            code,
            message,
            catalog_uri,
        }
    }

    fn format_display(&self) -> String {
        match self.catalog_uri.as_deref() {
            Some(uri) => format!("[{}] {} ({uri})", self.code, self.message),
            None => format!("[{}] {}", self.code, self.message),
        }
    }
}
