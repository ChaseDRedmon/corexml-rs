//! Configuration options and safety quotas for OASIS XML Catalogs 1.1.

/// Default `prefer` attribute mode per OASIS XML Catalogs 1.1 §4.1.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlCatalogPrefer {
    /// Prefer `<public>` / `<delegatePublic>` entries when both public and system IDs are given.
    #[default]
    Public,
    /// Prefer `<system>` / `<rewriteSystem>` / `<systemSuffix>` / `<delegateSystem>` entries.
    System,
}

/// Bounded configuration controlling OASIS XML Catalogs 1.1 parsing and resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlCatalogOptions {
    /// Maximum UTF-8 byte count allowed for any catalog file or resolved resource (`4 MiB`).
    pub max_catalog_bytes: usize,
    /// Maximum total catalog entries allowed across a compiled catalog graph (`100_000`).
    pub max_entries: usize,
    /// Maximum nesting depth for `delegatePublic`, `delegateSystem`, and `delegateURI` (`16`).
    pub max_delegation_depth: usize,
    /// Maximum nesting depth for `nextCatalog` chains (`16`).
    pub max_next_catalog_depth: usize,
    /// Default `prefer` mode when `<catalog>` omits the `prefer` attribute (`Public`).
    pub default_prefer: XmlCatalogPrefer,
    /// Omit local filesystem paths from error diagnostics (`true`).
    pub privacy_safe_diagnostics: bool,
}

impl Default for XmlCatalogOptions {
    fn default() -> Self {
        Self {
            max_catalog_bytes: 4 * 1024 * 1024,
            max_entries: 100_000,
            max_delegation_depth: 16,
            max_next_catalog_depth: 16,
            default_prefer: XmlCatalogPrefer::Public,
            privacy_safe_diagnostics: true,
        }
    }
}

impl XmlCatalogOptions {
    /// DTD processing is unconditionally prohibited for catalog documents.
    #[must_use]
    pub const fn allow_dtd(&self) -> bool {
        false
    }

    /// Strips absolute/drive/`file:` paths when `privacy_safe_diagnostics` is enabled.
    #[must_use]
    pub fn sanitize_uri(&self, uri: Option<&str>) -> Option<String> {
        let raw = uri?;
        if !self.privacy_safe_diagnostics {
            return Some(raw.to_owned());
        }
        let lower = raw.to_ascii_lowercase();
        if raw.starts_with('/')
            || raw.starts_with('\\')
            || has_windows_drive_prefix(raw)
            || lower.starts_with("file:")
        {
            None
        } else {
            Some(raw.to_owned())
        }
    }
}

pub(crate) fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':')
}
