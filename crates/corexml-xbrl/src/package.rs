//! Hardened, offline-only XBRL Taxonomy Package 1.0 ZIP reader built on `corexml-zip` and
//! `corexml-catalogs`.

use std::collections::HashMap;
use std::sync::Arc;

use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_dom::XmlElementView;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, ZipFailureKind};

use crate::error::{
    NS_CATALOG, NS_TAXONOMY_PACKAGE, XbrlError, XbrlFailureKind, XbrlLimits, has_control_chars,
    normalize_relative_package_path, package_dir_name, parse_doc_strict,
};

/// Entry point declared in `META-INF/taxonomyPackage.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTaxonomyEntryPoint {
    /// Entry point name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Optional version.
    pub version: Option<String>,
    /// Entry point document `href` values.
    pub documents: Vec<String>,
    /// Declared languages.
    pub languages: Vec<String>,
}

/// Parsed metadata from a Taxonomy Package 1.0 `META-INF/taxonomyPackage.xml` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTaxonomyPackageMetadata {
    /// Package identifier URI.
    pub identifier: String,
    /// Human-readable package name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Optional version.
    pub version: Option<String>,
    /// Optional publisher name.
    pub publisher: Option<String>,
    /// Optional publisher URL.
    pub publisher_url: Option<String>,
    /// Optional publication date string.
    pub publication_date: Option<String>,
    /// Declared entry points.
    pub entry_points: Vec<XbrlTaxonomyEntryPoint>,
}

/// Offline-only reader for XBRL Taxonomy Package 1.0 ZIP archives backed by `corexml-zip`.
#[derive(Debug)]
pub struct XbrlTaxonomyPackageReader<'a> {
    zip: XmlZipPackageReader<'a>,
    limits: XbrlLimits,
    package_root: String,
    metadata: XbrlTaxonomyPackageMetadata,
    catalog: Arc<XmlCatalog>,
    canonical_entries: HashMap<String, String>,
    exact_uri_map: HashMap<String, String>,
    rewrite_uri_map: Vec<(String, String)>,
}

impl<'a> XbrlTaxonomyPackageReader<'a> {
    /// Opens and validates a Taxonomy Package 1.0 ZIP archive from in-memory bytes.
    pub fn from_bytes(data: &'a [u8], limits: &XbrlLimits) -> Result<Self, XbrlError> {
        limits.validate()?;
        let zip_limits = XmlZipPackageLimits {
            max_entries: limits.max_entries,
            max_entry_bytes: limits.max_entry_bytes,
            max_total_bytes: limits.max_total_bytes,
            max_compression_ratio: limits.max_compression_ratio,
            allow_directory_entries: true,
            allow_nested_archives: false,
            ..XmlZipPackageLimits::default()
        };
        let mut zip = XmlZipPackageReader::open(data, zip_limits).map_err(|e| {
            let kind = match e.kind {
                ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                    XbrlFailureKind::PathViolation
                }
                ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                    XbrlFailureKind::LimitExceeded
                }
                ZipFailureKind::DuplicateEntry => XbrlFailureKind::DuplicateDefinition,
                _ => XbrlFailureKind::InvalidPackage,
            };
            XbrlError::new(
                kind,
                "CXML_XBRL_ZIP_ERROR",
                format!("Failed to open taxonomy package ZIP: {e}"),
            )
        })?;

        let mut canonical_entries = HashMap::new();
        let mut package_root: Option<String> = None;
        for entry in zip.entries() {
            let path = &entry.name;
            if has_control_chars(path) || path.contains('\\') || path.starts_with('/') {
                return Err(XbrlError::new(
                    XbrlFailureKind::PathViolation,
                    "CXML_XBRL_ZIP_PATH",
                    "Invalid ZIP entry path.",
                ));
            }
            let Some(slash) = path.find('/') else {
                return Err(XbrlError::new(
                    XbrlFailureKind::InvalidPackage,
                    "CXML_XBRL_NO_TOP_DIR",
                    "Taxonomy Package 1.0 requires a single top-level directory.",
                ));
            };
            let top_dir = path.get(..slash).unwrap_or("");
            if top_dir.is_empty() || top_dir == "." || top_dir == ".." {
                return Err(XbrlError::new(
                    XbrlFailureKind::PathViolation,
                    "CXML_XBRL_ZIP_TRAVERSAL",
                    "Invalid top-level directory in taxonomy package.",
                ));
            }
            if let Some(existing_root) = &package_root {
                if existing_root != top_dir {
                    return Err(XbrlError::new(
                        XbrlFailureKind::InvalidPackage,
                        "CXML_XBRL_MULTIPLE_ROOTS",
                        "Taxonomy Package 1.0 requires exactly one top-level directory.",
                    ));
                }
            } else {
                package_root = Some(top_dir.to_owned());
            }
            if canonical_entries
                .insert(path.clone(), path.clone())
                .is_some()
            {
                return Err(XbrlError::new(
                    XbrlFailureKind::DuplicateDefinition,
                    "CXML_XBRL_DUP_ENTRY",
                    "Duplicate entry in taxonomy package.",
                ));
            }
        }

        let root = package_root.ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidPackage,
                "CXML_XBRL_EMPTY_PKG",
                "Taxonomy package archive contains no entries.",
            )
        })?;

        let metadata_path = format!("{root}/META-INF/taxonomyPackage.xml");
        if !canonical_entries.contains_key(&metadata_path) {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidPackage,
                "CXML_XBRL_MISSING_METADATA",
                "Taxonomy package is missing META-INF/taxonomyPackage.xml.",
            ));
        }
        let metadata_bytes = zip.read_entry_bytes(&metadata_path).map_err(|e| {
            XbrlError::new(
                XbrlFailureKind::InvalidPackage,
                "CXML_XBRL_READ_META",
                format!("Failed to read taxonomyPackage.xml: {e}"),
            )
        })?;
        let metadata = parse_metadata(metadata_bytes.as_slice(), limits)?;

        let catalog_path = format!("{root}/META-INF/catalog.xml");
        let mut catalog = XmlCatalog::empty();
        let mut exact_uri_map = HashMap::new();
        let mut rewrite_uri_map = Vec::new();
        if canonical_entries.contains_key(&catalog_path) {
            let cat_bytes = zip.read_entry_bytes(&catalog_path).map_err(|e| {
                XbrlError::new(
                    XbrlFailureKind::InvalidPackage,
                    "CXML_XBRL_READ_CATALOG",
                    format!("Failed to read META-INF/catalog.xml: {e}"),
                )
            })?;
            let max_cat = limits.max_entry_bytes.min(limits.max_document_bytes as u64) as usize;
            let cat_opts = XmlCatalogOptions {
                max_catalog_bytes: max_cat,
                ..XmlCatalogOptions::default()
            };
            catalog = XmlCatalog::parse(cat_bytes.as_slice(), &cat_opts, Some(&catalog_path))
                .map_err(|e| {
                    XbrlError::new(
                        XbrlFailureKind::InvalidPackage,
                        "CXML_XBRL_INVALID_CATALOG",
                        format!("Failed to parse META-INF/catalog.xml: {e}"),
                    )
                })?;
            parse_catalog_rewrites(
                cat_bytes.as_slice(),
                limits,
                &root,
                &catalog_path,
                &mut exact_uri_map,
                &mut rewrite_uri_map,
            )?;
            rewrite_uri_map.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        }

        Ok(Self {
            zip,
            limits: limits.clone(),
            package_root: root,
            metadata,
            catalog: Arc::new(catalog),
            canonical_entries,
            exact_uri_map,
            rewrite_uri_map,
        })
    }

    /// Returns the single top-level package folder name.
    #[must_use]
    pub fn package_root(&self) -> &str {
        &self.package_root
    }

    /// Returns the parsed Taxonomy Package 1.0 metadata.
    #[must_use]
    pub fn metadata(&self) -> &XbrlTaxonomyPackageMetadata {
        &self.metadata
    }

    /// Returns the parsed OASIS XML catalog (empty if absent).
    #[must_use]
    pub fn catalog(&self) -> &XmlCatalog {
        &self.catalog
    }

    /// Returns the list of validated entry paths inside the archive.
    #[must_use]
    pub fn entry_names(&self) -> Vec<&str> {
        self.zip.entries().iter().map(|e| e.name.as_str()).collect()
    }

    /// Reads an exact package entry path into a zero-on-drop [`ScrubbedBuf`].
    pub fn read_entry_bytes(&mut self, entry_path: &str) -> Result<ScrubbedBuf, XbrlError> {
        if !self.canonical_entries.contains_key(entry_path) {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidTaxonomy,
                "CXML_XBRL_ENTRY_NOT_FOUND",
                "Requested entry does not exist inside taxonomy package.",
            ));
        }
        self.zip.read_entry_bytes(entry_path).map_err(|e| {
            let kind = match e.kind {
                ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                    XbrlFailureKind::LimitExceeded
                }
                _ => XbrlFailureKind::InvalidPackage,
            };
            XbrlError::new(
                kind,
                "CXML_XBRL_ENTRY_READ",
                format!("Failed to read package entry: {e}"),
            )
        })
    }

    /// Attempts to resolve a logical URI or exact package path strictly offline inside this archive.
    pub fn try_resolve_resource(
        &mut self,
        uri: &str,
    ) -> Result<Option<(String, ScrubbedBuf)>, XbrlError> {
        if self.canonical_entries.contains_key(uri) {
            let bytes = self.read_entry_bytes(uri)?;
            return Ok(Some((uri.to_owned(), bytes)));
        }
        if let Some(mapped) = self.exact_uri_map.get(uri).cloned()
            && self.canonical_entries.contains_key(&mapped)
        {
            let bytes = self.read_entry_bytes(&mapped)?;
            return Ok(Some((mapped, bytes)));
        }
        let mut rewrite_hit = None;
        for (start, target_prefix) in &self.rewrite_uri_map {
            if let Some(suffix) = uri.strip_prefix(start.as_str()) {
                let candidate = format!("{target_prefix}{suffix}");
                if let Ok(norm) = normalize_relative_package_path(&candidate, "")
                    && self.canonical_entries.contains_key(&norm)
                {
                    rewrite_hit = Some(norm);
                    break;
                }
            }
        }
        if let Some(norm) = rewrite_hit {
            let bytes = self.read_entry_bytes(&norm)?;
            return Ok(Some((norm, bytes)));
        }
        let _ = &self.limits;
        Ok(None)
    }
}

fn parse_metadata(
    utf8_bytes: &[u8],
    limits: &XbrlLimits,
) -> Result<XbrlTaxonomyPackageMetadata, XbrlError> {
    let doc = parse_doc_strict(utf8_bytes, limits)?;
    let root = doc.root();
    if root.local_name() != "taxonomyPackage" || root.namespace_uri() != NS_TAXONOMY_PACKAGE {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidPackage,
            "CXML_XBRL_BAD_META_ROOT",
            "Expected tp:taxonomyPackage root in META-INF/taxonomyPackage.xml.",
        ));
    }

    let identifier = child_text(root, "identifier").unwrap_or_default();
    let name = child_text(root, "name").unwrap_or_default();
    if identifier.trim().is_empty() || name.trim().is_empty() {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidPackage,
            "CXML_XBRL_META_REQUIRED",
            "taxonomyPackage requires non-empty identifier and name.",
        ));
    }

    let mut entry_points = Vec::new();
    if let Some(eps) = root.first_child_element("entryPoints", NS_TAXONOMY_PACKAGE) {
        for ep in eps.child_elements() {
            if ep.local_name() != "entryPoint" || ep.namespace_uri() != NS_TAXONOMY_PACKAGE {
                continue;
            }
            let ep_name = child_text(ep, "name").unwrap_or_default();
            let ep_desc = child_text(ep, "description");
            let ep_ver = child_text(ep, "version");
            let mut docs = Vec::new();
            let mut langs = Vec::new();
            for ch in ep.child_elements() {
                if ch.namespace_uri() != NS_TAXONOMY_PACKAGE {
                    continue;
                }
                if ch.local_name() == "entryPointDocument" {
                    if let Some(href) = ch.attribute("href", "")
                        && !href.trim().is_empty()
                    {
                        docs.push(href.trim().to_owned());
                    }
                } else if ch.local_name() == "languages" {
                    for l in ch.child_elements() {
                        if l.local_name() == "language" && l.namespace_uri() == NS_TAXONOMY_PACKAGE
                        {
                            let t = l.inner_text().as_str().trim().to_owned();
                            if !t.is_empty() {
                                langs.push(t);
                            }
                        }
                    }
                }
            }
            entry_points.push(XbrlTaxonomyEntryPoint {
                name: ep_name,
                description: ep_desc,
                version: ep_ver,
                documents: docs,
                languages: langs,
            });
        }
    }

    Ok(XbrlTaxonomyPackageMetadata {
        identifier,
        name,
        description: child_text(root, "description"),
        version: child_text(root, "version"),
        publisher: child_text(root, "publisher"),
        publisher_url: child_text(root, "publisherURL"),
        publication_date: child_text(root, "publicationDate"),
        entry_points,
    })
}

fn child_text(parent: XmlElementView<'_>, local: &str) -> Option<String> {
    parent
        .first_child_element(local, NS_TAXONOMY_PACKAGE)
        .map(|el| el.inner_text().as_str().trim().to_owned())
}

fn parse_catalog_rewrites(
    utf8_bytes: &[u8],
    limits: &XbrlLimits,
    package_root: &str,
    catalog_path: &str,
    exact_map: &mut HashMap<String, String>,
    rewrite_map: &mut Vec<(String, String)>,
) -> Result<(), XbrlError> {
    let doc = parse_doc_strict(utf8_bytes, limits)?;
    let base_dir = package_dir_name(catalog_path);
    for el in doc.root().descendants(true) {
        if el.namespace_uri() != NS_CATALOG {
            continue;
        }
        if el.local_name() == "uri" {
            if let (Some(name), Some(uri)) = (el.attribute("name", ""), el.attribute("uri", ""))
                && let Ok(norm) = normalize_relative_package_path(uri, base_dir)
                && norm.starts_with(&format!("{package_root}/"))
            {
                exact_map.insert(name.to_owned(), norm);
            }
        } else if el.local_name() == "rewriteURI"
            && let (Some(start), Some(prefix)) = (
                el.attribute("uriStartString", ""),
                el.attribute("rewritePrefix", ""),
            )
            && let Ok(norm) = normalize_relative_package_path(prefix, base_dir)
            && norm.starts_with(&format!("{package_root}/"))
        {
            let with_slash = if prefix.ends_with('/') && !norm.ends_with('/') {
                format!("{norm}/")
            } else {
                norm
            };
            rewrite_map.push((start.to_owned(), with_slash));
        }
    }
    Ok(())
}
