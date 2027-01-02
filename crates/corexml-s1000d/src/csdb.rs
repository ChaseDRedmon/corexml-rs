//! Air-gapped S1000D CSDB ZIP and directory package reader with symlink/traversal confinement,
//! OASIS XML catalog support, SSRF-blocked `xlink:href` + `URN:S1000D:` ICN resolution, SVG
//! sanitization, and opt-in catalog-jailed DTD `NDATA` unparsed-entity extraction.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_dom::XmlDocument;
use corexml_dtd_infoset::{DtdInfosetOptions, DtdInfosetReader};
use corexml_linking::{XLINK_NS, XLinkGraph, XLinkGraphOptions};
use corexml_svg_sanitizer::{SvgSanitizationReport, SvgSanitizerOptions, sanitize_svg};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, ZipFailureKind};

use crate::brex::{BrexValidationOptions, BrexValidationResult, BrexValidator};
use crate::error::{S1000DError, S1000DFailureKind};
use crate::identifiers::{DmcCode, DmcParser, IcnCode, IcnParser};

const MAX_DIRECTORY_DEPTH: usize = 32;
const MAX_PATH_LENGTH: usize = 512;

/// Quotas and feature switches for [`CsdbPackageReader`].
#[derive(Debug, Clone)]
pub struct CsdbPackageOptions {
    /// Underlying ZIP container limits.
    pub zip_limits: XmlZipPackageLimits,
    /// Catalog options.
    pub catalog_options: XmlCatalogOptions,
    /// Optional catalog file relative path (defaults to `xml-catalog.xml` or `catalog.xml`).
    pub catalog_relative_path: Option<String>,
    /// Maximum data-module byte size (default 16 MiB).
    pub max_data_module_bytes: usize,
    /// Maximum ICN graphic byte size (default 16 MiB).
    pub max_icn_bytes: usize,
    /// Maximum total entries loaded from directory CSDBs (default 4,096).
    pub max_entries: usize,
    /// Maximum aggregate bytes loaded from directory CSDBs (default 128 MiB).
    pub max_total_bytes: u64,
    /// Maximum link references extracted per data module (default 4,096).
    pub max_link_references: usize,
    /// SVG sanitizer options.
    pub svg_options: SvgSanitizerOptions,
    /// Opt-in flag enabling `corexml-dtd-infoset` `NDATA` extraction (default `false`).
    pub enable_dtd_infoset_for_unparsed_entities: bool,
    /// Maximum entity expansion chars when DTD infoset is enabled (default 1 MiB).
    pub max_characters_from_entities: usize,
    /// Maximum materialized DTD-free output bytes (default 16 MiB).
    pub max_dtd_output_bytes: usize,
}

impl Default for CsdbPackageOptions {
    fn default() -> Self {
        Self {
            zip_limits: XmlZipPackageLimits {
                max_entries: 4_096,
                max_entry_bytes: 32 * 1024 * 1024,
                max_total_bytes: 128 * 1024 * 1024,
                max_compression_ratio: 100.0,
                allow_nested_archives: false,
                allow_directory_entries: true,
                ..XmlZipPackageLimits::default()
            },
            catalog_options: XmlCatalogOptions::default(),
            catalog_relative_path: None,
            max_data_module_bytes: 16 * 1024 * 1024,
            max_icn_bytes: 16 * 1024 * 1024,
            max_entries: 4_096,
            max_total_bytes: 128 * 1024 * 1024,
            max_link_references: 4_096,
            svg_options: SvgSanitizerOptions::default(),
            enable_dtd_infoset_for_unparsed_entities: false,
            max_characters_from_entities: 1024 * 1024,
            max_dtd_output_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Resolved `xlink:href` ICN graphic reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsdbIcnReference {
    /// Raw attribute href.
    pub raw_href: String,
    /// Normalized CSDB-relative path.
    pub normalized_entry_path: String,
    /// Parsed ICN code, if syntactically valid.
    pub parsed_icn: Option<IcnCode>,
}

/// Unparsed DTD `NDATA` entity metadata extracted in opt-in DTD infoset mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsdbDtdEntityInfo {
    /// Entity name.
    pub entity_name: String,
    /// System identifier.
    pub system_id: String,
    /// Optional public identifier.
    pub public_id: Option<String>,
    /// Notation name.
    pub notation_name: String,
    /// Parsed ICN if `system_id` or `entity_name` matches S1000D ICN syntax.
    pub parsed_icn: Option<IcnCode>,
}

/// Result of reading a data module with opt-in `corexml-dtd-infoset` enabled.
#[derive(Debug)]
pub struct CsdbDtdDocumentResult {
    /// Parsed DTD-free [`XmlDocument`].
    pub document: XmlDocument,
    /// Extracted unparsed `NDATA` ICN entity records.
    pub unparsed_entities: Vec<CsdbDtdEntityInfo>,
}

/// Sanitized SVG ICN graphic result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedIcnResult {
    /// Sanitized SVG UTF-8 bytes.
    pub sanitized_utf8_bytes: Vec<u8>,
    /// Sanitization telemetry report.
    pub report: SvgSanitizationReport,
}

/// Air-gapped S1000D CSDB reader supporting ZIP and symlink-jailed directory sources.
#[derive(Debug)]
pub struct CsdbPackageReader {
    is_zip_backed: bool,
    entries: BTreeMap<String, Vec<u8>>,
    dmc_index: BTreeMap<String, String>,
    entry_paths: Vec<String>,
    catalog: XmlCatalog,
    options: CsdbPackageOptions,
}

impl CsdbPackageReader {
    /// Opens a CSDB package from ZIP archive bytes via `corexml-zip`.
    pub fn open_zip(zip_bytes: &[u8], options: CsdbPackageOptions) -> Result<Self, S1000DError> {
        let mut zr =
            XmlZipPackageReader::open(zip_bytes, options.zip_limits.clone()).map_err(|e| {
                let kind = match e.kind {
                    ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                        S1000DFailureKind::PathTraversalBlocked
                    }
                    ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                        S1000DFailureKind::LimitExceeded
                    }
                    _ => S1000DFailureKind::InvalidPackage,
                };
                S1000DError::new(kind, "S1000D_CSDB_ZIP", e.to_string())
            })?;

        let mut entries = BTreeMap::new();
        let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
        for name in names {
            if name.ends_with('/') {
                continue;
            }
            validate_relative_path(&name)?;
            let data = zr.read_entry_bytes(&name).map_err(|e| {
                S1000DError::new(
                    S1000DFailureKind::InvalidPackage,
                    "S1000D_CSDB_READ",
                    e.to_string(),
                )
            })?;
            entries.insert(name, data.to_vec());
        }
        Self::build(true, entries, options)
    }

    /// Opens a CSDB package from a local directory, rejecting symlinks (including dangling),
    /// parent traversal (`..`), root escapes, depth > 32, and quota violations.
    pub fn open_directory(
        root_dir: &Path,
        options: CsdbPackageOptions,
    ) -> Result<Self, S1000DError> {
        for comp in root_dir.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(S1000DError::new(
                    S1000DFailureKind::PathTraversalBlocked,
                    "S1000D_CSDB_TRAVERSAL",
                    "Parent traversal segments are prohibited in CSDB root path.",
                ));
            }
        }
        reject_symlink_ancestors(root_dir)?;
        let meta = fs::symlink_metadata(root_dir).map_err(|_| {
            S1000DError::new(
                S1000DFailureKind::AssetNotFound,
                "S1000D_CSDB_MISSING_DIR",
                "CSDB root directory does not exist.",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(S1000DError::new(
                S1000DFailureKind::PathTraversalBlocked,
                "S1000D_CSDB_SYMLINK_ROOT",
                "CSDB root path must be a real directory (not a symlink).",
            ));
        }

        let canon_root = fs::canonicalize(root_dir).map_err(|_| {
            S1000DError::new(
                S1000DFailureKind::InvalidPackage,
                "S1000D_CSDB_IO",
                "Failed to canonicalize CSDB root directory.",
            )
        })?;
        let mut pending = vec![(canon_root.clone(), 0usize)];
        let mut entries = BTreeMap::new();
        let mut total_bytes = 0u64;

        while let Some((dir, depth)) = pending.pop() {
            if depth > MAX_DIRECTORY_DEPTH {
                return Err(S1000DError::new(
                    S1000DFailureKind::LimitExceeded,
                    "S1000D_CSDB_MAX_DIR_DEPTH",
                    "CSDB directory exceeded maximum allowed nesting depth.",
                ));
            }
            let rd = fs::read_dir(&dir).map_err(|_| {
                S1000DError::new(
                    S1000DFailureKind::InvalidPackage,
                    "S1000D_CSDB_IO",
                    "Failed to enumerate CSDB directory.",
                )
            })?;
            for item_res in rd {
                let item = item_res.map_err(|_| {
                    S1000DError::new(
                        S1000DFailureKind::InvalidPackage,
                        "S1000D_CSDB_IO",
                        "Failed to read CSDB directory entry.",
                    )
                })?;
                let p = item.path();
                let em = fs::symlink_metadata(&p).map_err(|_| {
                    S1000DError::new(
                        S1000DFailureKind::PathTraversalBlocked,
                        "S1000D_CSDB_DANGLING",
                        "Vanished or dangling entry rejected inside CSDB directory.",
                    )
                })?;
                if em.file_type().is_symlink() {
                    return Err(S1000DError::new(
                        S1000DFailureKind::PathTraversalBlocked,
                        "S1000D_CSDB_SYMLINK",
                        "Symbolic link rejected inside CSDB directory.",
                    ));
                }
                let canon_item = fs::canonicalize(&p).map_err(|_| {
                    S1000DError::new(
                        S1000DFailureKind::PathTraversalBlocked,
                        "S1000D_CSDB_ESCAPE",
                        "Unable to canonicalize CSDB entry.",
                    )
                })?;
                if !canon_item.starts_with(&canon_root) || canon_item == canon_root {
                    return Err(S1000DError::new(
                        S1000DFailureKind::PathTraversalBlocked,
                        "S1000D_CSDB_ESCAPE",
                        "CSDB entry escapes root directory boundary.",
                    ));
                }
                if em.is_dir() {
                    pending.push((canon_item, depth.saturating_add(1)));
                } else if em.is_file() {
                    if entries.len() >= options.max_entries {
                        return Err(S1000DError::new(
                            S1000DFailureKind::LimitExceeded,
                            "S1000D_CSDB_ENTRIES",
                            "CSDB entry count exceeded max_entries.",
                        ));
                    }
                    let rem = options.max_total_bytes.saturating_sub(total_bytes);
                    let cap =
                        (options.max_data_module_bytes.max(options.max_icn_bytes) as u64).min(rem);
                    let bytes = read_bounded(&canon_item, cap)?;
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    let rel = canon_item
                        .strip_prefix(&canon_root)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| {
                            S1000DError::new(
                                S1000DFailureKind::PathTraversalBlocked,
                                "S1000D_CSDB_REL",
                                "CSDB entry path is not valid UTF-8.",
                            )
                        })?
                        .replace('\\', "/");
                    validate_relative_path(&rel)?;
                    entries.insert(rel, bytes);
                }
            }
        }
        Self::build(false, entries, options)
    }

    fn build(
        is_zip_backed: bool,
        entries: BTreeMap<String, Vec<u8>>,
        options: CsdbPackageOptions,
    ) -> Result<Self, S1000DError> {
        let entry_paths: Vec<String> = entries.keys().cloned().collect();
        let mut dmc_index: BTreeMap<String, String> = BTreeMap::new();
        for path in &entry_paths {
            let file_name = path.rsplit('/').next().unwrap_or(path.as_str());
            if let Some(dmc) = DmcParser::try_parse(file_name, true) {
                let key = dmc.to_canonical_base_code();
                if dmc_index.contains_key(&key) {
                    return Err(S1000DError::new(
                        S1000DFailureKind::DuplicateElement,
                        "S1000D_CSDB_DUPLICATE_DMC",
                        "CSDB contains multiple entries resolving to the same DMC.",
                    ));
                }
                dmc_index.insert(key, path.clone());
            }
        }

        let cat_path = options.catalog_relative_path.clone().or_else(|| {
            entry_paths
                .iter()
                .find(|p| {
                    p.eq_ignore_ascii_case("xml-catalog.xml")
                        || p.eq_ignore_ascii_case("catalog.xml")
                })
                .cloned()
        });
        let catalog = if let Some(cp) = cat_path
            && let Some(raw) = entries.get(&cp)
        {
            XmlCatalog::parse(raw, &options.catalog_options, Some(&cp)).map_err(|e| {
                S1000DError::new(
                    S1000DFailureKind::InvalidPackage,
                    "S1000D_CSDB_CATALOG",
                    e.to_string(),
                )
            })?
        } else {
            XmlCatalog::empty()
        };
        Ok(Self {
            is_zip_backed,
            entries,
            dmc_index,
            entry_paths,
            catalog,
            options,
        })
    }

    /// Returns `true` when opened from a ZIP archive.
    #[must_use]
    pub const fn is_zip_backed(&self) -> bool {
        self.is_zip_backed
    }

    /// Returns the parsed offline OASIS XML catalog.
    #[must_use]
    pub const fn catalog(&self) -> &XmlCatalog {
        &self.catalog
    }

    /// Returns sorted normalized entry paths inside this CSDB package.
    #[must_use]
    pub fn entry_paths(&self) -> &[String] {
        &self.entry_paths
    }

    /// Reads an asset strictly within `max_bytes`.
    pub fn read_asset_bytes(
        &self,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<&[u8], S1000DError> {
        let norm = self.resolve_safe_icn_href(relative_path)?;
        let bytes = self.entries.get(&norm).map(Vec::as_slice).ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::AssetNotFound,
                "S1000D_CSDB_ASSET_NOT_FOUND",
                "Requested CSDB asset was not found.",
            )
        })?;
        if bytes.len() > max_bytes {
            return Err(S1000DError::new(
                S1000DFailureKind::LimitExceeded,
                "S1000D_CSDB_ASSET_LIMIT",
                "CSDB asset exceeds configured byte quota.",
            ));
        }
        Ok(bytes)
    }

    /// Locates raw UTF-8 bytes of the data module matching `dmc` (by canonical base code).
    #[must_use]
    pub fn try_read_data_module_bytes(&self, dmc: &DmcCode) -> Option<&[u8]> {
        let base = dmc.to_canonical_base_code();
        if let Some(entry_path) = self.dmc_index.get(&base) {
            return self.entries.get(entry_path).map(Vec::as_slice);
        }
        let full = dmc.to_canonical_code();
        self.entries
            .iter()
            .find(|(k, _)| {
                let file = k.rsplit('/').next().unwrap_or(k.as_str());
                file.starts_with(&full) || file.starts_with(&base)
            })
            .map(|(_, v)| v.as_slice())
    }

    /// Runs layered BREX validation for `dmc` using only modules contained in this CSDB.
    pub fn validate_brex(
        &self,
        dmc: &DmcCode,
        options: &BrexValidationOptions<'_>,
    ) -> Result<BrexValidationResult, S1000DError> {
        let dm_bytes = self.try_read_data_module_bytes(dmc).ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::AssetNotFound,
                "S1000D_DM_NOT_FOUND",
                "Requested data module was not found in CSDB.",
            )
        })?;
        BrexValidator::validate(
            dm_bytes,
            |ref_dmc| self.try_read_data_module_bytes(ref_dmc).map(<[u8]>::to_vec),
            options,
        )
    }

    /// Resolves `xlink:href` ICN references (including `URN:S1000D:<ICN>`) in `document`,
    /// skipping same-document `#fragment` links, deduplicating hrefs, and blocking external URLs.
    pub fn resolve_icn_references(
        &self,
        document: &XmlDocument,
    ) -> Result<Vec<CsdbIcnReference>, S1000DError> {
        let graph_opts = XLinkGraphOptions {
            max_links: self.options.max_link_references.max(16),
            ..XLinkGraphOptions::default()
        };
        let graph = XLinkGraph::parse(document, graph_opts).map_err(|e| {
            S1000DError::new(
                S1000DFailureKind::ExternalReferenceProhibited,
                "S1000D_CSDB_XLINK_REJECTED",
                e.to_string(),
            )
        })?;

        let mut refs = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        for node in &graph.nodes {
            if let Some(href) = node.href.as_deref() {
                self.collect_icn_href(href, &mut seen, &mut refs)?;
            }
        }
        for el in document.root().descendants(true) {
            if let Some(href) = el.attribute("href", XLINK_NS) {
                self.collect_icn_href(href, &mut seen, &mut refs)?;
            }
        }
        Ok(refs)
    }

    fn collect_icn_href(
        &self,
        raw_href: &str,
        seen: &mut HashSet<String>,
        out: &mut Vec<CsdbIcnReference>,
    ) -> Result<(), S1000DError> {
        let trimmed = raw_href.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        if !seen.insert(trimmed.to_owned()) {
            return Ok(());
        }
        if out.len() >= self.options.max_link_references {
            return Err(S1000DError::new(
                S1000DFailureKind::LimitExceeded,
                "S1000D_ICN_REF_LIMIT",
                "Exceeded max_link_references.",
            ));
        }
        let normalized_entry_path = self.resolve_safe_icn_href(trimmed)?;
        let file_name = normalized_entry_path
            .rsplit('/')
            .next()
            .unwrap_or(&normalized_entry_path);
        let parsed_icn = IcnParser::try_parse(file_name, true);
        out.push(CsdbIcnReference {
            raw_href: trimmed.to_owned(),
            normalized_entry_path,
            parsed_icn,
        });
        Ok(())
    }

    fn resolve_safe_icn_href(&self, raw_href: &str) -> Result<String, S1000DError> {
        if raw_href.is_empty() || raw_href.len() > MAX_PATH_LENGTH {
            return Err(S1000DError::new(
                S1000DFailureKind::PathTraversalBlocked,
                "S1000D_CSDB_INVALID_ICN_REF",
                "ICN reference is empty or exceeds maximum length.",
            ));
        }
        if raw_href.len() > 11
            && raw_href
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case("URN:S1000D:"))
        {
            let body = raw_href.get(11..).unwrap_or("");
            let icn = IcnParser::parse(body, true)?;
            let prefix = icn.to_canonical_base_code();
            for entry in &self.entry_paths {
                let file = entry.rsplit('/').next().unwrap_or(entry.as_str());
                if file.starts_with(&prefix)
                    && (file.len() == prefix.len()
                        || file.as_bytes().get(prefix.len()) == Some(&b'.'))
                {
                    return Ok(entry.clone());
                }
            }
            return Err(S1000DError::new(
                S1000DFailureKind::AssetNotFound,
                "S1000D_CSDB_ICN_NOT_FOUND",
                "Referenced URN:S1000D ICN asset was not found inside the CSDB.",
            ));
        }
        if has_uri_scheme(raw_href.trim_start()) {
            return Err(S1000DError::new(
                S1000DFailureKind::ExternalReferenceProhibited,
                "S1000D_CSDB_SSRF_BLOCKED",
                "External URI scheme in ICN reference is prohibited in air-gapped CSDB mode.",
            ));
        }
        validate_relative_path(raw_href)?;
        Ok(raw_href.to_owned())
    }

    /// Reads and sanitizes an SVG ICN graphic (by relative path or `URN:S1000D:<ICN>`) via
    /// `corexml-svg-sanitizer`.
    pub fn read_and_sanitize_svg_icn(
        &self,
        relative_path_or_urn: &str,
    ) -> Result<SanitizedIcnResult, S1000DError> {
        let raw = self.read_asset_bytes(relative_path_or_urn, self.options.max_icn_bytes)?;
        let (clean, report) = sanitize_svg(raw, self.options.svg_options).map_err(|e| {
            S1000DError::new(
                S1000DFailureKind::InvalidGraphic,
                "S1000D_SVG_INVALID",
                e.to_string(),
            )
        })?;
        Ok(SanitizedIcnResult {
            sanitized_utf8_bytes: clean.to_vec(),
            report,
        })
    }

    /// Reads a data module with opt-in `corexml-dtd-infoset` to extract unparsed `NDATA` ICN
    /// entities, rejecting any external or traversing unparsed-entity `system_id`.
    pub fn read_with_dtd_infoset(
        &self,
        relative_path: &str,
    ) -> Result<CsdbDtdDocumentResult, S1000DError> {
        if !self.options.enable_dtd_infoset_for_unparsed_entities {
            return Err(S1000DError::new(
                S1000DFailureKind::DtdProhibited,
                "S1000D_DTD_OPT_IN_REQUIRED",
                "enable_dtd_infoset_for_unparsed_entities must be explicitly enabled.",
            ));
        }
        let raw = self.read_asset_bytes(relative_path, self.options.max_data_module_bytes)?;
        let opts = DtdInfosetOptions {
            // corexml-lint: allow(CXML1004) -- gated behind explicit `enable_dtd_infoset_for_unparsed_entities` opt-in above
            allow_internal_subset: true,
            max_characters_in_document: self.options.max_data_module_bytes,
            max_characters_from_entities: self.options.max_characters_from_entities,
            max_output_bytes: self.options.max_dtd_output_bytes,
            ..DtdInfosetOptions::default()
        };
        let parsed = DtdInfosetReader::parse_bytes(raw, &opts).map_err(|e| {
            S1000DError::new(
                S1000DFailureKind::InvalidXml,
                "S1000D_DTD_INFOSET",
                e.to_string(),
            )
        })?;
        let mut entities = Vec::new();
        for ent in parsed.unparsed_entities().values() {
            let sys = ent.system_id.as_deref().unwrap_or("");
            if !sys.is_empty() && is_disallowed_external_or_traversing_href(sys) {
                return Err(S1000DError::new(
                    S1000DFailureKind::ExternalReferenceProhibited,
                    "S1000D_DTD_UNPARSED_EXTERNAL",
                    "Unparsed entity declaration references a prohibited external or traversing location.",
                ));
            }
            let file_name = sys.rsplit('/').next().unwrap_or(sys);
            entities.push(CsdbDtdEntityInfo {
                entity_name: ent.name.clone(),
                system_id: sys.to_owned(),
                public_id: ent.public_id.clone(),
                notation_name: ent.notation_name.clone(),
                parsed_icn: IcnParser::try_parse(file_name, true)
                    .or_else(|| IcnParser::try_parse(&ent.name, true)),
            });
        }
        let doc = XmlDocument::parse(
            parsed.utf8_bytes(),
            corexml_dom::XmlDocumentOptions::default(),
        )
        .map_err(|e| {
            S1000DError::new(
                S1000DFailureKind::InvalidXml,
                "S1000D_DTD_DOM",
                e.to_string(),
            )
        })?;
        Ok(CsdbDtdDocumentResult {
            document: doc,
            unparsed_entities: entities,
        })
    }
}

pub(crate) fn is_disallowed_external_or_traversing_href(href: &str) -> bool {
    if href.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return true;
    }
    let trimmed = href.trim_start();
    trimmed.is_empty()
        || has_uri_scheme(trimmed)
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || href.contains("..")
}

pub(crate) fn has_uri_scheme(s: &str) -> bool {
    if s.starts_with("//") {
        return true;
    }
    let Some(colon) = s.find(':') else {
        return false;
    };
    let slash = s.find('/');
    let backslash = s.find('\\');
    if slash.is_some_and(|i| i < colon) || backslash.is_some_and(|i| i < colon) {
        return false;
    }
    let Some(cand) = s.get(..colon) else {
        return false;
    };
    if cand.len() < 2 {
        return false;
    }
    let first = cand.as_bytes().first().copied().unwrap_or(0);
    first.is_ascii_alphabetic()
        && cand
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn reject_symlink_ancestors(path: &Path) -> Result<(), S1000DError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(m) = fs::symlink_metadata(&cur)
            && m.file_type().is_symlink()
        {
            return Err(S1000DError::new(
                S1000DFailureKind::PathTraversalBlocked,
                "S1000D_CSDB_SYMLINK_ANCESTOR",
                "Symlink component rejected in CSDB path.",
            ));
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, S1000DError> {
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    corexml_core::read_bounded_file(path, cap).map_err(|e| match e.kind {
        corexml_core::XmlProcessingFailureKind::MaxSizeExceeded => S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_CSDB_FILE_LIMIT",
            "CSDB file exceeded configured byte limit.",
        ),
        _ => S1000DError::new(
            S1000DFailureKind::InvalidPackage,
            "S1000D_CSDB_IO",
            "Failed to read CSDB file.",
        ),
    })
}

fn validate_relative_path(path: &str) -> Result<(), S1000DError> {
    if path.contains('%') || path.contains('?') || path.contains('#') {
        return Err(S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_DISALLOWED",
            "CSDB path contains disallowed characters (control, %, ?, or #).",
        ));
    }
    let trimmed_start = path.trim_start();
    if trimmed_start.starts_with('/') || trimmed_start.starts_with('\\') {
        return Err(S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_INVALID",
            "CSDB entry path must be relative with forward slashes.",
        ));
    }
    if has_uri_scheme(trimmed_start) {
        return Err(S1000DError::new(
            S1000DFailureKind::ExternalReferenceProhibited,
            "S1000D_CSDB_EXTERNAL_SCHEME",
            "External URI schemes are prohibited inside an air-gapped CSDB package.",
        ));
    }
    let policy = corexml_core::RelativePathPolicy {
        max_len: MAX_PATH_LENGTH,
        max_segments: usize::MAX,
        ..corexml_core::RelativePathPolicy::default()
    };
    corexml_core::validate_relative_path(path, &policy).map_err(|v| match v {
        corexml_core::RelativePathViolation::Empty
        | corexml_core::RelativePathViolation::TooLong => S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_INVALID",
            "CSDB entry path is empty or exceeds maximum length.",
        ),
        corexml_core::RelativePathViolation::ControlCharacter => S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_DISALLOWED",
            "CSDB path contains disallowed characters (control, %, ?, or #).",
        ),
        corexml_core::RelativePathViolation::AbsoluteOrLeadingSlash
        | corexml_core::RelativePathViolation::Backslash => S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_INVALID",
            "CSDB entry path must be relative with forward slashes.",
        ),
        _ => S1000DError::new(
            S1000DFailureKind::PathTraversalBlocked,
            "S1000D_PATH_TRAVERSAL",
            "Traversal or drive-qualified segment prohibited in CSDB path.",
        ),
    })
}
