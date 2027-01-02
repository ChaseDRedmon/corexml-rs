//! Offline NIEM 5.2 / 6.0 IEPD ZIP and directory package loader backed by `corexml-zip`,
//! `corexml-catalogs`, and `corexml-schema`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use corexml_catalogs::{
    CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions,
};
use corexml_core::ScrubbedBuf;
use corexml_schema::{
    CatalogSchemaResolver, XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet,
    XmlSchemaValidationOptions, XmlSchemaValidationResult,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, ZipFailureKind};

use crate::ctas::NiemConformanceTargetValidator;
use crate::models::{NiemError, NiemIepdOptions, NiemValidationResult, NiemVersion};

/// Loaded offline NIEM 5.2 / 6.0 IEPD package backed by an OASIS [`XmlCatalog`] with zero network
/// or ambient filesystem access.
#[derive(Debug)]
pub struct NiemIepdPackage {
    version: NiemVersion,
    resources: Arc<BTreeMap<String, Vec<u8>>>,
    schema_paths: Vec<String>,
    sample_paths: Vec<String>,
    metadata_xml: Option<Vec<u8>>,
    resolver: CatalogRestrictedResolver,
    options: NiemIepdOptions,
}

impl NiemIepdPackage {
    /// Returns the detected NIEM version across the package schemas.
    #[must_use]
    pub const fn version(&self) -> NiemVersion {
        self.version
    }

    /// Returns the parsed offline OASIS XML catalog.
    #[must_use]
    pub const fn catalog(&self) -> &XmlCatalog {
        self.resolver.catalog()
    }

    /// Returns sorted normalized relative paths of all `.xsd` schema entries.
    #[must_use]
    pub fn schema_paths(&self) -> &[String] {
        &self.schema_paths
    }

    /// Returns sorted normalized relative paths of sample `.xml` instances.
    #[must_use]
    pub fn sample_paths(&self) -> &[String] {
        &self.sample_paths
    }

    /// Returns raw UTF-8 bytes of `mpd-metadata.xml` / `iepd-metadata.xml`, if present.
    #[must_use]
    pub fn metadata_xml(&self) -> Option<&[u8]> {
        self.metadata_xml.as_deref()
    }

    /// Attempts to read a contained package resource by normalized relative path.
    #[must_use]
    pub fn try_read_resource(&self, relative_path: &str) -> Option<&[u8]> {
        let normalized = relative_path.replace('\\', "/");
        self.resources.get(&normalized).map(Vec::as_slice)
    }

    /// Compiles an entry schema from the package using its offline [`CatalogSchemaResolver`].
    pub fn compile_schema(&self, entry_schema_path: &str) -> Result<XmlCompiledSchema, NiemError> {
        let normalized = entry_schema_path.replace('\\', "/");
        validate_relative_path(&normalized)?;

        let owned_resolved: Option<ScrubbedBuf>;
        let entry_bytes: &[u8] = if let Some(raw) = self.resources.get(&normalized) {
            raw.as_slice()
        } else {
            let (status, _, maybe_bytes) = self
                .resolver
                .resolve_uri_or_system_bytes(entry_schema_path)
                .map_err(|e| NiemError::InvalidPackage(e.to_string()))?;
            if status != CatalogResolutionStatus::Resolved {
                return Err(NiemError::NotFound(format!(
                    "Schema '{entry_schema_path}' was not found in the offline IEPD package."
                )));
            }
            owned_resolved = maybe_bytes;
            match owned_resolved.as_ref() {
                Some(b) => b.as_slice(),
                None => {
                    return Err(NiemError::NotFound(format!(
                        "Schema '{entry_schema_path}' was not found in the offline IEPD package."
                    )));
                }
            }
        };

        let schema_resolver = CatalogSchemaResolver::new(&self.resolver);
        let opts = XmlSchemaCompilationOptions {
            resolver: Some(&schema_resolver),
            ..XmlSchemaCompilationOptions::default()
        };
        let mut set = XmlSchemaSet::new();
        set.add_bytes(None, Some(&normalized), entry_bytes);
        set.compile(&opts)
            .map_err(|e| NiemError::SchemaCompile(e.to_string()))
    }

    /// Compiles `entry_schema_path` offline and validates `instance_utf8` against it.
    pub fn validate_instance(
        &self,
        entry_schema_path: &str,
        instance_utf8: &[u8],
        options: &XmlSchemaValidationOptions,
    ) -> Result<XmlSchemaValidationResult, NiemError> {
        let compiled = self.compile_schema(entry_schema_path)?;
        Ok(compiled.validate_bytes(instance_utf8, options))
    }

    /// Runs [`NiemConformanceTargetValidator`] over every XSD schema in the package.
    #[must_use]
    pub fn validate_all_schemas(&self, expected_version: NiemVersion) -> NiemValidationResult {
        let mut all_targets = Vec::new();
        let mut seen = HashSet::new();
        let mut diagnostics = Vec::new();
        let mut detected = expected_version;

        for path in &self.schema_paths {
            let Some(bytes) = self.resources.get(path) else {
                continue;
            };
            let res = NiemConformanceTargetValidator::validate_schema(
                bytes,
                expected_version,
                self.options.max_depth,
                path,
            );
            if detected == NiemVersion::Unknown && res.version != NiemVersion::Unknown {
                detected = res.version;
            }
            for target in res.conformance_targets {
                if seen.insert(target.clone()) {
                    all_targets.push(target);
                }
            }
            diagnostics.extend(res.diagnostics);
        }

        NiemValidationResult::new(detected, all_targets, diagnostics, self.schema_paths.len())
    }
}

/// Offline NIEM 5.2 / 6.0 IEPD ZIP and directory reader enforcing symlink, traversal, and bomb guards.
#[derive(Debug, Clone, Copy, Default)]
pub struct NiemIepdReader;

impl NiemIepdReader {
    /// Reads an offline NIEM IEPD package from ZIP bytes via [`XmlZipPackageReader`].
    pub fn read_from_zip(
        zip_bytes: &[u8],
        options: &NiemIepdOptions,
    ) -> Result<NiemIepdPackage, NiemError> {
        options.validate()?;
        let limits = XmlZipPackageLimits {
            max_entries: options.max_entries,
            max_entry_bytes: options.max_schema_bytes,
            max_total_bytes: options.max_total_bytes,
            max_compression_ratio: options.max_compression_ratio,
            allow_nested_archives: false,
            allow_directory_entries: false,
            ..XmlZipPackageLimits::default()
        };
        let mut reader =
            XmlZipPackageReader::open(zip_bytes, limits).map_err(|e| match e.kind {
                ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                    NiemError::PathViolation(e.to_string())
                }
                ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                    NiemError::LimitExceeded(e.to_string())
                }
                _ => NiemError::InvalidPackage(e.to_string()),
            })?;

        let names: Vec<String> = reader.entries().iter().map(|e| e.name.clone()).collect();
        let mut resources = BTreeMap::new();
        for name in names {
            validate_relative_path(&name)?;
            let data = reader.read_entry_bytes(&name).map_err(|e| match e.kind {
                ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                    NiemError::LimitExceeded(e.to_string())
                }
                _ => NiemError::InvalidPackage(e.to_string()),
            })?;
            if resources.insert(name.clone(), data.to_vec()).is_some() {
                return Err(NiemError::InvalidPackage(format!(
                    "Duplicate normalized IEPD entry '{name}'."
                )));
            }
        }

        build_package(resources, options.clone())
    }

    /// Reads an offline NIEM IEPD package from a local directory, rejecting symlinks (including
    /// dangling symlinks), parent-directory traversal, root escapes, and quota violations.
    pub fn read_from_directory(
        root_directory: &Path,
        options: &NiemIepdOptions,
    ) -> Result<NiemIepdPackage, NiemError> {
        options.validate()?;

        // Reject lexical `..` traversal segments and control characters before inspecting disk.
        let root_str = root_directory.to_str().ok_or_else(|| {
            NiemError::PathViolation("IEPD root path is not valid UTF-8.".to_owned())
        })?;
        if has_control_chars(root_str) {
            return Err(NiemError::PathViolation(
                "IEPD root path contains control characters.".to_owned(),
            ));
        }
        for comp in root_directory.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(NiemError::PathViolation(
                    "Traversal segments ('..') are prohibited in IEPD root path.".to_owned(),
                ));
            }
        }

        // Check every existing ancestor (including root itself) via symlink_metadata so symlinked
        // roots or parents fail closed.
        reject_symlink_in_ancestors(root_directory)?;

        let root_meta = match fs::symlink_metadata(root_directory) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(NiemError::DirectoryNotFound(
                    "IEPD root directory does not exist.".to_owned(),
                ));
            }
            Err(_) => {
                return Err(NiemError::Io(
                    "Failed to read IEPD root directory metadata.".to_owned(),
                ));
            }
        };
        if root_meta.file_type().is_symlink() {
            return Err(NiemError::PathViolation(
                "Symlink component prohibited as IEPD root directory.".to_owned(),
            ));
        }
        if !root_meta.is_dir() {
            return Err(NiemError::DirectoryNotFound(
                "IEPD root path is not a directory.".to_owned(),
            ));
        }

        let canonical_root = fs::canonicalize(root_directory).map_err(|_| {
            NiemError::Io("Failed to canonicalize IEPD package root directory.".to_owned())
        })?;
        let mut resources = BTreeMap::new();
        let mut pending_dirs = vec![canonical_root.clone()];
        let mut total_bytes: u64 = 0;
        let mut entry_count: usize = 0;

        while let Some(current_dir) = pending_dirs.pop() {
            let dir_meta = fs::symlink_metadata(&current_dir).map_err(|_| {
                NiemError::PathViolation(
                    "Dangling symlink or vanished directory inside IEPD package.".to_owned(),
                )
            })?;
            if dir_meta.file_type().is_symlink() {
                return Err(NiemError::PathViolation(
                    "Symlink directory prohibited inside IEPD package.".to_owned(),
                ));
            }

            let read_dir = fs::read_dir(&current_dir).map_err(|_| {
                NiemError::Io("Failed to enumerate IEPD package directory.".to_owned())
            })?;
            for entry_res in read_dir {
                let entry = entry_res.map_err(|_| {
                    NiemError::Io("Failed to read IEPD directory entry.".to_owned())
                })?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|_| {
                    NiemError::PathViolation(
                        "Dangling symlink or vanished entry inside IEPD package.".to_owned(),
                    )
                })?;
                if meta.file_type().is_symlink() {
                    return Err(NiemError::PathViolation(
                        "Symlink entry prohibited inside IEPD package.".to_owned(),
                    ));
                }

                let canonical_item = fs::canonicalize(&path).map_err(|_| {
                    NiemError::PathViolation(
                        "Unable to canonicalize IEPD entry (possible dangling symlink or race)."
                            .to_owned(),
                    )
                })?;
                if !canonical_item.starts_with(&canonical_root) || canonical_item == canonical_root
                {
                    return Err(NiemError::PathViolation(
                        "IEPD entry escapes root directory boundary.".to_owned(),
                    ));
                }

                if meta.is_dir() {
                    pending_dirs.push(canonical_item);
                } else if meta.is_file() {
                    entry_count = entry_count.saturating_add(1);
                    if entry_count > options.max_entries {
                        return Err(NiemError::LimitExceeded(format!(
                            "IEPD package exceeds max_entries ({}).",
                            options.max_entries
                        )));
                    }

                    let file_len = meta.len();
                    if file_len > options.max_schema_bytes {
                        return Err(NiemError::LimitExceeded(format!(
                            "IEPD entry exceeds max_schema_bytes ({}).",
                            options.max_schema_bytes
                        )));
                    }
                    let projected_total = total_bytes.checked_add(file_len).ok_or_else(|| {
                        NiemError::LimitExceeded("IEPD package total size overflow.".to_owned())
                    })?;
                    if projected_total > options.max_total_bytes {
                        return Err(NiemError::LimitExceeded(format!(
                            "IEPD package exceeds max_total_bytes ({}).",
                            options.max_total_bytes
                        )));
                    }

                    let rel_path = canonical_item
                        .strip_prefix(&canonical_root)
                        .map_err(|_| {
                            NiemError::PathViolation(
                                "IEPD entry escapes root directory boundary.".to_owned(),
                            )
                        })?
                        .to_str()
                        .ok_or_else(|| {
                            NiemError::PathViolation(
                                "IEPD entry path is not valid UTF-8.".to_owned(),
                            )
                        })?
                        .replace('\\', "/");
                    validate_relative_path(&rel_path)?;

                    // Re-verify no symlink replaced the entry before opening.
                    let pre_open = fs::symlink_metadata(&canonical_item).map_err(|_| {
                        NiemError::PathViolation("IEPD entry vanished before open.".to_owned())
                    })?;
                    if pre_open.file_type().is_symlink() || !pre_open.is_file() {
                        return Err(NiemError::PathViolation(
                            "IEPD entry changed to symlink or non-file before open.".to_owned(),
                        ));
                    }

                    let remaining = options.max_total_bytes.saturating_sub(total_bytes);
                    let cap = options.max_schema_bytes.min(remaining);
                    let bytes = read_bounded_file(&canonical_item, cap)?;
                    total_bytes = total_bytes.checked_add(bytes.len() as u64).ok_or_else(|| {
                        NiemError::LimitExceeded("IEPD package total size overflow.".to_owned())
                    })?;

                    if resources.insert(rel_path.clone(), bytes).is_some() {
                        return Err(NiemError::InvalidPackage(format!(
                            "Duplicate normalized IEPD entry '{rel_path}'."
                        )));
                    }
                } else {
                    return Err(NiemError::PathViolation(
                        "Unsupported special filesystem entry inside IEPD package.".to_owned(),
                    ));
                }
            }
        }

        build_package(resources, options.clone())
    }
}

fn reject_symlink_in_ancestors(path: &Path) -> Result<(), NiemError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if let Ok(meta) = fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
        {
            return Err(NiemError::PathViolation(
                "Symlink component prohibited in IEPD path hierarchy.".to_owned(),
            ));
        }
    }
    Ok(())
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, NiemError> {
    let file = File::open(path)
        .map_err(|_| NiemError::Io("Failed to open IEPD package entry.".to_owned()))?;
    let mut out = Vec::new();
    let take_limit = max_bytes.saturating_add(1);
    file.take(take_limit)
        .read_to_end(&mut out)
        .map_err(|_| NiemError::Io("Failed to read IEPD package entry.".to_owned()))?;
    if (out.len() as u64) > max_bytes {
        return Err(NiemError::LimitExceeded(
            "IEPD entry grew beyond configured byte limit during read.".to_owned(),
        ));
    }
    Ok(out)
}

fn build_package(
    resources: BTreeMap<String, Vec<u8>>,
    options: NiemIepdOptions,
) -> Result<NiemIepdPackage, NiemError> {
    let mut schema_paths = Vec::new();
    let mut sample_paths = Vec::new();
    let mut metadata_xml: Option<Vec<u8>> = None;
    let mut metadata_path: Option<String> = None;
    let mut catalog_path: Option<String> = None;
    let explicit_cat = options
        .catalog_relative_path
        .as_deref()
        .map(|s| s.replace('\\', "/"));

    for (path, bytes) in &resources {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".xsd") {
            schema_paths.push(path.clone());
        } else if lower.ends_with("mpd-metadata.xml") || lower.ends_with("iepd-metadata.xml") {
            if let Some(prev) = &metadata_path {
                return Err(NiemError::InvalidPackage(format!(
                    "Duplicate IEPD metadata files detected: '{prev}' and '{path}'."
                )));
            }
            metadata_path = Some(path.clone());
            metadata_xml = Some(bytes.clone());
        } else if let Some(exp) = &explicit_cat {
            if lower == exp.to_ascii_lowercase() {
                catalog_path = Some(path.clone());
            }
        } else if lower == "xml-catalog.xml" || lower == "catalog.xml" {
            if let Some(prev) = &catalog_path {
                return Err(NiemError::InvalidPackage(format!(
                    "Ambiguous IEPD catalog files detected: '{prev}' and '{path}'."
                )));
            }
            catalog_path = Some(path.clone());
        } else if lower.ends_with(".xml") {
            sample_paths.push(path.clone());
        }
    }

    let cat_opts = XmlCatalogOptions {
        max_catalog_bytes: options.max_catalog_bytes,
        ..XmlCatalogOptions::default()
    };
    let catalog = if let Some(cat_path) = &catalog_path {
        let cat_bytes = resources.get(cat_path).map(Vec::as_slice).unwrap_or(&[]);
        if cat_bytes.len() > options.max_catalog_bytes {
            return Err(NiemError::LimitExceeded(format!(
                "Catalog '{cat_path}' exceeds max_catalog_bytes ({}).",
                options.max_catalog_bytes
            )));
        }
        XmlCatalog::parse(cat_bytes, &cat_opts, Some(cat_path))
            .map_err(|e| NiemError::InvalidPackage(e.to_string()))?
    } else {
        XmlCatalog::empty()
    };

    let mut detected = NiemVersion::Unknown;
    for path in &schema_paths {
        if let Some(bytes) = resources.get(path) {
            let res = NiemConformanceTargetValidator::validate_schema(
                bytes,
                NiemVersion::Unknown,
                options.max_depth,
                path,
            );
            if res.version != NiemVersion::Unknown {
                detected = res.version;
                break;
            }
        }
    }

    let shared = Arc::new(resources);
    let provider_map = Arc::clone(&shared);
    let resolver = CatalogRestrictedResolver::from_provider(
        catalog,
        move |key| {
            let normalized = key.trim_start_matches("./").replace('\\', "/");
            provider_map.get(&normalized).map(|bytes| {
                let mut buf = ScrubbedBuf::with_capacity(bytes.len());
                buf.extend_from_slice(bytes);
                buf
            })
        },
        cat_opts,
    );

    Ok(NiemIepdPackage {
        version: detected,
        resources: shared,
        schema_paths,
        sample_paths,
        metadata_xml,
        resolver,
        options,
    })
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| (c as u32) < 0x20 || c == '\x7F')
}

fn validate_relative_path(path: &str) -> Result<(), NiemError> {
    if path.is_empty() {
        return Err(NiemError::PathViolation(
            "IEPD entry path must not be empty.".to_owned(),
        ));
    }
    if has_control_chars(path) {
        return Err(NiemError::PathViolation(
            "IEPD entry path contains control characters.".to_owned(),
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\\') {
        return Err(NiemError::PathViolation(
            "IEPD entry path must be a relative forward-slash path.".to_owned(),
        ));
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(NiemError::PathViolation(
            "IEPD entry path must not contain percent-encoded traversal or separator characters."
                .to_owned(),
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(NiemError::PathViolation(
                "IEPD entry path contains an invalid segment.".to_owned(),
            ));
        }
        if segment.contains(':') {
            return Err(NiemError::PathViolation(
                "IEPD entry path must not contain drive or URI scheme qualifiers.".to_owned(),
            ));
        }
    }
    Ok(())
}
