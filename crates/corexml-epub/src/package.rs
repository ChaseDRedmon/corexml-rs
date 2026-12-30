//! Hardened EPUB 3.3 OCF container loader and OPF 3.x package document parser.

use std::collections::HashSet;

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions};
use corexml_zip::{XmlZipPackageReader, ZipFailureKind};

use crate::error::{EpubDiagnostic, EpubError, EpubFailureKind, EpubPackageLimits, EpubSeverity};
use crate::models::{
    CONTAINER_NS, CONTAINER_PATH, DC_NS, EPUB_MEDIA_TYPE, EpubManifestItem, EpubMetadataProperty,
    EpubPackageDocument, EpubSpineItem, OPF_NS,
};

const PACKAGE_MEDIA_TYPE: &str = "application/oebps-package+xml";

/// Opened EPUB 3.3 OCF container backed by [`XmlZipPackageReader`].
#[derive(Debug)]
pub struct EpubPackage<'a> {
    zip: XmlZipPackageReader<'a>,
    limits: EpubPackageLimits,
    entry_set: HashSet<String>,
    rootfile_path: String,
    additional_rootfile_paths: Vec<String>,
    package_document: EpubPackageDocument,
    container_diagnostics: Vec<EpubDiagnostic>,
}

impl<'a> EpubPackage<'a> {
    /// Opens an EPUB 3.3 ZIP archive from in-memory bytes, enforcing stored-first `mimetype`,
    /// zip-slip, duplicate/case-collision, symlink, and decompression-bomb defenses.
    pub fn open(zip_bytes: &'a [u8], limits: EpubPackageLimits) -> Result<Self, EpubError> {
        limits.validate()?;
        let mut zip =
            XmlZipPackageReader::open(zip_bytes, limits.zip_limits.clone()).map_err(|e| {
                let kind = match e.kind {
                    ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                        EpubFailureKind::InvalidPath
                    }
                    ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                        EpubFailureKind::LimitExceeded
                    }
                    _ => EpubFailureKind::InvalidContainer,
                };
                EpubError::new(kind, e.to_string(), None)
            })?;

        let mut container_diagnostics = Vec::new();
        if let Err(e) = zip.validate_stored_first_entry(Some(EPUB_MEDIA_TYPE)) {
            return Err(EpubError::new(
                EpubFailureKind::InvalidMimetype,
                format!("Invalid EPUB OCF mimetype entry: {e}"),
                Some("mimetype".to_owned()),
            ));
        }

        let mut entry_set = HashSet::new();
        for info in zip.entries() {
            entry_set.insert(info.name.clone());
        }

        if !entry_set.contains(CONTAINER_PATH) {
            return Err(EpubError::new(
                EpubFailureKind::InvalidContainer,
                "EPUB archive is missing META-INF/container.xml.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        }

        let container_bytes = read_bounded_entry(&mut zip, CONTAINER_PATH, limits.max_xml_bytes)?;
        let container_doc = parse_xml_strict(container_bytes.as_slice(), CONTAINER_PATH, &limits)?;
        let root = container_doc.root();
        if root.local_name() != "container" || root.namespace_uri() != CONTAINER_NS {
            return Err(EpubError::new(
                EpubFailureKind::InvalidContainer,
                "META-INF/container.xml root must be <container> in the OCF container namespace.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        }

        if root.attribute("version", "") != Some("1.0") {
            container_diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Warning,
                "EPUB_CONTAINER_VERSION",
                "OCF container version should be '1.0'.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        }

        let mut rootfiles_el = None;
        for child in root.child_elements() {
            if child.local_name() == "rootfiles" && child.namespace_uri() == CONTAINER_NS {
                if rootfiles_el.is_some() {
                    return Err(EpubError::new(
                        EpubFailureKind::InvalidContainer,
                        "Duplicate <rootfiles> element in META-INF/container.xml.",
                        Some(CONTAINER_PATH.to_owned()),
                    ));
                }
                rootfiles_el = Some(child);
            }
        }

        let Some(rfs) = rootfiles_el else {
            return Err(EpubError::new(
                EpubFailureKind::InvalidContainer,
                "META-INF/container.xml is missing <rootfiles>.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        };

        let mut rootfiles = Vec::new();
        let mut seen_rootfile_ci = HashSet::new();
        for rf in rfs.child_elements() {
            if rf.local_name() != "rootfile" || rf.namespace_uri() != CONTAINER_NS {
                continue;
            }
            let Some(full_path) = rf.attribute("full-path", "").filter(|s| !s.is_empty()) else {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidContainer,
                    "rootfile element is missing full-path attribute.",
                    Some(CONTAINER_PATH.to_owned()),
                ));
            };
            let normalized = normalize_archive_path(full_path, limits.zip_limits.max_path_length)?;
            if !seen_rootfile_ci.insert(normalized.to_ascii_lowercase()) {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidPath,
                    format!("Duplicate or case-colliding rootfile path '{normalized}'."),
                    Some(CONTAINER_PATH.to_owned()),
                ));
            }
            let media_type = rf.attribute("media-type", "");
            if media_type != Some(PACKAGE_MEDIA_TYPE) {
                container_diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Warning,
                    "EPUB_CONTAINER_ROOTFILE_MEDIATYPE",
                    format!(
                        "Rootfile '{normalized}' declares non-OPF media-type '{}'; skipping.",
                        media_type.unwrap_or("<missing>")
                    ),
                    Some(CONTAINER_PATH.to_owned()),
                ));
                continue;
            }
            if !entry_set.contains(&normalized) {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidContainer,
                    format!("OPF rootfile '{normalized}' does not exist in archive."),
                    Some(CONTAINER_PATH.to_owned()),
                ));
            }
            rootfiles.push(normalized);
        }

        let Some(rootfile_path) = rootfiles.first().cloned() else {
            return Err(EpubError::new(
                EpubFailureKind::InvalidContainer,
                "META-INF/container.xml declares no OPF rootfile entries.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        };
        let additional_rootfile_paths: Vec<String> = rootfiles.into_iter().skip(1).collect();
        if !additional_rootfile_paths.is_empty() {
            container_diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Information,
                "EPUB_MULTIPLE_RENDITIONS",
                "Package declares additional OPF rootfiles.",
                Some(CONTAINER_PATH.to_owned()),
            ));
        }

        let opf_bytes = read_bounded_entry(&mut zip, &rootfile_path, limits.max_xml_bytes)?;
        let opf_doc = parse_xml_strict(opf_bytes.as_slice(), &rootfile_path, &limits)?;
        let package_document = parse_opf_document(&opf_doc, &rootfile_path, &limits)?;

        Ok(Self {
            zip,
            limits,
            entry_set,
            rootfile_path,
            additional_rootfile_paths,
            package_document,
            container_diagnostics,
        })
    }

    /// Returns the configured [`EpubPackageLimits`].
    #[must_use]
    pub const fn limits(&self) -> &EpubPackageLimits {
        &self.limits
    }

    /// Returns the underlying [`XmlZipPackageReader`].
    #[must_use]
    pub const fn zip_reader(&self) -> &XmlZipPackageReader<'a> {
        &self.zip
    }

    /// Returns the normalized primary OPF rootfile path.
    #[must_use]
    pub fn rootfile_path(&self) -> &str {
        &self.rootfile_path
    }

    /// Returns additional OPF rendition rootfile paths.
    #[must_use]
    pub fn additional_rootfile_paths(&self) -> &[String] {
        &self.additional_rootfile_paths
    }

    /// Returns the parsed primary OPF package document.
    #[must_use]
    pub const fn package_document(&self) -> &EpubPackageDocument {
        &self.package_document
    }

    /// Returns diagnostics collected while parsing `META-INF/container.xml`.
    #[must_use]
    pub fn container_diagnostics(&self) -> &[EpubDiagnostic] {
        &self.container_diagnostics
    }

    /// Returns `true` when `normalized_path` exists in the archive.
    #[must_use]
    pub fn entry_exists(&self, normalized_path: &str) -> bool {
        self.entry_set.contains(normalized_path)
    }

    /// Reads an archive entry into a zero-on-drop [`ScrubbedBuf`].
    pub fn read_entry_bytes(&mut self, normalized_path: &str) -> Result<ScrubbedBuf, EpubError> {
        let cap = self.limits.zip_limits.max_entry_bytes as usize;
        read_bounded_entry(&mut self.zip, normalized_path, cap)
    }

    /// Reads an archive entry bounded by an explicit caller byte limit.
    pub(crate) fn read_entry_bytes_bounded(
        &mut self,
        normalized_path: &str,
        max_bytes: usize,
    ) -> Result<ScrubbedBuf, EpubError> {
        read_bounded_entry(&mut self.zip, normalized_path, max_bytes)
    }

    /// Attempts to read an archive entry, returning `Ok(None)` if absent.
    pub fn try_read_entry_bytes(
        &mut self,
        normalized_path: &str,
    ) -> Result<Option<ScrubbedBuf>, EpubError> {
        if !self.entry_set.contains(normalized_path) {
            return Ok(None);
        }
        self.read_entry_bytes(normalized_path).map(Some)
    }

    /// Reads and strictly parses an XML archive entry (DTDs prohibited).
    pub fn read_xml_document(&mut self, normalized_path: &str) -> Result<XmlDocument, EpubError> {
        let bytes = read_bounded_entry(&mut self.zip, normalized_path, self.limits.max_xml_bytes)?;
        parse_xml_strict(bytes.as_slice(), normalized_path, &self.limits)
    }
}

fn read_bounded_entry(
    zip: &mut XmlZipPackageReader<'_>,
    path: &str,
    max_bytes: usize,
) -> Result<ScrubbedBuf, EpubError> {
    let buf = zip.read_entry_bytes(path).map_err(|e| {
        let kind = match e.kind {
            ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                EpubFailureKind::LimitExceeded
            }
            ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                EpubFailureKind::InvalidPath
            }
            _ => EpubFailureKind::InvalidContainer,
        };
        EpubError::new(kind, e.to_string(), Some(path.to_owned()))
    })?;
    if buf.len() > max_bytes {
        return Err(EpubError::new(
            EpubFailureKind::LimitExceeded,
            format!("Entry '{path}' exceeds max allowed size ({max_bytes} bytes)."),
            Some(path.to_owned()),
        ));
    }
    Ok(buf)
}

pub(crate) fn parse_xml_strict(
    utf8_bytes: &[u8],
    entry_path: &str,
    limits: &EpubPackageLimits,
) -> Result<XmlDocument, EpubError> {
    if utf8_bytes.len() > limits.max_xml_bytes {
        return Err(EpubError::new(
            EpubFailureKind::LimitExceeded,
            format!("XML entry '{entry_path}' exceeds max_xml_bytes."),
            Some(entry_path.to_owned()),
        ));
    }
    let opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: 128,
            max_document_bytes: limits.max_xml_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: limits.max_xml_bytes,
        ..XmlDocumentOptions::default()
    };
    XmlDocument::parse(utf8_bytes, opts).map_err(|e| {
        let kind = match e.kind {
            XmlProcessingFailureKind::DtdProhibited => EpubFailureKind::SecurityViolation,
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded => EpubFailureKind::LimitExceeded,
            _ => EpubFailureKind::InvalidPackageDocument,
        };
        EpubError::new(kind, e.to_string(), Some(entry_path.to_owned()))
    })
}

fn parse_opf_document(
    doc: &XmlDocument,
    opf_path: &str,
    limits: &EpubPackageLimits,
) -> Result<EpubPackageDocument, EpubError> {
    let root = doc.root();
    if root.local_name() != "package" || root.namespace_uri() != OPF_NS {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPackageDocument,
            "OPF root element must be <package> in the OPF namespace.",
            Some(opf_path.to_owned()),
        ));
    }
    let version = root.attribute("version", "").unwrap_or("").to_owned();
    let unique_id = root.attribute("unique-identifier", "").map(str::to_owned);
    let package_lang = root.attribute("lang", XML_NS_URI).map(str::to_owned);
    let opf_dir = archive_dir(opf_path);

    let mut metadata_count = 0usize;
    let mut manifest_count = 0usize;
    let mut spine_count = 0usize;
    let mut diagnostics = Vec::new();
    let mut metadata = Vec::new();
    let mut manifest = Vec::new();
    let mut spine = Vec::new();
    let mut unique_identifier_value = None;
    let mut unique_id_matches = 0usize;
    let mut title = None;
    let mut language = None;

    for section in root.child_elements() {
        if section.namespace_uri() != OPF_NS {
            continue;
        }
        match section.local_name() {
            "metadata" => {
                metadata_count = metadata_count.saturating_add(1);
                if metadata_count > 1 {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_OPF_DUPLICATE_METADATA",
                        "OPF <package> must contain only one <metadata> element.",
                        Some(opf_path.to_owned()),
                    ));
                    continue;
                }
                for child in section.child_elements() {
                    if metadata.len() >= limits.max_metadata_entries {
                        return Err(EpubError::new(
                            EpubFailureKind::LimitExceeded,
                            "OPF metadata entry count exceeds max_metadata_entries.",
                            Some(opf_path.to_owned()),
                        ));
                    }
                    let ns = child.namespace_uri();
                    let local = child.local_name();
                    let val = child.inner_text().as_str().trim().to_owned();
                    let id_attr = child.attribute("id", "").map(str::to_owned);
                    let prop_attr = child.attribute("property", "").map(str::to_owned);
                    let refines = child.attribute("refines", "").map(str::to_owned);
                    let lang_attr = child
                        .attribute("lang", XML_NS_URI)
                        .map(str::to_owned)
                        .or_else(|| package_lang.clone());
                    if ns == DC_NS {
                        let name = format!("dc:{local}");
                        if local == "title" && title.is_none() && !val.is_empty() {
                            title = Some(val.clone());
                        }
                        if local == "language" && language.is_none() && !val.is_empty() {
                            language = Some(val.clone());
                        }
                        if local == "identifier"
                            && unique_id.as_deref().is_some_and(|u| !u.is_empty())
                            && id_attr == unique_id
                        {
                            unique_id_matches = unique_id_matches.saturating_add(1);
                            if unique_id_matches == 1 {
                                unique_identifier_value = Some(val.clone());
                            }
                        }
                        metadata.push(EpubMetadataProperty {
                            name,
                            value: val,
                            property: prop_attr,
                            refines,
                            id: id_attr,
                            language: lang_attr,
                        });
                    } else if ns == OPF_NS && local == "meta" {
                        let legacy_name = child.attribute("name", "").map(str::to_owned);
                        let legacy_content = child.attribute("content", "").map(str::to_owned);
                        let effective_name = prop_attr
                            .clone()
                            .or(legacy_name)
                            .unwrap_or_else(|| "meta".to_owned());
                        let effective_val = if prop_attr.is_some() {
                            val
                        } else {
                            legacy_content.unwrap_or(val)
                        };
                        metadata.push(EpubMetadataProperty {
                            name: effective_name,
                            value: effective_val,
                            property: prop_attr,
                            refines,
                            id: id_attr,
                            language: lang_attr,
                        });
                    } else {
                        metadata.push(EpubMetadataProperty {
                            name: local.to_owned(),
                            value: val,
                            property: prop_attr,
                            refines,
                            id: id_attr,
                            language: lang_attr,
                        });
                    }
                }
            }
            "manifest" => {
                manifest_count = manifest_count.saturating_add(1);
                if manifest_count > 1 {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_OPF_DUPLICATE_MANIFEST",
                        "OPF <package> must contain only one <manifest> element.",
                        Some(opf_path.to_owned()),
                    ));
                    continue;
                }
                for item in section.child_elements() {
                    if item.namespace_uri() != OPF_NS || item.local_name() != "item" {
                        continue;
                    }
                    if manifest.len() >= limits.max_manifest_items {
                        return Err(EpubError::new(
                            EpubFailureKind::LimitExceeded,
                            "OPF manifest item count exceeds max_manifest_items.",
                            Some(opf_path.to_owned()),
                        ));
                    }
                    let id = item.attribute("id", "").unwrap_or("").to_owned();
                    let href = item.attribute("href", "").unwrap_or("").to_owned();
                    let media_type = item.attribute("media-type", "").unwrap_or("").to_owned();
                    let properties = item.attribute("properties", "").map(str::to_owned);
                    let fallback_id = item.attribute("fallback", "").map(str::to_owned);
                    let media_overlay_id = item.attribute("media-overlay", "").map(str::to_owned);
                    let resolved_path = if href.is_empty() {
                        String::new()
                    } else if looks_like_external_uri(&href) {
                        href.clone()
                    } else {
                        match resolve_relative_entry_path(
                            opf_dir,
                            &href,
                            limits.zip_limits.max_path_length,
                            false,
                        ) {
                            Ok(p) => p,
                            Err(err) => {
                                diagnostics.push(EpubDiagnostic::new(
                                    EpubSeverity::Error,
                                    "EPUB_OPF_INVALID_HREF",
                                    err.message,
                                    Some(opf_path.to_owned()),
                                ));
                                String::new()
                            }
                        }
                    };
                    manifest.push(EpubManifestItem {
                        id,
                        href,
                        resolved_path,
                        media_type,
                        properties,
                        fallback_id,
                        media_overlay_id,
                    });
                }
            }
            "spine" => {
                spine_count = spine_count.saturating_add(1);
                if spine_count > 1 {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_OPF_DUPLICATE_SPINE",
                        "OPF <package> must contain only one <spine> element.",
                        Some(opf_path.to_owned()),
                    ));
                    continue;
                }
                for itemref in section.child_elements() {
                    if itemref.namespace_uri() != OPF_NS || itemref.local_name() != "itemref" {
                        continue;
                    }
                    if spine.len() >= limits.max_spine_items {
                        return Err(EpubError::new(
                            EpubFailureKind::LimitExceeded,
                            "OPF spine item count exceeds max_spine_items.",
                            Some(opf_path.to_owned()),
                        ));
                    }
                    let id_ref = itemref.attribute("idref", "").unwrap_or("").to_owned();
                    let linear = !itemref
                        .attribute("linear", "")
                        .is_some_and(|v| v.eq_ignore_ascii_case("no"));
                    let properties = itemref.attribute("properties", "").map(str::to_owned);
                    spine.push(EpubSpineItem {
                        id_ref,
                        linear,
                        properties,
                    });
                }
            }
            _ => {}
        }
    }

    if unique_id_matches > 1 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_DUPLICATE_UNIQUE_ID",
            "Multiple <dc:identifier> elements match unique-identifier.",
            Some(opf_path.to_owned()),
        ));
    }
    if metadata_count == 0 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MISSING_METADATA",
            "OPF <package> is missing <metadata>.",
            Some(opf_path.to_owned()),
        ));
    }
    if manifest_count == 0 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MISSING_MANIFEST",
            "OPF <package> is missing <manifest>.",
            Some(opf_path.to_owned()),
        ));
    }
    if spine_count == 0 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MISSING_SPINE",
            "OPF <package> is missing <spine>.",
            Some(opf_path.to_owned()),
        ));
    }

    Ok(EpubPackageDocument {
        path: opf_path.to_owned(),
        version,
        unique_identifier_id: unique_id,
        unique_identifier_value,
        title,
        language,
        metadata,
        manifest,
        spine,
        parse_diagnostics: diagnostics,
    })
}

pub(crate) fn archive_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(..idx).unwrap_or(""),
        None => "",
    }
}

pub(crate) fn looks_like_external_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("//") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for &b in bytes.get(1..).unwrap_or(&[]) {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_and_validate_percent(raw: &str) -> Result<String, EpubError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b < 0x20 || b == 0x7F {
            return Err(EpubError::new(
                EpubFailureKind::InvalidPath,
                "Path contains control characters.",
                Some(raw.to_owned()),
            ));
        }
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_nibble);
            let lo = bytes.get(i + 2).copied().and_then(hex_nibble);
            let (Some(h), Some(l)) = (hi, lo) else {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidPath,
                    "Path contains malformed percent-encoding.",
                    Some(raw.to_owned()),
                ));
            };
            let decoded = (h << 4) | l;
            if decoded < 0x20
                || decoded == 0x7F
                || matches!(decoded, b'/' | b'\\' | b'?' | b'#' | b':')
            {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidPath,
                    "Path contains prohibited percent-encoded separator or control byte.",
                    Some(raw.to_owned()),
                ));
            }
            out.push(decoded);
            i = i.saturating_add(3);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8(out).map_err(|_| {
        EpubError::new(
            EpubFailureKind::InvalidPath,
            "Percent-decoded path is not valid UTF-8.",
            Some(raw.to_owned()),
        )
    })
}

pub(crate) fn normalize_archive_path(
    raw: &str,
    max_path_length: usize,
) -> Result<String, EpubError> {
    resolve_relative_entry_path("", raw, max_path_length, false)
}

pub(crate) fn resolve_relative_entry_path(
    base_dir: &str,
    href: &str,
    max_path_length: usize,
    allow_fragment: bool,
) -> Result<String, EpubError> {
    if href.is_empty() {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            "Path reference is empty.",
            Some(href.to_owned()),
        ));
    }
    if href.len() > max_path_length {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            format!("Path reference exceeds max_path_length ({max_path_length})."),
            Some(href.to_owned()),
        ));
    }
    let path_part = match href.split_once('#') {
        Some((p, _)) if allow_fragment => p,
        Some(_) => {
            return Err(EpubError::new(
                EpubFailureKind::InvalidPath,
                "Fragment identifiers are not permitted in this container path.",
                Some(href.to_owned()),
            ));
        }
        None => href,
    };
    if path_part.contains('?') {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            "Query strings are not permitted in container-internal paths.",
            Some(href.to_owned()),
        ));
    }
    if path_part.starts_with('/') || path_part.contains('\\') || looks_like_external_uri(path_part)
    {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            "EPUB container href must be a safe archive-relative path.",
            Some(href.to_owned()),
        ));
    }

    let raw_lower = path_part.to_ascii_lowercase();
    if raw_lower.contains("%2e") || raw_lower.contains("%2f") || raw_lower.contains("%5c") {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            "EPUB href contains prohibited percent-encoded traversal.",
            Some(href.to_owned()),
        ));
    }

    let decoded = decode_and_validate_percent(path_part)?;
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in decoded.split('/') {
        if seg.is_empty() {
            return Err(EpubError::new(
                EpubFailureKind::InvalidPath,
                "EPUB container path contains an empty segment.",
                Some(href.to_owned()),
            ));
        }
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidPath,
                    "EPUB href escapes archive root.",
                    Some(href.to_owned()),
                ));
            }
            continue;
        }
        if seg.contains(':') {
            return Err(EpubError::new(
                EpubFailureKind::InvalidPath,
                "EPUB href contains prohibited ':' scheme/drive character.",
                Some(href.to_owned()),
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            "EPUB href resolved to empty path.",
            Some(href.to_owned()),
        ));
    }
    let joined = parts.join("/");
    if joined.len() > max_path_length {
        return Err(EpubError::new(
            EpubFailureKind::InvalidPath,
            format!("Resolved path exceeds max_path_length ({max_path_length})."),
            Some(href.to_owned()),
        ));
    }
    Ok(joined)
}
