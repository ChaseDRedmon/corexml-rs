//! Hardened ECMA-376 Open Packaging Conventions (OPC) reader & writer for `[Content_Types].xml`,
//! `_rels/.rels`, and per-part `_rels/*.rels`, with strict XML validation, internal target
//! path confinement, duplicate-ID checks, and eager per-part relationship scanning.

use std::collections::{BTreeMap, HashMap, HashSet};

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlEvent, is_xml_whitespace,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlDomNodeKind};

use crate::error::{ZipError, ZipFailureKind};
use crate::limits::XmlZipPackageLimits;
use crate::path::{validate_zip_entry_path, zip_collision_key};
use crate::xml_part::{XmlZipXmlPartReader, XmlZipXmlPartWriter};
use crate::zip_reader::XmlZipPackageReader;
use crate::zip_writer::XmlZipPackageWriter;

/// ECMA-376 Content Types entry path.
pub const OPC_CONTENT_TYPES_PATH: &str = "[Content_Types].xml";
/// ECMA-376 root relationships entry path.
pub const OPC_ROOT_RELS_PATH: &str = "_rels/.rels";
/// ECMA-376 Content Types XML namespace.
pub const OPC_CONTENT_TYPES_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/content-types";
/// ECMA-376 Relationships XML namespace.
pub const OPC_RELATIONSHIPS_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships";

/// Security options for ECMA-376 OPC package reading.
#[derive(Debug, Clone, Default)]
pub struct OpcPackageOptions {
    /// Underlying ZIP limits.
    pub zip_limits: XmlZipPackageLimits,
    /// Permit `TargetMode="External"` relationships (default `false`; fail-closed).
    pub allow_external_relationships: bool,
    /// Permit interleaved `[0].piece` OPC parts (default `false`; fail-closed).
    pub allow_interleaved_parts: bool,
}

/// Target resolution mode of an OPC relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpcTargetMode {
    /// Internal package part URI.
    Internal,
    /// External URI (rejected by default).
    External,
}

/// Single `<Relationship>` entry from `.rels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcRelationship {
    /// Unique `Id` attribute.
    pub id: String,
    /// Relationship `Type` URI.
    pub rel_type: String,
    /// Relationship `Target` path/URI.
    pub target: String,
    /// `Internal` or `External`.
    pub target_mode: OpcTargetMode,
}

/// Parsed ECMA-376 `[Content_Types].xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpcContentTypes {
    /// Extension -> ContentType mappings (lowercased extension).
    pub defaults: HashMap<String, String>,
    /// PartName -> ContentType overrides (leading `/` trimmed).
    pub overrides: HashMap<String, String>,
}

impl OpcContentTypes {
    /// Resolves the MIME content type for `part_name` (case-insensitive override & extension match).
    #[must_use]
    pub fn resolve(&self, part_name: &str) -> Option<&str> {
        let norm = part_name.trim_start_matches('/');
        if let Some(ov) = self.overrides.get(norm) {
            return Some(ov.as_str());
        }
        let lower_norm = norm.to_ascii_lowercase();
        for (k, v) in &self.overrides {
            if k.eq_ignore_ascii_case(&lower_norm) {
                return Some(v.as_str());
            }
        }
        let (_, ext) = norm.rsplit_once('.')?;
        self.defaults
            .get(&ext.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Serializes `[Content_Types].xml`.
    pub fn to_xml_bytes(&self) -> Result<ScrubbedBuf, ZipError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
            zero_buffers_on_drop: true,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        });
        w.write_start_element("Types")?;
        w.write_attribute("xmlns", OPC_CONTENT_TYPES_NS)?;
        let mut def_keys: Vec<&String> = self.defaults.keys().collect();
        def_keys.sort();
        for ext in def_keys {
            if let Some(ct) = self.defaults.get(ext) {
                w.write_start_element("Default")?;
                w.write_attribute("Extension", ext)?;
                w.write_attribute("ContentType", ct)?;
                w.write_end_element()?;
            }
        }
        let mut ov_keys: Vec<&String> = self.overrides.keys().collect();
        ov_keys.sort();
        for part in ov_keys {
            if let Some(ct) = self.overrides.get(part) {
                w.write_start_element("Override")?;
                w.write_attribute("PartName", &format!("/{part}"))?;
                w.write_attribute("ContentType", ct)?;
                w.write_end_element()?;
            }
        }
        w.write_end_element()?;
        w.finish().map_err(ZipError::from)
    }
}

/// Computes the canonical per-part `.rels` archive path for `source_part_path`.
#[must_use]
pub fn get_relationships_part_path(source_part_path: &str) -> String {
    let clean = source_part_path.trim_start_matches('/');
    match clean.rfind('/') {
        Some(slash) => {
            let dir = clean.get(..slash.saturating_add(1)).unwrap_or("");
            let file = clean.get(slash.saturating_add(1)..).unwrap_or("");
            format!("{dir}_rels/{file}.rels")
        }
        None => format!("_rels/{clean}.rels"),
    }
}

/// Returns `true` when `path` uses ECMA-376 interleaved piece naming (`[0].piece` / `[1].last.piece`).
#[must_use]
pub fn is_interleaved_piece_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some(base) = lower.strip_suffix(".piece") else {
        return false;
    };
    let stem = base.strip_suffix(".last").unwrap_or(base);
    let file = stem.rsplit('/').next().unwrap_or(stem);
    if let Some(inner) = file.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit());
    }
    lower.contains('[') && lower.ends_with(".piece")
}

/// Resolves an internal OPC relationship target relative to `source_part_path`, rejecting empty
/// targets, backslashes, RFC 3986 URI schemes (`http:`, `file:`, etc.), and `..` root escapes.
pub fn resolve_internal_target(
    source_part_path: Option<&str>,
    target: &str,
    limits: &XmlZipPackageLimits,
) -> Result<String, ZipError> {
    if target.is_empty() {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_EMPTY_TARGET",
        ));
    }
    if target.contains('\\') {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_OPC_TARGET_BACKSLASH",
        ));
    }
    if has_rfc3986_scheme(target) {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_OPC_INTERNAL_SCHEME",
        ));
    }
    let without_frag = target.split('#').next().unwrap_or("");
    if without_frag.is_empty() {
        return Ok(source_part_path
            .unwrap_or("")
            .trim_start_matches('/')
            .to_owned());
    }

    let combined = if let Some(abs) = without_frag.strip_prefix('/') {
        abs.to_owned()
    } else if let Some(src) = source_part_path.filter(|s| !s.is_empty()) {
        let clean_src = src.trim_start_matches('/');
        let base_dir = match clean_src.rfind('/') {
            Some(slash) => clean_src.get(..slash.saturating_add(1)).unwrap_or(""),
            None => "",
        };
        format!("{base_dir}{without_frag}")
    } else {
        without_frag.to_owned()
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segments.pop().is_none() {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidPath,
                    "CXML_OPC_TARGET_ESCAPE",
                ));
            }
        } else {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_OPC_EMPTY_RESOLVED",
        ));
    }
    let resolved = segments.join("/");
    let _ = validate_zip_entry_path(&resolved, limits)?;
    Ok(resolved)
}

/// Hardened ECMA-376 OPC reader built on [`XmlZipPackageReader`].
#[derive(Debug)]
pub struct OpcPackageReader<'a> {
    zip: XmlZipPackageReader<'a>,
    content_types: OpcContentTypes,
    root_relationships: Vec<OpcRelationship>,
    part_relationships: HashMap<String, Vec<OpcRelationship>>,
    parts_by_lower: HashMap<String, String>,
}

impl<'a> OpcPackageReader<'a> {
    /// Opens an OPC package, validating `[Content_Types].xml`, optional `_rels/.rels`, EVERY
    /// per-part `_rels/*.rels`, external target policy, internal target confinement, and
    /// interleaved `[0].piece` rejection.
    pub fn open(data: &'a [u8], options: OpcPackageOptions) -> Result<Self, ZipError> {
        let mut zip = XmlZipPackageReader::open(data, options.zip_limits.clone())?;
        let mut parts_by_lower = HashMap::new();
        let mut entry_names = Vec::new();
        for e in zip.entries() {
            if e.is_directory {
                continue;
            }
            if !options.allow_interleaved_parts && is_interleaved_piece_part(&e.name) {
                return Err(ZipError::new(
                    ZipFailureKind::InterleavedPartProhibited,
                    "CXML_OPC_INTERLEAVED_PART",
                ));
            }
            parts_by_lower.insert(zip_collision_key(&e.name), e.name.clone());
            entry_names.push(e.name.clone());
        }

        let ct_path = parts_by_lower
            .get(&zip_collision_key(OPC_CONTENT_TYPES_PATH))
            .cloned()
            .ok_or_else(|| ZipError::new(ZipFailureKind::InvalidOpc, "CXML_OPC_MISSING_CT"))?;
        let ct_bytes = zip.read_entry_bytes(&ct_path)?;
        let content_types = parse_content_types(ct_bytes.as_slice())?;

        let root_relationships = if let Some(root_rels_path) = parts_by_lower
            .get(&zip_collision_key(OPC_ROOT_RELS_PATH))
            .cloned()
        {
            let rels_bytes = zip.read_entry_bytes(&root_rels_path)?;
            parse_relationships(
                rels_bytes.as_slice(),
                None,
                options.allow_external_relationships,
                &options.zip_limits,
            )?
        } else {
            Vec::new()
        };

        // Eagerly parse and validate ALL per-part `_rels/*.rels` so external targets, duplicate IDs,
        // and `..` escapes fail closed on open.
        let mut part_relationships = HashMap::new();
        for name in &entry_names {
            if let Some(source_part) = extract_rels_source_part(name) {
                let rels_bytes = zip.read_entry_bytes(name)?;
                let rels = parse_relationships(
                    rels_bytes.as_slice(),
                    Some(source_part.as_str()),
                    options.allow_external_relationships,
                    &options.zip_limits,
                )?;
                part_relationships.insert(zip_collision_key(&source_part), rels);
            }
        }

        Ok(Self {
            zip,
            content_types,
            root_relationships,
            part_relationships,
            parts_by_lower,
        })
    }

    /// Returns parsed `[Content_Types].xml`.
    #[must_use]
    pub const fn content_types(&self) -> &OpcContentTypes {
        &self.content_types
    }

    /// Returns root relationships from `_rels/.rels`.
    #[must_use]
    pub fn root_relationships(&self) -> &[OpcRelationship] {
        &self.root_relationships
    }

    /// Returns relationships declared for `part_path` (from its `_rels/<file>.rels` part).
    #[must_use]
    pub fn part_relationships(&self, part_path: &str) -> &[OpcRelationship] {
        let key = zip_collision_key(part_path.trim_start_matches('/'));
        self.part_relationships.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Returns `true` when `part_path` exists in the package (ASCII case-insensitive).
    #[must_use]
    pub fn part_exists(&self, part_path: &str) -> bool {
        let key = zip_collision_key(part_path.trim_start_matches('/'));
        self.parts_by_lower.contains_key(&key)
    }

    /// Returns all non-directory part paths in archive order.
    #[must_use]
    pub fn parts(&self) -> Vec<&str> {
        self.zip
            .entries()
            .iter()
            .filter(|e| !e.is_directory)
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Opens a streaming [`XmlZipXmlPartReader`] for `part_name` (DTD hard-prohibited).
    pub fn open_part_xml_reader(
        &self,
        part_name: &str,
        opts: Utf8XmlReaderOptions,
    ) -> Result<XmlZipXmlPartReader<'a>, ZipError> {
        let actual = self.resolve_actual_part_name(part_name)?;
        self.zip.open_xml_part_reader(&actual, opts)
    }

    /// Reads an XML part with DTDs hard-prohibited.
    pub fn read_xml_part(&mut self, part_name: &str) -> Result<ScrubbedBuf, ZipError> {
        let actual = self.resolve_actual_part_name(part_name)?;
        self.zip
            .read_xml_part(&actual, Utf8XmlReaderOptions::default())
    }

    /// Reads raw bytes of a package part.
    pub fn read_part_bytes(&mut self, part_name: &str) -> Result<ScrubbedBuf, ZipError> {
        let actual = self.resolve_actual_part_name(part_name)?;
        self.zip.read_entry_bytes(&actual)
    }

    fn resolve_actual_part_name(&self, part_name: &str) -> Result<String, ZipError> {
        let key = zip_collision_key(part_name.trim_start_matches('/'));
        self.parts_by_lower
            .get(&key)
            .cloned()
            .ok_or_else(|| ZipError::new(ZipFailureKind::EntryNotFound, "CXML_ZIP_NOT_FOUND"))
    }
}

/// Hardened ECMA-376 OPC writer built on [`XmlZipPackageWriter`].
#[derive(Debug)]
pub struct OpcPackageWriter {
    zip: XmlZipPackageWriter,
    limits: XmlZipPackageLimits,
    content_types: OpcContentTypes,
    root_relationships: Vec<OpcRelationship>,
    part_relationships: BTreeMap<String, Vec<OpcRelationship>>,
}

impl OpcPackageWriter {
    /// Creates a new OPC package writer.
    pub fn new(limits: XmlZipPackageLimits) -> Result<Self, ZipError> {
        let mut content_types = OpcContentTypes::default();
        content_types.defaults.insert(
            "rels".to_owned(),
            "application/vnd.openxmlformats-package.relationships+xml".to_owned(),
        );
        content_types
            .defaults
            .insert("xml".to_owned(), "application/xml".to_owned());
        Ok(Self {
            zip: XmlZipPackageWriter::new(limits.clone())?,
            limits,
            content_types,
            root_relationships: Vec::new(),
            part_relationships: BTreeMap::new(),
        })
    }

    /// Registers a Content-Type override for `part_name`.
    pub fn set_override_content_type(&mut self, part_name: &str, content_type: &str) {
        self.content_types.overrides.insert(
            part_name.trim_start_matches('/').to_owned(),
            content_type.to_owned(),
        );
    }

    /// Appends a root relationship emitted to `_rels/.rels`.
    pub fn add_root_relationship(&mut self, rel: OpcRelationship) {
        self.root_relationships.push(rel);
    }

    /// Validates and appends a per-part relationship emitted to `<dir>/_rels/<file>.rels`.
    pub fn add_part_relationship(
        &mut self,
        source_part_path: &str,
        rel: OpcRelationship,
    ) -> Result<(), ZipError> {
        let norm_src = source_part_path.trim_start_matches('/');
        let _ = validate_zip_entry_path(norm_src, &self.limits)?;
        if rel.id.is_empty() || rel.rel_type.is_empty() {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_BAD_REL_ATTR",
            ));
        }
        if rel.target_mode == OpcTargetMode::Internal {
            let _ = resolve_internal_target(Some(norm_src), &rel.target, &self.limits)?;
        }
        let list = self
            .part_relationships
            .entry(norm_src.to_owned())
            .or_default();
        if list.iter().any(|existing| existing.id == rel.id) {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_DUP_REL_ID",
            ));
        }
        list.push(rel);
        Ok(())
    }

    /// Writes a part with explicit `content_type`, automatically registering an override if needed.
    pub fn write_part(
        &mut self,
        part_path: &str,
        content_type: &str,
        content: &[u8],
        deflate: bool,
    ) -> Result<(), ZipError> {
        let norm = part_path.trim_start_matches('/');
        if self.content_types.resolve(norm) != Some(content_type) {
            self.set_override_content_type(norm, content_type);
        }
        self.zip.write_entry(norm, content, deflate)
    }

    /// Opens a streaming [`XmlZipXmlPartWriter`] for `part_path` and registers its content type.
    pub fn open_part_xml_writer(
        &mut self,
        part_path: &str,
        content_type: &str,
        writer_opts: Utf8XmlWriterOptions,
        deflate: bool,
    ) -> Result<XmlZipXmlPartWriter<'_>, ZipError> {
        let norm = part_path.trim_start_matches('/');
        if self.content_types.resolve(norm) != Some(content_type) {
            self.set_override_content_type(norm, content_type);
        }
        self.zip.open_xml_part_writer(norm, writer_opts, deflate)
    }

    /// Writes an XML part to the package.
    pub fn write_xml_part(&mut self, part_name: &str, xml_utf8: &[u8]) -> Result<(), ZipError> {
        self.zip
            .write_xml_entry(part_name.trim_start_matches('/'), xml_utf8, true)
    }

    /// Writes `[Content_Types].xml`, `_rels/.rels`, per-part `_rels/*.rels`, and finishes the ZIP.
    pub fn finish(mut self) -> Result<ScrubbedBuf, ZipError> {
        let ct_xml = self.content_types.to_xml_bytes()?;
        self.zip
            .write_xml_entry(OPC_CONTENT_TYPES_PATH, ct_xml.as_slice(), true)?;
        let rels_xml = write_relationships(&self.root_relationships)?;
        self.zip
            .write_xml_entry(OPC_ROOT_RELS_PATH, rels_xml.as_slice(), true)?;
        for (source_part, rels) in &self.part_relationships {
            if !rels.is_empty() {
                let rels_path = get_relationships_part_path(source_part);
                let bytes = write_relationships(rels)?;
                self.zip
                    .write_xml_entry(&rels_path, bytes.as_slice(), true)?;
            }
        }
        self.zip.finish()
    }
}

fn extract_rels_source_part(normalized_path: &str) -> Option<String> {
    if normalized_path.eq_ignore_ascii_case(OPC_ROOT_RELS_PATH) {
        return None;
    }
    let lower = normalized_path.to_ascii_lowercase();
    if !lower.ends_with(".rels") {
        return None;
    }
    let marker = lower.find("_rels/")?;
    if marker > 0 && normalized_path.as_bytes().get(marker.saturating_sub(1)) != Some(&b'/') {
        return None;
    }
    let dir = normalized_path.get(..marker).unwrap_or("");
    let file_start = marker.saturating_add("_rels/".len());
    let file_end = normalized_path.len().checked_sub(".rels".len())?;
    let file = normalized_path.get(file_start..file_end)?;
    if file.is_empty() || file.contains('/') {
        return None;
    }
    Some(format!("{dir}{file}"))
}

fn reject_cdata_and_non_ws_text(bytes: &[u8]) -> Result<(), ZipError> {
    let mut reader = Utf8XmlReader::new(
        bytes,
        Utf8XmlReaderOptions {
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )?;
    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::CData(_) => {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_CDATA_FORBIDDEN",
                ));
            }
            XmlEvent::Text(t) if !t.bytes().all(is_xml_whitespace) => {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_UNEXPECTED_TEXT",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_content_types(bytes: &[u8]) -> Result<OpcContentTypes, ZipError> {
    reject_cdata_and_non_ws_text(bytes)?;
    let doc = XmlDocument::parse(bytes, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != OPC_CONTENT_TYPES_NS || root.local_name() != "Types" {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_BAD_CONTENT_TYPES",
        ));
    }
    if root.attributes().next().is_some() {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_UNEXPECTED_CT_ATTR",
        ));
    }

    let mut out = OpcContentTypes::default();
    for c in root.child_elements() {
        if c.namespace_uri() != OPC_CONTENT_TYPES_NS {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_BAD_CONTENT_TYPES",
            ));
        }
        if c.child_nodes().any(|n| n.kind() == XmlDomNodeKind::Element) {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_UNEXPECTED_CT_CHILD",
            ));
        }
        match c.local_name() {
            "Default" => {
                let mut ext: Option<&str> = None;
                let mut ct: Option<&str> = None;
                for a in c.attributes() {
                    if !a.namespace_uri().is_empty() {
                        return Err(ZipError::new(
                            ZipFailureKind::InvalidOpc,
                            "CXML_OPC_PREFIXED_CT_ATTR",
                        ));
                    }
                    match a.local_name() {
                        "Extension" => ext = Some(a.value()),
                        "ContentType" => ct = Some(a.value()),
                        _ => {
                            return Err(ZipError::new(
                                ZipFailureKind::InvalidOpc,
                                "CXML_OPC_UNEXPECTED_CT_ATTR",
                            ));
                        }
                    }
                }
                let (Some(e), Some(cval)) =
                    (ext.filter(|s| !s.is_empty()), ct.filter(|s| !s.is_empty()))
                else {
                    return Err(ZipError::new(
                        ZipFailureKind::InvalidOpc,
                        "CXML_OPC_MISSING_CT_ATTR",
                    ));
                };
                out.defaults.insert(e.to_ascii_lowercase(), cval.to_owned());
            }
            "Override" => {
                let mut part_name: Option<&str> = None;
                let mut ct: Option<&str> = None;
                for a in c.attributes() {
                    if !a.namespace_uri().is_empty() {
                        return Err(ZipError::new(
                            ZipFailureKind::InvalidOpc,
                            "CXML_OPC_PREFIXED_CT_ATTR",
                        ));
                    }
                    match a.local_name() {
                        "PartName" => part_name = Some(a.value()),
                        "ContentType" => ct = Some(a.value()),
                        _ => {
                            return Err(ZipError::new(
                                ZipFailureKind::InvalidOpc,
                                "CXML_OPC_UNEXPECTED_CT_ATTR",
                            ));
                        }
                    }
                }
                let (Some(pn), Some(cval)) = (
                    part_name.filter(|s| !s.is_empty()),
                    ct.filter(|s| !s.is_empty()),
                ) else {
                    return Err(ZipError::new(
                        ZipFailureKind::InvalidOpc,
                        "CXML_OPC_MISSING_CT_ATTR",
                    ));
                };
                out.overrides
                    .insert(pn.trim_start_matches('/').to_owned(), cval.to_owned());
            }
            _ => {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_UNEXPECTED_CT_ELEM",
                ));
            }
        }
    }
    Ok(out)
}

fn parse_relationships(
    bytes: &[u8],
    source_part_path: Option<&str>,
    allow_external: bool,
    limits: &XmlZipPackageLimits,
) -> Result<Vec<OpcRelationship>, ZipError> {
    reject_cdata_and_non_ws_text(bytes)?;
    let doc = XmlDocument::parse(bytes, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != OPC_RELATIONSHIPS_NS || root.local_name() != "Relationships" {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_BAD_RELS",
        ));
    }
    if root.attributes().next().is_some() {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_UNEXPECTED_REL_ATTR",
        ));
    }

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() != OPC_RELATIONSHIPS_NS || c.local_name() != "Relationship" {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_UNEXPECTED_REL_ELEM",
            ));
        }
        if c.child_nodes().any(|n| n.kind() == XmlDomNodeKind::Element) {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_UNEXPECTED_REL_CHILD",
            ));
        }

        let mut id: Option<&str> = None;
        let mut rel_type: Option<&str> = None;
        let mut target: Option<&str> = None;
        let mut target_mode_str: Option<&str> = None;
        for a in c.attributes() {
            if !a.namespace_uri().is_empty() {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_PREFIXED_REL_ATTR",
                ));
            }
            match a.local_name() {
                "Id" => id = Some(a.value()),
                "Type" => rel_type = Some(a.value()),
                "Target" => target = Some(a.value()),
                "TargetMode" => target_mode_str = Some(a.value()),
                _ => {
                    return Err(ZipError::new(
                        ZipFailureKind::InvalidOpc,
                        "CXML_OPC_UNEXPECTED_REL_ATTR",
                    ));
                }
            }
        }

        let (Some(id), Some(rel_type), Some(target)) = (
            id.filter(|s| !s.is_empty()),
            rel_type.filter(|s| !s.is_empty()),
            target,
        ) else {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_BAD_REL_ATTR",
            ));
        };
        if !seen_ids.insert(id.to_owned()) {
            return Err(ZipError::new(
                ZipFailureKind::InvalidOpc,
                "CXML_OPC_DUP_REL_ID",
            ));
        }

        let target_mode = match target_mode_str.unwrap_or("Internal") {
            "Internal" => {
                let _ = resolve_internal_target(source_part_path, target, limits)?;
                OpcTargetMode::Internal
            }
            "External" if allow_external => OpcTargetMode::External,
            "External" => {
                return Err(ZipError::new(
                    ZipFailureKind::ExternalRelationshipProhibited,
                    "CXML_OPC_EXTERNAL_REL",
                ));
            }
            _ => {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_BAD_TARGET_MODE",
                ));
            }
        };
        out.push(OpcRelationship {
            id: id.to_owned(),
            rel_type: rel_type.to_owned(),
            target: target.to_owned(),
            target_mode,
        });
    }
    Ok(out)
}

fn write_relationships(rels: &[OpcRelationship]) -> Result<ScrubbedBuf, ZipError> {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("Relationships")?;
    w.write_attribute("xmlns", OPC_RELATIONSHIPS_NS)?;
    for r in rels {
        w.write_start_element("Relationship")?;
        w.write_attribute("Id", &r.id)?;
        w.write_attribute("Type", &r.rel_type)?;
        w.write_attribute("Target", &r.target)?;
        if r.target_mode == OpcTargetMode::External {
            w.write_attribute("TargetMode", "External")?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(ZipError::from)
}

fn has_rfc3986_scheme(target: &str) -> bool {
    let bytes = target.as_bytes();
    if bytes.len() < 2 || !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    for &b in bytes.iter().skip(1) {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}
