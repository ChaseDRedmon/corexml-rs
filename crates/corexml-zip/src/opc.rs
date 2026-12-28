//! Hardened ECMA-376 Open Packaging Conventions (OPC) reader & writer for `[Content_Types].xml`,
//! `_rels/.rels`, and per-part `_rels/*.rels`.

use std::collections::HashMap;

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{ZipError, ZipFailureKind};
use crate::limits::XmlZipPackageLimits;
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
    /// Resolves the MIME content type for `part_name`.
    #[must_use]
    pub fn resolve(&self, part_name: &str) -> Option<&str> {
        let norm = part_name.trim_start_matches('/');
        if let Some(ov) = self.overrides.get(norm) {
            return Some(ov.as_str());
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

/// Hardened ECMA-376 OPC reader built on [`XmlZipPackageReader`].
#[derive(Debug)]
pub struct OpcPackageReader<'a> {
    zip: XmlZipPackageReader<'a>,
    content_types: OpcContentTypes,
    root_relationships: Vec<OpcRelationship>,
}

impl<'a> OpcPackageReader<'a> {
    /// Opens an OPC package, validating `[Content_Types].xml`, `_rels/.rels`, external target
    /// policy, and interleaved `[0].piece` rejection.
    pub fn open(data: &'a [u8], options: OpcPackageOptions) -> Result<Self, ZipError> {
        let mut zip = XmlZipPackageReader::open(data, options.zip_limits.clone())?;
        if !options.allow_interleaved_parts {
            for e in zip.entries() {
                if e.name.ends_with(".piece") && e.name.contains('[') {
                    return Err(ZipError::new(
                        ZipFailureKind::InterleavedPartProhibited,
                        "CXML_OPC_INTERLEAVED_PART",
                    ));
                }
            }
        }
        let ct_bytes = zip.read_entry_bytes(OPC_CONTENT_TYPES_PATH)?;
        let content_types = parse_content_types(ct_bytes.as_slice())?;
        let rels_bytes = zip.read_entry_bytes(OPC_ROOT_RELS_PATH)?;
        let root_relationships =
            parse_relationships(rels_bytes.as_slice(), options.allow_external_relationships)?;
        Ok(Self {
            zip,
            content_types,
            root_relationships,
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

    /// Reads an XML part with DTDs hard-prohibited.
    pub fn read_xml_part(&mut self, part_name: &str) -> Result<ScrubbedBuf, ZipError> {
        self.zip.read_xml_part(
            part_name.trim_start_matches('/'),
            Utf8XmlReaderOptions::default(),
        )
    }

    /// Reads raw bytes of a package part.
    pub fn read_part_bytes(&mut self, part_name: &str) -> Result<ScrubbedBuf, ZipError> {
        self.zip.read_entry_bytes(part_name.trim_start_matches('/'))
    }
}

/// Hardened ECMA-376 OPC writer built on [`XmlZipPackageWriter`].
#[derive(Debug)]
pub struct OpcPackageWriter {
    zip: XmlZipPackageWriter,
    content_types: OpcContentTypes,
    root_relationships: Vec<OpcRelationship>,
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
            zip: XmlZipPackageWriter::new(limits)?,
            content_types,
            root_relationships: Vec::new(),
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

    /// Writes an XML part to the package.
    pub fn write_xml_part(&mut self, part_name: &str, xml_utf8: &[u8]) -> Result<(), ZipError> {
        self.zip
            .write_xml_entry(part_name.trim_start_matches('/'), xml_utf8, true)
    }

    /// Writes `[Content_Types].xml`, `_rels/.rels`, and finishes the ZIP container.
    pub fn finish(mut self) -> Result<ScrubbedBuf, ZipError> {
        let ct_xml = self.content_types.to_xml_bytes()?;
        self.zip
            .write_xml_entry(OPC_CONTENT_TYPES_PATH, ct_xml.as_slice(), true)?;
        let rels_xml = write_relationships(&self.root_relationships)?;
        self.zip
            .write_xml_entry(OPC_ROOT_RELS_PATH, rels_xml.as_slice(), true)?;
        self.zip.finish()
    }
}

fn parse_content_types(bytes: &[u8]) -> Result<OpcContentTypes, ZipError> {
    let doc = XmlDocument::parse(bytes, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != OPC_CONTENT_TYPES_NS || root.local_name() != "Types" {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_BAD_CONTENT_TYPES",
        ));
    }
    let mut out = OpcContentTypes::default();
    for c in root.child_elements() {
        if c.namespace_uri() != OPC_CONTENT_TYPES_NS {
            continue;
        }
        match c.local_name() {
            "Default" => {
                if let (Some(ext), Some(ct)) =
                    (unprefixed(c, "Extension"), unprefixed(c, "ContentType"))
                {
                    out.defaults.insert(ext.to_ascii_lowercase(), ct.to_owned());
                }
            }
            "Override" => {
                if let (Some(pn), Some(ct)) =
                    (unprefixed(c, "PartName"), unprefixed(c, "ContentType"))
                {
                    out.overrides
                        .insert(pn.trim_start_matches('/').to_owned(), ct.to_owned());
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parse_relationships(
    bytes: &[u8],
    allow_external: bool,
) -> Result<Vec<OpcRelationship>, ZipError> {
    let doc = XmlDocument::parse(bytes, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != OPC_RELATIONSHIPS_NS || root.local_name() != "Relationships" {
        return Err(ZipError::new(
            ZipFailureKind::InvalidOpc,
            "CXML_OPC_BAD_RELS",
        ));
    }
    let mut out = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() == OPC_RELATIONSHIPS_NS && c.local_name() == "Relationship" {
            let (Some(id), Some(rel_type), Some(target)) = (
                unprefixed(c, "Id"),
                unprefixed(c, "Type"),
                unprefixed(c, "Target"),
            ) else {
                return Err(ZipError::new(
                    ZipFailureKind::InvalidOpc,
                    "CXML_OPC_BAD_REL_ATTR",
                ));
            };
            let target_mode = match unprefixed(c, "TargetMode").unwrap_or("Internal") {
                "Internal" => OpcTargetMode::Internal,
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

fn unprefixed<'a>(el: XmlElementView<'a>, local: &str) -> Option<&'a str> {
    el.attributes()
        .find(|a| a.namespace_uri().is_empty() && a.local_name() == local)
        .map(|a| a.value())
}
