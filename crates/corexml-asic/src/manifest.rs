//! Strict ODF 1.2 `META-INF/manifest.xml` writer and parser enforcing `manifest:version="1.2"`,
//! exact root `"/"` media type, unexpected attribute/element/text/CDATA rejection, and
//! DTD/PI/comment prohibition ported from `CoreXml.Packaging.Asic/AsicManifestCodec.cs`.

use std::collections::HashSet;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlEvent, is_xml_whitespace,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlDomNodeKind};

use crate::constants::{ASIC_E_MEDIA_TYPE, MIMETYPE_ENTRY_PATH, ODF_MANIFEST_NS};
use crate::models::{AsicError, AsicFailureKind, AsicManifestEntry};
use crate::uri_codec::{is_meta_inf_path, validate_entry_path, validate_media_type};

/// Serializes an ODF 1.2 `META-INF/manifest.xml` containing the root `"/"` entry plus each file.
pub fn write_odf_manifest(
    root_media_type: &str,
    entries: &[AsicManifestEntry],
) -> Result<ScrubbedBuf, AsicError> {
    validate_media_type(root_media_type)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("manifest:manifest")?;
    w.write_attribute("xmlns:manifest", ODF_MANIFEST_NS)?;
    w.write_attribute("manifest:version", "1.2")?;

    w.write_start_element("manifest:file-entry")?;
    w.write_attribute("manifest:full-path", "/")?;
    w.write_attribute("manifest:media-type", root_media_type)?;
    w.write_end_element()?;

    for e in entries {
        let _ = validate_entry_path(&e.full_path, 512, true)?;
        validate_media_type(&e.media_type)?;
        w.write_start_element("manifest:file-entry")?;
        w.write_attribute("manifest:full-path", &e.full_path)?;
        w.write_attribute("manifest:media-type", &e.media_type)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(AsicError::from)
}

/// Strictly parses ODF 1.2 `META-INF/manifest.xml`, rejecting DTDs, PIs, comments, CDATA,
/// non-whitespace text, missing `manifest:version="1.2"`, unexpected elements/attributes,
/// duplicate/case-colliding paths, `META-INF/` or `mimetype` entries, and missing/wrong root `"/"`.
pub fn parse_odf_manifest(utf8_xml: &[u8]) -> Result<Vec<AsicManifestEntry>, AsicError> {
    parse_odf_manifest_with_limits(utf8_xml, 512, 10_000)
}

pub(crate) fn parse_odf_manifest_with_limits(
    utf8_xml: &[u8],
    max_path_len: usize,
    max_entries: usize,
) -> Result<Vec<AsicManifestEntry>, AsicError> {
    if utf8_xml.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_MANIFEST_EMPTY",
        ));
    }
    reject_disallowed_constructs(utf8_xml, true)?;
    let doc = XmlDocument::parse(utf8_xml, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != ODF_MANIFEST_NS || root.local_name() != "manifest" {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_BAD_MANIFEST_ROOT",
        ));
    }

    let mut version: Option<&str> = None;
    for attr in root.attributes() {
        if attr.namespace_uri() == ODF_MANIFEST_NS && attr.local_name() == "version" {
            version = Some(attr.value());
        } else {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_UNEXPECTED_ATTR",
            ));
        }
    }
    if version != Some("1.2") {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_MANIFEST_BAD_VERSION",
        ));
    }

    let mut root_media_type: Option<&str> = None;
    let mut entries = Vec::new();
    let mut case_seen: HashSet<String> = HashSet::new();

    for c in root.child_elements() {
        if c.namespace_uri() != ODF_MANIFEST_NS || c.local_name() != "file-entry" {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_BAD_MANIFEST_ELEM",
            ));
        }
        if c.child_nodes().any(|n| n.kind() == XmlDomNodeKind::Element) {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_NESTED_ELEM",
            ));
        }

        let mut full_path: Option<&str> = None;
        let mut media_type: Option<&str> = None;
        for attr in c.attributes() {
            if attr.namespace_uri() == ODF_MANIFEST_NS && attr.local_name() == "full-path" {
                full_path = Some(attr.value());
            } else if attr.namespace_uri() == ODF_MANIFEST_NS && attr.local_name() == "media-type" {
                media_type = Some(attr.value());
            } else {
                return Err(AsicError::new(
                    AsicFailureKind::ManifestMismatch,
                    "CXML_ASIC_MANIFEST_UNEXPECTED_ATTR",
                ));
            }
        }

        let Some(full_path) = full_path.filter(|s| !s.is_empty()) else {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_MISSING_PATH",
            ));
        };
        let Some(media_type) = media_type else {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_MISSING_MT",
            ));
        };
        validate_media_type(media_type)?;

        if full_path == "/" {
            if root_media_type.is_some() {
                return Err(AsicError::new(
                    AsicFailureKind::ManifestMismatch,
                    "CXML_ASIC_MANIFEST_DUP_ROOT",
                ));
            }
            root_media_type = Some(media_type);
            continue;
        }

        let _ = validate_entry_path(full_path, max_path_len, true)?;
        if is_meta_inf_path(full_path) {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_METAINF_FORBIDDEN",
            ));
        }
        if full_path.eq_ignore_ascii_case(MIMETYPE_ENTRY_PATH) {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_MIMETYPE_FORBIDDEN",
            ));
        }
        if !case_seen.insert(full_path.to_ascii_lowercase()) {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_DUP_ENTRY",
            ));
        }
        if entries.len() >= max_entries {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_LIMIT_ENTRIES",
            ));
        }

        entries.push(AsicManifestEntry {
            full_path: full_path.to_owned(),
            media_type: media_type.to_owned(),
        });
    }

    let Some(root_mt) = root_media_type else {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_MANIFEST_MISSING_ROOT",
        ));
    };
    if root_mt != ASIC_E_MEDIA_TYPE {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_MANIFEST_BAD_ROOT_MT",
        ));
    }
    Ok(entries)
}

pub(crate) fn reject_disallowed_constructs(
    utf8_xml: &[u8],
    reject_all_text_and_cdata: bool,
) -> Result<(), AsicError> {
    let mut reader = Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )?;
    let mut depth = 0usize;
    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. } => {
                return Err(AsicError::new(
                    AsicFailureKind::DisallowedXmlConstruct,
                    "CXML_ASIC_DISALLOWED_XML",
                ));
            }
            XmlEvent::StartElement { .. } => {
                depth = depth.saturating_add(1);
            }
            XmlEvent::EndElement { .. } => {
                depth = depth.saturating_sub(1);
            }
            XmlEvent::CData(_) if reject_all_text_and_cdata && depth >= 1 => {
                return Err(AsicError::new(
                    AsicFailureKind::DisallowedXmlConstruct,
                    "CXML_ASIC_DISALLOWED_CDATA",
                ));
            }
            XmlEvent::Text(t)
                if reject_all_text_and_cdata && depth >= 1 && !t.bytes().all(is_xml_whitespace) =>
            {
                return Err(AsicError::new(
                    AsicFailureKind::ManifestMismatch,
                    "CXML_ASIC_MANIFEST_UNEXPECTED_TEXT",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}
