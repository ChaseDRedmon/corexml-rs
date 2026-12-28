//! Strict ODF 1.2 `META-INF/manifest.xml` writer and parser (DTD/PI/comment prohibited).

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::constants::ODF_MANIFEST_NS;
use crate::models::{AsicError, AsicFailureKind, AsicManifestEntry};

/// Serializes an ODF 1.2 `META-INF/manifest.xml` containing the root `"/"` entry plus each file.
pub fn write_odf_manifest(
    root_media_type: &str,
    entries: &[AsicManifestEntry],
) -> Result<ScrubbedBuf, AsicError> {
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
        w.write_start_element("manifest:file-entry")?;
        w.write_attribute("manifest:full-path", &e.full_path)?;
        w.write_attribute("manifest:media-type", &e.media_type)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(AsicError::from)
}

/// Strictly parses ODF 1.2 `META-INF/manifest.xml`, rejecting DTDs, PIs, comments,
/// unexpected elements/attributes, and missing root `"/"` metadata.
pub fn parse_odf_manifest(utf8_xml: &[u8]) -> Result<Vec<AsicManifestEntry>, AsicError> {
    reject_disallowed_constructs(utf8_xml)?;
    let doc = XmlDocument::parse(utf8_xml, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != ODF_MANIFEST_NS || root.local_name() != "manifest" {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_BAD_MANIFEST_ROOT",
        ));
    }
    let mut saw_root_entry = false;
    let mut entries = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() != ODF_MANIFEST_NS || c.local_name() != "file-entry" {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_BAD_MANIFEST_ELEM",
            ));
        }
        let Some(full_path) = manifest_attr(c, "full-path") else {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_MISSING_PATH",
            ));
        };
        let Some(media_type) = manifest_attr(c, "media-type") else {
            return Err(AsicError::new(
                AsicFailureKind::ManifestMismatch,
                "CXML_ASIC_MANIFEST_MISSING_MT",
            ));
        };
        if full_path == "/" {
            saw_root_entry = true;
            continue;
        }
        entries.push(AsicManifestEntry {
            full_path: full_path.to_owned(),
            media_type: media_type.to_owned(),
        });
    }
    if !saw_root_entry {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_MANIFEST_MISSING_ROOT",
        ));
    }
    Ok(entries)
}

pub(crate) fn reject_disallowed_constructs(utf8_xml: &[u8]) -> Result<(), AsicError> {
    let mut reader = Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )?;
    while let Some(ev) = reader.read_event()? {
        if matches!(
            ev,
            XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. }
        ) {
            return Err(AsicError::new(
                AsicFailureKind::DisallowedXmlConstruct,
                "CXML_ASIC_DISALLOWED_XML",
            ));
        }
    }
    Ok(())
}

fn manifest_attr<'a>(el: XmlElementView<'a>, local: &str) -> Option<&'a str> {
    el.attributes()
        .find(|a| a.namespace_uri() == ODF_MANIFEST_NS && a.local_name() == local)
        .map(|a| a.value())
}
