//! Readers for ISO 19115-3 (2023 and legacy) and ISO 19139 (`gmd`) metadata documents.

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::models::{
    Iso19115Error, Iso19115FailureKind, Iso19115GeographicBoundingBox, Iso19115MetadataRecord,
};
use crate::namespaces::{Iso19115Profile, detect_profile};

/// Parses ISO 19115-3 (2023 `schemas.isotc211.org` and legacy `standards.iso.org`) and ISO 19139
/// (`gmd`) metadata documents over [`XmlDocument`] with strict DTD/XXE refusal.
#[derive(Debug, Default, Clone, Copy)]
pub struct Iso19115MetadataReader;

impl Iso19115MetadataReader {
    /// Reads a metadata record from UTF-8 XML bytes using default reader bounds.
    pub fn read_utf8(utf8_xml: &[u8]) -> Result<Iso19115MetadataRecord, Iso19115Error> {
        Self::read_utf8_with_limit(utf8_xml, None)
    }

    /// Reads a metadata record from UTF-8 XML bytes with an optional byte cap.
    pub fn read_utf8_with_limit(
        utf8_xml: &[u8],
        max_document_bytes: Option<usize>,
    ) -> Result<Iso19115MetadataRecord, Iso19115Error> {
        let mut reader_options = Utf8XmlReaderOptions {
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut doc_options = XmlDocumentOptions::default();
        if let Some(limit) = max_document_bytes {
            reader_options.max_document_bytes = limit;
            doc_options.max_document_bytes = limit;
        }
        doc_options.reader_options = reader_options;

        let doc = XmlDocument::parse(utf8_xml, doc_options).map_err(|err| {
            let msg = match err.kind {
                XmlProcessingFailureKind::DtdProhibited => {
                    "DTD declarations are prohibited in ISO 19115/19139 metadata documents."
                }
                _ => err.message,
            };
            Iso19115Error::new(Iso19115FailureKind::InvalidXml, msg)
        })?;
        Self::read_document(&doc)
    }

    /// Reads a metadata record from an already-parsed [`XmlDocument`].
    pub fn read_document(document: &XmlDocument) -> Result<Iso19115MetadataRecord, Iso19115Error> {
        let root = document.root();
        if root.local_name() != "MD_Metadata" {
            return Err(Iso19115Error::new(
                Iso19115FailureKind::UnsupportedProfile,
                format!(
                    "Expected root <MD_Metadata>, found <{}>.",
                    root.local_name()
                ),
            ));
        }

        let ns = root.namespace_uri();
        let profile = detect_profile(if ns.is_empty() { None } else { Some(ns) });
        if profile == Iso19115Profile::Unknown {
            return Err(Iso19115Error::new(
                Iso19115FailureKind::UnsupportedProfile,
                format!("Unsupported ISO 19115/19139 namespace '{ns}'."),
            ));
        }

        let mut record = Iso19115MetadataRecord {
            profile,
            ..Iso19115MetadataRecord::default()
        };

        if profile == Iso19115Profile::Iso19139Gmd {
            read_legacy_gmd(root, &mut record)?;
        } else {
            read_iso19115_3(root, &mut record)?;
        }

        Ok(record)
    }
}

fn read_iso19115_3(
    root: XmlElementView<'_>,
    record: &mut Iso19115MetadataRecord,
) -> Result<(), Iso19115Error> {
    for child in root.child_elements() {
        match child.local_name() {
            "metadataIdentifier" if record.file_identifier.is_none() => {
                record.file_identifier = find_first_text(child, "code");
            }
            "defaultLocale" if record.language.is_none() => {
                record.language = find_first_codelist_or_text(child, "language");
            }
            "metadataScope" if record.hierarchy_level.is_none() => {
                record.hierarchy_level = find_first_codelist_or_text(child, "resourceScope");
            }
            "dateInfo" if record.date_stamp.is_none() => {
                record.date_stamp = find_first_text(child, "date");
            }
            "contact" if record.contact_name.is_none() => {
                record.contact_name = find_first_text(child, "name")
                    .or_else(|| find_first_text(child, "organisationName"));
            }
            "identificationInfo" => {
                read_identification_info(child, record)?;
            }
            "referenceSystemInfo" if record.reference_system_code.is_none() => {
                record.reference_system_code = find_first_text(child, "code");
            }
            "resourceLineage" if record.lineage_statement.is_none() => {
                record.lineage_statement = find_first_text(child, "statement");
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_legacy_gmd(
    root: XmlElementView<'_>,
    record: &mut Iso19115MetadataRecord,
) -> Result<(), Iso19115Error> {
    for child in root.child_elements() {
        match child.local_name() {
            "fileIdentifier" if record.file_identifier.is_none() => {
                record.file_identifier = read_character_string(child);
            }
            "language" if record.language.is_none() => {
                record.language = find_codelist_or_character_string(child);
            }
            "hierarchyLevel" if record.hierarchy_level.is_none() => {
                record.hierarchy_level = find_codelist_or_character_string(child);
            }
            "dateStamp" if record.date_stamp.is_none() => {
                record.date_stamp =
                    find_first_text(child, "DateTime").or_else(|| find_first_text(child, "Date"));
            }
            "contact" if record.contact_name.is_none() => {
                record.contact_name = find_first_text(child, "organisationName")
                    .or_else(|| find_first_text(child, "individualName"));
            }
            "identificationInfo" => {
                read_identification_info(child, record)?;
            }
            "referenceSystemInfo" if record.reference_system_code.is_none() => {
                record.reference_system_code = find_first_text(child, "code");
            }
            "dataQualityInfo" if record.lineage_statement.is_none() => {
                record.lineage_statement = find_first_text(child, "statement");
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_identification_info(
    id_info: XmlElementView<'_>,
    record: &mut Iso19115MetadataRecord,
) -> Result<(), Iso19115Error> {
    for desc in id_info.descendants(false) {
        match desc.local_name() {
            "title" if record.title.is_none() => {
                record.title = read_character_string(desc);
            }
            "abstract" if record.abstract_text.is_none() => {
                record.abstract_text = read_character_string(desc);
            }
            "keyword" => {
                if let Some(kw) = read_character_string(desc) {
                    record.keywords.push(kw);
                }
            }
            "EX_GeographicBoundingBox" if record.bounding_box.is_none() => {
                record.bounding_box = read_bounding_box(desc)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_bounding_box(
    bbox: XmlElementView<'_>,
) -> Result<Option<Iso19115GeographicBoundingBox>, Iso19115Error> {
    let mut west = None;
    let mut east = None;
    let mut south = None;
    let mut north = None;

    for child in bbox.child_elements() {
        match child.local_name() {
            "westBoundLongitude" => west = Some(parse_decimal_or_double(child)?),
            "eastBoundLongitude" => east = Some(parse_decimal_or_double(child)?),
            "southBoundLatitude" => south = Some(parse_decimal_or_double(child)?),
            "northBoundLatitude" => north = Some(parse_decimal_or_double(child)?),
            _ => {}
        }
    }

    Ok(match (west, east, south, north) {
        (Some(west), Some(east), Some(south), Some(north)) => Some(Iso19115GeographicBoundingBox {
            west,
            east,
            south,
            north,
        }),
        _ => None,
    })
}

fn parse_decimal_or_double(element: XmlElementView<'_>) -> Result<f64, Iso19115Error> {
    let raw = if let Some(dec) = find_first_text(element, "Decimal") {
        dec
    } else {
        element.inner_text().as_str().trim().to_owned()
    };
    let parsed = raw.parse::<f64>().map_err(|_| {
        Iso19115Error::new(
            Iso19115FailureKind::InvalidBoundingBox,
            format!("Invalid bounding box coordinate '{raw}'."),
        )
    })?;
    if !parsed.is_finite() {
        return Err(Iso19115Error::new(
            Iso19115FailureKind::InvalidBoundingBox,
            format!("Non-finite bounding box coordinate '{raw}'."),
        ));
    }
    Ok(parsed)
}

fn read_character_string(element: XmlElementView<'_>) -> Option<String> {
    if let Some(cs) = find_first_text(element, "CharacterString") {
        return Some(cs);
    }
    let owned = element.inner_text();
    let trimmed = owned.as_str().trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn find_first_text(root: XmlElementView<'_>, local_name: &str) -> Option<String> {
    for desc in root.descendants(false) {
        if desc.local_name() == local_name {
            let owned = desc.inner_text();
            let trimmed = owned.as_str().trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn find_first_codelist_or_text(root: XmlElementView<'_>, local_name: &str) -> Option<String> {
    for desc in root.descendants(false) {
        if desc.local_name() == local_name {
            return find_codelist_or_character_string(desc);
        }
    }
    None
}

fn find_codelist_or_character_string(element: XmlElementView<'_>) -> Option<String> {
    for desc in element.descendants(false) {
        if let Some(code_val) = desc.attribute("codeListValue", "") {
            let trimmed = code_val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        if desc.local_name() == "CharacterString" {
            let owned = desc.inner_text();
            let trimmed = owned.as_str().trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    let owned = element.inner_text();
    let fallback = owned.as_str().trim();
    (!fallback.is_empty()).then(|| fallback.to_owned())
}
