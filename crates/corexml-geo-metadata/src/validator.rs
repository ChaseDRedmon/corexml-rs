//! Structural, optional offline catalog XSD 1.0, and INSPIRE-aligned `xpath2` Schematron
//! validation for ISO 19115-3 and ISO 19139 (`gmd`) metadata documents.

use std::sync::{Arc, OnceLock};

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind, parse_xsd_datetime};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_schema::{
    XmlSchemaCompilationOptions, XmlSchemaResolver, XmlSchemaSet, XmlSchemaValidationOptions,
};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_xpath2::XPath2SchematronQueryBinding;

use crate::models::{
    Iso19115Error, Iso19115FailureKind, Iso19115ValidationIssue, Iso19115ValidationOptions,
    Iso19115ValidationResult,
};
use crate::namespaces::{
    CIT_2023, CIT_LEGACY, GCO_2023, GCO_LEGACY, GEX_2023, GEX_LEGACY, Iso19115Profile, MCC_2023,
    MCC_LEGACY, MDB_2023, MDB_2023_20, MDB_LEGACY_10, MDB_LEGACY_20, MRI_2023, MRI_LEGACY,
};
use crate::reader::Iso19115MetadataReader;

const INSPIRE_ISO19139_GMD_SCHEMATRON: &str = r#"
<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <ns prefix="gmd" uri="http://www.isotc211.org/2005/gmd"/>
  <ns prefix="gco" uri="http://www.isotc211.org/2005/gco"/>
  <pattern id="inspire-core-gmd">
    <rule context="gmd:MD_Metadata">
      <assert id="ins-id" test="exists(gmd:fileIdentifier/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty fileIdentifier.</assert>
      <assert id="ins-date" test="exists(gmd:dateStamp/gco:Date[matches(normalize-space(.), '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') and normalize-space(.) castable as xs:date]) or exists(gmd:dateStamp/gco:DateTime[matches(normalize-space(.), '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?$') and normalize-space(.) castable as xs:dateTime])">INSPIRE requires an ISO-8601 dateStamp.</assert>
      <assert id="ins-contact" test="exists(gmd:contact)">INSPIRE requires at least one metadata contact.</assert>
    </rule>
    <rule context="gmd:MD_DataIdentification">
      <assert id="ins-title" test="exists(gmd:citation/gmd:CI_Citation/gmd:title/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty resource title.</assert>
      <assert id="ins-abstract" test="exists(gmd:abstract/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty resource abstract.</assert>
    </rule>
    <rule context="gmd:EX_GeographicBoundingBox">
      <assert id="ins-bbox-lon" test="(gmd:westBoundLongitude/gco:Decimal castable as xs:decimal) and (gmd:eastBoundLongitude/gco:Decimal castable as xs:decimal) and xs:decimal(gmd:westBoundLongitude/gco:Decimal) ge -180 and xs:decimal(gmd:westBoundLongitude/gco:Decimal) le 180 and xs:decimal(gmd:eastBoundLongitude/gco:Decimal) ge -180 and xs:decimal(gmd:eastBoundLongitude/gco:Decimal) le 180">Bounding box longitudes must be valid decimals within [-180, 180].</assert>
      <assert id="ins-bbox-lat" test="(gmd:southBoundLatitude/gco:Decimal castable as xs:decimal) and (gmd:northBoundLatitude/gco:Decimal castable as xs:decimal) and xs:decimal(gmd:southBoundLatitude/gco:Decimal) ge -90 and xs:decimal(gmd:northBoundLatitude/gco:Decimal) le 90 and xs:decimal(gmd:southBoundLatitude/gco:Decimal) le xs:decimal(gmd:northBoundLatitude/gco:Decimal)">Bounding box latitudes must be valid decimals satisfying -90 &lt;= south &lt;= north &lt;= 90.</assert>
    </rule>
  </pattern>
</schema>
"#;

type CachedSchema = OnceLock<Result<Arc<SchematronSchema>, String>>;

fn cached_schema(
    cell: &CachedSchema,
    build: impl FnOnce() -> Result<Arc<SchematronSchema>, String>,
) -> Result<Arc<SchematronSchema>, Iso19115Error> {
    match cell.get_or_init(build) {
        Ok(schema) => Ok(Arc::clone(schema)),
        Err(msg) => Err(Iso19115Error::new(
            Iso19115FailureKind::SchematronError,
            msg.clone(),
        )),
    }
}

fn compile_xpath2_schema(sch_xml: &str) -> Result<Arc<SchematronSchema>, String> {
    let opts = SchematronCompilationOptions {
        query_binding: Some(Arc::new(XPath2SchematronQueryBinding::default())),
        ..SchematronCompilationOptions::default()
    };
    SchematronSchema::compile(sch_xml.as_bytes(), &opts)
        .map(Arc::new)
        .map_err(|err| err.message)
}

fn compile_iso19115_3(
    pattern_id: &str,
    mdb_uri: &str,
    mri_uri: &str,
    cit_uri: &str,
    mcc_uri: &str,
    gco_uri: &str,
    gex_uri: &str,
) -> Result<Arc<SchematronSchema>, String> {
    let xml = format!(
        r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <ns prefix="mdb" uri="{mdb_uri}"/>
  <ns prefix="mri" uri="{mri_uri}"/>
  <ns prefix="cit" uri="{cit_uri}"/>
  <ns prefix="mcc" uri="{mcc_uri}"/>
  <ns prefix="gco" uri="{gco_uri}"/>
  <ns prefix="gex" uri="{gex_uri}"/>
  <pattern id="{pattern_id}">
    <rule context="mdb:MD_Metadata">
      <assert id="ins-id" test="exists(mdb:metadataIdentifier/mcc:MD_Identifier/mcc:code/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty metadataIdentifier code.</assert>
      <assert id="ins-date" test="exists(mdb:dateInfo/cit:CI_Date/cit:date/gco:DateTime[matches(normalize-space(.), '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}(\.[0-9]+)?(Z|[+-][0-9]{{2}}:[0-9]{{2}})?$') and normalize-space(.) castable as xs:dateTime]) or exists(mdb:dateInfo/cit:CI_Date/cit:date/gco:Date[matches(normalize-space(.), '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}$') and normalize-space(.) castable as xs:date])">INSPIRE requires an ISO-8601 metadata date.</assert>
      <assert id="ins-contact" test="exists(mdb:contact)">INSPIRE requires at least one metadata contact.</assert>
    </rule>
    <rule context="mri:MD_DataIdentification">
      <assert id="ins-title" test="exists(mri:citation/cit:CI_Citation/cit:title/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty resource title.</assert>
      <assert id="ins-abstract" test="exists(mri:abstract/gco:CharacterString[string-length(normalize-space(.)) gt 0])">INSPIRE requires a non-empty resource abstract.</assert>
    </rule>
    <rule context="gex:EX_GeographicBoundingBox">
      <assert id="ins-bbox-lon" test="(gex:westBoundLongitude/gco:Decimal castable as xs:decimal) and (gex:eastBoundLongitude/gco:Decimal castable as xs:decimal) and xs:decimal(gex:westBoundLongitude/gco:Decimal) ge -180 and xs:decimal(gex:westBoundLongitude/gco:Decimal) le 180 and xs:decimal(gex:eastBoundLongitude/gco:Decimal) ge -180 and xs:decimal(gex:eastBoundLongitude/gco:Decimal) le 180">Bounding box longitudes must be valid decimals within [-180, 180].</assert>
      <assert id="ins-bbox-lat" test="(gex:southBoundLatitude/gco:Decimal castable as xs:decimal) and (gex:northBoundLatitude/gco:Decimal castable as xs:decimal) and xs:decimal(gex:southBoundLatitude/gco:Decimal) ge -90 and xs:decimal(gex:northBoundLatitude/gco:Decimal) le 90 and xs:decimal(gex:southBoundLatitude/gco:Decimal) le xs:decimal(gex:northBoundLatitude/gco:Decimal)">Bounding box latitudes must be valid decimals satisfying -90 &lt;= south &lt;= north &lt;= 90.</assert>
    </rule>
  </pattern>
</schema>"#
    );
    compile_xpath2_schema(&xml)
}

fn inspire_schema_for(
    profile: Iso19115Profile,
    is_mdb_20: bool,
) -> Result<Arc<SchematronSchema>, Iso19115Error> {
    static S_2023_10: CachedSchema = OnceLock::new();
    static S_2023_20: CachedSchema = OnceLock::new();
    static S_LEGACY_10: CachedSchema = OnceLock::new();
    static S_LEGACY_20: CachedSchema = OnceLock::new();
    static S_GMD: CachedSchema = OnceLock::new();

    match (profile, is_mdb_20) {
        (Iso19115Profile::Iso19115Part3Edition2023, false) => cached_schema(&S_2023_10, || {
            compile_iso19115_3(
                "inspire-core-2023-mdb10",
                MDB_2023,
                MRI_2023,
                CIT_2023,
                MCC_2023,
                GCO_2023,
                GEX_2023,
            )
        }),
        (Iso19115Profile::Iso19115Part3Edition2023, true) => cached_schema(&S_2023_20, || {
            compile_iso19115_3(
                "inspire-core-2023-mdb20",
                MDB_2023_20,
                MRI_2023,
                CIT_2023,
                MCC_2023,
                GCO_2023,
                GEX_2023,
            )
        }),
        (Iso19115Profile::Iso19115Part3Legacy, false) => cached_schema(&S_LEGACY_10, || {
            compile_iso19115_3(
                "inspire-core-legacy-mdb10",
                MDB_LEGACY_10,
                MRI_LEGACY,
                CIT_LEGACY,
                MCC_LEGACY,
                GCO_LEGACY,
                GEX_LEGACY,
            )
        }),
        (Iso19115Profile::Iso19115Part3Legacy, true) => cached_schema(&S_LEGACY_20, || {
            compile_iso19115_3(
                "inspire-core-legacy-mdb20",
                MDB_LEGACY_20,
                MRI_LEGACY,
                CIT_LEGACY,
                MCC_LEGACY,
                GCO_LEGACY,
                GEX_LEGACY,
            )
        }),
        (Iso19115Profile::Iso19139Gmd, _) => cached_schema(&S_GMD, || {
            compile_xpath2_schema(INSPIRE_ISO19139_GMD_SCHEMATRON)
        }),
        (Iso19115Profile::Unknown, _) => Err(Iso19115Error::new(
            Iso19115FailureKind::UnsupportedProfile,
            "Unsupported metadata profile.",
        )),
    }
}

/// Validates ISO 19115-3 (2023 and legacy, `mdb/1.0` and `mdb/2.0`) and ISO 19139 (`gmd`)
/// metadata documents.
#[derive(Debug, Default, Clone, Copy)]
pub struct Iso19115MetadataValidator;

impl Iso19115MetadataValidator {
    /// Validates UTF-8 ISO 19115-3 / ISO 19139 XML bytes.
    pub fn validate_utf8(
        utf8_xml: &[u8],
        options: &Iso19115ValidationOptions<'_>,
    ) -> Result<Iso19115ValidationResult, Iso19115Error> {
        let mut reader_options = Utf8XmlReaderOptions {
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut doc_options = XmlDocumentOptions::default();
        if let Some(limit) = options.max_document_bytes {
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
        validate_core(&doc, utf8_xml, options)
    }

    /// Validates an already-parsed [`XmlDocument`].
    pub fn validate_document(
        document: &XmlDocument,
        options: &Iso19115ValidationOptions<'_>,
    ) -> Result<Iso19115ValidationResult, Iso19115Error> {
        let utf8 = document.root().raw_utf8_slice();
        validate_core(document, utf8, options)
    }
}

fn validate_core(
    document: &XmlDocument,
    utf8_xml: &[u8],
    options: &Iso19115ValidationOptions<'_>,
) -> Result<Iso19115ValidationResult, Iso19115Error> {
    let record = Iso19115MetadataReader::read_document(document)?;
    let mut issues = Vec::new();

    if record
        .file_identifier
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_MISSING_IDENTIFIER",
            "Metadata identifier is required.",
        ));
    }
    if record.title.as_deref().is_none_or(|s| s.trim().is_empty()) {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_MISSING_TITLE",
            "Resource title is required.",
        ));
    }
    if record
        .abstract_text
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_MISSING_ABSTRACT",
            "Resource abstract is required.",
        ));
    }
    if record
        .contact_name
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_MISSING_CONTACT",
            "Metadata contact is required.",
        ));
    }
    if let Some(ref date_stamp) = record.date_stamp {
        let trimmed = date_stamp.trim();
        if !trimmed.is_empty() && !is_valid_iso_date_or_datetime(trimmed) {
            issues.push(Iso19115ValidationIssue::error(
                "ISO19115_INVALID_DATE",
                format!("Metadata dateStamp '{trimmed}' is not a valid ISO-8601 date or dateTime."),
            ));
        }
    }
    if let Some(bbox) = record.bounding_box
        && !bbox.is_valid()
    {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_INVALID_BBOX",
            format!("Geographic bounding box {bbox} is out of valid WGS 84 bounds."),
        ));
    }
    if options.require_reference_system
        && record
            .reference_system_code
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        issues.push(Iso19115ValidationIssue::error(
            "ISO19115_MISSING_CRS",
            "Reference system code is required.",
        ));
    }

    let schema_result = if let Some(compiled) = options.compiled_schema {
        Some(compiled.validate_bytes(utf8_xml, &XmlSchemaValidationOptions::default()))
    } else if let Some(root_xsd) = options.root_schema_xml {
        if root_xsd.trim().is_empty() {
            None
        } else {
            let mut set = XmlSchemaSet::new();
            set.add_str(options.root_schema_target_namespace, None, root_xsd);
            let resolver_ref: Option<&dyn XmlSchemaResolver> = options
                .catalog_schema_resolver
                .map(|r| r as &dyn XmlSchemaResolver);
            let compile_opts = XmlSchemaCompilationOptions {
                resolver: resolver_ref,
                ..XmlSchemaCompilationOptions::default()
            };
            let compiled = set
                .compile(&compile_opts)
                .map_err(|err| Iso19115Error::new(Iso19115FailureKind::SchemaError, err.message))?;
            Some(compiled.validate_bytes(utf8_xml, &XmlSchemaValidationOptions::default()))
        }
    } else {
        None
    };

    let schematron_report = if let Some(custom) = options.custom_schematron {
        Some(
            custom
                .validate_document(document, &SchematronValidationOptions::default())
                .map_err(|err| {
                    Iso19115Error::new(Iso19115FailureKind::SchematronError, err.message)
                })?,
        )
    } else if options.run_inspire_schematron {
        let is_mdb_20 = document.root().namespace_uri().ends_with("/mdb/2.0");
        let built_in = inspire_schema_for(record.profile, is_mdb_20)?;
        Some(
            built_in
                .validate_document(document, &SchematronValidationOptions::default())
                .map_err(|err| {
                    Iso19115Error::new(Iso19115FailureKind::SchematronError, err.message)
                })?,
        )
    } else {
        None
    };

    Ok(Iso19115ValidationResult {
        record,
        issues,
        schema_result,
        schematron_report,
    })
}

fn is_valid_iso_date_or_datetime(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() == 10 {
        let is_date_shape = bytes.get(4) == Some(&b'-')
            && bytes.get(7) == Some(&b'-')
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
        if !is_date_shape {
            return false;
        }
        let synthetic = format!("{value}T00:00:00Z");
        return parse_xsd_datetime(&synthetic).is_ok();
    }

    bytes.len() >= 19
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && bytes.last() != Some(&b'z')
        && parse_xsd_datetime(value).is_ok()
}
