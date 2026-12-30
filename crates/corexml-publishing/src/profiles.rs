//! Clean-room offline scholarly publishing profile validators for JATS 1.4, BITS 2.2,
//! Crossref 5.5.0, and DataCite 4.6 over `corexml-schematron`, `corexml-xpath2`, and opt-in
//! `corexml-dtd-infoset`.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_dtd_infoset::{
    CatalogJailedDtdResolver, DtdInfosetOptions, DtdInfosetReader, DtdNamedEntityTable,
    ExternalDtdResolver,
};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronFindingKind, SchematronReport, SchematronSchema,
    SchematronSeverity, SchematronValidationOptions,
};
use corexml_xpath2::XPath2SchematronQueryBinding;

use crate::error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
};

const CROSSREF_NS: &str = "http://www.crossref.org/schema/5.5.0";
const DATACITE_NS: &str = "http://datacite.org/schema/kernel-4";

const JATS_14_SCH: &str = r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <pattern id="jats-1-4-core">
    <rule context="article">
      <assert id="jats-dtd-version" test="not(@dtd-version) or @dtd-version eq '1.4'">JATS dtd-version must be '1.4' when specified.</assert>
      <assert id="jats-front" test="exists(front/article-meta)">JATS article requires front/article-meta.</assert>
      <assert id="jats-title" test="normalize-space(string(front/article-meta/title-group/article-title)) ne ''">JATS article requires non-empty article-title.</assert>
      <assert id="jats-body" test="exists(body)">JATS article requires a body element.</assert>
      <assert id="jats-doi-format" test="every $d in front/article-meta/article-id[@pub-id-type eq 'doi'] satisfies matches(normalize-space(string($d)), '^10\.[0-9]{4,9}/.+$')">JATS DOI article-id must match ^10.\d{4,9}/.+.</assert>
    </rule>
  </pattern>
</schema>"#;

const BITS_22_SCH: &str = r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <pattern id="bits-2-2-core">
    <rule context="book">
      <assert id="bits-dtd-version" test="not(@dtd-version) or @dtd-version eq '2.2'">BITS dtd-version must be '2.2' when specified.</assert>
      <assert id="bits-meta" test="exists(book-meta)">BITS book requires book-meta.</assert>
      <assert id="bits-title" test="normalize-space(string(book-meta/book-title-group/book-title)) ne ''">BITS book requires non-empty book-title.</assert>
      <assert id="bits-body" test="exists(book-body)">BITS book requires book-body.</assert>
    </rule>
  </pattern>
</schema>"#;

const CROSSREF_550_SCH: &str = r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <ns prefix="cr" uri="http://www.crossref.org/schema/5.5.0"/>
  <pattern id="crossref-5-5-0-core">
    <rule context="cr:doi_batch">
      <assert id="cr-version" test="@version eq '5.5.0'">Crossref doi_batch @version must be '5.5.0'.</assert>
      <assert id="cr-batch-id" test="normalize-space(string(cr:head/cr:doi_batch_id)) ne ''">Crossref head/doi_batch_id is required.</assert>
      <assert id="cr-timestamp" test="matches(normalize-space(string(cr:head/cr:timestamp)), '^[0-9]{8,20}$')">Crossref head/timestamp must be numeric (8-20 digits).</assert>
      <assert id="cr-depositor-name" test="normalize-space(string(cr:head/cr:depositor/cr:depositor_name)) ne ''">Crossref depositor_name is required.</assert>
      <assert id="cr-depositor-email" test="matches(normalize-space(string(cr:head/cr:depositor/cr:email_address)), '^[^@\s]+@[^@\s]+\.[^@\s]+$')">Crossref depositor email_address must be syntactically valid.</assert>
      <assert id="cr-body" test="exists(cr:body)">Crossref doi_batch requires a body element.</assert>
      <assert id="cr-doi-format" test="every $d in cr:body//cr:doi satisfies matches(normalize-space(string($d)), '^10\.[0-9]{4,9}/.+$')">Crossref DOI elements must match ^10.\d{4,9}/.+.</assert>
    </rule>
  </pattern>
</schema>"#;

const DATACITE_46_SCH: &str = r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron" queryBinding="xpath2">
  <ns prefix="dc" uri="http://datacite.org/schema/kernel-4"/>
  <pattern id="datacite-4-6-core">
    <rule context="dc:resource">
      <assert id="dc-doi" test="exists(dc:identifier[@identifierType eq 'DOI']) and matches(normalize-space(string(dc:identifier[@identifierType eq 'DOI'][1])), '^10\.[0-9]{4,9}/.+$')">DataCite resource requires a valid DOI identifier.</assert>
      <assert id="dc-creator" test="exists(dc:creators/dc:creator[normalize-space(string(dc:creatorName)) ne ''])">DataCite resource requires at least one creatorName.</assert>
      <assert id="dc-title" test="exists(dc:titles/dc:title[normalize-space(string(.)) ne ''])">DataCite resource requires at least one non-empty title.</assert>
      <assert id="dc-publisher" test="normalize-space(string(dc:publisher)) ne ''">DataCite resource requires a non-empty publisher.</assert>
      <assert id="dc-pubyear" test="matches(normalize-space(string(dc:publicationYear)), '^[1-9][0-9]{3}$')">DataCite publicationYear must be a valid 4-digit year (1000-9999).</assert>
      <assert id="dc-restype" test="normalize-space(string(dc:resourceType/@resourceTypeGeneral)) ne ''">DataCite resourceType/@resourceTypeGeneral is required.</assert>
    </rule>
  </pattern>
</schema>"#;

/// Scholarly publishing XML profile identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishingProfileKind {
    /// NISO JATS 1.4 journal article profile.
    Jats14,
    /// NISO BITS 2.2 book interchange profile.
    Bits22,
    /// Crossref 5.5.0 deposit schema profile.
    Crossref550,
    /// DataCite 4.6 metadata kernel profile.
    DataCite46,
}

/// Result returned by [`PublishingProfileValidator`].
#[derive(Debug)]
pub struct PublishingProfileValidationResult {
    /// Validated profile kind.
    pub profile: PublishingProfileKind,
    /// `true` when zero errors occurred and Schematron passed.
    pub is_valid: bool,
    /// Underlying ISO Schematron (XPath 2.0) validation report.
    pub schematron_report: SchematronReport,
    /// Collected profile diagnostics.
    pub diagnostics: Vec<PublishingDiagnostic>,
}

/// Offline scholarly publishing profile validator for JATS 1.4, BITS 2.2, Crossref 5.5.0, and
/// DataCite 4.6.
#[derive(Debug, Clone, Copy, Default)]
pub struct PublishingProfileValidator;

impl PublishingProfileValidator {
    /// Validates UTF-8 XML against `profile` with DTDs prohibited.
    pub fn validate(
        utf8_xml: &[u8],
        profile: PublishingProfileKind,
        override_schematron: Option<&SchematronSchema>,
        max_document_bytes: usize,
    ) -> Result<PublishingProfileValidationResult, PublishingError> {
        let opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: 128,
                max_document_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, opts).map_err(|e| {
            let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
                PublishingFailureKind::DtdProhibited
            } else {
                PublishingFailureKind::InvalidXml
            };
            PublishingError::new(kind, e.to_string(), None)
        })?;
        Self::validate_document(&doc, profile, override_schematron)
    }

    /// Validates an already-parsed [`XmlDocument`] against `profile`, enforcing expected root
    /// element/namespace and duplicate-ID/DOI checks before running Schematron assertions.
    pub fn validate_document(
        document: &XmlDocument,
        profile: PublishingProfileKind,
        override_schematron: Option<&SchematronSchema>,
    ) -> Result<PublishingProfileValidationResult, PublishingError> {
        let mut diagnostics = Vec::new();
        let root = document.root();

        match profile {
            PublishingProfileKind::Jats14 => {
                if root.local_name() != "article" {
                    diagnostics.push(PublishingDiagnostic::new(
                        PublishingDiagnosticSeverity::Error,
                        "PUB_JATS_INVALID_ROOT",
                        format!(
                            "Expected <article> root for JATS 1.4, found '{}'.",
                            root.local_name()
                        ),
                        None,
                    ));
                }
                check_duplicate_ids(root, &mut diagnostics);
            }
            PublishingProfileKind::Bits22 => {
                if root.local_name() != "book" {
                    diagnostics.push(PublishingDiagnostic::new(
                        PublishingDiagnosticSeverity::Error,
                        "PUB_BITS_INVALID_ROOT",
                        format!(
                            "Expected <book> root for BITS 2.2, found '{}'.",
                            root.local_name()
                        ),
                        None,
                    ));
                }
                check_duplicate_ids(root, &mut diagnostics);
            }
            PublishingProfileKind::Crossref550 => {
                if root.local_name() != "doi_batch" || root.namespace_uri() != CROSSREF_NS {
                    diagnostics.push(PublishingDiagnostic::new(
                        PublishingDiagnosticSeverity::Error,
                        "PUB_CROSSREF_INVALID_ROOT",
                        format!(
                            "Expected <doi_batch xmlns='{CROSSREF_NS}'>, found '{}' ({}).",
                            root.local_name(),
                            root.namespace_uri()
                        ),
                        None,
                    ));
                }
                check_duplicate_dois(root, CROSSREF_NS, "doi", &mut diagnostics);
            }
            PublishingProfileKind::DataCite46 => {
                if root.local_name() != "resource" || root.namespace_uri() != DATACITE_NS {
                    diagnostics.push(PublishingDiagnostic::new(
                        PublishingDiagnosticSeverity::Error,
                        "PUB_DATACITE_INVALID_ROOT",
                        format!(
                            "Expected <resource xmlns='{DATACITE_NS}'>, found '{}' ({}).",
                            root.local_name(),
                            root.namespace_uri()
                        ),
                        None,
                    ));
                }
            }
        }

        let cached;
        let schema = match override_schematron {
            Some(s) => s,
            None => {
                cached = compiled_profile_schema(profile)?;
                cached.as_ref()
            }
        };
        let report = schema
            .validate_document(document, &SchematronValidationOptions::default())
            .map_err(|e| {
                PublishingError::new(PublishingFailureKind::InvalidProfile, e.to_string(), None)
            })?;
        for f in &report.findings {
            if f.kind != SchematronFindingKind::FailedAssert {
                continue;
            }
            let sev = if f.severity == SchematronSeverity::Error {
                PublishingDiagnosticSeverity::Error
            } else {
                PublishingDiagnosticSeverity::Warning
            };
            diagnostics.push(PublishingDiagnostic::new(
                sev,
                f.assertion_id.as_deref().unwrap_or("SCHEMATRON"),
                f.message.clone(),
                Some(f.location.clone()),
            ));
        }
        let is_valid = report.is_valid
            && !diagnostics
                .iter()
                .any(|d| d.severity == PublishingDiagnosticSeverity::Error);
        Ok(PublishingProfileValidationResult {
            profile,
            is_valid,
            schematron_report: report,
            diagnostics,
        })
    }

    /// Validates a JATS 1.4 article using opt-in catalog-jailed DTD entity expansion (for
    /// MathML/JATS named character entities) with strict entity-expansion caps.
    pub fn validate_jats_with_catalog_dtd(
        utf8_xml: &[u8],
        dtd_resolver: Option<Arc<CatalogJailedDtdResolver>>,
        override_schematron: Option<&SchematronSchema>,
        max_document_bytes: usize,
        max_characters_from_entities: usize,
    ) -> Result<PublishingProfileValidationResult, PublishingError> {
        let ext: Option<Arc<dyn ExternalDtdResolver>> =
            dtd_resolver.map(|r| r as Arc<dyn ExternalDtdResolver>);
        let dtd_opts = DtdInfosetOptions {
            allow_internal_subset: true,
            external_dtd_resolver: ext,
            named_entity_table: Some(Arc::new(DtdNamedEntityTable::mathml_and_jats().clone())),
            max_characters_in_document: max_document_bytes,
            max_characters_from_entities,
            max_output_bytes: max_document_bytes,
            max_depth: 128,
            ..DtdInfosetOptions::default()
        };
        let parsed = DtdInfosetReader::parse_bytes(utf8_xml, &dtd_opts).map_err(|e| {
            PublishingError::new(PublishingFailureKind::InvalidXml, e.to_string(), None)
        })?;
        Self::validate_document(
            parsed.document(),
            PublishingProfileKind::Jats14,
            override_schematron,
        )
    }
}

fn check_duplicate_ids(root: XmlElementView<'_>, diagnostics: &mut Vec<PublishingDiagnostic>) {
    let mut seen = HashSet::new();
    for el in root.descendants(true) {
        if let Some(id) = el.attribute("id", "")
            && !id.is_empty()
            && !seen.insert(id.to_owned())
        {
            diagnostics.push(PublishingDiagnostic::new(
                PublishingDiagnosticSeverity::Error,
                "PUB_DUPLICATE_ID",
                format!("Duplicate id attribute '{id}'."),
                Some(id.to_owned()),
            ));
        }
    }
}

fn check_duplicate_dois(
    root: XmlElementView<'_>,
    ns_uri: &str,
    local_name: &str,
    diagnostics: &mut Vec<PublishingDiagnostic>,
) {
    let mut seen = HashSet::new();
    for el in root.descendants(false) {
        if el.namespace_uri() == ns_uri && el.local_name() == local_name {
            let owned = el.inner_text();
            let doi = owned.as_str().trim();
            if !doi.is_empty() && !seen.insert(doi.to_ascii_lowercase()) {
                diagnostics.push(PublishingDiagnostic::new(
                    PublishingDiagnosticSeverity::Error,
                    "PUB_CROSSREF_DUPLICATE_DOI",
                    format!("Duplicate DOI '{doi}' in Crossref batch."),
                    Some(doi.to_owned()),
                ));
            }
        }
    }
}

fn compiled_profile_schema(
    profile: PublishingProfileKind,
) -> Result<Arc<SchematronSchema>, PublishingError> {
    static JATS: OnceLock<Result<Arc<SchematronSchema>, String>> = OnceLock::new();
    static BITS: OnceLock<Result<Arc<SchematronSchema>, String>> = OnceLock::new();
    static CROSSREF: OnceLock<Result<Arc<SchematronSchema>, String>> = OnceLock::new();
    static DATACITE: OnceLock<Result<Arc<SchematronSchema>, String>> = OnceLock::new();

    let (slot, src) = match profile {
        PublishingProfileKind::Jats14 => (&JATS, JATS_14_SCH),
        PublishingProfileKind::Bits22 => (&BITS, BITS_22_SCH),
        PublishingProfileKind::Crossref550 => (&CROSSREF, CROSSREF_550_SCH),
        PublishingProfileKind::DataCite46 => (&DATACITE, DATACITE_46_SCH),
    };
    let res = slot.get_or_init(|| {
        let opts = SchematronCompilationOptions {
            query_binding: Some(Arc::new(XPath2SchematronQueryBinding::default())),
            ..SchematronCompilationOptions::default()
        };
        SchematronSchema::compile(src.as_bytes(), &opts)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    });
    res.clone()
        .map_err(|e| PublishingError::new(PublishingFailureKind::InvalidProfile, e, None))
}
