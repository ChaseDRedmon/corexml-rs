//! DocBook 5.1 / 5.2 offline XInclude expansion, `<assembly>` graph checks, and RELAX NG / NVDL
//! validation over `corexml-relaxng`.

use std::collections::HashSet;
use std::fmt;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::{
    Utf8XmlReaderOptions, XINCLUDE_CYCLE_MESSAGE, XINCLUDE_UNRESOLVED_MESSAGE, XmlIncludeOptions,
    XmlIncludeProcessor, XmlIncludeRequest, XmlIncludeResolver, XmlIncludeResource,
    XmlProcessingFailureKind,
};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_relaxng::{
    NvdlSchema, NvdlValidationOptions, NvdlValidationResult, RelaxNgCompilationOptions,
    RelaxNgSchema, RelaxNgSeverity, RelaxNgValidationOptions, RelaxNgValidationResult,
};

use crate::error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
    resolve_virtual_reference,
};

/// DocBook 5.x XML namespace URI.
pub const DOCBOOK_NAMESPACE: &str = "http://docbook.org/ns/docbook";

/// Clean-room minimal DocBook 5.1/5.2 RELAX NG compact schema (`.rnc`).
pub const MINIMAL_DOCBOOK_COMPACT_SCHEMA: &str = r#"default namespace = "http://docbook.org/ns/docbook"
namespace xml = "http://www.w3.org/XML/1998/namespace"
namespace xlink = "http://www.w3.org/1999/xlink"

start = book | article | chapter | section | assembly

commonAttrs =
  attribute xml:id { text }?,
  attribute xml:lang { text }?,
  attribute xml:base { text }?,
  attribute version { text }?,
  attribute role { text }?

book = element book { commonAttrs, info?, title?, (chapter | section | para)* }
article = element article { commonAttrs, info?, title?, (section | para)* }
chapter = element chapter { commonAttrs, info?, title?, (section | para)* }
section = element section { commonAttrs, info?, title?, (section | para)* }
info = element info { commonAttrs, (title | element author { text } | element subtitle { text } | element pubdate { text })* }
title = element title { commonAttrs, text }
para = element para { commonAttrs, (text | element emphasis { text } | element link { attribute xlink:href { text }, text })* }

assembly = element assembly { commonAttrs, resources*, structure+ }
resources = element resources {
  commonAttrs,
  element resource {
    commonAttrs,
    attribute fileref { text }?,
    attribute description { text }?,
    text
  }*
}
structure = element structure {
  commonAttrs,
  attribute resourceref { text }?,
  module+
}
module = element module {
  commonAttrs,
  attribute resourceref { text }?,
  attribute renderas { text }?,
  module*
}"#;

/// Options controlling [`DocBookAssemblyProcessor::process`].
#[derive(Debug)]
pub struct DocBookProcessOptions<'a> {
    /// Logical base URI for resolving relative `xi:include/@href` paths.
    pub base_uri: String,
    /// Maximum nested `xi:include` depth (default 8).
    pub max_include_depth: usize,
    /// Maximum included documents expanded (default 64).
    pub max_included_documents: usize,
    /// Maximum expanded UTF-8 byte length (default 16 MiB).
    pub max_output_bytes: usize,
    /// Validate `<assembly>` `xml:id` uniqueness and `resourceref` references (default `true`).
    pub validate_assembly_references: bool,
    /// Optional RELAX NG schema override (uses [`MINIMAL_DOCBOOK_COMPACT_SCHEMA`] when `None`).
    pub relaxng_schema: Option<&'a RelaxNgSchema>,
    /// Optional NVDL schema to run alongside RELAX NG.
    pub nvdl_schema: Option<&'a NvdlSchema>,
}

impl Default for DocBookProcessOptions<'_> {
    fn default() -> Self {
        Self {
            base_uri: "document.xml".to_owned(),
            max_include_depth: 8,
            max_included_documents: 64,
            max_output_bytes: 16 * 1024 * 1024,
            validate_assembly_references: true,
            relaxng_schema: None,
            nvdl_schema: None,
        }
    }
}

/// Result returned by [`DocBookAssemblyProcessor::process`].
#[derive(Debug)]
pub struct DocBookProcessResult {
    /// `true` when zero error diagnostics occurred and schema validations passed.
    pub is_valid: bool,
    /// Expanded UTF-8 DocBook XML bytes.
    pub expanded_utf8_bytes: Vec<u8>,
    /// RELAX NG validation result, if executed.
    pub relaxng_result: Option<RelaxNgValidationResult>,
    /// NVDL validation result, if executed.
    pub nvdl_result: Option<NvdlValidationResult>,
    /// Collected diagnostics.
    pub diagnostics: Vec<PublishingDiagnostic>,
}

/// Offline DocBook 5.1/5.2 XInclude, assembly, and RELAX NG/NVDL processor.
#[derive(Debug, Clone, Copy, Default)]
pub struct DocBookAssemblyProcessor;

impl DocBookAssemblyProcessor {
    /// Compiles [`MINIMAL_DOCBOOK_COMPACT_SCHEMA`] using `corexml-relaxng`.
    pub fn default_relaxng_schema() -> Result<RelaxNgSchema, PublishingError> {
        RelaxNgSchema::compile_compact_str(
            MINIMAL_DOCBOOK_COMPACT_SCHEMA,
            &RelaxNgCompilationOptions::default(),
        )
        .map_err(|e| {
            PublishingError::new(PublishingFailureKind::InvalidProfile, e.to_string(), None)
        })
    }

    /// Convenience wrapper over [`Self::process`] backed by an offline
    /// [`CatalogRestrictedResolver`].
    pub fn process_with_catalog(
        utf8_xml: &[u8],
        catalog_resolver: &CatalogRestrictedResolver,
        options: &DocBookProcessOptions<'_>,
    ) -> Result<DocBookProcessResult, PublishingError> {
        Self::process(
            utf8_xml,
            |key| match catalog_resolver.resolve_uri_or_system_bytes(key) {
                Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) => Some(buf.to_vec()),
                _ => None,
            },
            options,
        )
    }

    /// Expands offline `xi:include` directives, checks `<assembly>` references, and validates
    /// against RELAX NG (and optional NVDL).
    pub fn process<F>(
        utf8_xml: &[u8],
        resolver: F,
        options: &DocBookProcessOptions<'_>,
    ) -> Result<DocBookProcessResult, PublishingError>
    where
        F: Fn(&str) -> Option<Vec<u8>>,
    {
        if utf8_xml.len() > options.max_output_bytes {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DocBook input exceeds max_output_bytes.",
                Some(options.base_uri.clone()),
            ));
        }

        let adapter = FnIncludeResolver(&resolver);
        let include_opts = XmlIncludeOptions {
            resolver: Some(&adapter),
            base_uri: options.base_uri.clone(),
            max_include_depth: options.max_include_depth.clamp(1, 256),
            max_included_documents: options.max_included_documents.clamp(1, 4096),
            max_resource_bytes: options.max_output_bytes,
            max_total_input_bytes: options.max_output_bytes,
            max_output_bytes: options.max_output_bytes,
            ..XmlIncludeOptions::default()
        };
        let expanded_buf =
            XmlIncludeProcessor::process_bytes(utf8_xml, &include_opts).map_err(|e| {
                let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
                    PublishingFailureKind::DtdProhibited
                } else if e.message == XINCLUDE_CYCLE_MESSAGE {
                    PublishingFailureKind::CycleDetected
                } else if e.message == XINCLUDE_UNRESOLVED_MESSAGE {
                    PublishingFailureKind::UnresolvedReference
                } else if matches!(
                    e.kind,
                    XmlProcessingFailureKind::MaxSizeExceeded
                        | XmlProcessingFailureKind::MaxDepthExceeded
                ) {
                    PublishingFailureKind::LimitExceeded
                } else {
                    PublishingFailureKind::InvalidXml
                };
                PublishingError::new(kind, e.to_string(), Some(options.base_uri.clone()))
            })?;
        let expanded_bytes = expanded_buf.as_slice().to_vec();
        let mut diagnostics = Vec::new();

        if options.validate_assembly_references {
            let doc_opts = XmlDocumentOptions {
                reader_options: Utf8XmlReaderOptions {
                    allow_dtd: false,
                    max_document_bytes: options.max_output_bytes,
                    ..Utf8XmlReaderOptions::default()
                },
                max_document_bytes: options.max_output_bytes,
                ..XmlDocumentOptions::default()
            };
            let doc = XmlDocument::parse(&expanded_bytes, doc_opts).map_err(|e| {
                PublishingError::new(PublishingFailureKind::InvalidXml, e.to_string(), None)
            })?;
            if doc.root().local_name() == "assembly" {
                validate_assembly_refs(doc.root(), &options.base_uri, &resolver, &mut diagnostics)?;
            }
        }

        let default_schema;
        let rng = match options.relaxng_schema {
            Some(s) => s,
            None => {
                default_schema = Self::default_relaxng_schema()?;
                &default_schema
            }
        };
        let relaxng_result =
            rng.validate_bytes(&expanded_bytes, &RelaxNgValidationOptions::default());
        for d in &relaxng_result.diagnostics {
            let sev = if d.severity == RelaxNgSeverity::Error {
                PublishingDiagnosticSeverity::Error
            } else {
                PublishingDiagnosticSeverity::Warning
            };
            diagnostics.push(PublishingDiagnostic::new(
                sev,
                format!("DOCBOOK_RNG_{:?}", d.error_code),
                d.message.clone(),
                (!d.path.is_empty()).then(|| d.path.clone()),
            ));
        }

        let nvdl_result = options.nvdl_schema.map(|n| {
            let nr = n.validate_bytes(&expanded_bytes, &NvdlValidationOptions::default());
            for d in &nr.diagnostics {
                let sev = if d.severity == RelaxNgSeverity::Error {
                    PublishingDiagnosticSeverity::Error
                } else {
                    PublishingDiagnosticSeverity::Warning
                };
                diagnostics.push(PublishingDiagnostic::new(
                    sev,
                    format!("DOCBOOK_NVDL_{}", d.code),
                    d.message.clone(),
                    (!d.path.is_empty()).then(|| d.path.clone()),
                ));
            }
            nr
        });

        let has_err = diagnostics
            .iter()
            .any(|d| d.severity == PublishingDiagnosticSeverity::Error);
        let rng_ok = relaxng_result.is_valid;
        let nvdl_ok = nvdl_result.as_ref().is_none_or(|n| n.is_valid);

        Ok(DocBookProcessResult {
            is_valid: !has_err && rng_ok && nvdl_ok,
            expanded_utf8_bytes: expanded_bytes,
            relaxng_result: Some(relaxng_result),
            nvdl_result,
            diagnostics,
        })
    }
}

struct FnIncludeResolver<'a, F>(&'a F);

impl<F> fmt::Debug for FnIncludeResolver<'_, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FnIncludeResolver(..)")
    }
}

impl<F> XmlIncludeResolver for FnIncludeResolver<'_, F>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    fn resolve(&self, request: &XmlIncludeRequest) -> Option<XmlIncludeResource> {
        let bytes = (self.0)(&request.resolved_uri)?;
        Some(XmlIncludeResource::from_bytes(&bytes).with_resolved_uri(request.resolved_uri.clone()))
    }
}

fn validate_assembly_refs<F>(
    root: XmlElementView<'_>,
    base_uri: &str,
    resolver: &F,
    diagnostics: &mut Vec<PublishingDiagnostic>,
) -> Result<(), PublishingError>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    let mut resource_ids = HashSet::new();
    let mut seen_xml_ids = HashSet::new();

    for el in root.descendants(true) {
        if let Some(xml_id) = el.attribute("id", XML_NS_URI)
            && !xml_id.is_empty()
            && !seen_xml_ids.insert(xml_id.to_owned())
        {
            return Err(PublishingError::new(
                PublishingFailureKind::DuplicateDefinition,
                format!("Duplicate xml:id '{xml_id}' in DocBook assembly."),
                Some(xml_id.to_owned()),
            ));
        }
    }

    for resources_el in root.child_elements() {
        if resources_el.local_name() != "resources"
            || resources_el.namespace_uri() != DOCBOOK_NAMESPACE
        {
            continue;
        }
        for res in resources_el.child_elements() {
            if res.local_name() != "resource" || res.namespace_uri() != DOCBOOK_NAMESPACE {
                continue;
            }
            let Some(xml_id) = res
                .attribute("id", XML_NS_URI)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                diagnostics.push(PublishingDiagnostic::new(
                    PublishingDiagnosticSeverity::Error,
                    "DOCBOOK_ASSEMBLY_MISSING_ID",
                    "Assembly <resource> is missing required xml:id.",
                    None,
                ));
                continue;
            };
            resource_ids.insert(xml_id.to_owned());

            if let Some(fileref) = res
                .attribute("fileref", "")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match resolve_virtual_reference(Some(base_uri), fileref) {
                    Ok((norm, _)) => {
                        if resolver(&norm).is_none() {
                            diagnostics.push(PublishingDiagnostic::new(
                                PublishingDiagnosticSeverity::Error,
                                "DOCBOOK_ASSEMBLY_MISSING_RESOURCE",
                                format!(
                                    "Assembly resource '{xml_id}' fileref '{fileref}' could not be resolved offline."
                                ),
                                Some(xml_id.to_owned()),
                            ));
                        }
                    }
                    Err(e) => {
                        diagnostics.push(PublishingDiagnostic::new(
                            PublishingDiagnosticSeverity::Error,
                            format!("DOCBOOK_ASSEMBLY_{:?}", e.kind),
                            format!("Invalid resource fileref '{fileref}': {}", e.message),
                            Some(xml_id.to_owned()),
                        ));
                    }
                }
            }
        }
    }

    for structure in root.child_elements() {
        if structure.local_name() != "structure" || structure.namespace_uri() != DOCBOOK_NAMESPACE {
            continue;
        }
        let mut active_stack = HashSet::new();
        validate_module_refs(structure, &resource_ids, &mut active_stack, 0, diagnostics);
    }
    Ok(())
}

fn validate_module_refs(
    parent: XmlElementView<'_>,
    resource_ids: &HashSet<String>,
    active_stack: &mut HashSet<String>,
    depth: usize,
    diagnostics: &mut Vec<PublishingDiagnostic>,
) {
    if depth > 64 {
        diagnostics.push(PublishingDiagnostic::new(
            PublishingDiagnosticSeverity::Error,
            "DOCBOOK_ASSEMBLY_DEPTH",
            "Assembly <module> nesting exceeded depth 64.",
            None,
        ));
        return;
    }

    let res_ref = parent
        .attribute("resourceref", "")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut pushed = false;
    if let Some(rref) = res_ref {
        if !resource_ids.contains(rref) {
            diagnostics.push(PublishingDiagnostic::new(
                PublishingDiagnosticSeverity::Error,
                "DOCBOOK_UNRESOLVED_RESOURCEREF",
                format!("Assembly resourceref '{rref}' does not match any <resource xml:id>."),
                Some(rref.to_owned()),
            ));
        } else if !active_stack.insert(rref.to_owned()) {
            diagnostics.push(PublishingDiagnostic::new(
                PublishingDiagnosticSeverity::Error,
                "DOCBOOK_ASSEMBLY_CYCLE",
                format!("Cyclic assembly resourceref involving '{rref}'."),
                Some(rref.to_owned()),
            ));
            return;
        } else {
            pushed = true;
        }
    }

    for child in parent.child_elements() {
        if child.local_name() == "module" && child.namespace_uri() == DOCBOOK_NAMESPACE {
            validate_module_refs(
                child,
                resource_ids,
                active_stack,
                depth.saturating_add(1),
                diagnostics,
            );
        }
    }

    if pushed && let Some(rref) = res_ref {
        active_stack.remove(rref);
    }
}
