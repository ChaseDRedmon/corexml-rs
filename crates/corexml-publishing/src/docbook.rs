//! DocBook 5.1 / 5.2 offline XInclude expansion, `<assembly>` graph checks, and RELAX NG / NVDL
//! validation over `corexml-relaxng`.

use std::collections::HashSet;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_relaxng::{
    NvdlSchema, NvdlValidationOptions, NvdlValidationResult, RelaxNgCompilationOptions,
    RelaxNgSchema, RelaxNgValidationOptions, RelaxNgValidationResult,
};

use crate::error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
    resolve_relative_uri,
};

const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";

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

        let mut active = HashSet::new();
        active.insert(options.base_uri.clone());
        let mut included_count = 0usize;
        let expanded = expand_xinclude(
            utf8_xml,
            &options.base_uri,
            0,
            &resolver,
            options,
            &mut active,
            &mut included_count,
        )?;
        let expanded_bytes = expanded.into_bytes();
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
                validate_assembly_refs(doc.root(), &mut diagnostics)?;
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
        let nvdl_result = options
            .nvdl_schema
            .map(|n| n.validate_bytes(&expanded_bytes, &NvdlValidationOptions::default()));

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

fn expand_xinclude<F>(
    utf8_xml: &[u8],
    base_uri: &str,
    depth: usize,
    resolver: &F,
    options: &DocBookProcessOptions<'_>,
    active: &mut HashSet<String>,
    included_count: &mut usize,
) -> Result<String, PublishingError>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    let doc_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            allow_dtd: false,
            max_document_bytes: options.max_output_bytes,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: options.max_output_bytes,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(|e| {
        let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
            PublishingFailureKind::DtdProhibited
        } else {
            PublishingFailureKind::InvalidXml
        };
        PublishingError::new(kind, e.to_string(), Some(base_uri.to_owned()))
    })?;

    let mut out = String::new();
    serialize_with_xinclude(
        doc.root(),
        base_uri,
        depth,
        resolver,
        options,
        active,
        included_count,
        &mut out,
    )?;
    if out.len() > options.max_output_bytes {
        return Err(PublishingError::new(
            PublishingFailureKind::LimitExceeded,
            "Expanded DocBook document exceeded max_output_bytes.",
            Some(base_uri.to_owned()),
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn serialize_with_xinclude<F>(
    el: XmlElementView<'_>,
    base_uri: &str,
    depth: usize,
    resolver: &F,
    options: &DocBookProcessOptions<'_>,
    active: &mut HashSet<String>,
    included_count: &mut usize,
    out: &mut String,
) -> Result<(), PublishingError>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    if el.namespace_uri() == XINCLUDE_NS && el.local_name() == "include" {
        if depth >= options.max_include_depth {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DocBook xi:include exceeded max_include_depth.",
                Some(base_uri.to_owned()),
            ));
        }
        let href = el
            .attribute("href", "")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                PublishingError::new(
                    PublishingFailureKind::InvalidXml,
                    "xi:include is missing required href attribute.",
                    Some(base_uri.to_owned()),
                )
            })?;
        let target = resolve_relative_uri(base_uri, href)?;
        if !active.insert(target.clone()) {
            return Err(PublishingError::new(
                PublishingFailureKind::CycleDetected,
                "Cyclic xi:include reference detected.",
                Some(target),
            ));
        }
        *included_count = included_count.saturating_add(1);
        if *included_count > options.max_included_documents {
            active.remove(&target);
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DocBook xi:include count exceeded max_included_documents.",
                Some(target),
            ));
        }
        let bytes = resolver(&target).ok_or_else(|| {
            active.remove(&target);
            PublishingError::new(
                PublishingFailureKind::UnresolvedReference,
                format!("xi:include target '{target}' could not be resolved offline."),
                Some(target.clone()),
            )
        })?;
        let sub = expand_xinclude(
            &bytes,
            &target,
            depth.saturating_add(1),
            resolver,
            options,
            active,
            included_count,
        )?;
        active.remove(&target);
        out.push_str(&sub);
        return Ok(());
    }

    // If element contains no xi:include descendants, preserve its exact raw UTF-8 slice verbatim.
    if !el
        .descendants(false)
        .any(|d| d.namespace_uri() == XINCLUDE_NS && d.local_name() == "include")
        && let Ok(s) = std::str::from_utf8(el.raw_utf8_slice())
    {
        out.push_str(s);
        return Ok(());
    }

    // Otherwise emit open tag, recurse children, and emit close tag.
    let qname = if el.prefix().is_empty() {
        el.local_name().to_owned()
    } else {
        format!("{}:{}", el.prefix(), el.local_name())
    };
    out.push('<');
    out.push_str(&qname);
    for ns in el.namespace_decls() {
        if ns.prefix().is_empty() {
            out.push_str(&format!(r#" xmlns="{}""#, ns.uri()));
        } else {
            out.push_str(&format!(r#" xmlns:{}="{}""#, ns.prefix(), ns.uri()));
        }
    }
    for attr in el.attributes() {
        if attr.prefix().is_empty() {
            out.push_str(&format!(
                r#" {}="{}""#,
                attr.local_name(),
                escape_attr(attr.value())
            ));
        } else {
            out.push_str(&format!(
                r#" {}:{}="{}""#,
                attr.prefix(),
                attr.local_name(),
                escape_attr(attr.value())
            ));
        }
    }
    out.push('>');
    for child in el.child_elements() {
        serialize_with_xinclude(
            child,
            base_uri,
            depth,
            resolver,
            options,
            active,
            included_count,
            out,
        )?;
    }
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
    Ok(())
}

fn validate_assembly_refs(
    root: XmlElementView<'_>,
    diagnostics: &mut Vec<PublishingDiagnostic>,
) -> Result<(), PublishingError> {
    let mut resource_ids = HashSet::new();
    let mut seen_xml_ids = HashSet::new();

    for el in root.descendants(true) {
        if let Some(xml_id) = el.attribute("id", XML_NS_URI)
            && !xml_id.is_empty()
        {
            if !seen_xml_ids.insert(xml_id.to_owned()) {
                return Err(PublishingError::new(
                    PublishingFailureKind::DuplicateDefinition,
                    format!("Duplicate xml:id '{xml_id}' in DocBook assembly."),
                    Some(xml_id.to_owned()),
                ));
            }
            if el.local_name() == "resource" {
                resource_ids.insert(xml_id.to_owned());
            }
        }
    }

    for el in root.descendants(false) {
        if (el.local_name() == "structure" || el.local_name() == "module")
            && let Some(rref) = el.attribute("resourceref", "")
            && !resource_ids.contains(rref)
        {
            diagnostics.push(PublishingDiagnostic::new(
                PublishingDiagnosticSeverity::Error,
                "DOCBOOK_UNRESOLVED_RESOURCEREF",
                format!("Assembly resourceref '{rref}' does not match any <resource xml:id>."),
                Some(rref.to_owned()),
            ));
        }
    }
    Ok(())
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
