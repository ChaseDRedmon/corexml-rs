//! Fail-closed SVG 1.1 (2e) / SVG 2 sanitizer enforcing DTD/root/XML-1.1/duplicate-id checks,
//! `<style>` & inline CSS sanitization, `<use>` DAG cycle/expansion-bomb protection, subtree
//! dropping, and single-path `Utf8XmlWriter` output.

use std::collections::HashSet;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlDomNodeKind, XmlElementView};

use crate::allowlist::{
    ALLOWED_XLINK_ATTRIBUTES, ALLOWED_XML_ATTRIBUTES, default_allowed_attributes_set,
    default_allowed_css_properties_set, default_allowed_elements_set, is_event_handler_attribute,
    is_explicitly_forbidden_element, is_url_bearing_attribute,
};
use crate::css_uri::{
    sanitize_css_declarations, sanitize_css_stylesheet, sanitize_uri,
    validate_url_bearing_attribute_value,
};
use crate::error::{SvgSanitizationError, SvgSanitizationFailureKind};
use crate::options::{
    FindingRecorder, SvgSanitizationFindingKind, SvgSanitizationReport, SvgSanitizerConfig,
    SvgSanitizerOptions,
};
use crate::use_graph::SvgUseGraphValidator;

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// Immutable, thread-safe, fail-closed SVG sanitizer snapshotting [`SvgSanitizerConfig`].
#[derive(Debug, Clone)]
pub struct SvgSanitizer {
    options: SvgSanitizerOptions,
    strip_comments: bool,
    strip_processing_instructions: bool,
    allow_external_links: bool,
    allow_style_element: bool,
    max_findings: usize,
    allowed_elements: HashSet<String>,
    allowed_attributes: HashSet<String>,
    allowed_css_properties: HashSet<String>,
}

impl Default for SvgSanitizer {
    fn default() -> Self {
        Self::new(SvgSanitizerConfig::default())
    }
}

impl SvgSanitizer {
    /// Constructs a new [`SvgSanitizer`] by snapshotting `config`.
    #[must_use]
    pub fn new(config: SvgSanitizerConfig) -> Self {
        let allowed_elements = config
            .allowed_elements
            .unwrap_or_else(default_allowed_elements_set);
        let allowed_attributes = config
            .allowed_attributes
            .unwrap_or_else(default_allowed_attributes_set);
        let allowed_css_properties = config
            .allowed_css_properties
            .map(|set| set.into_iter().map(|s| s.to_ascii_lowercase()).collect())
            .unwrap_or_else(default_allowed_css_properties_set);
        Self {
            options: config.options,
            strip_comments: config.strip_comments,
            strip_processing_instructions: config.strip_processing_instructions,
            allow_external_links: config.allow_external_links,
            allow_style_element: config.allow_style_element,
            max_findings: config.max_findings,
            allowed_elements,
            allowed_attributes,
            allowed_css_properties,
        }
    }

    /// Constructs a new [`SvgSanitizer`] from [`SvgSanitizerOptions`].
    #[must_use]
    pub fn from_options(options: SvgSanitizerOptions) -> Self {
        Self::new(SvgSanitizerConfig::from(options))
    }

    /// Sanitizes an untrusted UTF-8 SVG document fail-closed, returning the sanitized SVG bytes in
    /// zero-on-drop memory along with a detailed [`SvgSanitizationReport`].
    pub fn sanitize(
        &self,
        utf8_svg: &[u8],
    ) -> Result<(ScrubbedBuf, SvgSanitizationReport), SvgSanitizationError> {
        if utf8_svg.is_empty() {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::InvalidXml,
                "CXML_SVG_EMPTY",
            ));
        }
        if utf8_svg.len() > self.options.max_input_bytes {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::LimitExceeded,
                "CXML_SVG_LIMIT_BYTES",
            ));
        }

        let reader_options = Utf8XmlReaderOptions {
            max_depth: self.options.max_depth,
            max_document_bytes: self.options.max_input_bytes,
            max_attributes_per_element: self.options.max_attributes_per_element,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        };

        // Pre-scan with Utf8XmlReader to reject XML 1.1 declarations / DTDs and record
        // stripped comments, processing instructions, and XML declarations.
        let mut report = SvgSanitizationReport::default();
        let mut findings = FindingRecorder::new(self.max_findings);
        let mut scanner = Utf8XmlReader::new(utf8_svg, reader_options)?;
        while let Some(ev) = scanner.read_event()? {
            match ev {
                XmlEvent::XmlDeclaration(decl) => {
                    if decl.version == "1.1" {
                        return Err(SvgSanitizationError::new(
                            SvgSanitizationFailureKind::InvalidXml,
                            "CXML_SVG_XML11_UNSUPPORTED",
                        ));
                    }
                    findings.record(
                        SvgSanitizationFindingKind::XmlDeclarationStripped,
                        "xml",
                        "Normalized to UTF-8 without XML declaration.",
                    );
                }
                XmlEvent::Comment(_) => {
                    if self.strip_comments {
                        report.stripped_comments = report.stripped_comments.saturating_add(1);
                        report.removed_comments_or_pis =
                            report.removed_comments_or_pis.saturating_add(1);
                        findings.record(
                            SvgSanitizationFindingKind::CommentStripped,
                            "#comment",
                            "XML comments are stripped.",
                        );
                    }
                }
                XmlEvent::ProcessingInstruction { target, .. } => {
                    let is_stylesheet_pi = target.eq_ignore_ascii_case("xml-stylesheet");
                    if self.strip_processing_instructions || is_stylesheet_pi {
                        report.stripped_processing_instructions =
                            report.stripped_processing_instructions.saturating_add(1);
                        report.removed_comments_or_pis =
                            report.removed_comments_or_pis.saturating_add(1);
                        findings.record(
                            SvgSanitizationFindingKind::ProcessingInstructionStripped,
                            &target,
                            if is_stylesheet_pi {
                                "xml-stylesheet processing instruction is always stripped."
                            } else {
                                "Processing instructions are stripped."
                            },
                        );
                    }
                }
                _ => {}
            }
        }

        let doc = XmlDocument::parse(
            utf8_svg,
            XmlDocumentOptions {
                reader_options,
                max_document_bytes: self.options.max_input_bytes,
                max_rows: 131_072,
                ..XmlDocumentOptions::default()
            },
        )?;
        let root = doc.root();
        let root_had_empty_ns = root.namespace_uri().is_empty();
        if root.local_name() != "svg" || (!root_had_empty_ns && root.namespace_uri() != SVG_NS) {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::InvalidRoot,
                "CXML_SVG_NOT_SVG_ROOT",
            ));
        }

        // Enforce element quota and validate <use> DAG (including unreferenced <defs> bombs).
        let mut elem_count = 0usize;
        for _ in root.descendants(true) {
            elem_count = elem_count.saturating_add(1);
            if elem_count > self.options.max_elements {
                return Err(SvgSanitizationError::new(
                    SvgSanitizationFailureKind::LimitExceeded,
                    "CXML_SVG_LIMIT_ELEMENTS",
                ));
            }
        }

        let mut use_graph = SvgUseGraphValidator::new();
        let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
            max_depth: self.options.max_depth,
            max_attributes_per_element: self.options.max_attributes_per_element.saturating_add(2),
            zero_buffers_on_drop: true,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        });

        self.write_sanitized_element(
            root,
            true,
            root_had_empty_ns,
            false,
            &mut writer,
            &mut use_graph,
            &mut report,
            &mut findings,
        )?;

        let (expanded_use_instances, max_observed_use_depth) =
            use_graph.validate(self.options.max_use_depth, self.options.max_use_expansions)?;

        let out = writer.finish()?;
        report.sanitized_byte_count = out.len();
        report.expanded_use_instance_count = expanded_use_instances;
        report.max_observed_use_depth = max_observed_use_depth;
        report.findings = findings.into_vec();
        Ok((out, report))
    }

    /// Sanitizes an untrusted SVG string, rejecting leading `U+FEFF` BOM characters.
    pub fn sanitize_str(
        &self,
        svg: &str,
    ) -> Result<(String, SvgSanitizationReport), SvgSanitizationError> {
        if svg.starts_with('\u{FEFF}') {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::InvalidXml,
                "CXML_SVG_LEADING_BOM",
            ));
        }
        let (buf, report) = self.sanitize(svg.as_bytes())?;
        let text = std::str::from_utf8(buf.as_slice())
            .map_err(|_| {
                SvgSanitizationError::new(
                    SvgSanitizationFailureKind::InvalidXml,
                    "CXML_SVG_BAD_UTF8",
                )
            })?
            .to_owned();
        Ok((text, report))
    }

    #[allow(clippy::too_many_arguments)]
    fn write_sanitized_element(
        &self,
        el: XmlElementView<'_>,
        is_root: bool,
        root_had_empty_ns: bool,
        xlink_declared: bool,
        writer: &mut Utf8XmlWriter,
        use_graph: &mut SvgUseGraphValidator,
        report: &mut SvgSanitizationReport,
        findings: &mut FindingRecorder,
    ) -> Result<(), SvgSanitizationError> {
        let local = el.local_name();
        let ns = el.namespace_uri();

        if !is_root {
            let allowed_ns = ns == SVG_NS || (root_had_empty_ns && ns.is_empty());
            if !allowed_ns {
                report.removed_elements = report.removed_elements.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::ElementStripped,
                    local,
                    "Element is outside the SVG namespace.",
                );
                return Ok(());
            }
            if local == "style" && !self.allow_style_element {
                report.removed_elements = report.removed_elements.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::StyleElementStripped,
                    "style",
                    "<style> elements are disabled.",
                );
                return Ok(());
            }
            if !self.allowed_elements.contains(local) {
                report.removed_elements = report.removed_elements.saturating_add(1);
                let reason = if is_explicitly_forbidden_element(local) {
                    "Element is forbidden for security reasons."
                } else {
                    "Element is not in the SVG allowlist."
                };
                findings.record(SvgSanitizationFindingKind::ElementStripped, local, reason);
                return Ok(());
            }
        }

        if local == "style" {
            return self.process_style_element(el, writer, use_graph, report, findings);
        }

        let is_defs = local == "defs";
        let is_use = local == "use";

        // Pre-collect sanitized attributes so we know whether xmlns:xlink is needed and can
        // register IDs and <use> references cleanly in scope.
        let mut element_id: Option<String> = None;
        let mut use_targets: Vec<String> = Vec::new();
        let mut out_attrs: Vec<(String, String)> = Vec::new();
        let mut needs_xlink_ns = false;

        for attr in el.attributes() {
            let a_local = attr.local_name();
            let a_ns = attr.namespace_uri();

            if is_event_handler_attribute(a_local) {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Event handler attributes are forbidden.",
                );
                continue;
            }

            let is_xlink = a_ns == XLINK_NS;
            let is_xml = a_ns == XML_NS_URI;
            if !a_ns.is_empty() && !is_xlink && !is_xml {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Attribute is in a disallowed namespace.",
                );
                continue;
            }

            if is_xlink {
                if !ALLOWED_XLINK_ATTRIBUTES.contains(&a_local) {
                    report.removed_attributes = report.removed_attributes.saturating_add(1);
                    findings.record(
                        SvgSanitizationFindingKind::AttributeStripped,
                        &format!("xlink:{a_local}"),
                        "Attribute is not in the allowed xlink attribute list.",
                    );
                    continue;
                }
                if matches!(a_local, "href" | "role" | "arcrole") {
                    match sanitize_uri(
                        attr.value(),
                        local,
                        self.options.allow_data_raster_images,
                        self.allow_external_links,
                    ) {
                        Ok((clean_uri, frag_id)) => {
                            if is_use
                                && a_local == "href"
                                && let Some(fid) = frag_id
                            {
                                use_targets.push(fid);
                            }
                            needs_xlink_ns = true;
                            out_attrs.push((format!("xlink:{a_local}"), clean_uri));
                        }
                        Err(reason) => {
                            report.removed_attributes = report.removed_attributes.saturating_add(1);
                            report.blocked_uris = report.blocked_uris.saturating_add(1);
                            findings.record(
                                SvgSanitizationFindingKind::UriBlocked,
                                &format!("xlink:{a_local}"),
                                reason,
                            );
                        }
                    }
                } else {
                    needs_xlink_ns = true;
                    out_attrs.push((format!("xlink:{a_local}"), attr.value().to_owned()));
                }
                continue;
            }

            if is_xml {
                if !ALLOWED_XML_ATTRIBUTES.contains(&a_local) {
                    report.removed_attributes = report.removed_attributes.saturating_add(1);
                    findings.record(
                        SvgSanitizationFindingKind::AttributeStripped,
                        &format!("xml:{a_local}"),
                        "Attribute is not in the allowed xml attribute list.",
                    );
                    continue;
                }
                out_attrs.push((format!("xml:{a_local}"), attr.value().to_owned()));
                continue;
            }

            if !self.allowed_attributes.contains(a_local) {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Attribute is not in the SVG allowlist.",
                );
                continue;
            }

            if a_local == "id" {
                let trimmed = attr.value().trim();
                if !trimmed.is_empty() {
                    element_id = Some(trimmed.to_owned());
                }
                out_attrs.push(("id".to_owned(), attr.value().to_owned()));
                continue;
            }

            if a_local == "href" {
                match sanitize_uri(
                    attr.value(),
                    local,
                    self.options.allow_data_raster_images,
                    self.allow_external_links,
                ) {
                    Ok((clean_uri, frag_id)) => {
                        if is_use && let Some(fid) = frag_id {
                            use_targets.push(fid);
                        }
                        out_attrs.push(("href".to_owned(), clean_uri));
                    }
                    Err(reason) => {
                        report.removed_attributes = report.removed_attributes.saturating_add(1);
                        report.blocked_uris = report.blocked_uris.saturating_add(1);
                        findings.record(SvgSanitizationFindingKind::UriBlocked, "href", reason);
                    }
                }
                continue;
            }

            if a_local == "style" {
                let clean = sanitize_css_declarations(
                    attr.value(),
                    &self.allowed_css_properties,
                    findings,
                    &mut report.removed_css_declarations,
                );
                if !clean.is_empty() {
                    out_attrs.push(("style".to_owned(), clean));
                }
                continue;
            }

            if is_url_bearing_attribute(a_local)
                && let Err(reason) = validate_url_bearing_attribute_value(attr.value())
            {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                report.blocked_uris = report.blocked_uris.saturating_add(1);
                findings.record(SvgSanitizationFindingKind::UriBlocked, a_local, reason);
                continue;
            }

            out_attrs.push((a_local.to_owned(), attr.value().to_owned()));
        }

        use_graph.register_id_and_push_scope(element_id.as_deref(), is_defs)?;
        for target in &use_targets {
            use_graph.register_use_reference(target);
        }

        writer.write_start_element(local)?;
        if is_root {
            writer.write_attribute("xmlns", SVG_NS)?;
        }
        let child_xlink_declared = if needs_xlink_ns && !xlink_declared {
            writer.write_attribute("xmlns:xlink", XLINK_NS)?;
            true
        } else {
            xlink_declared
        };
        for (k, v) in &out_attrs {
            writer.write_attribute(k, v)?;
        }

        for child in el.child_nodes() {
            match child.kind() {
                XmlDomNodeKind::Element => {
                    if let Some(ce) = child.as_element() {
                        self.write_sanitized_element(
                            ce,
                            false,
                            root_had_empty_ns,
                            child_xlink_declared,
                            writer,
                            use_graph,
                            report,
                            findings,
                        )?;
                    }
                }
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                    writer.write_text(child.text())?;
                }
                _ => {}
            }
        }

        writer.write_end_element()?;
        use_graph.pop_scope();
        Ok(())
    }

    fn process_style_element(
        &self,
        el: XmlElementView<'_>,
        writer: &mut Utf8XmlWriter,
        use_graph: &mut SvgUseGraphValidator,
        report: &mut SvgSanitizationReport,
        findings: &mut FindingRecorder,
    ) -> Result<(), SvgSanitizationError> {
        // Gate optional type attribute strictly to text/css.
        for attr in el.attributes() {
            if attr.namespace_uri().is_empty() && attr.local_name() == "type" {
                let t = attr.value().trim();
                if !t.is_empty() && !t.eq_ignore_ascii_case("text/css") {
                    report.removed_elements = report.removed_elements.saturating_add(1);
                    findings.record(
                        SvgSanitizationFindingKind::StyleElementStripped,
                        "style",
                        "<style> element type must be text/css.",
                    );
                    return Ok(());
                }
            }
        }

        let mut style_id: Option<String> = None;
        let mut pending_attrs: Vec<(String, String)> = Vec::new();
        for attr in el.attributes() {
            let a_local = attr.local_name();
            let a_ns = attr.namespace_uri();
            if is_event_handler_attribute(a_local) {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Event handler attributes are forbidden.",
                );
                continue;
            }
            if !a_ns.is_empty() {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Namespaced attributes are not allowed on <style> elements.",
                );
                continue;
            }
            if a_local == "type" {
                if !attr.value().trim().is_empty() {
                    pending_attrs.push(("type".to_owned(), "text/css".to_owned()));
                }
                continue;
            }
            if a_local == "id" {
                let trimmed = attr.value().trim();
                if !trimmed.is_empty() {
                    style_id = Some(trimmed.to_owned());
                }
                pending_attrs.push(("id".to_owned(), attr.value().to_owned()));
                continue;
            }
            if matches!(a_local, "media" | "title" | "class")
                && self.allowed_attributes.contains(a_local)
            {
                pending_attrs.push((a_local.to_owned(), attr.value().to_owned()));
            } else {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::AttributeStripped,
                    a_local,
                    "Attribute is not allowed on <style> element.",
                );
            }
        }

        use_graph.register_id_and_push_scope(style_id.as_deref(), false)?;

        let mut raw_css = String::new();
        for child in el.child_nodes() {
            match child.kind() {
                XmlDomNodeKind::Element => {
                    if let Some(ce) = child.as_element() {
                        report.removed_elements = report.removed_elements.saturating_add(1);
                        findings.record(
                            SvgSanitizationFindingKind::ElementStripped,
                            ce.local_name(),
                            "Child elements inside <style> are stripped.",
                        );
                    }
                }
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                    let text = child.text();
                    if raw_css.len().saturating_add(text.len()) > self.options.max_input_bytes {
                        use_graph.pop_scope();
                        return Err(SvgSanitizationError::new(
                            SvgSanitizationFailureKind::LimitExceeded,
                            "CXML_SVG_LIMIT_STYLE_BYTES",
                        ));
                    }
                    raw_css.push_str(text);
                }
                _ => {}
            }
        }

        let sanitized_css = sanitize_css_stylesheet(
            &raw_css,
            &self.allowed_css_properties,
            findings,
            &mut report.removed_css_declarations,
        );

        if !sanitized_css.is_empty() {
            writer.write_start_element("style")?;
            for (k, v) in &pending_attrs {
                writer.write_attribute(k, v)?;
            }
            writer.write_text(&sanitized_css)?;
            writer.write_end_element()?;
        }

        use_graph.pop_scope();
        Ok(())
    }
}

/// Sanitizes an untrusted UTF-8 SVG document fail-closed, returning the sanitized SVG bytes in
/// zero-on-drop memory along with a removal report.
pub fn sanitize_svg(
    utf8_svg: &[u8],
    options: SvgSanitizerOptions,
) -> Result<(ScrubbedBuf, SvgSanitizationReport), SvgSanitizationError> {
    SvgSanitizer::from_options(options).sanitize(utf8_svg)
}
