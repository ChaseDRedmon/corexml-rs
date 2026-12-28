//! Fail-closed SVG 1.1/2 sanitizer enforcing DTD/root/duplicate-id checks, `<use>` DAG
//! cycle and expansion-bomb protection, subtree dropping, and single-path `Utf8XmlWriter` output.

use std::collections::{HashMap, HashSet};

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::allowlist::{
    is_allowed_attribute, is_allowed_element, is_safe_svg_uri, sanitize_style_attr,
};
use crate::error::{SvgSanitizationError, SvgSanitizationFailureKind};
use crate::options::{SvgSanitizationReport, SvgSanitizerOptions};

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// Sanitizes an untrusted UTF-8 SVG document fail-closed, returning the sanitized SVG bytes in
/// zero-on-drop memory along with a removal report.
pub fn sanitize_svg(
    utf8_svg: &[u8],
    options: SvgSanitizerOptions,
) -> Result<(ScrubbedBuf, SvgSanitizationReport), SvgSanitizationError> {
    if utf8_svg.len() > options.max_input_bytes {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::LimitExceeded,
            "CXML_SVG_LIMIT_BYTES",
        ));
    }
    let reader_options = Utf8XmlReaderOptions {
        max_depth: options.max_depth,
        max_document_bytes: options.max_input_bytes,
        max_attributes_per_element: options.max_attributes_per_element,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };

    // Count stripped comments/PIs upfront while enforcing DTD prohibition.
    let mut report = SvgSanitizationReport::default();
    let mut scanner = Utf8XmlReader::new(utf8_svg, reader_options)?;
    while let Some(ev) = scanner.read_event()? {
        if matches!(
            ev,
            XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. }
        ) {
            report.removed_comments_or_pis = report.removed_comments_or_pis.saturating_add(1);
        }
    }

    let doc = XmlDocument::parse(
        utf8_svg,
        XmlDocumentOptions {
            reader_options,
            max_document_bytes: options.max_input_bytes,
            max_rows: 131_072,
            ..XmlDocumentOptions::default()
        },
    )?;
    let root = doc.root();
    if root.local_name() != "svg"
        || (!root.namespace_uri().is_empty() && root.namespace_uri() != SVG_NS)
    {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::InvalidRoot,
            "CXML_SVG_NOT_SVG_ROOT",
        ));
    }

    // Index all IDs (fail-closed on duplicate IDs) and build <use> dependency DAG.
    let mut elem_count = 0usize;
    let mut id_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut use_edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut all_use_targets: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for el in root.descendants(true) {
        elem_count = elem_count.saturating_add(1);
        if elem_count > options.max_elements {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::LimitExceeded,
                "CXML_SVG_LIMIT_ELEMENTS",
            ));
        }
        if let Some(id) = el.attribute("id", "") {
            let trimmed = id.trim();
            if !trimmed.is_empty() && !seen_ids.insert(trimmed.to_owned()) {
                return Err(SvgSanitizationError::new(
                    SvgSanitizationFailureKind::DuplicateId,
                    "CXML_SVG_DUP_ID",
                ));
            }
            id_map.entry(trimmed.to_owned()).or_default();
        }
        if el.local_name() == "use" {
            let href = el
                .attribute("href", "")
                .or_else(|| el.attribute("href", XLINK_NS));
            if let Some(target_raw) = href
                && let Some(target_id) = target_raw.trim().strip_prefix('#')
                && !target_id.is_empty()
            {
                all_use_targets.push(target_id.to_owned());
                // Find nearest ancestor element carrying an id (or self).
                let owner_id = el
                    .attribute("id", "")
                    .map(str::to_owned)
                    .or_else(|| find_enclosing_id(&doc, el));
                if let Some(oid) = owner_id {
                    use_edges.entry(oid).or_default().push(target_id.to_owned());
                }
            }
        }
    }

    // Validate <use> graph for cycles and exponential DAG expansion bombs.
    let mut total_expansions = 0usize;
    let mut active = HashSet::new();
    for start in &all_use_targets {
        check_use_dag(
            start,
            0,
            &use_edges,
            &options,
            &mut active,
            &mut total_expansions,
        )?;
    }

    // Re-serialize strictly through Utf8XmlWriter.
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: options.max_depth,
        max_attributes_per_element: options.max_attributes_per_element,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    write_sanitized_element(root, true, &options, &mut writer, &mut report)?;
    let out = writer.finish()?;
    Ok((out, report))
}

fn find_enclosing_id(doc: &XmlDocument, el: XmlElementView<'_>) -> Option<String> {
    let mut cur = el.parent();
    while let Some(p) = cur {
        if let Some(id) = p.attribute("id", "") {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        cur = doc.element(p.node_id()).and_then(|v| v.parent());
    }
    None
}

fn check_use_dag(
    id: &str,
    depth: usize,
    edges: &HashMap<String, Vec<String>>,
    options: &SvgSanitizerOptions,
    active: &mut HashSet<String>,
    expansions: &mut usize,
) -> Result<(), SvgSanitizationError> {
    if depth > options.max_use_depth {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::UseExpansionBomb,
            "CXML_SVG_USE_DEPTH",
        ));
    }
    *expansions = expansions.saturating_add(1);
    if *expansions > options.max_use_expansions {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::UseExpansionBomb,
            "CXML_SVG_USE_BOMB",
        ));
    }
    if !active.insert(id.to_owned()) {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::UseCycleDetected,
            "CXML_SVG_USE_CYCLE",
        ));
    }
    if let Some(children) = edges.get(id) {
        for next in children {
            check_use_dag(
                next,
                depth.saturating_add(1),
                edges,
                options,
                active,
                expansions,
            )?;
        }
    }
    active.remove(id);
    Ok(())
}

fn write_sanitized_element(
    el: XmlElementView<'_>,
    is_root: bool,
    options: &SvgSanitizerOptions,
    writer: &mut Utf8XmlWriter,
    report: &mut SvgSanitizationReport,
) -> Result<(), SvgSanitizationError> {
    let local = el.local_name();
    if !is_allowed_element(local) {
        report.removed_elements = report.removed_elements.saturating_add(1);
        return Ok(());
    }
    writer.write_start_element(local)?;
    if is_root {
        writer.write_attribute("xmlns", SVG_NS)?;
    }

    let mut emitted_href = false;
    for attr in el.attributes() {
        let a_local = attr.local_name();
        let a_ns = attr.namespace_uri();
        let is_xlink_href = a_ns == XLINK_NS && a_local == "href";
        if !a_ns.is_empty() && !is_xlink_href {
            report.removed_attributes = report.removed_attributes.saturating_add(1);
            continue;
        }
        if !is_allowed_attribute(a_local) {
            report.removed_attributes = report.removed_attributes.saturating_add(1);
            continue;
        }
        if a_local == "href" || is_xlink_href {
            if !is_safe_svg_uri(attr.value(), options.allow_data_raster_images) {
                report.removed_attributes = report.removed_attributes.saturating_add(1);
                continue;
            }
            if !emitted_href {
                writer.write_attribute("href", attr.value())?;
                emitted_href = true;
            }
            continue;
        }
        if a_local == "style" {
            let (clean, dropped) = sanitize_style_attr(attr.value());
            report.removed_css_declarations =
                report.removed_css_declarations.saturating_add(dropped);
            if !clean.is_empty() {
                writer.write_attribute("style", &clean)?;
            }
            continue;
        }
        if matches!(a_local, "clip-path" | "mask" | "filter" | "fill" | "stroke")
            && attr.value().to_ascii_lowercase().contains("url(")
        {
            let lower = attr.value().to_ascii_lowercase();
            if let Some(pos) = lower.find("url(") {
                let after = attr.value().get(pos + 4..).unwrap_or("");
                let inner = after
                    .split(')')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if !is_safe_svg_uri(inner, false) {
                    report.removed_attributes = report.removed_attributes.saturating_add(1);
                    continue;
                }
            }
        }
        writer.write_attribute(a_local, attr.value())?;
    }

    for child in el.child_nodes() {
        match child.kind() {
            corexml_dom::XmlDomNodeKind::Element => {
                if let Some(ce) = child.as_element() {
                    write_sanitized_element(ce, false, options, writer, report)?;
                }
            }
            corexml_dom::XmlDomNodeKind::Text
            | corexml_dom::XmlDomNodeKind::CData
            | corexml_dom::XmlDomNodeKind::Whitespace => {
                if matches!(local, "text" | "tspan" | "title" | "desc") {
                    writer.write_text(child.text())?;
                }
            }
            _ => {}
        }
    }
    writer.write_end_element()?;
    Ok(())
}
