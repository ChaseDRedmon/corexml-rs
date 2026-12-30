//! Strict `<asic:XAdESSignatures>` wrapper writer and anti-XSW raw-byte signature slicer
//! with inherited namespace hoisting ported from `CoreXml.Packaging.Asic/AsicSignaturesXmlCodec.cs`.

use std::collections::{BTreeMap, HashSet};

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlEvent, is_xml_whitespace,
};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::constants::{ASIC_NS, XMLDSIG_NS};
use crate::manifest::reject_disallowed_constructs;
use crate::models::{AsicError, AsicFailureKind};

const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

/// Wraps one or more detached `<ds:Signature>` XML payloads inside `<asic:XAdESSignatures>`,
/// stripping any leading UTF-8 BOM or `<?xml ...?>` declaration from each fragment.
pub fn write_asic_signatures_xml(signatures_utf8: &[&[u8]]) -> Result<ScrubbedBuf, AsicError> {
    if signatures_utf8.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_ZERO_SIGNATURES",
        ));
    }
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("asic:XAdESSignatures")?;
    w.write_attribute("xmlns:asic", ASIC_NS)?;
    for &sig in signatures_utf8 {
        let stripped = strip_leading_bom_and_xml_decl(sig);
        let s = std::str::from_utf8(stripped).map_err(|_| {
            AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_BAD_SIG_UTF8",
            )
        })?;
        // corexml-lint: allow(CXML8020) -- embeds verified/signed `<ds:Signature>` XML unchanged inside ASiC wrapper
        w.write_raw_xml(s)?;
    }
    w.write_end_element()?;
    w.finish().map_err(AsicError::from)
}

/// Parses `<asic:XAdESSignatures>` rejecting DTDs/PIs/comments, wrapper attributes, nested
/// wrappers, duplicate XML IDs across the wrapper (anti-XSW), direct wrapper text/CDATA,
/// unexpected children, and empty wrappers; returns each standalone `<ds:Signature>` slice
/// preserving any non-`asic` namespaces inherited from the wrapper.
pub fn parse_asic_signatures_xml(utf8_xml: &[u8]) -> Result<Vec<ScrubbedBuf>, AsicError> {
    parse_asic_signatures_xml_with_limit(utf8_xml, 32)
}

pub(crate) fn parse_asic_signatures_xml_with_limit(
    utf8_xml: &[u8],
    max_signatures_per_file: usize,
) -> Result<Vec<ScrubbedBuf>, AsicError> {
    if utf8_xml.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_SIGNATURES_EMPTY",
        ));
    }
    reject_disallowed_constructs(utf8_xml, false)?;
    reject_direct_wrapper_text_and_cdata(utf8_xml)?;

    let doc = XmlDocument::parse(utf8_xml, XmlDocumentOptions::default())?;
    let root = doc.root();
    if root.namespace_uri() != ASIC_NS || root.local_name() != "XAdESSignatures" {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_BAD_SIG_WRAPPER",
        ));
    }
    if root.attributes().next().is_some() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_SIGNATURES_UNEXPECTED_ATTR",
        ));
    }

    // Anti-XSW: reject nested <asic:XAdESSignatures> and duplicate Id/ID/xml:id/wsu:Id anywhere.
    let mut seen_ids: HashSet<String> = HashSet::new();
    for elem in root.descendants(true) {
        if elem.node_id() != root.node_id()
            && elem.namespace_uri() == ASIC_NS
            && elem.local_name() == "XAdESSignatures"
        {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_NESTED_WRAPPER",
            ));
        }
        for attr in elem.attributes() {
            let is_id = (attr.namespace_uri().is_empty()
                && (attr.local_name() == "Id" || attr.local_name() == "ID"))
                || (attr.namespace_uri() == XML_NS_URI && attr.local_name() == "id")
                || (attr.namespace_uri() == WSU_NS && attr.local_name() == "Id");
            if is_id && !seen_ids.insert(attr.value().to_owned()) {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidSignaturesWrapper,
                    "CXML_ASIC_DUPLICATE_ID",
                ));
            }
        }
    }

    // Collect wrapper namespace declarations that may be inherited by child <ds:Signature> elements.
    let wrapper_ns = collect_start_tag_ns_decls(root.raw_utf8_slice());

    let mut out = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() != XMLDSIG_NS || c.local_name() != "Signature" {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_UNEXPECTED_SIG_CHILD",
            ));
        }
        if out.len() >= max_signatures_per_file {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_LIMIT_SIGNATURES",
            ));
        }
        let standalone = extract_standalone_signature(c, &wrapper_ns)?;
        out.push(standalone);
    }
    if out.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_ZERO_SIGNATURES",
        ));
    }
    Ok(out)
}

fn reject_direct_wrapper_text_and_cdata(utf8_xml: &[u8]) -> Result<(), AsicError> {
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
            XmlEvent::StartElement { .. } => depth = depth.saturating_add(1),
            XmlEvent::EndElement { .. } => depth = depth.saturating_sub(1),
            XmlEvent::CData(_) if depth == 1 => {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidSignaturesWrapper,
                    "CXML_ASIC_UNEXPECTED_WRAPPER_TOKEN",
                ));
            }
            XmlEvent::Text(t) if depth == 1 && !t.bytes().all(is_xml_whitespace) => {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidSignaturesWrapper,
                    "CXML_ASIC_UNEXPECTED_WRAPPER_TEXT",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_start_tag_ns_decls(raw_elem: &[u8]) -> BTreeMap<String, String> {
    let mut decls = BTreeMap::new();
    let Ok(mut reader) = Utf8XmlReader::new(
        raw_elem,
        Utf8XmlReaderOptions {
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    ) else {
        return decls;
    };
    if let Ok(Some(XmlEvent::StartElement { namespaces, .. })) = reader.read_event() {
        for ns in namespaces {
            let prefix = ns.prefix.unwrap_or_default();
            if prefix != "xml" {
                decls.insert(prefix, ns.uri.as_str().to_owned());
            }
        }
    }
    decls
}

fn extract_standalone_signature(
    sig_elem: XmlElementView<'_>,
    wrapper_ns: &BTreeMap<String, String>,
) -> Result<ScrubbedBuf, AsicError> {
    let raw = sig_elem.raw_utf8_slice();
    let own_ns = collect_start_tag_ns_decls(raw);
    let sig_prefix = sig_elem.qname().split_once(':').map_or("", |(p, _)| p);

    let mut missing: Vec<(&str, &str)> = Vec::new();
    for (prefix, uri) in wrapper_ns {
        if own_ns.contains_key(prefix) {
            continue;
        }
        if uri == ASIC_NS && prefix != sig_prefix {
            continue;
        }
        missing.push((prefix.as_str(), uri.as_str()));
    }

    if missing.is_empty() {
        let mut buf = ScrubbedBuf::with_capacity(raw.len());
        buf.extend_from_slice(raw);
        return Ok(buf);
    }

    let first_tag_end = sig_elem
        .start_tag_end_offset()
        .saturating_sub(sig_elem.raw_utf8_start_offset());
    if first_tag_end == 0 || first_tag_end > raw.len() {
        let mut buf = ScrubbedBuf::with_capacity(raw.len());
        buf.extend_from_slice(raw);
        return Ok(buf);
    }

    let mut attr_writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    attr_writer.write_start_element("_")?;
    for (prefix, uri) in &missing {
        if prefix.is_empty() {
            attr_writer.write_attribute("xmlns", uri)?;
        } else {
            attr_writer.write_attribute(&format!("xmlns:{prefix}"), uri)?;
        }
    }
    attr_writer.write_end_element()?;
    let rendered = attr_writer.finish()?;
    let rendered_bytes = rendered.as_slice();
    // rendered looks like `<_ xmlns:ds="..."/>` — extract strictly between `<_` and `/>`.
    let extra_attrs = rendered_bytes
        .get(2..rendered_bytes.len().saturating_sub(2))
        .unwrap_or(&[]);

    let is_self_closing =
        first_tag_end >= 2 && raw.get(first_tag_end.saturating_sub(2)) == Some(&b'/');
    let insert_at = if is_self_closing {
        first_tag_end.saturating_sub(2)
    } else {
        first_tag_end.saturating_sub(1)
    };

    let mut out = ScrubbedBuf::with_capacity(raw.len().saturating_add(extra_attrs.len()));
    if let Some(head) = raw.get(..insert_at) {
        out.extend_from_slice(head);
    }
    out.extend_from_slice(extra_attrs);
    if let Some(tail) = raw.get(insert_at..) {
        out.extend_from_slice(tail);
    }
    Ok(out)
}

fn strip_leading_bom_and_xml_decl(mut utf8: &[u8]) -> &[u8] {
    if utf8.starts_with(&[0xEF, 0xBB, 0xBF]) {
        utf8 = utf8.get(3..).unwrap_or(&[]);
    }
    let mut pos = 0usize;
    while pos < utf8.len() && utf8.get(pos).is_some_and(|&b| is_xml_whitespace(b)) {
        pos = pos.saturating_add(1);
    }
    let trimmed = utf8.get(pos..).unwrap_or(&[]);
    if trimmed.starts_with(b"<?xml")
        && trimmed.get(5).is_some_and(|&b| is_xml_whitespace(b))
        && let Some(rel_end) = trimmed.windows(2).position(|w| w == b"?>")
    {
        let mut after = trimmed.get(rel_end.saturating_add(2)..).unwrap_or(&[]);
        while after.first().is_some_and(|&b| is_xml_whitespace(b)) {
            after = after.get(1..).unwrap_or(&[]);
        }
        return after;
    }
    utf8
}
