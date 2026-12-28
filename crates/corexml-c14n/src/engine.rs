//! Streaming (`Utf8XmlReader`) and iterative DOM (`XmlDocument` / `XmlElementView`) W3C
//! Exclusive C14N 1.0 and Inclusive C14N 1.0 / 1.1 canonicalization engine.

use std::collections::HashSet;

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent, XmlProcessingError,
    XmlProcessingFailureKind, XmlVersion,
};
use corexml_dom::{NodeId, XmlDocument, XmlDomNodeKind, XmlElementView, XmlNodeView};

use crate::sink::{BoundedCanonicalSink, CanonicalSink};
use crate::xml_base::join_c14n11_uri;
use crate::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XML_DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";

#[derive(Debug)]
struct NsEntry {
    prefix: String,
    uri: ScrubbedString,
    depth: usize,
}

#[derive(Debug)]
struct EmitNs {
    prefix: String,
    uri: ScrubbedString,
}

#[derive(Debug)]
struct EmitAttr {
    prefix: String,
    local_name: String,
    namespace_uri: String,
    value: ScrubbedString,
}

#[derive(Debug)]
struct OpenFrame {
    qname: String,
    depth: usize,
    emitted: bool,
}

/// Streams canonical UTF-8 XML directly from [`Utf8XmlReader`] into `sink` without constructing
/// a DOM or buffering the full canonical output.
///
/// Returns total canonical UTF-8 bytes written.
pub fn canonicalize_utf8_to_sink<S: CanonicalSink>(
    utf8_xml: &[u8],
    options: &XmlCanonicalizationOptions,
    reader_options: Utf8XmlReaderOptions,
    sink: &mut S,
) -> Result<usize, XmlProcessingError> {
    if reader_options.version == XmlVersion::Xml11 {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            "XML Canonicalization 1.0/1.1 requires XML 1.0 input.",
        ));
    }

    let mut reader = Utf8XmlReader::new(utf8_xml, reader_options)?;
    let mut bounded = BoundedCanonicalSink::new(sink, options.max_expanded_canonical_bytes);

    let include_comments = options.algorithm.includes_comments();
    let is_exclusive = options.algorithm.is_exclusive();

    let mut in_scope_ns: Vec<NsEntry> = Vec::new();
    let mut rendered_ns: Vec<NsEntry> = Vec::new();
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut seen_root = false;
    let mut root_closed = false;
    let mut skip_depth: Option<usize> = None;

    while let Some(event) = reader.read_event()? {
        match event {
            XmlEvent::XmlDeclaration(decl) => {
                if !decl.version.starts_with("1.") || decl.version == "1.1" {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::Unspecified,
                        "XML Canonicalization 1.0/1.1 requires XML 1.0 input.",
                    ));
                }
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                let depth = stack.len().saturating_add(1);
                let qname = format_qname(prefix.as_deref(), &local_name);
                let is_root = depth == 1;
                if is_root {
                    seen_root = true;
                }

                // Track namespaces even inside skipped subtrees so scopes stay balanced.
                for ns in namespaces {
                    in_scope_ns.push(NsEntry {
                        prefix: ns.prefix.unwrap_or_default(),
                        uri: ns.uri,
                        depth,
                    });
                }

                if skip_depth.is_none()
                    && options.exclude_enveloped_signature
                    && depth == 2
                    && local_name == "Signature"
                    && namespace_uri.as_deref() == Some(XML_DSIG_NS_URI)
                {
                    skip_depth = Some(depth);
                }

                let emitted = skip_depth.is_none();
                if emitted {
                    let mut emit_attrs: Vec<EmitAttr> = Vec::with_capacity(attributes.len());
                    for attr in attributes {
                        emit_attrs.push(EmitAttr {
                            prefix: attr.prefix.unwrap_or_default(),
                            local_name: attr.local_name,
                            namespace_uri: attr.namespace_uri.unwrap_or_default(),
                            value: attr.value,
                        });
                    }
                    emit_start_tag(
                        &mut bounded,
                        &qname,
                        prefix.as_deref().unwrap_or(""),
                        depth,
                        is_exclusive,
                        options.inclusive_namespace_prefixes(),
                        &in_scope_ns,
                        &mut rendered_ns,
                        &mut emit_attrs,
                    )?;
                }

                stack.push(OpenFrame {
                    qname,
                    depth,
                    emitted,
                });
            }
            XmlEvent::EndElement { .. } => {
                let Some(frame) = stack.pop() else {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                };
                if frame.emitted {
                    bounded.write_bytes(b"</")?;
                    bounded.write_bytes(frame.qname.as_bytes())?;
                    bounded.write_byte(b'>')?;
                }
                if skip_depth == Some(frame.depth) {
                    skip_depth = None;
                }
                if frame.depth == 1 {
                    root_closed = true;
                }
                pop_depth(&mut in_scope_ns, frame.depth);
                pop_depth(&mut rendered_ns, frame.depth);
            }
            XmlEvent::Text(text) | XmlEvent::CData(text) => {
                if stack.last().is_some_and(|f| f.emitted) {
                    write_c14n_text(&mut bounded, text.as_str())?;
                }
            }
            XmlEvent::Comment(comment) => {
                if !include_comments {
                    continue;
                }
                if stack.is_empty() {
                    write_c14n_comment(&mut bounded, comment.as_str(), root_closed, !seen_root)?;
                } else if stack.last().is_some_and(|f| f.emitted) {
                    write_c14n_comment(&mut bounded, comment.as_str(), false, false)?;
                }
            }
            XmlEvent::ProcessingInstruction { target, data } => {
                if stack.is_empty() {
                    write_c14n_pi(
                        &mut bounded,
                        &target,
                        data.as_str(),
                        root_closed,
                        !seen_root,
                    )?;
                } else if stack.last().is_some_and(|f| f.emitted) {
                    write_c14n_pi(&mut bounded, &target, data.as_str(), false, false)?;
                }
            }
        }
    }

    if !stack.is_empty() || !seen_root {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    }

    bounded.flush()
}

/// Streams canonical UTF-8 XML into a zero-on-drop [`ScrubbedBuf`].
pub fn canonicalize_utf8(
    utf8_xml: &[u8],
    options: &XmlCanonicalizationOptions,
    reader_options: Utf8XmlReaderOptions,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let mut out = ScrubbedBuf::with_capacity(utf8_xml.len().min(65_536));
    let _ = canonicalize_utf8_to_sink(utf8_xml, options, reader_options, &mut out)?;
    Ok(out)
}

/// Canonicalizes a complete read-only [`XmlDocument`] (including prolog/epilog comments and PIs)
/// into `sink` without recursion.
pub fn canonicalize_document_to_sink<S: CanonicalSink>(
    doc: &XmlDocument,
    options: &XmlCanonicalizationOptions,
    sink: &mut S,
) -> Result<usize, XmlProcessingError> {
    if doc.version() == XmlVersion::Xml11 {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            "XML Canonicalization 1.0/1.1 requires XML 1.0 input.",
        ));
    }

    let mut bounded = BoundedCanonicalSink::new(sink, options.max_expanded_canonical_bytes);
    let include_comments = options.algorithm.includes_comments();
    let mut seen_root = false;
    let mut root_closed = false;

    for node in doc.document_nodes() {
        match node.kind() {
            XmlDomNodeKind::Element => {
                if let Some(elem) = node.as_element() {
                    seen_root = true;
                    canonicalize_element_into(elem, None, options, &mut bounded)?;
                    root_closed = true;
                }
            }
            XmlDomNodeKind::Comment => {
                if include_comments {
                    write_c14n_comment(&mut bounded, node.text(), root_closed, !seen_root)?;
                }
            }
            XmlDomNodeKind::ProcessingInstruction => {
                write_c14n_pi(
                    &mut bounded,
                    node.pi_target(),
                    node.text(),
                    root_closed,
                    !seen_root,
                )?;
            }
            XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {}
        }
    }

    if !seen_root {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    }

    bounded.flush()
}

/// Canonicalizes a complete read-only [`XmlDocument`] into a zero-on-drop [`ScrubbedBuf`].
pub fn canonicalize_document(
    doc: &XmlDocument,
    options: &XmlCanonicalizationOptions,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let mut out = ScrubbedBuf::with_capacity(doc.raw_utf8().len().min(65_536));
    let _ = canonicalize_document_to_sink(doc, options, &mut out)?;
    Ok(out)
}

/// Canonicalizes `elem` (with optional excluded descendant `excluded_node`) directly into `sink`,
/// preserving ancestor namespace context and applying Inclusive C14N 1.0/1.1 `xml:*` / `xml:base`
/// inheritance when `elem.parent().is_some()`.
pub fn canonicalize_element_excluding_to_sink<S: CanonicalSink>(
    elem: XmlElementView<'_>,
    excluded_node: Option<NodeId>,
    options: &XmlCanonicalizationOptions,
    sink: &mut S,
) -> Result<usize, XmlProcessingError> {
    let mut bounded = BoundedCanonicalSink::new(sink, options.max_expanded_canonical_bytes);
    canonicalize_element_into(elem, excluded_node, options, &mut bounded)?;
    bounded.flush()
}

/// Canonicalizes an [`XmlElementView`] subtree directly into `sink`.
pub fn canonicalize_element_to_sink<S: CanonicalSink>(
    elem: XmlElementView<'_>,
    options: &XmlCanonicalizationOptions,
    sink: &mut S,
) -> Result<usize, XmlProcessingError> {
    canonicalize_element_excluding_to_sink(elem, None, options, sink)
}

/// Canonicalizes an [`XmlElementView`] subtree into a zero-on-drop [`ScrubbedBuf`].
pub fn canonicalize_element(
    elem: XmlElementView<'_>,
    options: &XmlCanonicalizationOptions,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let mut out = ScrubbedBuf::with_capacity(elem.raw_utf8_length().min(65_536));
    let _ = canonicalize_element_to_sink(elem, options, &mut out)?;
    Ok(out)
}

fn canonicalize_element_into<S: CanonicalSink>(
    root_elem: XmlElementView<'_>,
    excluded_node: Option<NodeId>,
    options: &XmlCanonicalizationOptions,
    bounded: &mut BoundedCanonicalSink<'_, S>,
) -> Result<(), XmlProcessingError> {
    if excluded_node == Some(root_elem.node_id()) {
        return Ok(());
    }

    enum Work<'d> {
        Enter(XmlElementView<'d>, usize),
        Exit(String, usize),
        Leaf(XmlNodeView<'d>),
    }

    let is_exclusive = options.algorithm.is_exclusive();
    let is_c14n11 = options.algorithm.is_c14n_11();
    let include_comments = options.algorithm.includes_comments();

    let mut in_scope_ns: Vec<NsEntry> = Vec::new();
    let mut rendered_ns: Vec<NsEntry> = Vec::new();

    // Seed omitted ancestor namespace context at depth 0 (never rendered unless selected).
    let mut ancestors: Vec<XmlElementView<'_>> = Vec::new();
    if let Some(parent) = root_elem.parent() {
        for (prefix, uri) in parent.in_scope_namespaces() {
            if prefix == "xml" {
                continue;
            }
            let mut scrubbed_uri = ScrubbedString::with_capacity(uri.len());
            scrubbed_uri.push_str(uri);
            in_scope_ns.push(NsEntry {
                prefix: prefix.to_owned(),
                uri: scrubbed_uri,
                depth: 0,
            });
        }
        let mut cursor = Some(parent);
        while let Some(anc) = cursor {
            ancestors.push(anc);
            cursor = anc.parent();
        }
        ancestors.reverse();
    }

    let mut work: Vec<Work<'_>> = vec![Work::Enter(root_elem, 1)];
    while let Some(item) = work.pop() {
        match item {
            Work::Enter(elem, depth) => {
                if excluded_node == Some(elem.node_id()) {
                    continue;
                }
                if options.exclude_enveloped_signature
                    && depth == 2
                    && elem.local_name() == "Signature"
                    && elem.namespace_uri() == XML_DSIG_NS_URI
                {
                    continue;
                }

                for ns in elem.namespace_decls() {
                    let mut uri = ScrubbedString::with_capacity(ns.uri().len());
                    uri.push_str(ns.uri());
                    in_scope_ns.push(NsEntry {
                        prefix: ns.prefix().to_owned(),
                        uri,
                        depth,
                    });
                }

                let mut attrs: Vec<EmitAttr> = Vec::new();
                for attr in elem.attributes() {
                    let mut val = ScrubbedString::with_capacity(attr.value().len());
                    val.push_str(attr.value());
                    attrs.push(EmitAttr {
                        prefix: attr.prefix().to_owned(),
                        local_name: attr.local_name().to_owned(),
                        namespace_uri: attr.namespace_uri().to_owned(),
                        value: val,
                    });
                }

                // Inclusive C14N 1.0/1.1 §2.4: inherit/fixup omitted ancestor xml:* on subtree root.
                if depth == 1 && !is_exclusive && !ancestors.is_empty() {
                    if is_c14n11 {
                        apply_c14n11_xml_inheritance(&ancestors, &mut attrs);
                    } else {
                        apply_c14n10_xml_inheritance(&ancestors, &mut attrs);
                    }
                }

                let qname = elem.qname().to_owned();
                emit_start_tag(
                    bounded,
                    &qname,
                    elem.prefix(),
                    depth,
                    is_exclusive,
                    options.inclusive_namespace_prefixes(),
                    &in_scope_ns,
                    &mut rendered_ns,
                    &mut attrs,
                )?;

                work.push(Work::Exit(qname, depth));
                let children: Vec<XmlNodeView<'_>> = elem.child_nodes().collect();
                for child in children.into_iter().rev() {
                    if let Some(child_el) = child.as_element() {
                        work.push(Work::Enter(child_el, depth.saturating_add(1)));
                    } else {
                        work.push(Work::Leaf(child));
                    }
                }
            }
            Work::Exit(qname, depth) => {
                bounded.write_bytes(b"</")?;
                bounded.write_bytes(qname.as_bytes())?;
                bounded.write_byte(b'>')?;
                pop_depth(&mut in_scope_ns, depth);
                pop_depth(&mut rendered_ns, depth);
            }
            Work::Leaf(node) => match node.kind() {
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                    write_c14n_text(bounded, node.text())?;
                }
                XmlDomNodeKind::Comment => {
                    if include_comments {
                        write_c14n_comment(bounded, node.text(), false, false)?;
                    }
                }
                XmlDomNodeKind::ProcessingInstruction => {
                    write_c14n_pi(bounded, node.pi_target(), node.text(), false, false)?;
                }
                XmlDomNodeKind::Element => {}
            },
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_start_tag<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    qname: &str,
    elem_prefix: &str,
    depth: usize,
    is_exclusive: bool,
    inclusive_prefixes: &[String],
    in_scope_ns: &[NsEntry],
    rendered_ns: &mut Vec<NsEntry>,
    attrs: &mut [EmitAttr],
) -> Result<(), XmlProcessingError> {
    let mut ns_to_emit: Vec<EmitNs> = Vec::new();

    if is_exclusive {
        // 1. Element's own prefix (including "" for unprefixed elements).
        try_add_ns_candidate(elem_prefix, in_scope_ns, rendered_ns, &mut ns_to_emit);

        // 2. Visibly utilized qualified attribute prefixes (unprefixed attrs never use "").
        for attr in attrs.iter() {
            if !attr.prefix.is_empty() {
                try_add_ns_candidate(&attr.prefix, in_scope_ns, rendered_ns, &mut ns_to_emit);
            }
        }

        // 3. InclusiveNamespaces PrefixList tokens.
        for token in inclusive_prefixes {
            if token == "#default" {
                try_add_ns_candidate("", in_scope_ns, rendered_ns, &mut ns_to_emit);
            } else if token != "xml" {
                let uri = lookup_latest(in_scope_ns, token);
                if !uri.is_empty() {
                    try_add_ns_candidate(token, in_scope_ns, rendered_ns, &mut ns_to_emit);
                }
            }
        }
    } else {
        // Inclusive C14N 1.0/1.1: consider every active distinct prefix in scope (excluding "xml").
        let mut seen_prefixes: Vec<&str> = Vec::new();
        for entry in in_scope_ns.iter().rev() {
            if entry.prefix == "xml" || seen_prefixes.contains(&entry.prefix.as_str()) {
                continue;
            }
            seen_prefixes.push(entry.prefix.as_str());
            try_add_ns_candidate(&entry.prefix, in_scope_ns, rendered_ns, &mut ns_to_emit);
        }
    }

    ns_to_emit.sort_by(|a, b| a.prefix.as_bytes().cmp(b.prefix.as_bytes()));
    attrs.sort_by(|a, b| {
        a.namespace_uri
            .as_bytes()
            .cmp(b.namespace_uri.as_bytes())
            .then_with(|| a.local_name.as_bytes().cmp(b.local_name.as_bytes()))
    });

    sink.write_byte(b'<')?;
    sink.write_bytes(qname.as_bytes())?;

    for ns in ns_to_emit {
        sink.write_bytes(b" xmlns")?;
        if !ns.prefix.is_empty() {
            sink.write_byte(b':')?;
            sink.write_bytes(ns.prefix.as_bytes())?;
        }
        sink.write_bytes(b"=\"")?;
        write_c14n_attr_value(sink, ns.uri.as_str())?;
        sink.write_byte(b'"')?;
        rendered_ns.push(NsEntry {
            prefix: ns.prefix,
            uri: ns.uri,
            depth,
        });
    }

    for attr in attrs.iter() {
        sink.write_byte(b' ')?;
        if !attr.prefix.is_empty() {
            sink.write_bytes(attr.prefix.as_bytes())?;
            sink.write_byte(b':')?;
        }
        sink.write_bytes(attr.local_name.as_bytes())?;
        sink.write_bytes(b"=\"")?;
        write_c14n_attr_value(sink, attr.value.as_str())?;
        sink.write_byte(b'"')?;
    }

    sink.write_byte(b'>')?;
    Ok(())
}

fn try_add_ns_candidate(
    prefix: &str,
    in_scope_ns: &[NsEntry],
    rendered_ns: &[NsEntry],
    ns_to_emit: &mut Vec<EmitNs>,
) {
    if prefix == "xml" {
        return;
    }
    if ns_to_emit.iter().any(|e| e.prefix == prefix) {
        return;
    }
    let in_scope_uri = lookup_latest(in_scope_ns, prefix);
    let rendered_uri = lookup_latest(rendered_ns, prefix);
    if in_scope_uri == rendered_uri {
        return;
    }
    if prefix.is_empty() && in_scope_uri.is_empty() && rendered_uri.is_empty() {
        return;
    }
    let mut uri = ScrubbedString::with_capacity(in_scope_uri.len());
    uri.push_str(in_scope_uri);
    ns_to_emit.push(EmitNs {
        prefix: prefix.to_owned(),
        uri,
    });
}

fn lookup_latest<'a>(entries: &'a [NsEntry], prefix: &str) -> &'a str {
    entries
        .iter()
        .rev()
        .find(|e| e.prefix == prefix)
        .map_or("", |e| e.uri.as_str())
}

fn pop_depth(entries: &mut Vec<NsEntry>, depth: usize) {
    while let Some(last) = entries.last() {
        if last.depth == depth {
            let _ = entries.pop();
        } else {
            break;
        }
    }
}

fn apply_c14n10_xml_inheritance(ancestors: &[XmlElementView<'_>], attrs: &mut Vec<EmitAttr>) {
    // Nearest omitted ancestor wins; inherit ALL xml:* attributes not already on subtree root.
    for anc in ancestors.iter().rev() {
        for attr in anc.attributes() {
            if attr.namespace_uri() != XML_NS_URI {
                continue;
            }
            if attrs
                .iter()
                .any(|a| a.namespace_uri == XML_NS_URI && a.local_name == attr.local_name())
            {
                continue;
            }
            let mut value = ScrubbedString::with_capacity(attr.value().len());
            value.push_str(attr.value());
            attrs.push(EmitAttr {
                prefix: "xml".to_owned(),
                local_name: attr.local_name().to_owned(),
                namespace_uri: XML_NS_URI.to_owned(),
                value,
            });
        }
    }
}

fn apply_c14n11_xml_inheritance(ancestors: &[XmlElementView<'_>], attrs: &mut Vec<EmitAttr>) {
    // 1. Simple inheritable attributes in C14N 1.1 §2.4 are ONLY xml:lang and xml:space.
    for anc in ancestors.iter().rev() {
        for attr in anc.attributes() {
            if attr.namespace_uri() != XML_NS_URI {
                continue;
            }
            if !matches!(attr.local_name(), "lang" | "space") {
                continue;
            }
            if attrs
                .iter()
                .any(|a| a.namespace_uri == XML_NS_URI && a.local_name == attr.local_name())
            {
                continue;
            }
            let mut value = ScrubbedString::with_capacity(attr.value().len());
            value.push_str(attr.value());
            attrs.push(EmitAttr {
                prefix: "xml".to_owned(),
                local_name: attr.local_name().to_owned(),
                namespace_uri: XML_NS_URI.to_owned(),
                value,
            });
        }
    }

    // 2. xml:base fixup outermost-to-innermost using C14N 1.1 Appendix A URI joining.
    let mut ancestor_base_count = 0usize;
    let mut accumulated = ScrubbedString::new();
    for anc in ancestors {
        if let Some(base_val) = anc.attribute("base", XML_NS_URI) {
            if ancestor_base_count == 0 {
                accumulated = ScrubbedString::with_capacity(base_val.len());
                accumulated.push_str(base_val);
            } else {
                accumulated = join_c14n11_uri(accumulated.as_str(), base_val);
            }
            ancestor_base_count = ancestor_base_count.saturating_add(1);
        }
    }

    if ancestor_base_count == 0 {
        return;
    }

    let existing_idx = attrs
        .iter()
        .position(|a| a.namespace_uri == XML_NS_URI && a.local_name == "base");

    let resolved = if let Some(idx) = existing_idx {
        let own_val = attrs.get(idx).map_or("", |a| a.value.as_str());
        join_c14n11_uri(accumulated.as_str(), own_val)
    } else if ancestor_base_count == 1 {
        join_c14n11_uri(accumulated.as_str(), "")
    } else {
        accumulated
    };

    if resolved.is_empty() {
        if let Some(idx) = existing_idx {
            let _ = attrs.remove(idx);
        }
    } else if let Some(slot) = existing_idx.and_then(|idx| attrs.get_mut(idx)) {
        slot.value = resolved;
    } else {
        attrs.push(EmitAttr {
            prefix: "xml".to_owned(),
            local_name: "base".to_owned(),
            namespace_uri: XML_NS_URI.to_owned(),
            value: resolved,
        });
    }
}

fn format_qname(prefix: Option<&str>, local_name: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
        _ => local_name.to_owned(),
    }
}

fn write_c14n_text<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    text: &str,
) -> Result<(), XmlProcessingError> {
    let mut start = 0usize;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'\r' => b"&#xD;",
            _ => continue,
        };
        if let Some(plain) = bytes.get(start..i) {
            sink.write_bytes(plain)?;
        }
        sink.write_bytes(esc)?;
        start = i.saturating_add(1);
    }
    if let Some(tail) = bytes.get(start..) {
        sink.write_bytes(tail)?;
    }
    Ok(())
}

fn write_c14n_attr_value<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    value: &str,
) -> Result<(), XmlProcessingError> {
    let mut start = 0usize;
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'"' => b"&quot;",
            b'\t' => b"&#x9;",
            b'\n' => b"&#xA;",
            b'\r' => b"&#xD;",
            _ => continue,
        };
        if let Some(plain) = bytes.get(start..i) {
            sink.write_bytes(plain)?;
        }
        sink.write_bytes(esc)?;
        start = i.saturating_add(1);
    }
    if let Some(tail) = bytes.get(start..) {
        sink.write_bytes(tail)?;
    }
    Ok(())
}

fn write_c14n_comment<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    body: &str,
    leading_nl: bool,
    trailing_nl: bool,
) -> Result<(), XmlProcessingError> {
    if leading_nl {
        sink.write_byte(b'\n')?;
    }
    sink.write_bytes(b"<!--")?;
    sink.write_bytes(body.as_bytes())?;
    sink.write_bytes(b"-->")?;
    if trailing_nl {
        sink.write_byte(b'\n')?;
    }
    Ok(())
}

fn write_c14n_pi<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    target: &str,
    data: &str,
    leading_nl: bool,
    trailing_nl: bool,
) -> Result<(), XmlProcessingError> {
    if leading_nl {
        sink.write_byte(b'\n')?;
    }
    sink.write_bytes(b"<?")?;
    sink.write_bytes(target.as_bytes())?;
    if !data.is_empty() {
        sink.write_byte(b' ')?;
        sink.write_bytes(data.as_bytes())?;
    }
    sink.write_bytes(b"?>")?;
    if trailing_nl {
        sink.write_byte(b'\n')?;
    }
    Ok(())
}

/// Streams canonical UTF-8 XML for an arbitrary filtered element subset of `doc` (used by
/// W3C XML-Signature XPath Filter 2.0) directly into `sink`.
///
/// Namespace bindings remain tracked across omitted elements, while `rendered_ns` reflects only
/// included ancestors so namespace declarations reappear accurately on newly included subtrees.
/// Inclusive C14N 1.0/1.1 `xml:*` inheritance and `xml:base` fixup apply across contiguous
/// omitted ancestor chains.
pub fn canonicalize_filtered_document_to_sink<S: CanonicalSink>(
    doc: &XmlDocument,
    included_elements: &HashSet<NodeId>,
    include_top_level_misc: bool,
    options: &XmlCanonicalizationOptions,
    sink: &mut S,
) -> Result<usize, XmlProcessingError> {
    if doc.version() == XmlVersion::Xml11 {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            "XML Canonicalization 1.0/1.1 requires XML 1.0 input.",
        ));
    }

    let mut bounded = BoundedCanonicalSink::new(sink, options.max_expanded_canonical_bytes);
    let include_comments = options.algorithm.includes_comments();
    let is_exclusive = options.algorithm.is_exclusive();
    let is_c14n11 = options.algorithm.is_c14n_11();

    let mut seen_root = false;
    let mut root_closed = false;

    for node in doc.document_nodes() {
        match node.kind() {
            XmlDomNodeKind::Element => {
                if let Some(root_elem) = node.as_element() {
                    seen_root = true;
                    canonicalize_filtered_subtree(
                        root_elem,
                        included_elements,
                        is_exclusive,
                        is_c14n11,
                        include_comments,
                        options,
                        &mut bounded,
                    )?;
                    root_closed = true;
                }
            }
            XmlDomNodeKind::Comment => {
                if include_top_level_misc && include_comments {
                    write_c14n_comment(&mut bounded, node.text(), root_closed, !seen_root)?;
                }
            }
            XmlDomNodeKind::ProcessingInstruction => {
                if include_top_level_misc {
                    write_c14n_pi(
                        &mut bounded,
                        node.pi_target(),
                        node.text(),
                        root_closed,
                        !seen_root,
                    )?;
                }
            }
            XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {}
        }
    }

    bounded.flush()
}

/// Canonicalizes a filtered element subset of `doc` into a zero-on-drop [`ScrubbedBuf`].
pub fn canonicalize_filtered_document(
    doc: &XmlDocument,
    included_elements: &HashSet<NodeId>,
    include_top_level_misc: bool,
    options: &XmlCanonicalizationOptions,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let mut out = ScrubbedBuf::new();
    let _ = canonicalize_filtered_document_to_sink(
        doc,
        included_elements,
        include_top_level_misc,
        options,
        &mut out,
    )?;
    Ok(out)
}

fn canonicalize_filtered_subtree<S: CanonicalSink>(
    root_elem: XmlElementView<'_>,
    included_elements: &HashSet<NodeId>,
    is_exclusive: bool,
    is_c14n11: bool,
    include_comments: bool,
    options: &XmlCanonicalizationOptions,
    bounded: &mut BoundedCanonicalSink<'_, S>,
) -> Result<(), XmlProcessingError> {
    enum Work<'d> {
        Enter(XmlElementView<'d>, usize),
        Exit(String, usize, bool),
        Leaf(XmlNodeView<'d>),
    }

    let mut in_scope_ns: Vec<NsEntry> = Vec::new();
    let mut rendered_ns: Vec<NsEntry> = Vec::new();
    let mut work: Vec<Work<'_>> = vec![Work::Enter(root_elem, 1)];

    while let Some(item) = work.pop() {
        match item {
            Work::Enter(elem, depth) => {
                for ns in elem.namespace_decls() {
                    let mut uri = ScrubbedString::with_capacity(ns.uri().len());
                    uri.push_str(ns.uri());
                    in_scope_ns.push(NsEntry {
                        prefix: ns.prefix().to_owned(),
                        uri,
                        depth,
                    });
                }

                let is_included = included_elements.contains(&elem.node_id());
                let qname = elem.qname().to_owned();

                if is_included {
                    let mut attrs: Vec<EmitAttr> = Vec::new();
                    for attr in elem.attributes() {
                        let mut val = ScrubbedString::with_capacity(attr.value().len());
                        val.push_str(attr.value());
                        attrs.push(EmitAttr {
                            prefix: attr.prefix().to_owned(),
                            local_name: attr.local_name().to_owned(),
                            namespace_uri: attr.namespace_uri().to_owned(),
                            value: val,
                        });
                    }

                    if !is_exclusive {
                        let mut omitted_ancestors: Vec<XmlElementView<'_>> = Vec::new();
                        let mut cur = elem.parent();
                        while let Some(anc) = cur {
                            if included_elements.contains(&anc.node_id()) {
                                break;
                            }
                            omitted_ancestors.push(anc);
                            cur = anc.parent();
                        }
                        if !omitted_ancestors.is_empty() {
                            omitted_ancestors.reverse();
                            if is_c14n11 {
                                apply_c14n11_xml_inheritance(&omitted_ancestors, &mut attrs);
                            } else {
                                apply_c14n10_xml_inheritance(&omitted_ancestors, &mut attrs);
                            }
                        }
                    }

                    emit_start_tag(
                        bounded,
                        &qname,
                        elem.prefix(),
                        depth,
                        is_exclusive,
                        options.inclusive_namespace_prefixes(),
                        &in_scope_ns,
                        &mut rendered_ns,
                        &mut attrs,
                    )?;
                }

                work.push(Work::Exit(qname, depth, is_included));
                let children: Vec<XmlNodeView<'_>> = elem.child_nodes().collect();
                for child in children.into_iter().rev() {
                    if let Some(child_el) = child.as_element() {
                        work.push(Work::Enter(child_el, depth.saturating_add(1)));
                    } else if is_included {
                        work.push(Work::Leaf(child));
                    }
                }
            }
            Work::Exit(qname, depth, is_included) => {
                if is_included {
                    bounded.write_bytes(b"</")?;
                    bounded.write_bytes(qname.as_bytes())?;
                    bounded.write_byte(b'>')?;
                    pop_depth(&mut rendered_ns, depth);
                }
                pop_depth(&mut in_scope_ns, depth);
            }
            Work::Leaf(node) => match node.kind() {
                XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                    write_c14n_text(bounded, node.text())?;
                }
                XmlDomNodeKind::Comment => {
                    if include_comments {
                        write_c14n_comment(bounded, node.text(), false, false)?;
                    }
                }
                XmlDomNodeKind::ProcessingInstruction => {
                    write_c14n_pi(bounded, node.pi_target(), node.text(), false, false)?;
                }
                XmlDomNodeKind::Element => {}
            },
        }
    }

    Ok(())
}

/// Returns the W3C algorithm URI for `algorithm`.
#[must_use]
pub const fn canonicalization_algorithm_uri(
    algorithm: XmlCanonicalizationAlgorithm,
) -> &'static str {
    match algorithm {
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#"
        }
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
            "http://www.w3.org/2006/12/xml-c14n11"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments => {
            "http://www.w3.org/2006/12/xml-c14n11#WithComments"
        }
    }
}
