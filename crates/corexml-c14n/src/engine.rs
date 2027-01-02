//! Streaming (`Utf8TokenReader<'a>`) and iterative DOM (`XmlDocument` / `XmlElementView`) W3C
//! Exclusive C14N 1.0 and Inclusive C14N 1.0 / 1.1 canonicalization engine.

use std::collections::HashSet;

use corexml_core::scan::{scan_write_attr_xml10, scan_write_text_xml10};
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8TokenReader, Utf8XmlReaderOptions, XmlProcessingError,
    XmlProcessingFailureKind, XmlToken, XmlVersion, normalize_eol_into, unescape_attr_into,
    unescape_text_into,
};
use corexml_dom::{NodeId, XmlDocument, XmlDomNodeKind, XmlElementView, XmlNodeView};

use crate::sink::{BoundedCanonicalSink, CanonicalSink};
use crate::xml_base::join_c14n11_uri;
use crate::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XML_DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Zero-copy borrowed string slice or zero-on-drop owned [`ScrubbedString`] (allocated only
/// when XML unescaping, EOL normalization, or C14N 1.1 `xml:base` joining is required).
#[derive(Debug)]
enum MaybeScrubbed<'a> {
    Borrowed(&'a str),
    Owned(ScrubbedString),
}

impl<'a> MaybeScrubbed<'a> {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }

    #[inline]
    fn clone_value(&self) -> Self {
        match self {
            Self::Borrowed(s) => Self::Borrowed(s),
            Self::Owned(s) => {
                let mut copy = ScrubbedString::with_capacity(s.len());
                copy.push_str(s.as_str());
                Self::Owned(copy)
            }
        }
    }
}

#[derive(Debug)]
struct NsEntry<'a> {
    prefix: &'a str,
    uri: MaybeScrubbed<'a>,
    depth: usize,
}

#[derive(Debug)]
struct EmitNs<'a> {
    prefix: &'a str,
    uri: MaybeScrubbed<'a>,
}

#[derive(Debug)]
struct EmitAttr<'a> {
    prefix: &'a str,
    local_name: &'a str,
    namespace_uri: MaybeScrubbed<'a>,
    value: MaybeScrubbed<'a>,
}

#[derive(Debug)]
struct OpenFrame<'a> {
    qname: &'a str,
    depth: usize,
    emitted: bool,
}

#[derive(Debug, Default)]
struct EmitScratch<'a> {
    ns_to_emit: Vec<EmitNs<'a>>,
    seen_prefixes: HashSet<&'a str>,
}

/// Streams canonical UTF-8 XML directly from zero-copy [`Utf8TokenReader`] into `sink` without
/// constructing a DOM or buffering the full canonical output.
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

    let mut reader = Utf8TokenReader::new(utf8_xml, reader_options)?;
    let version = reader.options().version;
    let mut bounded = BoundedCanonicalSink::new(sink, options.max_expanded_canonical_bytes);

    let include_comments = options.algorithm.includes_comments();
    let is_exclusive = options.algorithm.is_exclusive();

    let mut in_scope_ns: Vec<NsEntry<'_>> = Vec::with_capacity(16);
    let mut rendered_ns: Vec<NsEntry<'_>> = Vec::with_capacity(16);
    let mut stack: Vec<OpenFrame<'_>> = Vec::with_capacity(16);
    let mut raw_attrs: Vec<(Option<&'_ str>, &'_ str, MaybeScrubbed<'_>)> = Vec::with_capacity(8);
    let mut emit_attrs: Vec<EmitAttr<'_>> = Vec::with_capacity(8);
    let mut emit_scratch: EmitScratch<'_> = EmitScratch::default();
    let mut text_scratch = ScrubbedString::new();

    let mut seen_root = false;
    let mut root_closed = false;
    let mut skip_depth: Option<usize> = None;

    while let Some(tok) = reader.read_token()? {
        match tok {
            XmlToken::XmlDeclaration {
                version: decl_ver, ..
            } => {
                if !decl_ver.starts_with("1.") || decl_ver == "1.1" {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::Unspecified,
                        "XML Canonicalization 1.0/1.1 requires XML 1.0 input.",
                    ));
                }
            }
            XmlToken::StartElement {
                qname,
                prefix,
                local_name,
            } => {
                let depth = stack.len().saturating_add(1);
                if depth == 1 {
                    seen_root = true;
                }

                let _ = raw_attrs.drain(..);
                while let Some(sub) = reader.next_start_tag_token()? {
                    match sub {
                        XmlToken::NamespaceDecl {
                            prefix: dp,
                            raw_uri,
                            is_escaped,
                        } => {
                            let uri = if is_escaped {
                                let mut s = ScrubbedString::with_capacity(raw_uri.len());
                                unescape_attr_into(raw_uri, version, &mut s)?;
                                MaybeScrubbed::Owned(s)
                            } else {
                                MaybeScrubbed::Borrowed(raw_uri)
                            };
                            in_scope_ns.push(NsEntry {
                                prefix: dp.unwrap_or(""),
                                uri,
                                depth,
                            });
                        }
                        XmlToken::Attribute {
                            prefix: ap,
                            local_name: al,
                            raw_value,
                            is_escaped,
                            ..
                        } => {
                            if skip_depth.is_none() {
                                let val = if is_escaped {
                                    let mut s = ScrubbedString::with_capacity(raw_value.len());
                                    unescape_attr_into(raw_value, version, &mut s)?;
                                    MaybeScrubbed::Owned(s)
                                } else {
                                    MaybeScrubbed::Borrowed(raw_value)
                                };
                                raw_attrs.push((ap, al, val));
                            }
                        }
                        _ => break,
                    }
                }

                let elem_prefix = prefix.unwrap_or("");
                if skip_depth.is_none()
                    && options.exclude_enveloped_signature
                    && depth == 2
                    && local_name == "Signature"
                    && lookup_latest_str(&in_scope_ns, elem_prefix) == XML_DSIG_NS_URI
                {
                    skip_depth = Some(depth);
                }

                let emitted = skip_depth.is_none();
                if emitted {
                    let _ = emit_attrs.drain(..);
                    for (ap, al, val) in raw_attrs.drain(..) {
                        let attr_prefix = ap.unwrap_or("");
                        let attr_ns = match ap {
                            None => MaybeScrubbed::Borrowed(""),
                            Some("xml") => MaybeScrubbed::Borrowed(XML_NS_URI),
                            Some(p) => lookup_latest_value(&in_scope_ns, p),
                        };
                        emit_attrs.push(EmitAttr {
                            prefix: attr_prefix,
                            local_name: al,
                            namespace_uri: attr_ns,
                            value: val,
                        });
                    }
                    emit_start_tag(
                        &mut bounded,
                        qname,
                        elem_prefix,
                        depth,
                        is_exclusive,
                        options.inclusive_namespace_prefixes(),
                        &in_scope_ns,
                        &mut rendered_ns,
                        &mut emit_attrs,
                        &mut emit_scratch,
                    )?;
                }

                stack.push(OpenFrame {
                    qname,
                    depth,
                    emitted,
                });
            }
            XmlToken::EndElement { .. } => {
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
            XmlToken::Text { raw, is_escaped } => {
                if stack.last().is_some_and(|f| f.emitted) {
                    if !is_escaped {
                        write_c14n_text(&mut bounded, raw)?;
                    } else {
                        text_scratch.scrub_clear();
                        unescape_text_into(raw, version, &mut text_scratch)?;
                        write_c14n_text(&mut bounded, text_scratch.as_str())?;
                    }
                }
            }
            XmlToken::CData { raw, is_escaped } => {
                if stack.last().is_some_and(|f| f.emitted) {
                    if !is_escaped {
                        write_c14n_text(&mut bounded, raw)?;
                    } else {
                        text_scratch.scrub_clear();
                        normalize_eol_into(raw, version, &mut text_scratch);
                        write_c14n_text(&mut bounded, text_scratch.as_str())?;
                    }
                }
            }
            XmlToken::Comment { raw, is_escaped } => {
                if !include_comments {
                    continue;
                }
                let emit_outside = stack.is_empty();
                if !emit_outside && !stack.last().is_some_and(|f| f.emitted) {
                    continue;
                }
                let body = if !is_escaped {
                    raw
                } else {
                    text_scratch.scrub_clear();
                    normalize_eol_into(raw, version, &mut text_scratch);
                    text_scratch.as_str()
                };
                if emit_outside {
                    write_c14n_comment(&mut bounded, body, root_closed, !seen_root)?;
                } else {
                    write_c14n_comment(&mut bounded, body, false, false)?;
                }
            }
            XmlToken::ProcessingInstruction {
                target,
                raw_data,
                is_escaped,
            } => {
                let emit_outside = stack.is_empty();
                if !emit_outside && !stack.last().is_some_and(|f| f.emitted) {
                    continue;
                }
                let data = if !is_escaped {
                    raw_data
                } else {
                    text_scratch.scrub_clear();
                    normalize_eol_into(raw_data, version, &mut text_scratch);
                    text_scratch.as_str()
                };
                if emit_outside {
                    write_c14n_pi(&mut bounded, target, data, root_closed, !seen_root)?;
                } else {
                    write_c14n_pi(&mut bounded, target, data, false, false)?;
                }
            }
            XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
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

fn canonicalize_element_into<'d, S: CanonicalSink>(
    root_elem: XmlElementView<'d>,
    excluded_node: Option<NodeId>,
    options: &XmlCanonicalizationOptions,
    bounded: &mut BoundedCanonicalSink<'_, S>,
) -> Result<(), XmlProcessingError> {
    if excluded_node == Some(root_elem.node_id()) {
        return Ok(());
    }

    enum Work<'d> {
        Enter(XmlElementView<'d>, usize),
        Exit(&'d str, usize),
        Leaf(XmlNodeView<'d>),
    }

    let is_exclusive = options.algorithm.is_exclusive();
    let is_c14n11 = options.algorithm.is_c14n_11();
    let include_comments = options.algorithm.includes_comments();

    let mut in_scope_ns: Vec<NsEntry<'d>> = Vec::with_capacity(16);
    let mut rendered_ns: Vec<NsEntry<'d>> = Vec::with_capacity(16);
    let mut attrs: Vec<EmitAttr<'d>> = Vec::with_capacity(8);
    let mut emit_scratch: EmitScratch<'d> = EmitScratch::default();

    // Seed omitted ancestor namespace context at depth 0 (never rendered unless selected).
    let mut ancestors: Vec<XmlElementView<'d>> = Vec::new();
    if let Some(parent) = root_elem.parent() {
        for (prefix, uri) in parent.in_scope_namespaces() {
            if prefix == "xml" {
                continue;
            }
            in_scope_ns.push(NsEntry {
                prefix,
                uri: MaybeScrubbed::Borrowed(uri),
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

    let mut children_buf: Vec<XmlNodeView<'d>> = Vec::with_capacity(16);
    let mut work: Vec<Work<'d>> = vec![Work::Enter(root_elem, 1)];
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
                    in_scope_ns.push(NsEntry {
                        prefix: ns.prefix(),
                        uri: MaybeScrubbed::Borrowed(ns.uri()),
                        depth,
                    });
                }

                let _ = attrs.drain(..);
                for attr in elem.attributes() {
                    attrs.push(EmitAttr {
                        prefix: attr.prefix(),
                        local_name: attr.local_name(),
                        namespace_uri: MaybeScrubbed::Borrowed(attr.namespace_uri()),
                        value: MaybeScrubbed::Borrowed(attr.value()),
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

                let qname = elem.qname();
                emit_start_tag(
                    bounded,
                    qname,
                    elem.prefix(),
                    depth,
                    is_exclusive,
                    options.inclusive_namespace_prefixes(),
                    &in_scope_ns,
                    &mut rendered_ns,
                    &mut attrs,
                    &mut emit_scratch,
                )?;

                work.push(Work::Exit(qname, depth));
                let _ = children_buf.drain(..);
                children_buf.extend(elem.child_nodes());
                for child in children_buf.drain(..).rev() {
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
fn emit_start_tag<'a, S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    qname: &str,
    elem_prefix: &'a str,
    depth: usize,
    is_exclusive: bool,
    inclusive_prefixes: &[String],
    in_scope_ns: &[NsEntry<'a>],
    rendered_ns: &mut Vec<NsEntry<'a>>,
    attrs: &mut [EmitAttr<'a>],
    scratch: &mut EmitScratch<'a>,
) -> Result<(), XmlProcessingError> {
    let _ = scratch.ns_to_emit.drain(..);

    if is_exclusive {
        // 1. Element's own prefix (including "" for unprefixed elements).
        try_add_ns_candidate(
            elem_prefix,
            in_scope_ns,
            rendered_ns,
            &mut scratch.ns_to_emit,
        );

        // 2. Visibly utilized qualified attribute prefixes (unprefixed attrs never use "").
        for attr in attrs.iter() {
            if !attr.prefix.is_empty() {
                try_add_ns_candidate(
                    attr.prefix,
                    in_scope_ns,
                    rendered_ns,
                    &mut scratch.ns_to_emit,
                );
            }
        }

        // 3. InclusiveNamespaces PrefixList tokens.
        for token in inclusive_prefixes {
            let tok = token.as_str();
            if tok == "#default" {
                try_add_ns_candidate("", in_scope_ns, rendered_ns, &mut scratch.ns_to_emit);
            } else if tok != "xml"
                && let Some(entry) = lookup_latest_entry(in_scope_ns, tok)
                && !entry.uri.as_str().is_empty()
            {
                try_add_ns_candidate(
                    entry.prefix,
                    in_scope_ns,
                    rendered_ns,
                    &mut scratch.ns_to_emit,
                );
            }
        }
    } else {
        // Inclusive C14N 1.0/1.1: consider every active distinct prefix in scope (excluding "xml").
        let _ = scratch.seen_prefixes.drain();
        for entry in in_scope_ns.iter().rev() {
            if entry.prefix == "xml" || !scratch.seen_prefixes.insert(entry.prefix) {
                continue;
            }
            try_add_ns_candidate(
                entry.prefix,
                in_scope_ns,
                rendered_ns,
                &mut scratch.ns_to_emit,
            );
        }
    }

    if scratch.ns_to_emit.len() > 1 {
        scratch
            .ns_to_emit
            .sort_by(|a, b| a.prefix.as_bytes().cmp(b.prefix.as_bytes()));
    }
    if attrs.len() > 1 {
        attrs.sort_by(|a, b| {
            a.namespace_uri
                .as_str()
                .as_bytes()
                .cmp(b.namespace_uri.as_str().as_bytes())
                .then_with(|| a.local_name.as_bytes().cmp(b.local_name.as_bytes()))
        });
    }

    sink.write_byte(b'<')?;
    sink.write_bytes(qname.as_bytes())?;

    for ns in scratch.ns_to_emit.drain(..) {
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

fn try_add_ns_candidate<'a>(
    prefix: &'a str,
    in_scope_ns: &[NsEntry<'a>],
    rendered_ns: &[NsEntry<'a>],
    ns_to_emit: &mut Vec<EmitNs<'a>>,
) {
    if prefix == "xml" {
        return;
    }
    if ns_to_emit.iter().any(|e| e.prefix == prefix) {
        return;
    }
    let in_scope_entry = lookup_latest_entry(in_scope_ns, prefix);
    let in_scope_uri = in_scope_entry.map_or("", |e| e.uri.as_str());
    let rendered_uri = lookup_latest_str(rendered_ns, prefix);
    if in_scope_uri == rendered_uri {
        return;
    }
    if prefix.is_empty() && in_scope_uri.is_empty() && rendered_uri.is_empty() {
        return;
    }
    let uri = match in_scope_entry {
        Some(e) => e.uri.clone_value(),
        None => MaybeScrubbed::Borrowed(""),
    };
    ns_to_emit.push(EmitNs { prefix, uri });
}

#[inline]
fn lookup_latest_entry<'s, 'a>(
    entries: &'s [NsEntry<'a>],
    prefix: &str,
) -> Option<&'s NsEntry<'a>> {
    entries.iter().rev().find(|e| e.prefix == prefix)
}

#[inline]
fn lookup_latest_str<'s>(entries: &'s [NsEntry<'_>], prefix: &str) -> &'s str {
    lookup_latest_entry(entries, prefix).map_or("", |e| e.uri.as_str())
}

#[inline]
fn lookup_latest_value<'a>(entries: &[NsEntry<'a>], prefix: &str) -> MaybeScrubbed<'a> {
    lookup_latest_entry(entries, prefix)
        .map_or(MaybeScrubbed::Borrowed(""), |e| e.uri.clone_value())
}

fn pop_depth(entries: &mut Vec<NsEntry<'_>>, depth: usize) {
    while let Some(last) = entries.last() {
        if last.depth == depth {
            let _ = entries.pop();
        } else {
            break;
        }
    }
}

fn apply_c14n10_xml_inheritance<'d>(
    ancestors: &[XmlElementView<'d>],
    attrs: &mut Vec<EmitAttr<'d>>,
) {
    // Nearest omitted ancestor wins; inherit ALL xml:* attributes not already on subtree root.
    for anc in ancestors.iter().rev() {
        for attr in anc.attributes() {
            if attr.namespace_uri() != XML_NS_URI {
                continue;
            }
            if attrs.iter().any(|a| {
                a.namespace_uri.as_str() == XML_NS_URI && a.local_name == attr.local_name()
            }) {
                continue;
            }
            attrs.push(EmitAttr {
                prefix: "xml",
                local_name: attr.local_name(),
                namespace_uri: MaybeScrubbed::Borrowed(XML_NS_URI),
                value: MaybeScrubbed::Borrowed(attr.value()),
            });
        }
    }
}

fn apply_c14n11_xml_inheritance<'d>(
    ancestors: &[XmlElementView<'d>],
    attrs: &mut Vec<EmitAttr<'d>>,
) {
    // 1. Simple inheritable attributes in C14N 1.1 §2.4 are ONLY xml:lang and xml:space.
    for anc in ancestors.iter().rev() {
        for attr in anc.attributes() {
            if attr.namespace_uri() != XML_NS_URI {
                continue;
            }
            if !matches!(attr.local_name(), "lang" | "space") {
                continue;
            }
            if attrs.iter().any(|a| {
                a.namespace_uri.as_str() == XML_NS_URI && a.local_name == attr.local_name()
            }) {
                continue;
            }
            attrs.push(EmitAttr {
                prefix: "xml",
                local_name: attr.local_name(),
                namespace_uri: MaybeScrubbed::Borrowed(XML_NS_URI),
                value: MaybeScrubbed::Borrowed(attr.value()),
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
        .position(|a| a.namespace_uri.as_str() == XML_NS_URI && a.local_name == "base");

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
        slot.value = MaybeScrubbed::Owned(resolved);
    } else {
        attrs.push(EmitAttr {
            prefix: "xml",
            local_name: "base",
            namespace_uri: MaybeScrubbed::Borrowed(XML_NS_URI),
            value: MaybeScrubbed::Owned(resolved),
        });
    }
}

#[inline]
const fn utf8_char_len(first_byte: u8) -> usize {
    if first_byte < 0x80 {
        1
    } else if first_byte < 0xE0 {
        2
    } else if first_byte < 0xF0 {
        3
    } else {
        4
    }
}

fn write_c14n_text<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    text: &str,
) -> Result<(), XmlProcessingError> {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        let clean = scan_write_text_xml10(rest);
        if clean > 0 {
            if let Some(plain) = rest.get(..clean) {
                sink.write_bytes(plain)?;
            }
            rest = rest.get(clean..).unwrap_or(&[]);
            if rest.is_empty() {
                break;
            }
        }
        let Some(&b) = rest.first() else {
            break;
        };
        match b {
            b'&' => {
                sink.write_bytes(b"&amp;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'<' => {
                sink.write_bytes(b"&lt;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'>' => {
                sink.write_bytes(b"&gt;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'\r' => {
                sink.write_bytes(b"&#xD;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            _ => {
                let step = utf8_char_len(b).min(rest.len());
                if let Some(ch_bytes) = rest.get(..step) {
                    sink.write_bytes(ch_bytes)?;
                }
                rest = rest.get(step..).unwrap_or(&[]);
            }
        }
    }
    Ok(())
}

fn write_c14n_attr_value<S: CanonicalSink>(
    sink: &mut BoundedCanonicalSink<'_, S>,
    value: &str,
) -> Result<(), XmlProcessingError> {
    let mut rest = value.as_bytes();
    while !rest.is_empty() {
        let clean = scan_write_attr_xml10(rest);
        if clean > 0 {
            if let Some(plain) = rest.get(..clean) {
                sink.write_bytes(plain)?;
            }
            rest = rest.get(clean..).unwrap_or(&[]);
            if rest.is_empty() {
                break;
            }
        }
        let Some(&b) = rest.first() else {
            break;
        };
        match b {
            b'&' => {
                sink.write_bytes(b"&amp;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'<' => {
                sink.write_bytes(b"&lt;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'"' => {
                sink.write_bytes(b"&quot;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'\t' => {
                sink.write_bytes(b"&#x9;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'\n' => {
                sink.write_bytes(b"&#xA;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            b'\r' => {
                sink.write_bytes(b"&#xD;")?;
                rest = rest.get(1..).unwrap_or(&[]);
            }
            _ => {
                // Note: W3C C14N does NOT escape `>` in attribute values; pass `>` and
                // non-special multibyte sequences (e.g. leading 0xEF) through verbatim.
                let step = utf8_char_len(b).min(rest.len());
                if let Some(ch_bytes) = rest.get(..step) {
                    sink.write_bytes(ch_bytes)?;
                }
                rest = rest.get(step..).unwrap_or(&[]);
            }
        }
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

#[allow(clippy::too_many_arguments)]
fn canonicalize_filtered_subtree<'d, S: CanonicalSink>(
    root_elem: XmlElementView<'d>,
    included_elements: &HashSet<NodeId>,
    is_exclusive: bool,
    is_c14n11: bool,
    include_comments: bool,
    options: &XmlCanonicalizationOptions,
    bounded: &mut BoundedCanonicalSink<'_, S>,
) -> Result<(), XmlProcessingError> {
    enum Work<'d> {
        Enter(XmlElementView<'d>, usize),
        Exit(&'d str, usize, bool),
        Leaf(XmlNodeView<'d>),
    }

    let mut in_scope_ns: Vec<NsEntry<'d>> = Vec::with_capacity(16);
    let mut rendered_ns: Vec<NsEntry<'d>> = Vec::with_capacity(16);
    let mut attrs: Vec<EmitAttr<'d>> = Vec::with_capacity(8);
    let mut emit_scratch: EmitScratch<'d> = EmitScratch::default();
    let mut children_buf: Vec<XmlNodeView<'d>> = Vec::with_capacity(16);
    let mut work: Vec<Work<'d>> = vec![Work::Enter(root_elem, 1)];

    while let Some(item) = work.pop() {
        match item {
            Work::Enter(elem, depth) => {
                for ns in elem.namespace_decls() {
                    in_scope_ns.push(NsEntry {
                        prefix: ns.prefix(),
                        uri: MaybeScrubbed::Borrowed(ns.uri()),
                        depth,
                    });
                }

                let is_included = included_elements.contains(&elem.node_id());
                let qname = elem.qname();

                if is_included {
                    let _ = attrs.drain(..);
                    for attr in elem.attributes() {
                        attrs.push(EmitAttr {
                            prefix: attr.prefix(),
                            local_name: attr.local_name(),
                            namespace_uri: MaybeScrubbed::Borrowed(attr.namespace_uri()),
                            value: MaybeScrubbed::Borrowed(attr.value()),
                        });
                    }

                    if !is_exclusive {
                        let mut omitted_ancestors: Vec<XmlElementView<'d>> = Vec::new();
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
                        qname,
                        elem.prefix(),
                        depth,
                        is_exclusive,
                        options.inclusive_namespace_prefixes(),
                        &in_scope_ns,
                        &mut rendered_ns,
                        &mut attrs,
                        &mut emit_scratch,
                    )?;
                }

                work.push(Work::Exit(qname, depth, is_included));
                let _ = children_buf.drain(..);
                children_buf.extend(elem.child_nodes());
                for child in children_buf.drain(..).rev() {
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
