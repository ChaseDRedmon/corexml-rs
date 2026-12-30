//! Single-pass lossless UTF-8 XML trivia scanner partitioning 100% of raw bytes into exact
//! contiguous [`XmlTriviaNode`]s after strict `Utf8XmlReader` validation.

use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, is_xml_whitespace};

use crate::codec::split_qname;
use crate::document::{TextSpan, XmlTriviaAttr, XmlTriviaElement};
use crate::error::{TriviaError, TriviaFailureKind};
use crate::nodes::{XmlTriviaAttrDetail, XmlTriviaDeclaration, XmlTriviaNode, XmlTriviaNodeKind};
use crate::options::XmlTriviaOptions;

/// Complete scanned metadata for an [`crate::XmlTriviaDocument`].
#[derive(Debug)]
pub(crate) struct ScannedTrivia {
    pub(crate) has_utf8_bom: bool,
    pub(crate) declaration: Option<XmlTriviaDeclaration>,
    pub(crate) document_nodes: Vec<XmlTriviaNode>,
    pub(crate) elements: Vec<XmlTriviaElement>,
    pub(crate) element_meta: Vec<ElementMeta>,
    pub(crate) root_index: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ElementMeta {
    pub(crate) parent_index: Option<usize>,
    pub(crate) depth: usize,
    pub(crate) name_span: TextSpan,
    pub(crate) open_tag_closing_trivia_span: TextSpan,
    pub(crate) close_tag_span: Option<TextSpan>,
    pub(crate) close_tag_name_span: Option<TextSpan>,
    pub(crate) attr_details: Vec<XmlTriviaAttrDetail>,
    pub(crate) child_nodes: Vec<XmlTriviaNode>,
}

/// Lossless scanner building a contiguous UTF-8 trivia syntax tree.
#[derive(Debug)]
pub(crate) struct XmlTriviaScanner;

impl XmlTriviaScanner {
    /// Strictly validates `utf8_bytes` via `Utf8XmlReader` (`allow_dtd: false`) and partitions
    /// all bytes into exact contiguous trivia spans.
    pub(crate) fn scan(
        utf8_bytes: &[u8],
        options: XmlTriviaOptions,
    ) -> Result<ScannedTrivia, TriviaError> {
        if utf8_bytes.len() > options.max_input_bytes {
            return Err(TriviaError::new(
                TriviaFailureKind::LimitExceeded,
                "CXML_TRIVIA_LIMIT_BYTES",
            ));
        }

        let reader_options = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_input_bytes,
            max_attributes_per_element: options.max_attributes,
            max_name_length: options.max_name_length,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_bytes, reader_options)?;
        while reader.read_event()?.is_some() {}

        let has_utf8_bom = utf8_bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        let mut pos = if has_utf8_bom { 3usize } else { 0usize };
        let len = utf8_bytes.len();

        let mut declaration: Option<XmlTriviaDeclaration> = None;
        let mut document_nodes: Vec<XmlTriviaNode> = Vec::new();
        let mut elements: Vec<XmlTriviaElement> = Vec::new();
        let mut element_meta: Vec<ElementMeta> = Vec::new();
        let mut root_index: Option<usize> = None;
        let mut open_stack: Vec<usize> = Vec::new();

        // Check optional leading XML declaration strictly at `pos` (after BOM).
        if utf8_bytes.get(pos..pos.saturating_add(5)) == Some(b"<?xml")
            && utf8_bytes
                .get(pos.saturating_add(5))
                .is_some_and(|&b| is_xml_whitespace(b))
        {
            let end = find_subslice(utf8_bytes, pos.saturating_add(5), b"?>").ok_or_else(|| {
                TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_DECL")
            })?;
            let decl_end = end.saturating_add(2);
            let decl_span = TextSpan::new(pos, decl_end.saturating_sub(pos));
            let decl = parse_xml_declaration(utf8_bytes, decl_span)?;
            declaration = Some(decl);
            document_nodes.push(XmlTriviaNode {
                kind: XmlTriviaNodeKind::Declaration,
                full_span: decl_span,
                parent_element_index: None,
                element_index: None,
                target_span: None,
                data_span: None,
            });
            pos = decl_end;
        }

        while pos < len {
            let parent_opt = open_stack.last().copied();
            let Some(&b) = utf8_bytes.get(pos) else {
                break;
            };

            if b == b'<' {
                let next = utf8_bytes.get(pos.saturating_add(1)).copied();
                if next == Some(b'!') {
                    if utf8_bytes.get(pos..pos.saturating_add(4)) == Some(b"<!--") {
                        let inner_start = pos.saturating_add(4);
                        let end_rel =
                            find_subslice(utf8_bytes, inner_start, b"-->").ok_or_else(|| {
                                TriviaError::new(
                                    TriviaFailureKind::InvalidXml,
                                    "CXML_TRIVIA_BAD_COMMENT",
                                )
                            })?;
                        let full_end = end_rel.saturating_add(3);
                        let node = XmlTriviaNode {
                            kind: XmlTriviaNodeKind::Comment,
                            full_span: TextSpan::new(pos, full_end.saturating_sub(pos)),
                            parent_element_index: parent_opt,
                            element_index: None,
                            target_span: None,
                            data_span: Some(TextSpan::new(
                                inner_start,
                                end_rel.saturating_sub(inner_start),
                            )),
                        };
                        push_node(parent_opt, node, &mut document_nodes, &mut element_meta);
                        pos = full_end;
                        continue;
                    }
                    if utf8_bytes.get(pos..pos.saturating_add(9)) == Some(b"<![CDATA[") {
                        let inner_start = pos.saturating_add(9);
                        let end_rel =
                            find_subslice(utf8_bytes, inner_start, b"]]>").ok_or_else(|| {
                                TriviaError::new(
                                    TriviaFailureKind::InvalidXml,
                                    "CXML_TRIVIA_BAD_CDATA",
                                )
                            })?;
                        let full_end = end_rel.saturating_add(3);
                        let node = XmlTriviaNode {
                            kind: XmlTriviaNodeKind::CData,
                            full_span: TextSpan::new(pos, full_end.saturating_sub(pos)),
                            parent_element_index: parent_opt,
                            element_index: None,
                            target_span: None,
                            data_span: Some(TextSpan::new(
                                inner_start,
                                end_rel.saturating_sub(inner_start),
                            )),
                        };
                        push_node(parent_opt, node, &mut document_nodes, &mut element_meta);
                        pos = full_end;
                        continue;
                    }
                    return Err(TriviaError::new(
                        TriviaFailureKind::DtdProhibited,
                        "CXML_TRIVIA_DTD",
                    ));
                }

                if next == Some(b'?') {
                    let target_start = pos.saturating_add(2);
                    let end = find_subslice(utf8_bytes, target_start, b"?>").ok_or_else(|| {
                        TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_PI")
                    })?;
                    let mut target_end = target_start;
                    while target_end < end
                        && utf8_bytes
                            .get(target_end)
                            .is_some_and(|&c| !is_xml_whitespace(c))
                    {
                        target_end = target_end.saturating_add(1);
                    }
                    let mut data_start = target_end;
                    while data_start < end
                        && utf8_bytes
                            .get(data_start)
                            .is_some_and(|&c| is_xml_whitespace(c))
                    {
                        data_start = data_start.saturating_add(1);
                    }
                    let full_end = end.saturating_add(2);
                    let node = XmlTriviaNode {
                        kind: XmlTriviaNodeKind::ProcessingInstruction,
                        full_span: TextSpan::new(pos, full_end.saturating_sub(pos)),
                        parent_element_index: parent_opt,
                        element_index: None,
                        target_span: Some(TextSpan::new(
                            target_start,
                            target_end.saturating_sub(target_start),
                        )),
                        data_span: Some(TextSpan::new(data_start, end.saturating_sub(data_start))),
                    };
                    push_node(parent_opt, node, &mut document_nodes, &mut element_meta);
                    pos = full_end;
                    continue;
                }

                if next == Some(b'/') {
                    // Closing tag: </name ...>
                    let close_start = pos;
                    let name_start = pos.saturating_add(2);
                    let mut name_end = name_start;
                    while name_end < len
                        && utf8_bytes
                            .get(name_end)
                            .is_some_and(|&c| !is_xml_whitespace(c) && c != b'>')
                    {
                        name_end = name_end.saturating_add(1);
                    }
                    let mut gt = name_end;
                    while gt < len && utf8_bytes.get(gt) != Some(&b'>') {
                        gt = gt.saturating_add(1);
                    }
                    if utf8_bytes.get(gt) != Some(&b'>') {
                        return Err(TriviaError::new(
                            TriviaFailureKind::InvalidXml,
                            "CXML_TRIVIA_NO_CLOSE_TAG",
                        ));
                    }
                    let close_end = gt.saturating_add(1);
                    let elem_idx = open_stack.pop().ok_or_else(|| {
                        TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_UNMATCHED_END")
                    })?;

                    if let Some(el) = elements.get_mut(elem_idx) {
                        let full_start = el.full_span.start;
                        let start_tag_end = el.start_tag_span.end();
                        el.full_span =
                            TextSpan::new(full_start, close_end.saturating_sub(full_start));
                        el.content_span = Some(TextSpan::new(
                            start_tag_end,
                            close_start.saturating_sub(start_tag_end),
                        ));
                    }
                    if let Some(meta) = element_meta.get_mut(elem_idx) {
                        meta.close_tag_span = Some(TextSpan::new(
                            close_start,
                            close_end.saturating_sub(close_start),
                        ));
                        meta.close_tag_name_span = Some(TextSpan::new(
                            name_start,
                            name_end.saturating_sub(name_start),
                        ));
                    }
                    // Patch parent node full_span for this element.
                    let full_span = elements
                        .get(elem_idx)
                        .map(|e| e.full_span)
                        .unwrap_or(TextSpan::new(close_start, 0));
                    let parent_idx = element_meta.get(elem_idx).and_then(|m| m.parent_index);
                    patch_element_node_span(
                        parent_idx,
                        elem_idx,
                        full_span,
                        &mut document_nodes,
                        &mut element_meta,
                    );
                    pos = close_end;
                    continue;
                }

                // Opening start tag: <name attrs... > or <name attrs... />
                let tag_start = pos;
                let parsed_tag = scan_start_tag(utf8_bytes, tag_start)?;
                let elem_idx = elements.len();
                let depth = open_stack.len().saturating_add(1);

                let (_, local) = split_qname(&parsed_tag.qname);
                let full_span =
                    TextSpan::new(tag_start, parsed_tag.tag_end.saturating_sub(tag_start));
                elements.push(XmlTriviaElement {
                    index: elem_idx,
                    qname: parsed_tag.qname.clone(),
                    local_name: local.to_owned(),
                    full_span,
                    start_tag_span: full_span,
                    content_span: None,
                    is_empty_element: parsed_tag.is_self_closing,
                    attributes: parsed_tag.attrs,
                    children: Vec::new(),
                });
                element_meta.push(ElementMeta {
                    parent_index: parent_opt,
                    depth,
                    name_span: parsed_tag.name_span,
                    open_tag_closing_trivia_span: parsed_tag.closing_trivia_span,
                    close_tag_span: None,
                    close_tag_name_span: None,
                    attr_details: parsed_tag.attr_details,
                    child_nodes: Vec::new(),
                });

                if let Some(pid) = parent_opt {
                    if let Some(p_el) = elements.get_mut(pid) {
                        p_el.children.push(elem_idx);
                    }
                } else if root_index.is_none() {
                    root_index = Some(elem_idx);
                }

                let elem_node = XmlTriviaNode {
                    kind: XmlTriviaNodeKind::Element,
                    full_span,
                    parent_element_index: parent_opt,
                    element_index: Some(elem_idx),
                    target_span: None,
                    data_span: None,
                };
                push_node(
                    parent_opt,
                    elem_node,
                    &mut document_nodes,
                    &mut element_meta,
                );

                if !parsed_tag.is_self_closing {
                    open_stack.push(elem_idx);
                }
                pos = parsed_tag.tag_end;
                continue;
            }

            // Text or Whitespace run up to next '<'.
            let run_start = pos;
            let mut all_ws = true;
            while pos < len {
                let Some(&c) = utf8_bytes.get(pos) else {
                    break;
                };
                if c == b'<' {
                    break;
                }
                if !is_xml_whitespace(c) {
                    all_ws = false;
                }
                pos = pos.saturating_add(1);
            }
            let kind = if all_ws {
                XmlTriviaNodeKind::Whitespace
            } else {
                XmlTriviaNodeKind::Text
            };
            let node = XmlTriviaNode {
                kind,
                full_span: TextSpan::new(run_start, pos.saturating_sub(run_start)),
                parent_element_index: parent_opt,
                element_index: None,
                target_span: None,
                data_span: None,
            };
            push_node(parent_opt, node, &mut document_nodes, &mut element_meta);
        }

        let root_index = root_index.ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_NO_ROOT")
        })?;
        Ok(ScannedTrivia {
            has_utf8_bom,
            declaration,
            document_nodes,
            elements,
            element_meta,
            root_index,
        })
    }
}

struct ParsedStartTag {
    qname: String,
    name_span: TextSpan,
    tag_end: usize,
    closing_trivia_span: TextSpan,
    is_self_closing: bool,
    attrs: Vec<XmlTriviaAttr>,
    attr_details: Vec<XmlTriviaAttrDetail>,
}

fn scan_start_tag(raw: &[u8], tag_start: usize) -> Result<ParsedStartTag, TriviaError> {
    let len = raw.len();
    let name_start = tag_start.saturating_add(1);
    let mut i = name_start;
    while i < len {
        let Some(&b) = raw.get(i) else {
            break;
        };
        if is_xml_whitespace(b) || b == b'>' || b == b'/' {
            break;
        }
        i = i.saturating_add(1);
    }
    let name_end = i;
    let name_bytes = raw.get(name_start..name_end).unwrap_or(&[]);
    let qname = std::str::from_utf8(name_bytes)
        .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_NAME"))?
        .to_owned();
    let name_span = TextSpan::new(name_start, name_end.saturating_sub(name_start));

    let mut attrs = Vec::new();
    let mut attr_details = Vec::new();

    loop {
        let leading_start = i;
        while i < len && raw.get(i).is_some_and(|&b| is_xml_whitespace(b)) {
            i = i.saturating_add(1);
        }
        let Some(&b) = raw.get(i) else {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_UNCLOSED_TAG",
            ));
        };
        if b == b'>' {
            let closing_trivia_span = TextSpan::new(leading_start, i.saturating_sub(leading_start));
            return Ok(ParsedStartTag {
                qname,
                name_span,
                tag_end: i.saturating_add(1),
                closing_trivia_span,
                is_self_closing: false,
                attrs,
                attr_details,
            });
        }
        if b == b'/' && raw.get(i.saturating_add(1)) == Some(&b'>') {
            let closing_trivia_span = TextSpan::new(leading_start, i.saturating_sub(leading_start));
            return Ok(ParsedStartTag {
                qname,
                name_span,
                tag_end: i.saturating_add(2),
                closing_trivia_span,
                is_self_closing: true,
                attrs,
                attr_details,
            });
        }

        let attr_name_start = i;
        while i < len
            && raw
                .get(i)
                .is_some_and(|&c| !is_xml_whitespace(c) && c != b'=')
        {
            i = i.saturating_add(1);
        }
        let attr_name_end = i;
        let attr_name = std::str::from_utf8(raw.get(attr_name_start..attr_name_end).unwrap_or(&[]))
            .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_ATTR"))?
            .to_owned();

        let eq_trivia_start = i;
        while i < len && raw.get(i).is_some_and(|&c| c != b'=') {
            i = i.saturating_add(1);
        }
        if raw.get(i) != Some(&b'=') {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        }
        i = i.saturating_add(1);
        while i < len && raw.get(i).is_some_and(|&c| is_xml_whitespace(c)) {
            i = i.saturating_add(1);
        }
        let eq_trivia_end = i;

        let Some(&quote) = raw.get(i) else {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        }
        let open_quote = i;
        i = i.saturating_add(1);
        let val_start = i;
        while i < len && raw.get(i) != Some(&quote) {
            i = i.saturating_add(1);
        }
        if raw.get(i) != Some(&quote) {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        }
        let val_end = i;
        i = i.saturating_add(1); // past closing quote

        let raw_span = TextSpan::new(leading_start, i.saturating_sub(leading_start));
        let value_span = TextSpan::new(val_start, val_end.saturating_sub(val_start));
        attrs.push(XmlTriviaAttr {
            name: attr_name.clone(),
            raw_span,
            value_span,
            quote_byte: quote,
        });
        attr_details.push(XmlTriviaAttrDetail {
            name: attr_name,
            leading_trivia_span: TextSpan::new(
                leading_start,
                attr_name_start.saturating_sub(leading_start),
            ),
            name_span: TextSpan::new(
                attr_name_start,
                attr_name_end.saturating_sub(attr_name_start),
            ),
            equals_trivia_span: TextSpan::new(
                eq_trivia_start,
                eq_trivia_end.saturating_sub(eq_trivia_start),
            ),
            raw_value_span: value_span,
            value_with_quotes_span: TextSpan::new(open_quote, i.saturating_sub(open_quote)),
            quote_byte: quote,
        });
    }
}

fn parse_xml_declaration(
    raw: &[u8],
    full_span: TextSpan,
) -> Result<XmlTriviaDeclaration, TriviaError> {
    let mut i = full_span.start.saturating_add(5); // after "<?xml"
    let limit = full_span.end().saturating_sub(2); // before "?>"
    let mut version_span: Option<(TextSpan, u8)> = None;
    let mut encoding_span: Option<(TextSpan, u8)> = None;
    let mut standalone_span: Option<(TextSpan, u8)> = None;

    while i < limit {
        while i < limit && raw.get(i).is_some_and(|&b| is_xml_whitespace(b)) {
            i = i.saturating_add(1);
        }
        if i >= limit {
            break;
        }
        let name_start = i;
        while i < limit
            && raw
                .get(i)
                .is_some_and(|&b| !is_xml_whitespace(b) && b != b'=')
        {
            i = i.saturating_add(1);
        }
        let name = raw.get(name_start..i).unwrap_or(&[]);
        while i < limit && raw.get(i).is_some_and(|&b| b != b'=') {
            i = i.saturating_add(1);
        }
        if raw.get(i) != Some(&b'=') {
            break;
        }
        i = i.saturating_add(1);
        while i < limit && raw.get(i).is_some_and(|&b| is_xml_whitespace(b)) {
            i = i.saturating_add(1);
        }
        let Some(&quote) = raw.get(i) else {
            break;
        };
        if quote != b'"' && quote != b'\'' {
            break;
        }
        i = i.saturating_add(1);
        let val_start = i;
        while i < limit && raw.get(i) != Some(&quote) {
            i = i.saturating_add(1);
        }
        let val_end = i;
        i = i.saturating_add(1);
        let span = TextSpan::new(val_start, val_end.saturating_sub(val_start));
        match name {
            b"version" => version_span = Some((span, quote)),
            b"encoding" => encoding_span = Some((span, quote)),
            b"standalone" => standalone_span = Some((span, quote)),
            _ => {}
        }
    }

    let (v_span, v_quote) = version_span
        .ok_or_else(|| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_DECL"))?;
    Ok(XmlTriviaDeclaration {
        full_span,
        version_span: v_span,
        version_quote_byte: v_quote,
        encoding_span: encoding_span.map(|(s, _)| s),
        encoding_quote_byte: encoding_span.map(|(_, q)| q),
        standalone_span: standalone_span.map(|(s, _)| s),
        standalone_quote_byte: standalone_span.map(|(_, q)| q),
    })
}

fn push_node(
    parent_opt: Option<usize>,
    node: XmlTriviaNode,
    document_nodes: &mut Vec<XmlTriviaNode>,
    element_meta: &mut [ElementMeta],
) {
    if let Some(pid) = parent_opt {
        if let Some(meta) = element_meta.get_mut(pid) {
            meta.child_nodes.push(node);
        }
    } else {
        document_nodes.push(node);
    }
}

fn patch_element_node_span(
    parent_opt: Option<usize>,
    elem_idx: usize,
    full_span: TextSpan,
    document_nodes: &mut [XmlTriviaNode],
    element_meta: &mut [ElementMeta],
) {
    let nodes = if let Some(pid) = parent_opt {
        element_meta
            .get_mut(pid)
            .map(|m| m.child_nodes.as_mut_slice())
    } else {
        Some(document_nodes)
    };
    if let Some(list) = nodes {
        for n in list.iter_mut().rev() {
            if n.element_index == Some(elem_idx) {
                n.full_span = full_span;
                break;
            }
        }
    }
}

fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    let slice = haystack.get(start..)?;
    if needle.is_empty() || slice.len() < needle.len() {
        return None;
    }
    slice
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start.saturating_add(rel))
}
