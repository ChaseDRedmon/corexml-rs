//! Inline XBRL 1.0/1.1 extractor supporting `ix:nonFraction`, `ix:nonNumeric`, cycle-/depth-
//! guarded `continuedAt` chains, `ix:exclude`, `escape="true"`, `ixt` transforms, exact decimal
//! `sign`/`scale`, and mandatory `xml:lang`.

use std::collections::{BTreeMap, HashMap, HashSet};

use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDomNodeKind, XmlElementView};

use crate::error::{
    NS_IX10, NS_IX11, NS_IXT3, NS_IXT4, NS_IXT5, NS_LINK, NS_XBRLI, NS_XLINK, NS_XML, NS_XSI,
    XbrlDecimal, XbrlError, XbrlFailureKind, XbrlLimits, parse_doc_strict,
};
use crate::instance::{days_in_month, parse_context_dom, parse_unit_dom, resolve_qname_on_element};
use crate::model::{XbrlExpandedName, XbrlFact, XbrlFactKind, XbrlFootnote, XbrlInstance};

/// Extractor for XHTML/Inline XBRL 1.0/1.1 documents.
#[derive(Debug, Clone, Copy)]
pub struct InlineXbrlExtractor;

impl InlineXbrlExtractor {
    /// Extracts an exact-decimal [`XbrlInstance`] from an XHTML/iXBRL string.
    pub fn extract_str(
        xhtml: &str,
        limits: &XbrlLimits,
        require_language_on_non_numeric: bool,
    ) -> Result<XbrlInstance, XbrlError> {
        Self::extract(xhtml.as_bytes(), limits, require_language_on_non_numeric)
    }

    /// Extracts an exact-decimal [`XbrlInstance`] from UTF-8 XHTML/iXBRL bytes.
    pub fn extract(
        utf8_xhtml: &[u8],
        limits: &XbrlLimits,
        require_language_on_non_numeric: bool,
    ) -> Result<XbrlInstance, XbrlError> {
        limits.validate()?;
        let doc = parse_doc_strict(utf8_xhtml, limits)?;

        let mut schema_refs = Vec::new();
        let mut linkbase_refs = Vec::new();
        let mut contexts = BTreeMap::new();
        let mut units = BTreeMap::new();
        let mut footnotes = BTreeMap::new();
        let mut continuations: HashMap<String, XmlElementView<'_>> = HashMap::new();
        let mut relationships: Vec<(String, String)> = Vec::new();
        let mut namespaces = BTreeMap::new();
        let mut facts = Vec::new();
        let mut seen_fact_ids = HashSet::new();

        for el in doc.root().descendants(true) {
            for decl in el.namespace_decls() {
                if !decl.prefix().is_empty() && !decl.uri().is_empty() {
                    namespaces
                        .entry(decl.prefix().to_owned())
                        .or_insert_with(|| decl.uri().to_owned());
                }
            }

            let ns = el.namespace_uri();
            if is_ix_ns(ns) {
                match el.local_name() {
                    "continuation" => {
                        let cid = el
                            .attribute("id", "")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                XbrlError::new(
                                    XbrlFailureKind::InvalidInstance,
                                    "CXML_IXBRL_CONT_NO_ID",
                                    "ix:continuation requires non-empty id.",
                                )
                            })?
                            .to_owned();
                        if continuations.insert(cid, el).is_some() {
                            return Err(XbrlError::new(
                                XbrlFailureKind::DuplicateDefinition,
                                "CXML_IXBRL_DUP_CONT_ID",
                                "Duplicate ix:continuation id.",
                            ));
                        }
                    }
                    "footnote" => {
                        let fid = el
                            .attribute("id", "")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                XbrlError::new(
                                    XbrlFailureKind::InvalidInstance,
                                    "CXML_IXBRL_FN_NO_ID",
                                    "ix:footnote requires non-empty id.",
                                )
                            })?
                            .to_owned();
                        let entry = match footnotes.entry(fid.clone()) {
                            std::collections::btree_map::Entry::Occupied(_) => {
                                return Err(XbrlError::new(
                                    XbrlFailureKind::DuplicateDefinition,
                                    "CXML_IXBRL_DUP_FN_ID",
                                    "Duplicate ix:footnote id.",
                                ));
                            }
                            std::collections::btree_map::Entry::Vacant(v) => v,
                        };
                        let lang = resolve_inherited_xml_lang(el);
                        let text = extract_text_without_excluded(el, false, limits)?;
                        entry.insert(XbrlFootnote {
                            id: fid,
                            language: lang,
                            role: el.attribute("footnoteRole", "").map(str::to_owned),
                            text,
                        });
                    }
                    "relationship" => {
                        if let (Some(from_refs), Some(to_refs)) =
                            (el.attribute("fromRefs", ""), el.attribute("toRefs", ""))
                        {
                            for f in from_refs.split_whitespace() {
                                for t in to_refs.split_whitespace() {
                                    relationships.push((f.to_owned(), t.to_owned()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            } else if ns == NS_LINK {
                if el.local_name() == "schemaRef" {
                    if let Some(href) = el.attribute("href", NS_XLINK)
                        && !href.trim().is_empty()
                    {
                        schema_refs.push(href.trim().to_owned());
                    }
                } else if el.local_name() == "linkbaseRef"
                    && let Some(href) = el.attribute("href", NS_XLINK)
                    && !href.trim().is_empty()
                {
                    linkbase_refs.push(href.trim().to_owned());
                }
            } else if ns == NS_XBRLI {
                if el.local_name() == "context" {
                    if contexts.len() >= limits.max_contexts {
                        return Err(XbrlError::new(
                            XbrlFailureKind::LimitExceeded,
                            "CXML_XBRL_MAX_CONTEXTS",
                            "Exceeded max_contexts in iXBRL document.",
                        ));
                    }
                    let ctx = parse_context_dom(el)?;
                    match contexts.entry(ctx.id.clone()) {
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(XbrlError::new(
                                XbrlFailureKind::DuplicateDefinition,
                                "CXML_XBRL_DUP_CONTEXT",
                                "Duplicate xbrli:context id.",
                            ));
                        }
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(ctx);
                        }
                    }
                } else if el.local_name() == "unit" {
                    if units.len() >= limits.max_units {
                        return Err(XbrlError::new(
                            XbrlFailureKind::LimitExceeded,
                            "CXML_XBRL_MAX_UNITS",
                            "Exceeded max_units in iXBRL document.",
                        ));
                    }
                    let unit = parse_unit_dom(el)?;
                    match units.entry(unit.id.clone()) {
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(XbrlError::new(
                                XbrlFailureKind::DuplicateDefinition,
                                "CXML_XBRL_DUP_UNIT",
                                "Duplicate xbrli:unit id.",
                            ));
                        }
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(unit);
                        }
                    }
                }
            }
        }

        for el in doc.root().descendants(true) {
            if !is_ix_ns(el.namespace_uri()) {
                continue;
            }
            let is_non_fraction = el.local_name() == "nonFraction";
            let is_non_numeric = el.local_name() == "nonNumeric";
            if !is_non_fraction && !is_non_numeric {
                continue;
            }
            if facts.len() >= limits.max_facts {
                return Err(XbrlError::new(
                    XbrlFailureKind::LimitExceeded,
                    "CXML_XBRL_MAX_FACTS",
                    "Exceeded max_facts in iXBRL document.",
                ));
            }

            let id = el.attribute("id", "").map(str::to_owned);
            if let Some(fid) = &id
                && !seen_fact_ids.insert(fid.clone())
            {
                return Err(XbrlError::new(
                    XbrlFailureKind::DuplicateDefinition,
                    "CXML_IXBRL_DUP_FACT_ID",
                    "Duplicate iXBRL fact id.",
                ));
            }

            let qname_str = el
                .attribute("name", "")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    XbrlError::new(
                        XbrlFailureKind::InvalidInstance,
                        "CXML_IXBRL_NO_NAME",
                        "iXBRL fact requires name attribute.",
                    )
                })?;
            let fact_name = resolve_qname_on_element(qname_str, el)?;

            let ctx_ref = el
                .attribute("contextRef", "")
                .map(str::trim)
                .filter(|s| !s.is_empty() && contexts.contains_key(*s))
                .ok_or_else(|| {
                    XbrlError::new(
                        XbrlFailureKind::InvalidInstance,
                        "CXML_IXBRL_BAD_CONTEXT",
                        "iXBRL fact references missing contextRef.",
                    )
                })?
                .to_owned();

            let is_nil = matches!(el.attribute("nil", NS_XSI), Some("true" | "1"));
            let is_escaped =
                is_non_numeric && matches!(el.attribute("escape", ""), Some("true" | "1"));
            let format_name = el
                .attribute("format", "")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|f| resolve_qname_on_element(f, el))
                .transpose()?;

            let lang = resolve_inherited_xml_lang(el);
            if is_non_numeric
                && require_language_on_non_numeric
                && lang.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err(XbrlError::new(
                    XbrlFailureKind::MissingLanguage,
                    "CXML_IXBRL_MISSING_LANG",
                    "ix:nonNumeric requires an in-scope xml:lang attribute.",
                ));
            }

            let raw_text = if is_nil {
                String::new()
            } else {
                collect_with_continuations(el, &continuations, is_escaped, limits)?
            };

            if is_non_fraction {
                let unit_ref = el
                    .attribute("unitRef", "")
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && units.contains_key(*s))
                    .ok_or_else(|| {
                        XbrlError::new(
                            XbrlFailureKind::InvalidInstance,
                            "CXML_IXBRL_BAD_UNIT",
                            "ix:nonFraction references missing unitRef.",
                        )
                    })?
                    .to_owned();

                let decimals = el.attribute("decimals", "").map(str::to_owned);
                let precision = el.attribute("precision", "").map(str::to_owned);
                if decimals.is_some() && precision.is_some() {
                    return Err(XbrlError::new(
                        XbrlFailureKind::InvalidInstance,
                        "CXML_IXBRL_DEC_AND_PREC",
                        "ix:nonFraction cannot declare both decimals and precision.",
                    ));
                }
                if let Some(d) = decimals.as_deref()
                    && d != "INF"
                    && d.parse::<i32>().is_err()
                {
                    return Err(XbrlError::new(
                        XbrlFailureKind::InvalidFormat,
                        "CXML_IXBRL_BAD_DECIMALS",
                        "Invalid ix:nonFraction decimals attribute.",
                    ));
                }
                if let Some(p) = precision.as_deref()
                    && p != "INF"
                    && p.parse::<u32>().is_err()
                {
                    return Err(XbrlError::new(
                        XbrlFailureKind::InvalidFormat,
                        "CXML_IXBRL_BAD_PRECISION",
                        "Invalid ix:nonFraction precision attribute.",
                    ));
                }

                let sign_attr = el.attribute("sign", "");
                let scale_attr = el.attribute("scale", "");
                let (final_raw, dec_val) = if is_nil {
                    (String::new(), None)
                } else {
                    let transformed = match &format_name {
                        Some(fmt) => apply_numeric_format(&raw_text, fmt)?,
                        None => raw_text.trim().to_owned(),
                    };
                    let mut d = XbrlDecimal::parse(&transformed)?;
                    if let Some(s) = sign_attr {
                        if s == "-" {
                            if transformed.starts_with('-') {
                                return Err(XbrlError::new(
                                    XbrlFailureKind::InvalidFormat,
                                    "CXML_IXBRL_DOUBLE_NEG",
                                    "ix:nonFraction cannot combine sign=\"-\" with negative text.",
                                ));
                            }
                            d = d.negate()?;
                        } else {
                            return Err(XbrlError::new(
                                XbrlFailureKind::InvalidFormat,
                                "CXML_IXBRL_BAD_SIGN",
                                "Unsupported ix:nonFraction sign attribute.",
                            ));
                        }
                    }
                    if let Some(sc_str) = scale_attr {
                        let sc = sc_str.trim().parse::<i32>().map_err(|_| {
                            XbrlError::new(
                                XbrlFailureKind::InvalidFormat,
                                "CXML_IXBRL_BAD_SCALE",
                                "Invalid ix:nonFraction scale integer.",
                            )
                        })?;
                        d = d.scale_by_pow10(sc)?;
                    }
                    (d.to_string(), Some(d))
                };

                facts.push(XbrlFact {
                    id,
                    name: fact_name,
                    kind: XbrlFactKind::Numeric,
                    context_ref: Some(ctx_ref),
                    unit_ref: Some(unit_ref),
                    decimals,
                    precision,
                    raw_value: final_raw,
                    decimal_value: dec_val,
                    is_nil,
                    language: lang,
                    is_escaped: false,
                    footnote_refs: Vec::new(),
                    parent_tuple_id: None,
                });
            } else {
                let final_raw = if is_nil {
                    String::new()
                } else if let Some(fmt) = &format_name {
                    apply_non_numeric_format(&raw_text, fmt)?
                } else {
                    raw_text
                };
                facts.push(XbrlFact {
                    id,
                    name: fact_name,
                    kind: XbrlFactKind::NonNumeric,
                    context_ref: Some(ctx_ref),
                    unit_ref: None,
                    decimals: None,
                    precision: None,
                    raw_value: final_raw,
                    decimal_value: None,
                    is_nil,
                    language: lang,
                    is_escaped,
                    footnote_refs: Vec::new(),
                    parent_tuple_id: None,
                });
            }
        }

        // Attach ix:relationship footnote links.
        let mut fn_map: HashMap<String, Vec<String>> = HashMap::new();
        for (f, t) in relationships {
            if footnotes.contains_key(&t) {
                fn_map.entry(f).or_default().push(t);
            }
        }
        for fact in &mut facts {
            if let Some(id) = &fact.id
                && let Some(refs) = fn_map.remove(id)
            {
                fact.footnote_refs = refs;
            }
        }

        Ok(XbrlInstance {
            schema_refs,
            linkbase_refs,
            contexts,
            units,
            facts,
            footnotes,
            namespaces,
        })
    }
}

fn is_ix_ns(ns: &str) -> bool {
    ns == NS_IX11 || ns == NS_IX10
}

fn resolve_inherited_xml_lang(el: XmlElementView<'_>) -> Option<String> {
    let mut cur = Some(el);
    while let Some(e) = cur {
        if let Some(lang) = e.attribute("lang", NS_XML)
            && !lang.trim().is_empty()
        {
            return Some(lang.trim().to_owned());
        }
        cur = e.parent();
    }
    None
}

fn collect_with_continuations<'a>(
    start: XmlElementView<'a>,
    continuations: &HashMap<String, XmlElementView<'a>>,
    escape_markup: bool,
    limits: &XbrlLimits,
) -> Result<String, XbrlError> {
    let mut out = extract_text_without_excluded(start, escape_markup, limits)?;
    let mut next_id = start.attribute("continuedAt", "").map(str::to_owned);
    let mut visited: HashSet<String> = HashSet::new();
    if let Some(id) = start.attribute("id", "") {
        visited.insert(id.to_owned());
    }
    let mut depth = 0usize;

    while let Some(cid) = next_id {
        depth = depth.saturating_add(1);
        if depth > limits.max_continuation_depth {
            return Err(XbrlError::new(
                XbrlFailureKind::ContinuationDepthExceeded,
                "CXML_IXBRL_CONT_DEPTH",
                "ix:continuation chain exceeded max_continuation_depth.",
            ));
        }
        if !visited.insert(cid.clone()) {
            return Err(XbrlError::new(
                XbrlFailureKind::ContinuationCycle,
                "CXML_IXBRL_CONT_CYCLE",
                "Cycle detected in ix:continuation continuedAt chain.",
            ));
        }
        let Some(&cont_el) = continuations.get(&cid) else {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_IXBRL_CONT_MISSING",
                "continuedAt references missing ix:continuation id.",
            ));
        };
        let chunk = extract_text_without_excluded(cont_el, escape_markup, limits)?;
        if out.len().saturating_add(chunk.len()) > limits.max_document_bytes {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_IXBRL_FACT_TOO_LARGE",
                "Concatenated iXBRL continuation payload exceeded max_document_bytes.",
            ));
        }
        out.push_str(&chunk);
        next_id = cont_el.attribute("continuedAt", "").map(str::to_owned);
    }

    Ok(out)
}

fn extract_text_without_excluded(
    el: XmlElementView<'_>,
    escape_markup: bool,
    limits: &XbrlLimits,
) -> Result<String, XbrlError> {
    if escape_markup {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let map_w = |_e: corexml_core::XmlProcessingError| {
            XbrlError::new(
                XbrlFailureKind::InvalidXml,
                "CXML_IXBRL_ESCAPE_WRITE",
                "Failed to serialize escaped iXBRL content.".to_owned(),
            )
        };
        let mut estimated_bytes = 0usize;
        w.write_start_element("__ix_frag__").map_err(map_w)?;
        write_escaped_children(el, &mut w, &mut estimated_bytes, limits.max_document_bytes)?;
        w.write_end_element().map_err(map_w)?;
        let buf = w.finish().map_err(map_w)?;
        let full = std::str::from_utf8(buf.as_slice()).map_err(|_| {
            XbrlError::new(
                XbrlFailureKind::InvalidXml,
                "CXML_IXBRL_ESCAPE_UTF8",
                "Escaped iXBRL fragment was not valid UTF-8.",
            )
        })?;
        let inner = if full == "<__ix_frag__/>" {
            ""
        } else {
            full.strip_prefix("<__ix_frag__>")
                .and_then(|s| s.strip_suffix("</__ix_frag__>"))
                .unwrap_or(full)
        };
        if inner.len() > limits.max_document_bytes {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_IXBRL_FACT_TOO_LARGE",
                "Escaped iXBRL content exceeded max_document_bytes.",
            ));
        }
        return Ok(inner.to_owned());
    }
    let mut out = String::new();
    append_children_text(el, &mut out, limits.max_document_bytes)?;
    Ok(out)
}

fn write_escaped_children(
    el: XmlElementView<'_>,
    w: &mut Utf8XmlWriter,
    estimated_bytes: &mut usize,
    max_bytes: usize,
) -> Result<(), XbrlError> {
    let map_w = |_e: corexml_core::XmlProcessingError| {
        XbrlError::new(
            XbrlFailureKind::InvalidXml,
            "CXML_IXBRL_ESCAPE_WRITE",
            "Failed to serialize escaped iXBRL content.".to_owned(),
        )
    };
    for node in el.child_nodes() {
        match node.kind() {
            XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                let txt = node.text();
                *estimated_bytes = estimated_bytes.saturating_add(txt.len());
                if *estimated_bytes > max_bytes {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_IXBRL_FACT_TOO_LARGE",
                        "Escaped iXBRL content exceeded max_document_bytes.",
                    ));
                }
                w.write_text(txt).map_err(map_w)?;
            }
            XmlDomNodeKind::Element => {
                let Some(ch) = node.as_element() else {
                    continue;
                };
                if is_ix_ns(ch.namespace_uri()) && ch.local_name() == "exclude" {
                    continue;
                }
                let qname = ch.qname();
                *estimated_bytes =
                    estimated_bytes.saturating_add(qname.len().saturating_mul(2).saturating_add(5));
                if *estimated_bytes > max_bytes {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_IXBRL_FACT_TOO_LARGE",
                        "Escaped iXBRL content exceeded max_document_bytes.",
                    ));
                }
                w.write_start_element(qname).map_err(map_w)?;
                for decl in ch.namespace_decls() {
                    let prefix = if decl.prefix().is_empty() {
                        None
                    } else {
                        Some(decl.prefix())
                    };
                    *estimated_bytes = estimated_bytes
                        .saturating_add(decl.prefix().len())
                        .saturating_add(decl.uri().len())
                        .saturating_add(10);
                    w.write_namespace_decl(prefix, decl.uri()).map_err(map_w)?;
                }
                for attr in ch.attributes() {
                    *estimated_bytes = estimated_bytes
                        .saturating_add(attr.qname().len())
                        .saturating_add(attr.value().len())
                        .saturating_add(4);
                    w.write_attribute(attr.qname(), attr.value())
                        .map_err(map_w)?;
                }
                if *estimated_bytes > max_bytes {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_IXBRL_FACT_TOO_LARGE",
                        "Escaped iXBRL content exceeded max_document_bytes.",
                    ));
                }
                write_escaped_children(ch, w, estimated_bytes, max_bytes)?;
                w.write_end_element().map_err(map_w)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn append_children_text(
    el: XmlElementView<'_>,
    out: &mut String,
    max_bytes: usize,
) -> Result<(), XbrlError> {
    for node in el.child_nodes() {
        match node.kind() {
            XmlDomNodeKind::Text | XmlDomNodeKind::CData | XmlDomNodeKind::Whitespace => {
                let txt = node.text();
                if out.len().saturating_add(txt.len()) > max_bytes {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_IXBRL_FACT_TOO_LARGE",
                        "iXBRL fact text exceeded max_document_bytes.",
                    ));
                }
                out.push_str(txt);
            }
            XmlDomNodeKind::Element => {
                let Some(ch) = node.as_element() else {
                    continue;
                };
                if is_ix_ns(ch.namespace_uri()) && ch.local_name() == "exclude" {
                    continue;
                }
                append_children_text(ch, out, max_bytes)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_ixt_namespace(format: &XbrlExpandedName) -> Result<(), XbrlError> {
    if matches!(format.namespace_uri.as_str(), NS_IXT3 | NS_IXT4 | NS_IXT5) {
        Ok(())
    } else {
        Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_UNKNOWN_IXT_NS",
            "Unsupported or unregistered ixt transformation namespace.",
        ))
    }
}

fn strip_space_separators(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_whitespace() && c != '\u{00A0}')
        .collect()
}

fn apply_numeric_format(raw: &str, format: &XbrlExpandedName) -> Result<String, XbrlError> {
    validate_ixt_namespace(format)?;
    let trimmed = raw.trim();
    match format.local_name.as_str() {
        "num-dot-decimal" | "numdotdecimal" | "numcommadot" => {
            Ok(strip_space_separators(trimmed).replace(',', ""))
        }
        "num-comma-decimal" | "numcommadecimal" | "numdotcomma" => {
            Ok(strip_space_separators(trimmed)
                .replace('.', "")
                .replace(',', "."))
        }
        "numspacedot" => Ok(strip_space_separators(trimmed)),
        "numspacecomma" => Ok(strip_space_separators(trimmed).replace(',', ".")),
        "fixed-zero" | "fixedzero" | "zerodash" | "numdash" => Ok("0".to_owned()),
        _ => Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_UNKNOWN_NUM_FMT",
            "Unsupported ixt numeric transformation format.",
        )),
    }
}

fn apply_non_numeric_format(raw: &str, format: &XbrlExpandedName) -> Result<String, XbrlError> {
    validate_ixt_namespace(format)?;
    let trimmed = raw.trim();
    match format.local_name.as_str() {
        "boolean-true" | "booleantrue" | "fixed-true" | "fixedtrue" => Ok("true".to_owned()),
        "boolean-false" | "booleanfalse" | "fixed-false" | "fixedfalse" => Ok("false".to_owned()),
        "fixed-empty" | "fixedempty" | "nocontent" => Ok(String::new()),
        "date-month-day-year" | "datemonthdayyear" | "dateslashus" | "datedotus" => {
            parse_delimited_date(trimmed, DateOrder::Mdy)
        }
        "date-day-month-year" | "datedaymonthyear" | "dateslasheu" | "datedoteu" => {
            parse_delimited_date(trimmed, DateOrder::Dmy)
        }
        "date-year-month-day" | "dateyearmonthday" => parse_delimited_date(trimmed, DateOrder::Ymd),
        _ => Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_UNKNOWN_FMT",
            "Unsupported ixt non-numeric transformation format.",
        )),
    }
}

#[derive(Clone, Copy)]
enum DateOrder {
    Mdy,
    Dmy,
    Ymd,
}

fn parse_delimited_date(raw: &str, order: DateOrder) -> Result<String, XbrlError> {
    let sep = if raw.contains('/') {
        '/'
    } else if raw.contains('.') {
        '.'
    } else if raw.contains('-') {
        '-'
    } else {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Expected delimited date format (/, ., or -).",
        ));
    };
    let parts: Vec<&str> = raw.split(sep).collect();
    let [p0, p1, p2] = parts.as_slice() else {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Expected exactly three date components.",
        ));
    };
    let (y_s, m_s, d_s) = match order {
        DateOrder::Mdy => (*p2, *p0, *p1),
        DateOrder::Dmy => (*p2, *p1, *p0),
        DateOrder::Ymd => (*p0, *p1, *p2),
    };
    let year = y_s.parse::<u32>().map_err(|_| {
        XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Invalid date year.",
        )
    })?;
    let month = m_s.parse::<u32>().map_err(|_| {
        XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Invalid date month.",
        )
    })?;
    let day = d_s.parse::<u32>().map_err(|_| {
        XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Invalid date day.",
        )
    })?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
    {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_IXBRL_BAD_DATE",
            "Date out of calendar bounds.",
        ));
    }
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}
