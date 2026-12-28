//! XBRL 2.1 instance XML parser and serializer preserving exact decimals (`XbrlDecimal`).

use std::collections::{BTreeMap, HashMap, HashSet};

use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::XmlElementView;

use crate::error::{
    ARCROLE_FACT_FOOTNOTE, NS_LINK, NS_XBRLDI, NS_XBRLI, NS_XLINK, NS_XML, NS_XSI, XbrlDecimal,
    XbrlError, XbrlFailureKind, XbrlLimits, parse_doc_strict,
};
use crate::model::{
    XbrlContext, XbrlDimensionMember, XbrlEntity, XbrlExpandedName, XbrlFact, XbrlFactKind,
    XbrlFootnote, XbrlInstance, XbrlPeriod, XbrlPeriodKind, XbrlUnit,
};

/// Parser for XBRL 2.1 instance XML documents (`xbrli:xbrl`).
#[derive(Debug, Clone, Copy)]
pub struct XbrlInstanceReader;

impl XbrlInstanceReader {
    /// Parses a UTF-8 XBRL 2.1 instance document enforcing DTD rejection and `limits`.
    pub fn parse_utf8(utf8_xml: &[u8], limits: &XbrlLimits) -> Result<XbrlInstance, XbrlError> {
        limits.validate()?;
        let doc = parse_doc_strict(utf8_xml, limits)?;
        let root = doc.root();
        if root.local_name() != "xbrl" || root.namespace_uri() != NS_XBRLI {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_BAD_ROOT",
                "Expected xbrli:xbrl root element.",
            ));
        }

        let mut schema_refs = Vec::new();
        let mut linkbase_refs = Vec::new();
        let mut contexts = BTreeMap::new();
        let mut units = BTreeMap::new();
        let mut footnotes = BTreeMap::new();
        let mut namespaces = BTreeMap::new();
        let mut facts = Vec::new();
        let mut seen_fact_ids = HashSet::new();
        let mut fact_fn_links: Vec<(String, String)> = Vec::new();

        for decl in root.namespace_decls() {
            if !decl.prefix().is_empty() && !decl.uri().is_empty() {
                namespaces.insert(decl.prefix().to_owned(), decl.uri().to_owned());
            }
        }

        for el in root.child_elements() {
            let ns = el.namespace_uri();
            let local = el.local_name();
            if ns == NS_LINK && local == "schemaRef" {
                if let Some(href) = el.attribute("href", NS_XLINK)
                    && !href.trim().is_empty()
                {
                    schema_refs.push(href.trim().to_owned());
                }
            } else if ns == NS_LINK && local == "linkbaseRef" {
                if let Some(href) = el.attribute("href", NS_XLINK)
                    && !href.trim().is_empty()
                {
                    linkbase_refs.push(href.trim().to_owned());
                }
            } else if ns == NS_XBRLI && local == "context" {
                if contexts.len() >= limits.max_contexts {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_XBRL_MAX_CONTEXTS",
                        "Instance exceeded max_contexts.",
                    ));
                }
                let ctx = parse_context_dom(el)?;
                if contexts.contains_key(&ctx.id) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::DuplicateDefinition,
                        "CXML_XBRL_DUP_CONTEXT",
                        "Duplicate xbrli:context id.",
                    ));
                }
                contexts.insert(ctx.id.clone(), ctx);
            } else if ns == NS_XBRLI && local == "unit" {
                if units.len() >= limits.max_units {
                    return Err(XbrlError::new(
                        XbrlFailureKind::LimitExceeded,
                        "CXML_XBRL_MAX_UNITS",
                        "Instance exceeded max_units.",
                    ));
                }
                let unit = parse_unit_dom(el)?;
                if units.contains_key(&unit.id) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::DuplicateDefinition,
                        "CXML_XBRL_DUP_UNIT",
                        "Duplicate xbrli:unit id.",
                    ));
                }
                units.insert(unit.id.clone(), unit);
            } else if ns == NS_LINK && local == "footnoteLink" {
                parse_footnote_link(el, &mut footnotes, &mut fact_fn_links)?;
            } else {
                parse_fact_dom(
                    el,
                    None,
                    &contexts,
                    &units,
                    limits,
                    &mut seen_fact_ids,
                    &mut facts,
                )?;
            }
        }

        // Attach footnotes resolved from link:footnoteArc.
        let mut fn_by_fact_id: HashMap<String, Vec<String>> = HashMap::new();
        for (fact_id, fn_id) in fact_fn_links {
            fn_by_fact_id.entry(fact_id).or_default().push(fn_id);
        }
        for fact in &mut facts {
            if let Some(id) = &fact.id
                && let Some(refs) = fn_by_fact_id.remove(id)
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

pub(crate) fn parse_context_dom(el: XmlElementView<'_>) -> Result<XbrlContext, XbrlError> {
    let id = el
        .attribute("id", "")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_CTX_NO_ID",
                "xbrli:context requires non-empty id.",
            )
        })?
        .to_owned();

    let ent_el = el.first_child_element("entity", NS_XBRLI).ok_or_else(|| {
        XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_CTX_NO_ENTITY",
            "xbrli:context requires xbrli:entity.",
        )
    })?;
    let id_el = ent_el
        .first_child_element("identifier", NS_XBRLI)
        .ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_CTX_NO_IDENT",
                "xbrli:entity requires xbrli:identifier.",
            )
        })?;
    let scheme = id_el
        .attribute("scheme", "")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_CTX_NO_SCHEME",
                "xbrli:identifier requires non-empty scheme.",
            )
        })?
        .to_owned();
    let identifier = id_el.inner_text().as_str().trim().to_owned();
    let segment_dimensions = ent_el
        .first_child_element("segment", NS_XBRLI)
        .map(parse_dimensions_container)
        .transpose()?
        .unwrap_or_default();

    let period_el = el.first_child_element("period", NS_XBRLI).ok_or_else(|| {
        XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_CTX_NO_PERIOD",
            "xbrli:context requires xbrli:period.",
        )
    })?;
    let period = if let Some(inst) = period_el.first_child_element("instant", NS_XBRLI) {
        XbrlPeriod {
            kind: XbrlPeriodKind::Instant,
            instant: Some(inst.inner_text().as_str().trim().to_owned()),
            start_date: None,
            end_date: None,
        }
    } else if period_el.first_child_element("forever", NS_XBRLI).is_some() {
        XbrlPeriod {
            kind: XbrlPeriodKind::Forever,
            instant: None,
            start_date: None,
            end_date: None,
        }
    } else if let (Some(sd), Some(ed)) = (
        period_el.first_child_element("startDate", NS_XBRLI),
        period_el.first_child_element("endDate", NS_XBRLI),
    ) {
        XbrlPeriod {
            kind: XbrlPeriodKind::Duration,
            instant: None,
            start_date: Some(sd.inner_text().as_str().trim().to_owned()),
            end_date: Some(ed.inner_text().as_str().trim().to_owned()),
        }
    } else {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_BAD_PERIOD",
            "xbrli:period must contain instant, startDate/endDate, or forever.",
        ));
    };

    let scenario_dimensions = el
        .first_child_element("scenario", NS_XBRLI)
        .map(parse_dimensions_container)
        .transpose()?
        .unwrap_or_default();

    Ok(XbrlContext {
        id,
        entity: XbrlEntity {
            scheme,
            identifier,
            segment_dimensions,
        },
        period,
        scenario_dimensions,
    })
}

fn parse_dimensions_container(
    container: XmlElementView<'_>,
) -> Result<Vec<XbrlDimensionMember>, XbrlError> {
    let mut dims = Vec::new();
    for ch in container.child_elements() {
        if ch.namespace_uri() != NS_XBRLDI {
            continue;
        }
        let dim_q = ch.attribute("dimension", "").ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::DimensionViolation,
                "CXML_XBRL_DIM_NO_NAME",
                "xbrldi member is missing dimension attribute.",
            )
        })?;
        let dim_name = resolve_qname_on_element(dim_q, ch)?;
        if ch.local_name() == "explicitMember" {
            let mem_q = ch.inner_text();
            let mem_name = resolve_qname_on_element(mem_q.as_str().trim(), ch)?;
            dims.push(XbrlDimensionMember {
                dimension: dim_name,
                is_typed: false,
                explicit_member: Some(mem_name),
                typed_member_element_name: None,
                typed_member_value: None,
                typed_member_namespace_uri: None,
            });
        } else if ch.local_name() == "typedMember" {
            let inner = ch.child_elements().next();
            let (elem_name, elem_ns, elem_val) = match inner {
                Some(el) => (
                    Some(el.local_name().to_owned()),
                    Some(el.namespace_uri().to_owned()),
                    Some(el.inner_text().as_str().trim().to_owned()),
                ),
                None => (None, None, None),
            };
            dims.push(XbrlDimensionMember {
                dimension: dim_name,
                is_typed: true,
                explicit_member: None,
                typed_member_element_name: elem_name,
                typed_member_value: elem_val,
                typed_member_namespace_uri: elem_ns,
            });
        }
    }
    Ok(dims)
}

pub(crate) fn parse_unit_dom(el: XmlElementView<'_>) -> Result<XbrlUnit, XbrlError> {
    let id = el
        .attribute("id", "")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_UNIT_NO_ID",
                "xbrli:unit requires non-empty id.",
            )
        })?
        .to_owned();

    let mut numer = Vec::new();
    let mut denom = Vec::new();
    if let Some(div) = el.first_child_element("divide", NS_XBRLI) {
        if let Some(un) = div.first_child_element("unitNumerator", NS_XBRLI) {
            for m in un.child_elements() {
                if m.namespace_uri() == NS_XBRLI && m.local_name() == "measure" {
                    numer.push(resolve_qname_on_element(m.inner_text().as_str().trim(), m)?);
                }
            }
        }
        if let Some(ud) = div.first_child_element("unitDenominator", NS_XBRLI) {
            for m in ud.child_elements() {
                if m.namespace_uri() == NS_XBRLI && m.local_name() == "measure" {
                    denom.push(resolve_qname_on_element(m.inner_text().as_str().trim(), m)?);
                }
            }
        }
    } else {
        for m in el.child_elements() {
            if m.namespace_uri() == NS_XBRLI && m.local_name() == "measure" {
                numer.push(resolve_qname_on_element(m.inner_text().as_str().trim(), m)?);
            }
        }
    }
    if numer.is_empty() {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_UNIT_EMPTY",
            "xbrli:unit requires at least one measure.",
        ));
    }
    Ok(XbrlUnit {
        id,
        numerator_measures: numer,
        denominator_measures: denom,
    })
}

fn parse_footnote_link(
    link_el: XmlElementView<'_>,
    footnotes: &mut BTreeMap<String, XbrlFootnote>,
    fact_fn_links: &mut Vec<(String, String)>,
) -> Result<(), XbrlError> {
    let mut locs: HashMap<String, Vec<String>> = HashMap::new();
    let mut fn_labels: HashMap<String, Vec<String>> = HashMap::new();

    for ch in link_el.child_elements() {
        if ch.namespace_uri() != NS_LINK {
            continue;
        }
        match ch.local_name() {
            "loc" => {
                if let (Some(label), Some(href)) = (
                    ch.attribute("label", NS_XLINK),
                    ch.attribute("href", NS_XLINK),
                ) && let Some(frag) = href.split_once('#').map(|(_, f)| f)
                {
                    locs.entry(label.to_owned())
                        .or_default()
                        .push(frag.to_owned());
                }
            }
            "footnote" => {
                let id = ch
                    .attribute("id", "")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        XbrlError::new(
                            XbrlFailureKind::InvalidInstance,
                            "CXML_XBRL_FN_NO_ID",
                            "link:footnote requires non-empty id.",
                        )
                    })?
                    .to_owned();
                if footnotes.contains_key(&id) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::DuplicateDefinition,
                        "CXML_XBRL_DUP_FN",
                        "Duplicate footnote id.",
                    ));
                }
                let lang = ch.attribute("lang", NS_XML).map(str::to_owned);
                let role = ch.attribute("role", NS_XLINK).map(str::to_owned);
                let text = ch.inner_text().as_str().trim().to_owned();
                if let Some(label) = ch.attribute("label", NS_XLINK) {
                    fn_labels
                        .entry(label.to_owned())
                        .or_default()
                        .push(id.clone());
                }
                footnotes.insert(
                    id.clone(),
                    XbrlFootnote {
                        id,
                        language: lang,
                        role,
                        text,
                    },
                );
            }
            _ => {}
        }
    }

    for ch in link_el.child_elements() {
        if ch.namespace_uri() == NS_LINK
            && ch.local_name() == "footnoteArc"
            && ch
                .attribute("arcrole", NS_XLINK)
                .is_none_or(|a| a == ARCROLE_FACT_FOOTNOTE)
            && let (Some(from), Some(to)) =
                (ch.attribute("from", NS_XLINK), ch.attribute("to", NS_XLINK))
            && let (Some(fact_ids), Some(fn_ids)) = (locs.get(from), fn_labels.get(to))
        {
            for fid in fact_ids {
                for fnid in fn_ids {
                    fact_fn_links.push((fid.clone(), fnid.clone()));
                }
            }
        }
    }
    Ok(())
}

fn parse_fact_dom(
    el: XmlElementView<'_>,
    parent_tuple_id: Option<&str>,
    contexts: &BTreeMap<String, XbrlContext>,
    units: &BTreeMap<String, XbrlUnit>,
    limits: &XbrlLimits,
    seen_fact_ids: &mut HashSet<String>,
    facts: &mut Vec<XbrlFact>,
) -> Result<(), XbrlError> {
    if facts.len() >= limits.max_facts {
        return Err(XbrlError::new(
            XbrlFailureKind::LimitExceeded,
            "CXML_XBRL_MAX_FACTS",
            "Instance exceeded max_facts.",
        ));
    }

    let id = el.attribute("id", "").map(str::to_owned);
    if let Some(fid) = &id
        && !seen_fact_ids.insert(fid.clone())
    {
        return Err(XbrlError::new(
            XbrlFailureKind::DuplicateDefinition,
            "CXML_XBRL_DUP_FACT_ID",
            "Duplicate XBRL fact id.",
        ));
    }

    let name = XbrlExpandedName::new(el.namespace_uri(), el.local_name());
    let context_ref = el.attribute("contextRef", "").map(str::to_owned);
    let unit_ref = el.attribute("unitRef", "").map(str::to_owned);
    let is_nil = matches!(el.attribute("nil", NS_XSI), Some("true" | "1"));

    // Tuple fact (no contextRef and has child elements).
    if context_ref.is_none() && el.child_elements().next().is_some() {
        let tuple_id = id.clone();
        facts.push(XbrlFact {
            id,
            name,
            kind: XbrlFactKind::Tuple,
            context_ref: None,
            unit_ref: None,
            decimals: None,
            precision: None,
            raw_value: String::new(),
            decimal_value: None,
            is_nil,
            language: el.attribute("lang", NS_XML).map(str::to_owned),
            is_escaped: false,
            footnote_refs: Vec::new(),
            parent_tuple_id: parent_tuple_id.map(str::to_owned),
        });
        for ch in el.child_elements() {
            parse_fact_dom(
                ch,
                tuple_id.as_deref(),
                contexts,
                units,
                limits,
                seen_fact_ids,
                facts,
            )?;
        }
        return Ok(());
    }

    let Some(ctx_ref) = context_ref.as_deref() else {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_FACT_NO_CTX",
            "Item fact requires contextRef attribute.",
        ));
    };
    if !contexts.contains_key(ctx_ref) {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_BAD_CTX_REF",
            "Fact references missing contextRef.",
        ));
    }

    let decimals = el.attribute("decimals", "").map(str::to_owned);
    let precision = el.attribute("precision", "").map(str::to_owned);
    if decimals.is_some() && precision.is_some() {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_DEC_AND_PREC",
            "Fact cannot declare both decimals and precision.",
        ));
    }

    let raw_value = if is_nil {
        String::new()
    } else {
        el.inner_text().as_str().trim().to_owned()
    };

    let (kind, decimal_value) = if let Some(u_ref) = unit_ref.as_deref() {
        if !units.contains_key(u_ref) {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidInstance,
                "CXML_XBRL_BAD_UNIT_REF",
                "Numeric fact references missing unitRef.",
            ));
        }
        let dec = if is_nil {
            None
        } else {
            Some(XbrlDecimal::parse(&raw_value)?)
        };
        (XbrlFactKind::Numeric, dec)
    } else {
        (XbrlFactKind::NonNumeric, None)
    };

    facts.push(XbrlFact {
        id,
        name,
        kind,
        context_ref,
        unit_ref,
        decimals,
        precision,
        raw_value,
        decimal_value,
        is_nil,
        language: el.attribute("lang", NS_XML).map(str::to_owned),
        is_escaped: false,
        footnote_refs: Vec::new(),
        parent_tuple_id: parent_tuple_id.map(str::to_owned),
    });
    Ok(())
}

pub(crate) fn resolve_qname_on_element(
    qname: &str,
    el: XmlElementView<'_>,
) -> Result<XbrlExpandedName, XbrlError> {
    let trimmed = qname.trim();
    if trimmed.is_empty() {
        return Err(XbrlError::new(
            XbrlFailureKind::InvalidInstance,
            "CXML_XBRL_EMPTY_QNAME",
            "Expected non-empty QName.",
        ));
    }
    let in_scope = el.in_scope_namespaces();
    if let Some((prefix, local)) = trimmed.split_once(':') {
        let uri = in_scope
            .iter()
            .find(|(p, _)| *p == prefix)
            .map(|(_, u)| *u)
            .ok_or_else(|| {
                XbrlError::new(
                    XbrlFailureKind::InvalidInstance,
                    "CXML_XBRL_UNBOUND_PREFIX",
                    "QName prefix is not bound in scope.",
                )
            })?;
        Ok(XbrlExpandedName::new(uri, local))
    } else {
        let default_uri = in_scope
            .iter()
            .find(|(p, _)| p.is_empty())
            .map(|(_, u)| *u)
            .unwrap_or("");
        Ok(XbrlExpandedName::new(default_uri, trimmed))
    }
}

/// Serializes an [`XbrlInstance`] back to canonical UTF-8 XBRL 2.1 XML via `Utf8XmlWriter`.
pub fn write_xbrl_xml(instance: &XbrlInstance) -> Result<Vec<u8>, XbrlError> {
    let mut uri_to_prefix: BTreeMap<String, String> = BTreeMap::new();
    let mut prefix_to_uri: BTreeMap<String, String> = BTreeMap::new();
    for (p, u) in &instance.namespaces {
        if !p.is_empty() && !u.is_empty() {
            prefix_to_uri.insert(p.clone(), u.clone());
            uri_to_prefix.entry(u.clone()).or_insert_with(|| p.clone());
        }
    }
    let mut synth = 0usize;
    let mut ensure_ns = |uri: &str| {
        if uri.is_empty() || uri_to_prefix.contains_key(uri) {
            return;
        }
        loop {
            synth = synth.saturating_add(1);
            let p = format!("ns{synth}");
            if !prefix_to_uri.contains_key(&p) {
                prefix_to_uri.insert(p.clone(), uri.to_owned());
                uri_to_prefix.insert(uri.to_owned(), p);
                break;
            }
        }
    };
    for ctx in instance.contexts.values() {
        for d in ctx.all_dimensions() {
            ensure_ns(&d.dimension.namespace_uri);
            if let Some(m) = &d.explicit_member {
                ensure_ns(&m.namespace_uri);
            }
        }
    }
    for u in instance.units.values() {
        for m in u
            .numerator_measures
            .iter()
            .chain(u.denominator_measures.iter())
        {
            ensure_ns(&m.namespace_uri);
        }
    }
    for f in &instance.facts {
        ensure_ns(&f.name.namespace_uri);
    }

    let fmt_qname = |name: &XbrlExpandedName| -> String {
        if let Some(p) = uri_to_prefix.get(&name.namespace_uri) {
            format!("{p}:{}", name.local_name)
        } else {
            name.local_name.clone()
        }
    };

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    let map_w = |e: corexml_core::XmlProcessingError| {
        XbrlError::new(
            XbrlFailureKind::InvalidXml,
            "CXML_XBRL_WRITE_XML",
            format!("Failed to serialize XBRL XML: {e}"),
        )
    };
    w.write_start_element("xbrli:xbrl").map_err(map_w)?;
    w.write_namespace_decl(Some("xbrli"), NS_XBRLI)
        .map_err(map_w)?;
    w.write_namespace_decl(Some("link"), NS_LINK)
        .map_err(map_w)?;
    w.write_namespace_decl(Some("xlink"), NS_XLINK)
        .map_err(map_w)?;
    w.write_namespace_decl(Some("xbrldi"), NS_XBRLDI)
        .map_err(map_w)?;
    w.write_namespace_decl(Some("xsi"), NS_XSI).map_err(map_w)?;
    for (p, u) in &prefix_to_uri {
        if !matches!(
            p.as_str(),
            "xbrli" | "link" | "xlink" | "xbrldi" | "xsi" | "xml"
        ) {
            w.write_namespace_decl(Some(p), u).map_err(map_w)?;
        }
    }

    for sref in &instance.schema_refs {
        w.write_start_element("link:schemaRef").map_err(map_w)?;
        w.write_attribute("xlink:type", "simple").map_err(map_w)?;
        w.write_attribute("xlink:href", sref).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
    }
    for ctx in instance.contexts.values() {
        w.write_start_element("xbrli:context").map_err(map_w)?;
        w.write_attribute("id", &ctx.id).map_err(map_w)?;
        w.write_start_element("xbrli:entity").map_err(map_w)?;
        w.write_start_element("xbrli:identifier").map_err(map_w)?;
        w.write_attribute("scheme", &ctx.entity.scheme)
            .map_err(map_w)?;
        w.write_text(&ctx.entity.identifier).map_err(map_w)?;
        w.write_end_element().map_err(map_w)?;
        if !ctx.entity.segment_dimensions.is_empty() {
            w.write_start_element("xbrli:segment").map_err(map_w)?;
            write_dims(&mut w, &ctx.entity.segment_dimensions, &fmt_qname, map_w)?;
            w.write_end_element().map_err(map_w)?;
        }
        w.write_end_element().map_err(map_w)?;
        w.write_start_element("xbrli:period").map_err(map_w)?;
        match ctx.period.kind {
            XbrlPeriodKind::Instant => {
                w.write_start_element("xbrli:instant").map_err(map_w)?;
                w.write_text(ctx.period.instant.as_deref().unwrap_or(""))
                    .map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
            XbrlPeriodKind::Duration => {
                w.write_start_element("xbrli:startDate").map_err(map_w)?;
                w.write_text(ctx.period.start_date.as_deref().unwrap_or(""))
                    .map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
                w.write_start_element("xbrli:endDate").map_err(map_w)?;
                w.write_text(ctx.period.end_date.as_deref().unwrap_or(""))
                    .map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
            XbrlPeriodKind::Forever => {
                w.write_start_element("xbrli:forever").map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
        }
        w.write_end_element().map_err(map_w)?;
        if !ctx.scenario_dimensions.is_empty() {
            w.write_start_element("xbrli:scenario").map_err(map_w)?;
            write_dims(&mut w, &ctx.scenario_dimensions, &fmt_qname, map_w)?;
            w.write_end_element().map_err(map_w)?;
        }
        w.write_end_element().map_err(map_w)?;
    }

    for unit in instance.units.values() {
        w.write_start_element("xbrli:unit").map_err(map_w)?;
        w.write_attribute("id", &unit.id).map_err(map_w)?;
        if unit.is_divide() {
            w.write_start_element("xbrli:divide").map_err(map_w)?;
            w.write_start_element("xbrli:unitNumerator")
                .map_err(map_w)?;
            for m in &unit.numerator_measures {
                w.write_start_element("xbrli:measure").map_err(map_w)?;
                w.write_text(&fmt_qname(m)).map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
            w.write_end_element().map_err(map_w)?;
            w.write_start_element("xbrli:unitDenominator")
                .map_err(map_w)?;
            for m in &unit.denominator_measures {
                w.write_start_element("xbrli:measure").map_err(map_w)?;
                w.write_text(&fmt_qname(m)).map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
            w.write_end_element().map_err(map_w)?;
            w.write_end_element().map_err(map_w)?;
        } else {
            for m in &unit.numerator_measures {
                w.write_start_element("xbrli:measure").map_err(map_w)?;
                w.write_text(&fmt_qname(m)).map_err(map_w)?;
                w.write_end_element().map_err(map_w)?;
            }
        }
        w.write_end_element().map_err(map_w)?;
    }

    for fact in &instance.facts {
        if fact.kind == XbrlFactKind::Tuple {
            continue;
        }
        w.write_start_element(&fmt_qname(&fact.name))
            .map_err(map_w)?;
        if let Some(id) = &fact.id {
            w.write_attribute("id", id).map_err(map_w)?;
        }
        if let Some(c) = &fact.context_ref {
            w.write_attribute("contextRef", c).map_err(map_w)?;
        }
        if let Some(u) = &fact.unit_ref {
            w.write_attribute("unitRef", u).map_err(map_w)?;
        }
        if let Some(d) = &fact.decimals {
            w.write_attribute("decimals", d).map_err(map_w)?;
        }
        if let Some(p) = &fact.precision {
            w.write_attribute("precision", p).map_err(map_w)?;
        }
        if let Some(lang) = &fact.language {
            w.write_attribute("xml:lang", lang).map_err(map_w)?;
        }
        if fact.is_nil {
            w.write_attribute("xsi:nil", "true").map_err(map_w)?;
        } else {
            w.write_text(&fact.raw_value).map_err(map_w)?;
        }
        w.write_end_element().map_err(map_w)?;
    }

    w.write_end_element().map_err(map_w)?;
    let out = w.finish().map_err(map_w)?;
    Ok(out.as_slice().to_vec())
}

fn write_dims<F, M>(
    w: &mut Utf8XmlWriter,
    dims: &[XbrlDimensionMember],
    fmt_qname: &F,
    map_w: M,
) -> Result<(), XbrlError>
where
    F: Fn(&XbrlExpandedName) -> String,
    M: Fn(corexml_core::XmlProcessingError) -> XbrlError + Copy,
{
    for d in dims {
        if d.is_typed {
            w.write_start_element("xbrldi:typedMember").map_err(map_w)?;
            w.write_attribute("dimension", &fmt_qname(&d.dimension))
                .map_err(map_w)?;
            if let Some(local) = &d.typed_member_element_name {
                w.write_start_element(local).map_err(map_w)?;
                if let Some(ns) = &d.typed_member_namespace_uri
                    && !ns.is_empty()
                {
                    w.write_namespace_decl(None, ns).map_err(map_w)?;
                }
                if let Some(v) = &d.typed_member_value {
                    w.write_text(v).map_err(map_w)?;
                }
                w.write_end_element().map_err(map_w)?;
            }
            w.write_end_element().map_err(map_w)?;
        } else {
            w.write_start_element("xbrldi:explicitMember")
                .map_err(map_w)?;
            w.write_attribute("dimension", &fmt_qname(&d.dimension))
                .map_err(map_w)?;
            if let Some(m) = &d.explicit_member {
                w.write_text(&fmt_qname(m)).map_err(map_w)?;
            }
            w.write_end_element().map_err(map_w)?;
        }
    }
    Ok(())
}
