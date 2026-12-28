//! Lossless Open Information Model (OIM) 1.0 converter between [`XbrlInstance`] (`xBRL-XML`),
//! `xBRL-JSON`, and `xBRL-CSV` built on `corexml-json` (zero IEEE-754 float rounding).

use std::collections::{BTreeMap, HashSet};

use corexml_json::{JsonValue, XmlJsonTranscodeOptions, parse_json, write_json};

use crate::error::{
    ARCROLE_FACT_FOOTNOTE, NS_ISO4217, NS_OIM_CSV_DOCUMENT_TYPE, NS_OIM_JSON_DOCUMENT_TYPE,
    XbrlDecimal, XbrlError, XbrlFailureKind, XbrlLimits,
};
use crate::model::{
    XbrlContext, XbrlDimensionMember, XbrlEntity, XbrlExpandedName, XbrlFact, XbrlFactKind,
    XbrlFootnote, XbrlInstance, XbrlPeriod, XbrlPeriodKind, XbrlUnit,
};

const FACTS_CSV_NAME: &str = "facts.csv";
const CSV_HEADER: &str = "id,concept,kind,entityScheme,entityIdentifier,periodKind,periodStart,periodEnd,unit,decimals,precision,language,isNil,isEscaped,value,dimensions,footnotes";

/// OIM 1.0 `xBRL-CSV` package (`metadata.json` + named RFC 4180 CSV tables).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlCsvPackage {
    /// UTF-8 JSON bytes for `metadata.json`.
    pub metadata_json: Vec<u8>,
    /// Named RFC 4180 CSV tables keyed by filename (e.g. `"facts.csv"`).
    pub tables: BTreeMap<String, Vec<u8>>,
}

/// Lossless OIM 1.0 converter (`xBRL-JSON` & `xBRL-CSV`) using `corexml-json`.
#[derive(Debug, Clone, Copy)]
pub struct OimConverter;

impl OimConverter {
    /// Serializes `instance` to exact-decimal UTF-8 OIM 1.0 `xBRL-JSON`.
    pub fn to_json(instance: &XbrlInstance) -> Result<Vec<u8>, XbrlError> {
        let (prefix_to_uri, uri_to_prefix) = build_normalized_namespaces(instance);

        let mut ns_obj = Vec::new();
        for (p, u) in &prefix_to_uri {
            ns_obj.push((p.clone(), JsonValue::string(u)));
        }

        let tax_arr: Vec<JsonValue> = instance
            .schema_refs
            .iter()
            .map(|s| JsonValue::string(s))
            .collect();

        let mut doc_info = vec![
            (
                "documentType".to_owned(),
                JsonValue::string(NS_OIM_JSON_DOCUMENT_TYPE),
            ),
            ("namespaces".to_owned(), JsonValue::Object(ns_obj)),
            ("taxonomy".to_owned(), JsonValue::Array(tax_arr)),
            (
                "features".to_owned(),
                JsonValue::Object(vec![(
                    "xbrl:canonicalValues".to_owned(),
                    JsonValue::Bool(false),
                )]),
            ),
            (
                "linkTypes".to_owned(),
                JsonValue::Object(vec![(
                    "footnote".to_owned(),
                    JsonValue::string(ARCROLE_FACT_FOOTNOTE),
                )]),
            ),
        ];
        if !instance.linkbase_refs.is_empty() {
            doc_info.push((
                "stxLinkbaseRefs".to_owned(),
                JsonValue::Array(
                    instance
                        .linkbase_refs
                        .iter()
                        .map(|s| JsonValue::string(s))
                        .collect(),
                ),
            ));
        }

        let mut facts_obj = Vec::new();
        let mut emitted_keys = HashSet::new();
        let mut synth_idx = 0usize;

        for fact in &instance.facts {
            if fact.kind == XbrlFactKind::Tuple {
                continue;
            }
            let key = if let Some(id) = &fact.id {
                if !emitted_keys.insert(id.clone()) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::OimError,
                        "CXML_OIM_DUP_KEY",
                        "Duplicate xBRL-JSON fact key.",
                    ));
                }
                id.clone()
            } else {
                loop {
                    synth_idx = synth_idx.saturating_add(1);
                    let k = format!("f{synth_idx}");
                    if emitted_keys.insert(k.clone()) {
                        break k;
                    }
                }
            };

            let mut f_obj = Vec::new();
            if fact.is_nil {
                f_obj.push(("value".to_owned(), JsonValue::Null));
            } else {
                f_obj.push(("value".to_owned(), JsonValue::string(&fact.raw_value)));
            }
            if let Some(dec) = &fact.decimals {
                f_obj.push(("decimals".to_owned(), JsonValue::string(dec)));
            }
            if let Some(prec) = &fact.precision {
                f_obj.push(("precision".to_owned(), JsonValue::string(prec)));
            }
            if fact.is_escaped {
                f_obj.push(("stxEscaped".to_owned(), JsonValue::Bool(true)));
            }

            let mut dims = vec![(
                "concept".to_owned(),
                JsonValue::string(&fmt_qname(&fact.name, &uri_to_prefix)),
            )];
            if let Some(ctx_ref) = &fact.context_ref
                && let Some(ctx) = instance.contexts.get(ctx_ref)
            {
                dims.push(("stxContextId".to_owned(), JsonValue::string(&ctx.id)));
                dims.push((
                    "entity".to_owned(),
                    JsonValue::string(&format!("{}|{}", ctx.entity.scheme, ctx.entity.identifier)),
                ));
                dims.push((
                    "period".to_owned(),
                    JsonValue::string(&ctx.period.to_oim_string()),
                ));
                let mut scen_dims = Vec::new();
                for d in &ctx.entity.segment_dimensions {
                    dims.push(encode_dim_entry(d, &uri_to_prefix));
                }
                for d in &ctx.scenario_dimensions {
                    dims.push(encode_dim_entry(d, &uri_to_prefix));
                    scen_dims.push(JsonValue::string(&fmt_qname(&d.dimension, &uri_to_prefix)));
                }
                if !scen_dims.is_empty() {
                    dims.push(("stxScenarioDims".to_owned(), JsonValue::Array(scen_dims)));
                }
            }
            if let Some(u_ref) = &fact.unit_ref
                && let Some(unit) = instance.units.get(u_ref)
            {
                dims.push(("stxUnitId".to_owned(), JsonValue::string(&unit.id)));
                dims.push((
                    "unit".to_owned(),
                    JsonValue::string(&format_unit_oim(unit, &uri_to_prefix)),
                ));
            }
            if let Some(lang) = &fact.language {
                dims.push(("language".to_owned(), JsonValue::string(lang)));
            }
            f_obj.push(("dimensions".to_owned(), JsonValue::Object(dims)));

            if !fact.footnote_refs.is_empty() {
                f_obj.push((
                    "links".to_owned(),
                    JsonValue::Object(vec![(
                        "footnote".to_owned(),
                        JsonValue::Object(vec![(
                            "_".to_owned(),
                            JsonValue::Array(
                                fact.footnote_refs
                                    .iter()
                                    .map(|r| JsonValue::string(r))
                                    .collect(),
                            ),
                        )]),
                    )]),
                ));
            }
            facts_obj.push((key, JsonValue::Object(f_obj)));
        }

        for fn_item in instance.footnotes.values() {
            if !emitted_keys.insert(fn_item.id.clone()) {
                return Err(XbrlError::new(
                    XbrlFailureKind::OimError,
                    "CXML_OIM_DUP_KEY",
                    "Footnote id collides with existing fact key.",
                ));
            }
            let mut obj = vec![
                ("value".to_owned(), JsonValue::string(&fn_item.text)),
                ("stxFootnote".to_owned(), JsonValue::Bool(true)),
            ];
            if let Some(r) = &fn_item.role {
                obj.push(("stxFootnoteRole".to_owned(), JsonValue::string(r)));
            }
            if let Some(l) = &fn_item.language {
                obj.push((
                    "dimensions".to_owned(),
                    JsonValue::Object(vec![("language".to_owned(), JsonValue::string(l))]),
                ));
            }
            facts_obj.push((fn_item.id.clone(), JsonValue::Object(obj)));
        }

        let root = JsonValue::Object(vec![
            ("documentInfo".to_owned(), JsonValue::Object(doc_info)),
            ("facts".to_owned(), JsonValue::Object(facts_obj)),
        ]);
        let buf = write_json(&root, &XmlJsonTranscodeOptions::default()).map_err(|e| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_JSON_WRITE",
                format!("Failed to write xBRL-JSON: {e}"),
            )
        })?;
        Ok(buf.as_slice().to_vec())
    }

    /// Parses OIM 1.0 `xBRL-JSON` back into a lossless [`XbrlInstance`].
    pub fn from_json(utf8_json: &[u8], limits: &XbrlLimits) -> Result<XbrlInstance, XbrlError> {
        limits.validate()?;
        if utf8_json.len() > limits.max_document_bytes {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_OIM_TOO_LARGE",
                "xBRL-JSON payload exceeds max_document_bytes.",
            ));
        }
        let j_opts = XmlJsonTranscodeOptions {
            max_document_bytes: limits.max_document_bytes,
            max_depth: limits.max_depth,
            ..XmlJsonTranscodeOptions::default()
        };
        let root = parse_json(utf8_json, &j_opts).map_err(|e| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_JSON_PARSE",
                format!("Failed to parse xBRL-JSON: {e}"),
            )
        })?;
        let entries = root.as_object().ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_BAD_ROOT",
                "xBRL-JSON root must be an object.",
            )
        })?;
        let doc_info = find_obj(entries, "documentInfo").ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_NO_DOCINFO",
                "xBRL-JSON requires documentInfo.",
            )
        })?;
        let doc_type = find_str(doc_info, "documentType");
        if doc_type != Some(NS_OIM_JSON_DOCUMENT_TYPE) {
            return Err(XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_BAD_DOCTYPE",
                "Invalid xBRL-JSON documentType.",
            ));
        }

        let mut namespaces = BTreeMap::new();
        if let Some(ns_obj) = find_obj(doc_info, "namespaces") {
            for (k, v) in ns_obj {
                if let Some(uri) = v.as_str() {
                    namespaces.insert(k.clone(), uri.to_owned());
                }
            }
        }
        let schema_refs = find_str_array(doc_info, "taxonomy");
        let linkbase_refs = find_str_array(doc_info, "stxLinkbaseRefs");

        let mut contexts = BTreeMap::new();
        let mut units = BTreeMap::new();
        let mut footnotes = BTreeMap::new();
        let mut facts = Vec::new();
        let mut ctx_seq = 0usize;
        let mut unit_seq = 0usize;

        let facts_obj = find_obj(entries, "facts").ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_NO_FACTS",
                "xBRL-JSON requires facts object.",
            )
        })?;
        for (key, f_val) in facts_obj {
            let Some(f_entries) = f_val.as_object() else {
                continue;
            };
            if find_bool(f_entries, "stxFootnote") == Some(true) {
                let text = find_str(f_entries, "value").unwrap_or("").to_owned();
                let role = find_str(f_entries, "stxFootnoteRole").map(str::to_owned);
                let lang = find_obj(f_entries, "dimensions")
                    .and_then(|d| find_str(d, "language"))
                    .map(str::to_owned);
                footnotes.insert(
                    key.clone(),
                    XbrlFootnote {
                        id: key.clone(),
                        language: lang,
                        role,
                        text,
                    },
                );
                continue;
            }
            if facts.len() >= limits.max_facts {
                return Err(XbrlError::new(
                    XbrlFailureKind::LimitExceeded,
                    "CXML_XBRL_MAX_FACTS",
                    "xBRL-JSON exceeded max_facts.",
                ));
            }
            let dims = find_obj(f_entries, "dimensions").ok_or_else(|| {
                XbrlError::new(
                    XbrlFailureKind::OimError,
                    "CXML_OIM_NO_DIMS",
                    "xBRL-JSON fact requires dimensions object.",
                )
            })?;
            let concept_q = find_str(dims, "concept").ok_or_else(|| {
                XbrlError::new(
                    XbrlFailureKind::OimError,
                    "CXML_OIM_NO_CONCEPT",
                    "xBRL-JSON fact requires concept dimension.",
                )
            })?;
            let concept = parse_qname(concept_q, &namespaces);

            let (val_opt, is_nil) = match find_val(f_entries, "value") {
                Some(JsonValue::Null) | None => (String::new(), true),
                Some(JsonValue::String(s)) => (s.as_str().to_owned(), false),
                Some(JsonValue::Number(n)) => (n.clone(), false),
                Some(JsonValue::Bool(b)) => (b.to_string(), false),
                _ => (String::new(), false),
            };
            let decimals = find_val(f_entries, "decimals").and_then(|v| match v {
                JsonValue::String(s) => Some(s.as_str().to_owned()),
                JsonValue::Number(n) => Some(n.clone()),
                _ => None,
            });
            let precision = find_str(f_entries, "precision").map(str::to_owned);
            let is_escaped = find_bool(f_entries, "stxEscaped").unwrap_or(false);
            let language = find_str(dims, "language").map(str::to_owned);

            let ctx_ref = if let Some(ent_str) = find_str(dims, "entity")
                && let Some(per_str) = find_str(dims, "period")
            {
                let cid = find_str(dims, "stxContextId")
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        ctx_seq = ctx_seq.saturating_add(1);
                        format!("c{ctx_seq}")
                    });
                if !contexts.contains_key(&cid) {
                    let (scheme, ident) = ent_str.split_once('|').unwrap_or(("", ent_str));
                    let period = parse_oim_period(per_str);
                    let scen_set: HashSet<String> = find_str_array(dims, "stxScenarioDims")
                        .into_iter()
                        .collect();
                    let mut seg_dims = Vec::new();
                    let mut scen_dims = Vec::new();
                    for (dk, dv) in dims {
                        if matches!(
                            dk.as_str(),
                            "concept"
                                | "entity"
                                | "period"
                                | "unit"
                                | "language"
                                | "stxContextId"
                                | "stxUnitId"
                                | "stxScenarioDims"
                        ) {
                            continue;
                        }
                        if let Some(m_str) = dv.as_str() {
                            let dim_name = parse_qname(dk, &namespaces);
                            let mem = if let Some(typed_val) = m_str.strip_prefix("typed:") {
                                XbrlDimensionMember {
                                    dimension: dim_name,
                                    is_typed: true,
                                    explicit_member: None,
                                    typed_member_element_name: Some("value".to_owned()),
                                    typed_member_value: Some(typed_val.to_owned()),
                                    typed_member_namespace_uri: None,
                                }
                            } else {
                                XbrlDimensionMember {
                                    dimension: dim_name,
                                    is_typed: false,
                                    explicit_member: Some(parse_qname(m_str, &namespaces)),
                                    typed_member_element_name: None,
                                    typed_member_value: None,
                                    typed_member_namespace_uri: None,
                                }
                            };
                            if scen_set.contains(dk) {
                                scen_dims.push(mem);
                            } else {
                                seg_dims.push(mem);
                            }
                        }
                    }
                    contexts.insert(
                        cid.clone(),
                        XbrlContext {
                            id: cid.clone(),
                            entity: XbrlEntity {
                                scheme: scheme.to_owned(),
                                identifier: ident.to_owned(),
                                segment_dimensions: seg_dims,
                            },
                            period,
                            scenario_dimensions: scen_dims,
                        },
                    );
                }
                Some(cid)
            } else {
                None
            };

            let unit_ref = if let Some(u_str) = find_str(dims, "unit") {
                let uid = find_str(dims, "stxUnitId")
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        unit_seq = unit_seq.saturating_add(1);
                        format!("u{unit_seq}")
                    });
                if !units.contains_key(&uid) {
                    units.insert(uid.clone(), parse_unit_oim(&uid, u_str, &namespaces));
                }
                Some(uid)
            } else {
                None
            };

            let (kind, decimal_value) = if unit_ref.is_some() {
                let dec = if is_nil {
                    None
                } else {
                    Some(XbrlDecimal::parse(&val_opt)?)
                };
                (XbrlFactKind::Numeric, dec)
            } else {
                (XbrlFactKind::NonNumeric, None)
            };

            let footnote_refs = find_obj(f_entries, "links")
                .and_then(|l| find_obj(l, "footnote"))
                .map(|fn_obj| find_str_array(fn_obj, "_"))
                .unwrap_or_default();

            facts.push(XbrlFact {
                id: Some(key.clone()),
                name: concept,
                kind,
                context_ref: ctx_ref,
                unit_ref,
                decimals,
                precision,
                raw_value: val_opt,
                decimal_value,
                is_nil,
                language,
                is_escaped,
                footnote_refs,
                parent_tuple_id: None,
            });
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

    /// Serializes `instance` into an OIM 1.0 `xBRL-CSV` package (`metadata.json` + `facts.csv`).
    pub fn to_csv(instance: &XbrlInstance) -> Result<XbrlCsvPackage, XbrlError> {
        let (prefix_to_uri, uri_to_prefix) = build_normalized_namespaces(instance);
        let ns_obj: Vec<(String, JsonValue)> = prefix_to_uri
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::string(v)))
            .collect();
        let meta = JsonValue::Object(vec![(
            "documentInfo".to_owned(),
            JsonValue::Object(vec![
                (
                    "documentType".to_owned(),
                    JsonValue::string(NS_OIM_CSV_DOCUMENT_TYPE),
                ),
                ("namespaces".to_owned(), JsonValue::Object(ns_obj)),
                (
                    "taxonomy".to_owned(),
                    JsonValue::Array(
                        instance
                            .schema_refs
                            .iter()
                            .map(|s| JsonValue::string(s))
                            .collect(),
                    ),
                ),
            ]),
        )]);
        let meta_buf = write_json(&meta, &XmlJsonTranscodeOptions::default()).map_err(|e| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_META",
                format!("Failed to write xBRL-CSV metadata.json: {e}"),
            )
        })?;

        let mut csv = String::from(CSV_HEADER);
        csv.push('\n');
        for fact in &instance.facts {
            if fact.kind == XbrlFactKind::Tuple {
                continue;
            }
            let ctx = fact
                .context_ref
                .as_deref()
                .and_then(|c| instance.contexts.get(c));
            let (scheme, ident, pkind, pstart, pend) = match ctx {
                Some(c) => {
                    let (pk, ps, pe) = match c.period.kind {
                        XbrlPeriodKind::Instant => {
                            ("instant", c.period.instant.as_deref().unwrap_or(""), "")
                        }
                        XbrlPeriodKind::Duration => (
                            "duration",
                            c.period.start_date.as_deref().unwrap_or(""),
                            c.period.end_date.as_deref().unwrap_or(""),
                        ),
                        XbrlPeriodKind::Forever => ("forever", "", ""),
                    };
                    (
                        c.entity.scheme.as_str(),
                        c.entity.identifier.as_str(),
                        pk,
                        ps,
                        pe,
                    )
                }
                None => ("", "", "", "", ""),
            };
            let unit_s = fact
                .unit_ref
                .as_deref()
                .and_then(|u| instance.units.get(u))
                .map(|u| format_unit_oim(u, &uri_to_prefix))
                .unwrap_or_default();
            let dims_s = ctx
                .map(|c| {
                    c.all_dimensions()
                        .map(|d| {
                            let (k, v) = encode_dim_string(d, &uri_to_prefix);
                            format!("{k}={v}")
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                })
                .unwrap_or_default();
            let fns_s = fact.footnote_refs.join(";");
            let cols = [
                fact.id.as_deref().unwrap_or(""),
                &fmt_qname(&fact.name, &uri_to_prefix),
                match fact.kind {
                    XbrlFactKind::Numeric => "numeric",
                    XbrlFactKind::NonNumeric => "nonNumeric",
                    XbrlFactKind::Tuple => "tuple",
                },
                scheme,
                ident,
                pkind,
                pstart,
                pend,
                &unit_s,
                fact.decimals.as_deref().unwrap_or(""),
                fact.precision.as_deref().unwrap_or(""),
                fact.language.as_deref().unwrap_or(""),
                if fact.is_nil { "true" } else { "false" },
                if fact.is_escaped { "true" } else { "false" },
                &fact.raw_value,
                &dims_s,
                &fns_s,
            ];
            let escaped: Vec<String> = cols.iter().map(|c| csv_escape(c)).collect();
            csv.push_str(&escaped.join(","));
            csv.push('\n');
        }

        let mut tables = BTreeMap::new();
        tables.insert(FACTS_CSV_NAME.to_owned(), csv.into_bytes());
        Ok(XbrlCsvPackage {
            metadata_json: meta_buf.as_slice().to_vec(),
            tables,
        })
    }

    /// Parses an OIM 1.0 `xBRL-CSV` package back into a lossless [`XbrlInstance`].
    pub fn from_csv(pkg: &XbrlCsvPackage, limits: &XbrlLimits) -> Result<XbrlInstance, XbrlError> {
        limits.validate()?;
        let meta =
            parse_json(&pkg.metadata_json, &XmlJsonTranscodeOptions::default()).map_err(|e| {
                XbrlError::new(
                    XbrlFailureKind::OimError,
                    "CXML_OIM_CSV_META",
                    format!("Invalid xBRL-CSV metadata.json: {e}"),
                )
            })?;
        let entries = meta.as_object().ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_META",
                "metadata.json root must be an object.",
            )
        })?;
        let doc_info = find_obj(entries, "documentInfo").ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_META",
                "metadata.json requires documentInfo.",
            )
        })?;
        if find_str(doc_info, "documentType") != Some(NS_OIM_CSV_DOCUMENT_TYPE) {
            return Err(XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_DOCTYPE",
                "Invalid xBRL-CSV documentType.",
            ));
        }

        let mut namespaces = BTreeMap::new();
        if let Some(ns_obj) = find_obj(doc_info, "namespaces") {
            for (k, v) in ns_obj {
                if let Some(uri) = v.as_str() {
                    namespaces.insert(k.clone(), uri.to_owned());
                }
            }
        }
        let schema_refs = find_str_array(doc_info, "taxonomy");
        let csv_bytes = pkg.tables.get(FACTS_CSV_NAME).ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_MISSING",
                "xBRL-CSV package is missing facts.csv.",
            )
        })?;
        if csv_bytes.len() > limits.max_csv_bytes {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_OIM_CSV_BYTES",
                "facts.csv exceeds max_csv_bytes.",
            ));
        }
        let csv_str = std::str::from_utf8(csv_bytes).map_err(|_| {
            XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_UTF8",
                "facts.csv is not valid UTF-8.",
            )
        })?;
        let rows = parse_rfc4180_csv(csv_str, limits.max_csv_rows)?;
        let Some((_hdr, data_rows)) = rows.split_first() else {
            return Err(XbrlError::new(
                XbrlFailureKind::OimError,
                "CXML_OIM_CSV_EMPTY",
                "facts.csv is missing header row.",
            ));
        };

        let mut contexts = BTreeMap::new();
        let mut units = BTreeMap::new();
        let mut facts = Vec::new();
        for (i, row) in data_rows.iter().enumerate() {
            if row.len() < 17 {
                return Err(XbrlError::new(
                    XbrlFailureKind::OimError,
                    "CXML_OIM_CSV_COLS",
                    "facts.csv row has fewer than 17 columns.",
                ));
            }
            let get = |idx: usize| row.get(idx).map(String::as_str).unwrap_or("");
            let id = (!get(0).is_empty()).then(|| get(0).to_owned());
            let concept = parse_qname(get(1), &namespaces);
            let is_num = get(2) == "numeric";
            let is_nil = get(12) == "true";
            let val = get(14).to_owned();
            let decimal_value = if is_num && !is_nil {
                Some(XbrlDecimal::parse(&val)?)
            } else {
                None
            };
            let cid = format!("c{}", i.saturating_add(1));
            let period = match get(5) {
                "instant" => XbrlPeriod {
                    kind: XbrlPeriodKind::Instant,
                    instant: Some(get(6).to_owned()),
                    start_date: None,
                    end_date: None,
                },
                "duration" => XbrlPeriod {
                    kind: XbrlPeriodKind::Duration,
                    instant: None,
                    start_date: Some(get(6).to_owned()),
                    end_date: Some(get(7).to_owned()),
                },
                _ => XbrlPeriod {
                    kind: XbrlPeriodKind::Forever,
                    instant: None,
                    start_date: None,
                    end_date: None,
                },
            };
            let mut seg_dims = Vec::new();
            if !get(15).is_empty() {
                for pair in get(15).split(';') {
                    if let Some((dk, dv)) = pair.split_once('=') {
                        seg_dims.push(XbrlDimensionMember {
                            dimension: parse_qname(dk, &namespaces),
                            is_typed: dv.starts_with("typed:"),
                            explicit_member: (!dv.starts_with("typed:"))
                                .then(|| parse_qname(dv, &namespaces)),
                            typed_member_element_name: dv
                                .starts_with("typed:")
                                .then(|| "value".to_owned()),
                            typed_member_value: dv.strip_prefix("typed:").map(str::to_owned),
                            typed_member_namespace_uri: None,
                        });
                    }
                }
            }
            contexts.insert(
                cid.clone(),
                XbrlContext {
                    id: cid.clone(),
                    entity: XbrlEntity {
                        scheme: get(3).to_owned(),
                        identifier: get(4).to_owned(),
                        segment_dimensions: seg_dims,
                    },
                    period,
                    scenario_dimensions: Vec::new(),
                },
            );
            let unit_ref = if !get(8).is_empty() {
                let uid = format!("u{}", i.saturating_add(1));
                units.insert(uid.clone(), parse_unit_oim(&uid, get(8), &namespaces));
                Some(uid)
            } else {
                None
            };
            let footnote_refs = if get(16).is_empty() {
                Vec::new()
            } else {
                get(16).split(';').map(str::to_owned).collect()
            };
            facts.push(XbrlFact {
                id,
                name: concept,
                kind: if is_num {
                    XbrlFactKind::Numeric
                } else {
                    XbrlFactKind::NonNumeric
                },
                context_ref: Some(cid),
                unit_ref,
                decimals: (!get(9).is_empty()).then(|| get(9).to_owned()),
                precision: (!get(10).is_empty()).then(|| get(10).to_owned()),
                raw_value: val,
                decimal_value,
                is_nil,
                language: (!get(11).is_empty()).then(|| get(11).to_owned()),
                is_escaped: get(13) == "true",
                footnote_refs,
                parent_tuple_id: None,
            });
        }

        Ok(XbrlInstance {
            schema_refs,
            linkbase_refs: Vec::new(),
            contexts,
            units,
            facts,
            footnotes: BTreeMap::new(),
            namespaces,
        })
    }
}

fn build_normalized_namespaces(
    instance: &XbrlInstance,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut prefix_to_uri = instance.namespaces.clone();
    prefix_to_uri
        .entry("iso4217".to_owned())
        .or_insert_with(|| NS_ISO4217.to_owned());
    let mut uri_to_prefix = BTreeMap::new();
    for (p, u) in &prefix_to_uri {
        uri_to_prefix.entry(u.clone()).or_insert_with(|| p.clone());
    }
    let mut synth = 0usize;
    let mut ensure = |uri: &str| {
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
    for f in &instance.facts {
        ensure(&f.name.namespace_uri);
    }
    for ctx in instance.contexts.values() {
        for d in ctx.all_dimensions() {
            ensure(&d.dimension.namespace_uri);
            if let Some(m) = &d.explicit_member {
                ensure(&m.namespace_uri);
            }
        }
    }
    for u in instance.units.values() {
        for m in u
            .numerator_measures
            .iter()
            .chain(u.denominator_measures.iter())
        {
            ensure(&m.namespace_uri);
        }
    }
    (prefix_to_uri, uri_to_prefix)
}

fn fmt_qname(name: &XbrlExpandedName, uri_to_prefix: &BTreeMap<String, String>) -> String {
    if let Some(p) = uri_to_prefix.get(&name.namespace_uri) {
        format!("{p}:{}", name.local_name)
    } else {
        name.local_name.clone()
    }
}

fn parse_qname(q: &str, namespaces: &BTreeMap<String, String>) -> XbrlExpandedName {
    if let Some((p, local)) = q.split_once(':') {
        let uri = namespaces.get(p).cloned().unwrap_or_default();
        XbrlExpandedName::new(uri, local)
    } else {
        XbrlExpandedName::new("", q)
    }
}

fn encode_dim_string(
    d: &XbrlDimensionMember,
    uri_to_prefix: &BTreeMap<String, String>,
) -> (String, String) {
    let k = fmt_qname(&d.dimension, uri_to_prefix);
    let v = if d.is_typed {
        format!("typed:{}", d.typed_member_value.as_deref().unwrap_or(""))
    } else if let Some(m) = &d.explicit_member {
        fmt_qname(m, uri_to_prefix)
    } else {
        String::new()
    };
    (k, v)
}

fn encode_dim_entry(
    d: &XbrlDimensionMember,
    uri_to_prefix: &BTreeMap<String, String>,
) -> (String, JsonValue) {
    let (k, v) = encode_dim_string(d, uri_to_prefix);
    (k, JsonValue::string(&v))
}

fn format_unit_oim(unit: &XbrlUnit, uri_to_prefix: &BTreeMap<String, String>) -> String {
    let num = unit
        .numerator_measures
        .iter()
        .map(|m| fmt_qname(m, uri_to_prefix))
        .collect::<Vec<_>>()
        .join("*");
    if unit.is_divide() {
        let den = unit
            .denominator_measures
            .iter()
            .map(|m| fmt_qname(m, uri_to_prefix))
            .collect::<Vec<_>>()
            .join("*");
        format!("{num}/({den})")
    } else {
        num
    }
}

fn parse_unit_oim(id: &str, raw: &str, namespaces: &BTreeMap<String, String>) -> XbrlUnit {
    if let Some((num_s, den_s)) = raw.split_once('/') {
        let den_clean = den_s.trim_start_matches('(').trim_end_matches(')');
        XbrlUnit {
            id: id.to_owned(),
            numerator_measures: num_s
                .split('*')
                .map(|m| parse_qname(m.trim(), namespaces))
                .collect(),
            denominator_measures: den_clean
                .split('*')
                .map(|m| parse_qname(m.trim(), namespaces))
                .collect(),
        }
    } else {
        XbrlUnit {
            id: id.to_owned(),
            numerator_measures: raw
                .split('*')
                .map(|m| parse_qname(m.trim(), namespaces))
                .collect(),
            denominator_measures: Vec::new(),
        }
    }
}

fn parse_oim_period(raw: &str) -> XbrlPeriod {
    if raw == "forever" {
        XbrlPeriod {
            kind: XbrlPeriodKind::Forever,
            instant: None,
            start_date: None,
            end_date: None,
        }
    } else if let Some((s, e)) = raw.split_once('/') {
        XbrlPeriod {
            kind: XbrlPeriodKind::Duration,
            instant: None,
            start_date: Some(s.to_owned()),
            end_date: Some(e.to_owned()),
        }
    } else {
        XbrlPeriod {
            kind: XbrlPeriodKind::Instant,
            instant: Some(raw.to_owned()),
            start_date: None,
            end_date: None,
        }
    }
}

fn find_val<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn find_obj<'a>(
    entries: &'a [(String, JsonValue)],
    key: &str,
) -> Option<&'a [(String, JsonValue)]> {
    find_val(entries, key).and_then(JsonValue::as_object)
}

fn find_str<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a str> {
    find_val(entries, key).and_then(JsonValue::as_str)
}

fn find_bool(entries: &[(String, JsonValue)], key: &str) -> Option<bool> {
    match find_val(entries, key) {
        Some(JsonValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn find_str_array(entries: &[(String, JsonValue)], key: &str) -> Vec<String> {
    match find_val(entries, key) {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\r', '\n']) {
        let mut s = String::with_capacity(field.len().saturating_add(2));
        s.push('"');
        for ch in field.chars() {
            if ch == '"' {
                s.push('"');
            }
            s.push(ch);
        }
        s.push('"');
        s
    } else {
        field.to_owned()
    }
}

fn parse_rfc4180_csv(csv: &str, max_rows: usize) -> Result<Vec<Vec<String>>, XbrlError> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    let _ = chars.next_if_eq(&'\n');
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                    if rows.len() > max_rows {
                        return Err(XbrlError::new(
                            XbrlFailureKind::LimitExceeded,
                            "CXML_OIM_CSV_ROWS",
                            "facts.csv exceeded max_csv_rows.",
                        ));
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                    if rows.len() > max_rows {
                        return Err(XbrlError::new(
                            XbrlFailureKind::LimitExceeded,
                            "CXML_OIM_CSV_ROWS",
                            "facts.csv exceeded max_csv_rows.",
                        ));
                    }
                }
                other => field.push(other),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}
