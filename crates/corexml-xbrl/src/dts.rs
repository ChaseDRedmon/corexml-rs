//! Offline, catalog-only XBRL Discoverable Taxonomy Set (DTS) loader with cross-linkbase
//! priority override and prohibition resolution.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use corexml_catalogs::{
    CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions,
};
use corexml_core::ScrubbedBuf;
use corexml_linking::{XLinkArc, XLinkGraph, XLinkGraphOptions};
use corexml_schema::{
    InMemorySchemaResolver, XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet,
};

use crate::error::{
    NS_LINK, NS_XBRLDT, NS_XLINK, NS_XSD, XbrlError, XbrlFailureKind, XbrlLimits,
    ensure_contained_within_prefix, has_control_chars, is_remote_or_unc_uri,
    normalize_relative_package_path, package_dir_name, parse_doc_strict,
};
use crate::model::XbrlExpandedName;
use crate::package::XbrlTaxonomyPackageReader;

/// Taxonomy concept declared by an `xs:element`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlConceptInfo {
    /// Concept expanded name.
    pub name: XbrlExpandedName,
    /// Optional `type` attribute.
    pub type_name: Option<String>,
    /// Optional `substitutionGroup`.
    pub substitution_group: Option<String>,
    /// Optional `xbrli:periodType`.
    pub period_type: Option<String>,
    /// Optional `xbrli:balance`.
    pub balance: Option<String>,
    /// Whether `abstract="true"`.
    pub is_abstract: bool,
    /// Whether `nillable="true"`.
    pub is_nillable: bool,
    /// Optional XML `id` attribute inside schema.
    pub schema_id: Option<String>,
    /// Optional `xbrldt:typedDomainRef` href.
    pub typed_domain_ref: Option<String>,
}

/// Discovered `link:linkbaseRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlLinkbaseRef {
    /// Raw `xlink:href`.
    pub href: String,
    /// Resolved offline URI/entry path.
    pub resolved_uri: Option<String>,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:arcrole`.
    pub arcrole: Option<String>,
}

/// Effective non-prohibited XBRL definition arc after cross-linkbase priority override resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlResolvedDefinitionArc {
    /// Extended link role URI.
    pub extended_link_role: String,
    /// Arc role URI.
    pub arcrole: String,
    /// Locator `xlink:href` of source concept.
    pub from_href: String,
    /// Locator `xlink:href` of target concept.
    pub to_href: String,
    /// Optional `xbrldt:contextElement` (`"segment"` or `"scenario"`).
    pub context_element: Option<String>,
    /// Whether `xbrldt:closed="true"`.
    pub closed: bool,
    /// Priority integer used during override resolution.
    pub priority: i64,
}

/// Resolved, offline-only XBRL Discoverable Taxonomy Set (DTS).
#[derive(Debug, Clone)]
pub struct XbrlDts {
    /// Entry point URIs used for discovery.
    pub entry_point_uris: Vec<String>,
    /// Resolved document URIs loaded in discovery order.
    pub loaded_documents: Vec<String>,
    /// Declared taxonomy concepts indexed by expanded name.
    pub concepts: BTreeMap<XbrlExpandedName, XbrlConceptInfo>,
    /// Discovered linkbase references.
    pub linkbase_refs: Vec<XbrlLinkbaseRef>,
    /// Extracted XLink arcs across loaded linkbases.
    pub raw_arcs: Vec<XLinkArc>,
    /// Effective non-prohibited definition arcs after priority/prohibition resolution.
    pub effective_definition_arcs: Vec<XbrlResolvedDefinitionArc>,
    /// Loaded raw linkbase payloads `(resolved_uri, utf8_bytes)` for Table Linkbase inspection.
    pub linkbase_payloads: Vec<(String, Vec<u8>)>,
    /// Optional compiled XSD 1.0 schema set for this DTS.
    pub compiled_schema: Option<XmlCompiledSchema>,
}

impl XbrlDts {
    /// Looks up a concept by expanded name.
    #[must_use]
    pub fn get_concept(&self, name: &XbrlExpandedName) -> Option<&XbrlConceptInfo> {
        self.concepts.get(name)
    }
}

/// Offline, catalog-only XBRL DTS loader.
#[derive(Debug, Clone, Copy)]
pub struct XbrlDtsLoader;

impl XbrlDtsLoader {
    /// Loads a DTS from a Taxonomy Package 1.0 archive strictly offline.
    pub fn load_from_package(
        package: &mut XbrlTaxonomyPackageReader<'_>,
        entry_point_uri: Option<&str>,
        limits: &XbrlLimits,
        compile_xsd: bool,
    ) -> Result<XbrlDts, XbrlError> {
        limits.validate()?;
        let mut entry_points = Vec::new();
        let from_metadata = entry_point_uri.is_none();
        if let Some(ep) = entry_point_uri {
            if ep.trim().is_empty() {
                return Err(XbrlError::new(
                    XbrlFailureKind::InvalidTaxonomy,
                    "CXML_XBRL_NO_ENTRYPOINT",
                    "Entry point URI cannot be empty.",
                ));
            }
            entry_points.push(ep.to_owned());
        } else {
            for ep in &package.metadata().entry_points {
                entry_points.extend(ep.documents.iter().cloned());
            }
        }
        if entry_points.is_empty() {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidTaxonomy,
                "CXML_XBRL_NO_ENTRYPOINT",
                "No taxonomy entry point was supplied or declared.",
            ));
        }

        let pkg_root = package.package_root().to_owned();
        let default_base_dir = if from_metadata {
            format!("{pkg_root}/META-INF")
        } else {
            pkg_root.clone()
        };

        load_core(
            entry_points,
            |raw_uri, base_uri| {
                if has_control_chars(raw_uri) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::PathViolation,
                        "CXML_XBRL_CTRL_CHAR",
                        "Reference URI contains control characters.",
                    ));
                }
                if let Some((resolved, bytes)) = package.try_resolve_resource(raw_uri)? {
                    return Ok((resolved, bytes));
                }
                if is_remote_or_unc_uri(raw_uri) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::RemoteReferenceProhibited,
                        "CXML_XBRL_REMOTE_REF",
                        "Unmapped remote taxonomy reference is prohibited (zero network I/O).",
                    ));
                }
                let base_dir = base_uri
                    .map(package_dir_name)
                    .unwrap_or(default_base_dir.as_str());
                let candidate = normalize_relative_package_path(raw_uri, base_dir)?;
                ensure_contained_within_prefix(&candidate, &pkg_root)?;
                if let Some((resolved, bytes)) = package.try_resolve_resource(&candidate)? {
                    return Ok((resolved, bytes));
                }
                Err(XbrlError::new(
                    XbrlFailureKind::InvalidTaxonomy,
                    "CXML_XBRL_REF_NOT_FOUND",
                    "Taxonomy reference was not found inside package.",
                ))
            },
            limits,
            compile_xsd,
        )
    }

    /// Loads a DTS strictly through an OASIS XML catalog and in-memory provider.
    pub fn load_from_catalog<F>(
        catalog: XmlCatalog,
        provider: F,
        entry_point_uris: &[&str],
        limits: &XbrlLimits,
        compile_xsd: bool,
    ) -> Result<XbrlDts, XbrlError>
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        limits.validate()?;
        if entry_point_uris.is_empty() {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidTaxonomy,
                "CXML_XBRL_NO_ENTRYPOINT",
                "At least one entry point URI is required.",
            ));
        }
        let restricted = CatalogRestrictedResolver::from_provider(
            catalog,
            provider,
            XmlCatalogOptions {
                max_catalog_bytes: limits.max_document_bytes,
                ..XmlCatalogOptions::default()
            },
        );
        let eps: Vec<String> = entry_point_uris.iter().map(|s| (*s).to_owned()).collect();
        load_core(
            eps,
            |raw_uri, base_uri| {
                if has_control_chars(raw_uri) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::PathViolation,
                        "CXML_XBRL_CTRL_CHAR",
                        "Reference URI contains control characters.",
                    ));
                }
                if let Ok((CatalogResolutionStatus::Resolved, Some(key), Some(bytes))) =
                    restricted.resolve_uri_or_system_bytes(raw_uri)
                {
                    return Ok((key, bytes));
                }
                if is_remote_or_unc_uri(raw_uri) {
                    return Err(XbrlError::new(
                        XbrlFailureKind::RemoteReferenceProhibited,
                        "CXML_XBRL_REMOTE_REF",
                        "Unmapped remote taxonomy reference is prohibited (zero network I/O).",
                    ));
                }
                let base_dir = base_uri.map(package_dir_name).unwrap_or("");
                let candidate = normalize_relative_package_path(raw_uri, base_dir)?;
                if let Ok((CatalogResolutionStatus::Resolved, Some(key), Some(bytes))) =
                    restricted.resolve_uri_or_system_bytes(&candidate)
                {
                    return Ok((key, bytes));
                }
                Err(XbrlError::new(
                    XbrlFailureKind::InvalidTaxonomy,
                    "CXML_XBRL_REF_NOT_FOUND",
                    "Taxonomy reference could not be resolved from offline catalog.",
                ))
            },
            limits,
            compile_xsd,
        )
    }
}

#[derive(Debug, Clone)]
struct RawDefinitionArc {
    extended_link_role: String,
    arcrole: String,
    from_href: String,
    to_href: String,
    context_element: Option<String>,
    closed: bool,
    priority: i64,
    prohibited: bool,
    order_index: usize,
}

fn load_core<R>(
    entry_points: Vec<String>,
    mut resolver: R,
    limits: &XbrlLimits,
    compile_xsd: bool,
) -> Result<XbrlDts, XbrlError>
where
    R: FnMut(&str, Option<&str>) -> Result<(String, ScrubbedBuf), XbrlError>,
{
    let mut queue: VecDeque<(String, Option<String>)> =
        entry_points.iter().map(|ep| (ep.clone(), None)).collect();
    let mut visited: HashSet<String> = HashSet::new();
    let mut loaded_documents = Vec::new();
    let mut concepts = BTreeMap::new();
    let mut linkbase_refs = Vec::new();
    let mut raw_arcs = Vec::new();
    let mut raw_def_arcs: Vec<RawDefinitionArc> = Vec::new();
    let mut linkbase_payloads = Vec::new();
    let mut schema_payloads: Vec<(Option<String>, String, Vec<u8>)> = Vec::new();

    while let Some((uri, base_uri)) = queue.pop_front() {
        let (resolved_key, bytes) = resolver(&uri, base_uri.as_deref())?;
        if !visited.insert(resolved_key.clone()) {
            continue;
        }
        if visited.len() > limits.max_dts_documents {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_XBRL_MAX_DTS_DOCS",
                "DTS discovery exceeded max_dts_documents.",
            ));
        }
        loaded_documents.push(resolved_key.clone());

        let doc = parse_doc_strict(bytes.as_slice(), limits)?;
        let root = doc.root();

        if root.local_name() == "schema" && root.namespace_uri() == NS_XSD {
            let target_ns = root
                .attribute("targetNamespace", "")
                .unwrap_or("")
                .to_owned();
            schema_payloads.push((
                if target_ns.is_empty() {
                    None
                } else {
                    Some(target_ns.clone())
                },
                resolved_key.clone(),
                bytes.as_slice().to_vec(),
            ));

            for el in root.child_elements() {
                if el.namespace_uri() == NS_XSD && el.local_name() == "element" {
                    if let Some(name) = el.attribute("name", "")
                        && !name.is_empty()
                    {
                        let exp = XbrlExpandedName::new(target_ns.clone(), name);
                        let info = XbrlConceptInfo {
                            name: exp.clone(),
                            type_name: el.attribute("type", "").map(str::to_owned),
                            substitution_group: el
                                .attribute("substitutionGroup", "")
                                .map(str::to_owned),
                            period_type: el
                                .attribute("periodType", "http://www.xbrl.org/2003/instance")
                                .map(str::to_owned),
                            balance: el
                                .attribute("balance", "http://www.xbrl.org/2003/instance")
                                .map(str::to_owned),
                            is_abstract: is_true_attr(el.attribute("abstract", "")),
                            is_nillable: is_true_attr(el.attribute("nillable", "")),
                            schema_id: el.attribute("id", "").map(str::to_owned),
                            typed_domain_ref: el
                                .attribute("typedDomainRef", NS_XBRLDT)
                                .map(str::to_owned),
                        };
                        concepts.insert(exp, info);
                    }
                } else if el.namespace_uri() == NS_XSD
                    && matches!(el.local_name(), "import" | "include")
                    && let Some(loc) = el.attribute("schemaLocation", "")
                    && !loc.trim().is_empty()
                {
                    queue.push_back((loc.trim().to_owned(), Some(resolved_key.clone())));
                }
            }

            // Discover link:linkbaseRef inside xs:annotation/xs:appinfo.
            for el in root.descendants(false) {
                if el.namespace_uri() == NS_LINK
                    && el.local_name() == "linkbaseRef"
                    && let Some(href) = el.attribute("href", NS_XLINK)
                    && !href.trim().is_empty()
                {
                    linkbase_refs.push(XbrlLinkbaseRef {
                        href: href.trim().to_owned(),
                        resolved_uri: None,
                        role: el.attribute("role", NS_XLINK).map(str::to_owned),
                        arcrole: el.attribute("arcrole", NS_XLINK).map(str::to_owned),
                    });
                    queue.push_back((href.trim().to_owned(), Some(resolved_key.clone())));
                }
            }
        } else if root.local_name() == "linkbase" && root.namespace_uri() == NS_LINK {
            linkbase_payloads.push((resolved_key.clone(), bytes.as_slice().to_vec()));
            if let Ok(graph) = XLinkGraph::parse(&doc, XLinkGraphOptions::default()) {
                raw_arcs.extend(graph.arcs);
            }
            for ext in root.child_elements() {
                if ext.namespace_uri() == NS_LINK && ext.local_name() == "linkbaseRef" {
                    if let Some(href) = ext.attribute("href", NS_XLINK)
                        && !href.trim().is_empty()
                    {
                        queue.push_back((href.trim().to_owned(), Some(resolved_key.clone())));
                    }
                    continue;
                }
                if ext.attribute("type", NS_XLINK) != Some("extended") {
                    continue;
                }
                let elr = ext
                    .attribute("role", NS_XLINK)
                    .unwrap_or("http://www.xbrl.org/2003/role/link")
                    .to_owned();
                let mut locators: HashMap<String, Vec<String>> = HashMap::new();
                for ch in ext.child_elements() {
                    if ch.attribute("type", NS_XLINK) == Some("locator")
                        && let (Some(label), Some(href)) = (
                            ch.attribute("label", NS_XLINK),
                            ch.attribute("href", NS_XLINK),
                        )
                    {
                        locators
                            .entry(label.to_owned())
                            .or_default()
                            .push(href.to_owned());
                    }
                }
                for ch in ext.child_elements() {
                    if ch.attribute("type", NS_XLINK) != Some("arc") {
                        continue;
                    }
                    if ch.namespace_uri() == NS_LINK && ch.local_name() != "definitionArc" {
                        continue;
                    }
                    let Some(from_lbl) = ch.attribute("from", NS_XLINK) else {
                        continue;
                    };
                    let Some(to_lbl) = ch.attribute("to", NS_XLINK) else {
                        continue;
                    };
                    let arcrole = ch.attribute("arcrole", NS_XLINK).unwrap_or("").to_owned();
                    let priority = ch
                        .attribute("priority", "")
                        .and_then(|p| p.trim().parse::<i64>().ok())
                        .unwrap_or(0);
                    let prohibited = ch.attribute("use", "") == Some("prohibited");
                    let context_element =
                        ch.attribute("contextElement", NS_XBRLDT).map(str::to_owned);
                    let closed = is_true_attr(ch.attribute("closed", NS_XBRLDT));

                    let from_hrefs = locators.get(from_lbl).cloned().unwrap_or_default();
                    let to_hrefs = locators.get(to_lbl).cloned().unwrap_or_default();
                    for fh in &from_hrefs {
                        for th in &to_hrefs {
                            let idx = raw_def_arcs.len();
                            raw_def_arcs.push(RawDefinitionArc {
                                extended_link_role: elr.clone(),
                                arcrole: arcrole.clone(),
                                from_href: fh.clone(),
                                to_href: th.clone(),
                                context_element: context_element.clone(),
                                closed,
                                priority,
                                prohibited,
                                order_index: idx,
                            });
                        }
                    }
                }
            }
        }
    }

    // XBRL 2.1 §3.5.3.9.7 cross-linkbase priority override and prohibition resolution.
    let mut best_by_key: HashMap<(String, String, String, String), RawDefinitionArc> =
        HashMap::new();
    for arc in raw_def_arcs {
        let key = (
            arc.extended_link_role.clone(),
            arc.arcrole.clone(),
            arc.from_href.clone(),
            arc.to_href.clone(),
        );
        match best_by_key.get(&key) {
            Some(existing)
                if existing.priority > arc.priority
                    || (existing.priority == arc.priority
                        && existing.prohibited
                        && !arc.prohibited) => {}
            _ => {
                best_by_key.insert(key, arc);
            }
        }
    }
    let mut effective_vec: Vec<RawDefinitionArc> = best_by_key
        .into_values()
        .filter(|a| !a.prohibited)
        .collect();
    effective_vec.sort_by_key(|a| a.order_index);
    let effective_definition_arcs = effective_vec
        .into_iter()
        .map(|a| XbrlResolvedDefinitionArc {
            extended_link_role: a.extended_link_role,
            arcrole: a.arcrole,
            from_href: a.from_href,
            to_href: a.to_href,
            context_element: a.context_element,
            closed: a.closed,
            priority: a.priority,
        })
        .collect();

    let compiled_schema = if compile_xsd && !schema_payloads.is_empty() {
        let mut mem_resolver = InMemorySchemaResolver::new();
        let mut set = XmlSchemaSet::new();
        for (tns, loc, bytes) in &schema_payloads {
            mem_resolver.add(Some(loc.as_str()), bytes.as_slice(), tns.as_deref());
            set.add_bytes(tns.as_deref(), Some(loc.as_str()), bytes.as_slice());
        }
        let opts = XmlSchemaCompilationOptions {
            resolver: Some(&mem_resolver),
            ..XmlSchemaCompilationOptions::default()
        };
        Some(set.compile(&opts).map_err(|e| {
            XbrlError::new(
                XbrlFailureKind::InvalidTaxonomy,
                "CXML_XBRL_XSD_COMPILE",
                format!("Failed to compile DTS XSD schemas: {e}"),
            )
        })?)
    } else {
        None
    };

    Ok(XbrlDts {
        entry_point_uris: entry_points,
        loaded_documents,
        concepts,
        linkbase_refs,
        raw_arcs,
        effective_definition_arcs,
        linkbase_payloads,
        compiled_schema,
    })
}

fn is_true_attr(val: Option<&str>) -> bool {
    matches!(val.map(str::trim), Some("true" | "1"))
}
