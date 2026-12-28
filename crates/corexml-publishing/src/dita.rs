//! DITA 1.3 / pre-release 2.0 map resolver with `@class`-token dispatch, `keyscope` precedence,
//! `conref`/`conkeyref` expansion with cycle/depth caps, DITAVAL filtering, and opt-in
//! catalog-jailed DTD infoset support.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_dtd_infoset::{
    CatalogJailedDtdResolver, DtdInfosetOptions, DtdInfosetReader, DtdNamedEntityTable,
    ExternalDtdResolver,
};

use crate::error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
    resolve_relative_uri,
};

/// DITA `@class`-token matching helpers.
#[derive(Debug, Clone, Copy, Default)]
pub struct DitaElementClassifier;

impl DitaElementClassifier {
    /// Splits a `@class` attribute string into trimmed tokens.
    #[must_use]
    pub fn get_class_tokens(class_attr: Option<&str>) -> Vec<&str> {
        class_attr
            .map(|c| c.split_whitespace().collect())
            .unwrap_or_default()
    }

    /// Returns `true` when `class_attr` contains exact token `token` (e.g. `map/topicref`).
    #[must_use]
    pub fn has_class_attr(class_attr: Option<&str>, token: &str) -> bool {
        class_attr.is_some_and(|c| c.split_whitespace().any(|t| t == token))
    }

    /// Returns `true` when `element`'s `@class` attribute contains `token`.
    #[must_use]
    pub fn has_class(element: XmlElementView<'_>, token: &str) -> bool {
        Self::has_class_attr(element.attribute("class", ""), token)
    }
}

/// Conditional processing action from a DITAVAL `<prop>` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DitavalAction {
    /// Include matching elements.
    Include,
    /// Exclude matching elements.
    Exclude,
    /// Pass through matching elements.
    Passthrough,
    /// Flag matching elements (remains included).
    Flag,
}

/// Single DITAVAL `<prop>` filtering rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DitavalRule {
    /// Attribute name (`None` matches any conditional attribute).
    pub attribute_name: Option<String>,
    /// Attribute token value (`None` matches any value).
    pub value: Option<String>,
    /// Resulting action.
    pub action: DitavalAction,
}

/// Conditional processor compiled from a DITAVAL XML document.
#[derive(Debug, Clone, Default)]
pub struct DitavalFilter {
    rules: Vec<DitavalRule>,
}

impl DitavalFilter {
    /// Returns a filter that includes every element.
    #[must_use]
    pub fn include_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Parses a DITAVAL document from UTF-8 XML bytes (DTDs prohibited).
    pub fn parse(utf8_xml: &[u8], max_bytes: usize) -> Result<Self, PublishingError> {
        let opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_document_bytes: max_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: max_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, opts).map_err(|e| {
            let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
                PublishingFailureKind::DtdProhibited
            } else {
                PublishingFailureKind::InvalidXml
            };
            PublishingError::new(kind, e.to_string(), None)
        })?;
        let mut rules = Vec::new();
        for el in doc.root().descendants(false) {
            if el.local_name() != "prop" {
                continue;
            }
            let action = match el.attribute("action", "").unwrap_or("include") {
                "exclude" => DitavalAction::Exclude,
                "passthrough" => DitavalAction::Passthrough,
                "flag" => DitavalAction::Flag,
                _ => DitavalAction::Include,
            };
            rules.push(DitavalRule {
                attribute_name: el.attribute("att", "").map(str::to_owned),
                value: el.attribute("val", "").map(str::to_owned),
                action,
            });
        }
        Ok(Self { rules })
    }

    /// Returns `true` when `element` is included under these DITAVAL rules.
    #[must_use]
    pub fn should_include(&self, element: XmlElementView<'_>) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        for attr_name in ["audience", "platform", "product", "otherprops", "props"] {
            let Some(val) = element.attribute(attr_name, "") else {
                continue;
            };
            let tokens: Vec<&str> = val.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            let mut all_excluded = true;
            for tok in tokens {
                if self.token_action(attr_name, tok) != DitavalAction::Exclude {
                    all_excluded = false;
                    break;
                }
            }
            if all_excluded {
                return false;
            }
        }
        true
    }

    fn token_action(&self, attr_name: &str, value: &str) -> DitavalAction {
        let mut matched: Option<DitavalAction> = None;
        for rule in &self.rules {
            let att_match = rule
                .attribute_name
                .as_deref()
                .is_none_or(|a| a == attr_name);
            let val_match = rule.value.as_deref().is_none_or(|v| v == value);
            if att_match && val_match {
                matched = Some(rule.action);
            }
        }
        matched.unwrap_or(DitavalAction::Include)
    }
}

/// Resolved DITA key definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DitaKeyDefinition {
    /// Qualified key name (e.g. `product` or `scope.product`).
    pub key_name: String,
    /// Raw `href` on `<keydef>`, if present.
    pub href: Option<String>,
    /// Extracted `<keyword>` text, if present.
    pub keyword_text: Option<String>,
    /// Normalized offline resource URI.
    pub resolved_uri: Option<String>,
    /// Owning keyscope path.
    pub scope_path: String,
}

/// Single resolved DITA topic reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DitaResolvedTopic {
    /// Raw `href` attribute.
    pub href: String,
    /// Resolved relative resource URI.
    pub resolved_uri: Option<String>,
    /// Topic title text, if resolved.
    pub title: Option<String>,
    /// `@class` attribute string.
    pub class_attribute: String,
    /// Nesting depth within the map hierarchy.
    pub depth: usize,
    /// Active keyscope path.
    pub keyscope_path: String,
    /// Whether excluded by DITAVAL filter.
    pub excluded_by_ditaval: bool,
    /// Flattened resolved text after `conref`/`conkeyref` expansion.
    pub resolved_text: String,
    /// Number of `conref`/`conkeyref` expansions applied for this topic.
    pub conref_expansions: usize,
}

/// Complete resolved output produced by [`DitaMapResolver::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DitaResolvedMap {
    /// Map title, if present.
    pub title: Option<String>,
    /// Root `@class` attribute.
    pub root_class: String,
    /// Whether resolved in pre-release DITA 2.0 mode.
    pub is_dita20_prerelease: bool,
    /// Resolved topic references in document order.
    pub topics: Vec<DitaResolvedTopic>,
    /// Effective key table (including scope-qualified upward-propagated keys).
    pub keys: BTreeMap<String, DitaKeyDefinition>,
    /// Total `conref`/`conkeyref` expansions executed across the map.
    pub total_conref_expansions: usize,
    /// Diagnostics collected during resolution.
    pub diagnostics: Vec<PublishingDiagnostic>,
}

/// Bounded options for [`DitaMapResolver`].
#[derive(Debug, Clone)]
pub struct DitaMapOptions {
    /// Maximum byte size per XML document (default 8 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_xml_depth: usize,
    /// Maximum recursion depth for submaps and `conref` chains (default 16).
    pub max_depth: usize,
    /// Maximum resolved topics (default 4,096).
    pub max_topics: usize,
    /// Maximum defined keys (default 16,384).
    pub max_keys: usize,
    /// Maximum nested `keyscope` depth (default 16).
    pub max_keyscope_depth: usize,
    /// Maximum total `conref`/`conkeyref` expansions (default 1,024).
    pub max_conref_expansions: usize,
    /// Optional DITAVAL conditional filter.
    pub ditaval_filter: Option<DitavalFilter>,
    /// Enable opt-in `corexml-dtd-infoset` internal subset parsing (default `false`).
    pub allow_internal_subset: bool,
    /// Optional catalog-jailed DTD resolver (requires opt-in).
    pub dtd_resolver: Option<Arc<CatalogJailedDtdResolver>>,
    /// Optional named character entity table for `DtdInfosetReader`.
    pub named_entity_table: Option<Arc<DtdNamedEntityTable>>,
    /// Maximum characters produced by DTD entity expansion (default 1 MiB).
    pub max_characters_from_entities: usize,
    /// Mark output as pre-release DITA 2.0 mode.
    pub is_prerelease_dita20: bool,
}

impl Default for DitaMapOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 8 * 1024 * 1024,
            max_xml_depth: 64,
            max_depth: 16,
            max_topics: 4_096,
            max_keys: 16_384,
            max_keyscope_depth: 16,
            max_conref_expansions: 1_024,
            ditaval_filter: None,
            allow_internal_subset: false,
            dtd_resolver: None,
            named_entity_table: None,
            max_characters_from_entities: 1024 * 1024,
            is_prerelease_dita20: false,
        }
    }
}

type ResourceProvider<'a> = Box<dyn Fn(&str) -> Option<Vec<u8>> + 'a>;

/// Offline DITA 1.3 / pre-release 2.0 map, `keyscope`, `conref`/`conkeyref`, and DITAVAL resolver.
pub struct DitaMapResolver<'a> {
    provider: ResourceProvider<'a>,
    options: DitaMapOptions,
}

impl std::fmt::Debug for DitaMapResolver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DitaMapResolver")
            .field("is_dita20_prerelease", &self.options.is_prerelease_dita20)
            .finish()
    }
}

impl<'a> DitaMapResolver<'a> {
    /// Creates a resolver backed by a caller-supplied offline resource lookup closure.
    #[must_use]
    pub fn from_provider<F>(provider: F, options: DitaMapOptions) -> Self
    where
        F: Fn(&str) -> Option<Vec<u8>> + 'a,
    {
        Self {
            provider: Box::new(provider),
            options,
        }
    }

    /// Creates a resolver backed by an offline [`CatalogRestrictedResolver`].
    #[must_use]
    pub fn from_catalog(
        catalog_resolver: &'a CatalogRestrictedResolver,
        options: DitaMapOptions,
    ) -> Self {
        Self::from_provider(
            move |key| match catalog_resolver.resolve_uri_or_system_bytes(key) {
                Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) => Some(buf.to_vec()),
                _ => None,
            },
            options,
        )
    }

    /// Resolves the DITA map at `map_uri` strictly offline.
    pub fn resolve(&self, map_uri: &str) -> Result<DitaResolvedMap, PublishingError> {
        let bytes = (self.provider)(map_uri).ok_or_else(|| {
            PublishingError::new(
                PublishingFailureKind::UnresolvedReference,
                "DITA map resource not found.",
                Some(map_uri.to_owned()),
            )
        })?;
        let doc = self.parse_doc(&bytes, map_uri)?;
        let root = doc.root();
        let root_class = root
            .attribute("class", "")
            .unwrap_or("- map/map ")
            .to_owned();
        if !DitaElementClassifier::has_class_attr(Some(&root_class), "map/map")
            && root.local_name() != "map"
            && root.local_name() != "bookmap"
        {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidXml,
                "DITA map root element must have class 'map/map' or local name 'map'/'bookmap'.",
                Some(map_uri.to_owned()),
            ));
        }

        let title = root
            .first_child_element("title", "")
            .map(|t| t.inner_text().as_str().trim().to_owned());

        let mut keys = BTreeMap::new();
        let mut diagnostics = Vec::new();
        let mut topics = Vec::new();
        let mut total_conref = 0usize;
        let mut active_maps = HashSet::new();
        active_maps.insert(map_uri.to_owned());

        // Pass 1: collect key definitions with scope precedence (parent wins) & upward qualification.
        self.collect_keys(root, map_uri, "", 0, &mut keys)?;

        // Pass 2: traverse topicrefs, apply DITAVAL, and expand conref/conkeyref.
        self.walk_topicrefs(
            root,
            map_uri,
            "",
            0,
            &keys,
            &mut active_maps,
            &mut topics,
            &mut total_conref,
            &mut diagnostics,
        )?;

        Ok(DitaResolvedMap {
            title,
            root_class,
            is_dita20_prerelease: self.options.is_prerelease_dita20,
            topics,
            keys,
            total_conref_expansions: total_conref,
            diagnostics,
        })
    }

    fn parse_doc(&self, bytes: &[u8], uri: &str) -> Result<XmlDocument, PublishingError> {
        if bytes.len() > self.options.max_document_bytes {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DITA document exceeds max_document_bytes.",
                Some(uri.to_owned()),
            ));
        }
        if self.options.allow_internal_subset
            || self.options.dtd_resolver.is_some()
            || self.options.named_entity_table.is_some()
        {
            let ext_resolver: Option<Arc<dyn ExternalDtdResolver>> = self
                .options
                .dtd_resolver
                .as_ref()
                .map(|r| Arc::clone(r) as Arc<dyn ExternalDtdResolver>);
            let dtd_opts = DtdInfosetOptions {
                allow_internal_subset: self.options.allow_internal_subset,
                external_dtd_resolver: ext_resolver,
                named_entity_table: self.options.named_entity_table.clone(),
                max_characters_in_document: self.options.max_document_bytes,
                max_characters_from_entities: self.options.max_characters_from_entities,
                max_depth: self.options.max_xml_depth,
                max_output_bytes: self.options.max_document_bytes,
                base_uri: Some(uri.to_owned()),
                ..DtdInfosetOptions::default()
            };
            let parsed = DtdInfosetReader::parse_bytes(bytes, &dtd_opts).map_err(|e| {
                PublishingError::new(
                    PublishingFailureKind::InvalidXml,
                    e.to_string(),
                    Some(uri.to_owned()),
                )
            })?;
            let out_opts = XmlDocumentOptions {
                max_document_bytes: self.options.max_document_bytes,
                ..XmlDocumentOptions::default()
            };
            return XmlDocument::parse(parsed.utf8_bytes(), out_opts).map_err(|e| {
                PublishingError::new(
                    PublishingFailureKind::InvalidXml,
                    e.to_string(),
                    Some(uri.to_owned()),
                )
            });
        }

        let opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: self.options.max_xml_depth,
                max_document_bytes: self.options.max_document_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: self.options.max_document_bytes,
            ..XmlDocumentOptions::default()
        };
        XmlDocument::parse(bytes, opts).map_err(|e| {
            let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
                PublishingFailureKind::DtdProhibited
            } else {
                PublishingFailureKind::InvalidXml
            };
            PublishingError::new(kind, e.to_string(), Some(uri.to_owned()))
        })
    }

    fn collect_keys(
        &self,
        parent: XmlElementView<'_>,
        base_uri: &str,
        scope_path: &str,
        scope_depth: usize,
        keys: &mut BTreeMap<String, DitaKeyDefinition>,
    ) -> Result<(), PublishingError> {
        for child in parent.child_elements() {
            let is_scope = child.attribute("keyscope", "").is_some();
            let (next_scope, next_depth) = if let Some(ks) = child.attribute("keyscope", "") {
                let d = scope_depth.saturating_add(1);
                if d > self.options.max_keyscope_depth {
                    return Err(PublishingError::new(
                        PublishingFailureKind::LimitExceeded,
                        "DITA keyscope nesting exceeded max_keyscope_depth.",
                        Some(base_uri.to_owned()),
                    ));
                }
                let trimmed = ks.trim();
                let s = if scope_path.is_empty() {
                    trimmed.to_owned()
                } else {
                    format!("{scope_path}.{trimmed}")
                };
                (s, d)
            } else {
                (scope_path.to_owned(), scope_depth)
            };

            if let Some(raw_keys) = child.attribute("keys", "") {
                let href = child.attribute("href", "").map(str::to_owned);
                let resolved_uri = match href.as_deref() {
                    Some(h) if !h.is_empty() => Some(resolve_relative_uri(base_uri, h)?),
                    _ => None,
                };
                let kw = child
                    .descendants(false)
                    .find(|d| {
                        d.local_name() == "keyword"
                            || DitaElementClassifier::has_class(*d, "topic/keyword")
                    })
                    .map(|k| k.inner_text().as_str().trim().to_owned());

                for key in raw_keys.split_whitespace() {
                    if keys.len() >= self.options.max_keys {
                        return Err(PublishingError::new(
                            PublishingFailureKind::LimitExceeded,
                            "DITA key count exceeded max_keys.",
                            Some(base_uri.to_owned()),
                        ));
                    }
                    let qualified = if next_scope.is_empty() {
                        key.to_owned()
                    } else {
                        format!("{next_scope}.{key}")
                    };
                    keys.entry(qualified.clone())
                        .or_insert_with(|| DitaKeyDefinition {
                            key_name: qualified,
                            href: href.clone(),
                            keyword_text: kw.clone(),
                            resolved_uri: resolved_uri.clone(),
                            scope_path: next_scope.clone(),
                        });
                    // First-definition-wins unqualified entry when not shadowed by parent scope.
                    if is_scope || !next_scope.is_empty() {
                        let _ = keys
                            .entry(key.to_owned())
                            .or_insert_with(|| DitaKeyDefinition {
                                key_name: key.to_owned(),
                                href: href.clone(),
                                keyword_text: kw.clone(),
                                resolved_uri: resolved_uri.clone(),
                                scope_path: next_scope.clone(),
                            });
                    }
                }
            }

            self.collect_keys(child, base_uri, &next_scope, next_depth, keys)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_topicrefs(
        &self,
        parent: XmlElementView<'_>,
        base_uri: &str,
        scope_path: &str,
        depth: usize,
        keys: &BTreeMap<String, DitaKeyDefinition>,
        active_maps: &mut HashSet<String>,
        topics: &mut Vec<DitaResolvedTopic>,
        total_conref: &mut usize,
        diagnostics: &mut Vec<PublishingDiagnostic>,
    ) -> Result<(), PublishingError> {
        if depth > self.options.max_depth {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DITA map recursion exceeded max_depth.",
                Some(base_uri.to_owned()),
            ));
        }
        for child in parent.child_elements() {
            let class_attr = child.attribute("class", "").unwrap_or("");
            let is_topicref = child.local_name() == "topicref"
                || child.local_name() == "chapter"
                || DitaElementClassifier::has_class_attr(Some(class_attr), "map/topicref");
            let next_scope = if let Some(ks) = child.attribute("keyscope", "") {
                if scope_path.is_empty() {
                    ks.trim().to_owned()
                } else {
                    format!("{scope_path}.{}", ks.trim())
                }
            } else {
                scope_path.to_owned()
            };

            if is_topicref && child.attribute("href", "").is_some() {
                if topics.len() >= self.options.max_topics {
                    return Err(PublishingError::new(
                        PublishingFailureKind::LimitExceeded,
                        "DITA resolved topic count exceeded max_topics.",
                        Some(base_uri.to_owned()),
                    ));
                }
                let href = child.attribute("href", "").unwrap_or("").to_owned();
                let resolved_uri = resolve_relative_uri(base_uri, &href)?;
                let excluded = self
                    .options
                    .ditaval_filter
                    .as_ref()
                    .is_some_and(|f| !f.should_include(child));

                let mut title = None;
                let mut text = String::new();
                let mut conref_count = 0usize;
                if let Some(raw) = (self.provider)(&resolved_uri) {
                    if !active_maps.insert(resolved_uri.clone()) {
                        return Err(PublishingError::new(
                            PublishingFailureKind::CycleDetected,
                            "Cyclic DITA topicref/map reference detected.",
                            Some(resolved_uri),
                        ));
                    }
                    let topic_doc = self.parse_doc(&raw, &resolved_uri)?;
                    title = topic_doc
                        .root()
                        .first_child_element("title", "")
                        .map(|t| t.inner_text().as_str().trim().to_owned());
                    let mut active_conrefs = HashSet::new();
                    self.expand_element_text(
                        topic_doc.root(),
                        &resolved_uri,
                        &next_scope,
                        keys,
                        0,
                        &mut active_conrefs,
                        &mut conref_count,
                        total_conref,
                        &mut text,
                    )?;
                    active_maps.remove(&resolved_uri);
                } else {
                    diagnostics.push(PublishingDiagnostic::new(
                        PublishingDiagnosticSeverity::Warning,
                        "DITA_MISSING_TOPIC",
                        format!("Topic resource '{resolved_uri}' not found offline."),
                        Some(base_uri.to_owned()),
                    ));
                }

                topics.push(DitaResolvedTopic {
                    href,
                    resolved_uri: Some(resolved_uri),
                    title,
                    class_attribute: class_attr.to_owned(),
                    depth,
                    keyscope_path: next_scope.clone(),
                    excluded_by_ditaval: excluded,
                    resolved_text: text.trim().to_owned(),
                    conref_expansions: conref_count,
                });
            }

            self.walk_topicrefs(
                child,
                base_uri,
                &next_scope,
                depth.saturating_add(1),
                keys,
                active_maps,
                topics,
                total_conref,
                diagnostics,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_element_text(
        &self,
        el: XmlElementView<'_>,
        base_uri: &str,
        scope_path: &str,
        keys: &BTreeMap<String, DitaKeyDefinition>,
        depth: usize,
        active_conrefs: &mut HashSet<String>,
        topic_count: &mut usize,
        total_count: &mut usize,
        out: &mut String,
    ) -> Result<(), PublishingError> {
        if depth > self.options.max_depth {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DITA conref expansion exceeded max_depth.",
                Some(base_uri.to_owned()),
            ));
        }

        if let Some(keyref) = el.attribute("keyref", "")
            && let Some(def) = lookup_key(keys, scope_path, keyref)
            && let Some(kw) = &def.keyword_text
        {
            out.push_str(kw);
            out.push(' ');
            return Ok(());
        }

        let target_spec = if let Some(ckr) = el.attribute("conkeyref", "") {
            let (key, frag) = match ckr.split_once('/') {
                Some((k, f)) => (k, Some(f)),
                None => (ckr, None),
            };
            let Some(def) = lookup_key(keys, scope_path, key) else {
                return Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    format!("Unresolved DITA conkeyref key '{key}'."),
                    Some(base_uri.to_owned()),
                ));
            };
            let Some(uri) = &def.resolved_uri else {
                return Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    format!("DITA key '{key}' has no target href for conkeyref."),
                    Some(base_uri.to_owned()),
                ));
            };
            Some((uri.clone(), frag.map(str::to_owned)))
        } else if let Some(cr) = el.attribute("conref", "") {
            let (path_part, frag) = match cr.split_once('#') {
                Some((p, f)) => (p, Some(f.split('/').next_back().unwrap_or(f).to_owned())),
                None => (cr, None),
            };
            let uri = if path_part.is_empty() {
                base_uri.to_owned()
            } else {
                resolve_relative_uri(base_uri, path_part)?
            };
            Some((uri, frag))
        } else {
            None
        };

        if let Some((target_uri, target_id)) = target_spec {
            *topic_count = topic_count.saturating_add(1);
            *total_count = total_count.saturating_add(1);
            if *total_count > self.options.max_conref_expansions {
                return Err(PublishingError::new(
                    PublishingFailureKind::LimitExceeded,
                    "DITA conref expansion count exceeded max_conref_expansions.",
                    Some(target_uri),
                ));
            }
            let key_id = format!("{}#{}", target_uri, target_id.as_deref().unwrap_or(""));
            if !active_conrefs.insert(key_id.clone()) {
                return Err(PublishingError::new(
                    PublishingFailureKind::CycleDetected,
                    "Cyclic DITA conref/conkeyref detected.",
                    Some(key_id),
                ));
            }
            let target_bytes = (self.provider)(&target_uri).ok_or_else(|| {
                PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    "DITA conref target resource not found offline.",
                    Some(target_uri.clone()),
                )
            })?;
            let target_doc = self.parse_doc(&target_bytes, &target_uri)?;
            let matched = if let Some(id) = target_id.as_deref() {
                target_doc
                    .root()
                    .descendants(true)
                    .find(|n| n.attribute("id", "") == Some(id))
            } else {
                Some(target_doc.root())
            };
            if let Some(node) = matched {
                self.expand_element_text(
                    node,
                    &target_uri,
                    scope_path,
                    keys,
                    depth.saturating_add(1),
                    active_conrefs,
                    topic_count,
                    total_count,
                    out,
                )?;
            } else {
                active_conrefs.remove(&key_id);
                return Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    "DITA conref target element ID was not found.",
                    Some(key_id),
                ));
            }
            active_conrefs.remove(&key_id);
            return Ok(());
        }

        let mut has_child = false;
        for ch in el.child_elements() {
            has_child = true;
            self.expand_element_text(
                ch,
                base_uri,
                scope_path,
                keys,
                depth,
                active_conrefs,
                topic_count,
                total_count,
                out,
            )?;
        }
        if !has_child {
            let owned_txt = el.inner_text();
            let txt = owned_txt.as_str().trim();
            if !txt.is_empty() {
                out.push_str(txt);
                out.push(' ');
            }
        }
        Ok(())
    }
}

fn lookup_key<'a>(
    keys: &'a BTreeMap<String, DitaKeyDefinition>,
    scope_path: &str,
    name: &str,
) -> Option<&'a DitaKeyDefinition> {
    if !scope_path.is_empty() {
        let scoped = format!("{scope_path}.{name}");
        if let Some(k) = keys.get(&scoped) {
            return Some(k);
        }
    }
    keys.get(name)
}
