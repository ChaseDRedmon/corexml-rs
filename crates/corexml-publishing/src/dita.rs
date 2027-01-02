//! DITA 1.3 / pre-release 2.0 map resolver with `@class`-token dispatch, hierarchical `keyscope`
//! parent-wins precedence, submap traversal, `conref`/`conkeyref` expansion with cycle/depth caps,
//! DITAVAL filtering, and opt-in catalog-jailed DTD infoset support.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_dtd_infoset::{
    CatalogJailedDtdResolver, DtdInfosetOptions, DtdInfosetReader, DtdNamedEntityTable,
    ExternalDtdResolver,
};

use crate::error::{
    PublishingDiagnostic, PublishingDiagnosticSeverity, PublishingError, PublishingFailureKind,
    resolve_virtual_reference,
};

const DEFAULT_CONDITIONAL_ATTRIBUTES: &[&str] = &[
    "audience",
    "platform",
    "product",
    "props",
    "otherprops",
    "rev",
    "deliveryTarget",
];

/// DITA `@class`-token matching helpers.
#[derive(Debug, Clone, Copy, Default)]
pub struct DitaElementClassifier;

impl DitaElementClassifier {
    /// Splits a `@class` attribute string into trimmed specialization tokens, stripping the
    /// leading structural (`- `) or domain (`+ `) prefix.
    #[must_use]
    pub fn get_class_tokens(class_attr: Option<&str>) -> Vec<&str> {
        let Some(raw) = class_attr else {
            return Vec::new();
        };
        let mut trimmed = raw.trim();
        if let Some(rest) = trimmed
            .strip_prefix('-')
            .or_else(|| trimmed.strip_prefix('+'))
            && rest.starts_with(char::is_whitespace)
        {
            trimmed = rest.trim_start();
        }
        trimmed.split_whitespace().collect()
    }

    /// Returns `true` when `class_attr` contains exact token `token` (e.g. `map/topicref`).
    #[must_use]
    pub fn has_class_attr(class_attr: Option<&str>, token: &str) -> bool {
        let target = token.trim();
        if target.is_empty() {
            return false;
        }
        Self::get_class_tokens(class_attr)
            .into_iter()
            .any(|t| t == target)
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

/// Conditional processor compiled from a DITAVAL XML document (OASIS DITAVAL semantics).
#[derive(Debug, Clone)]
pub struct DitavalFilter {
    specific_rules: HashMap<String, HashMap<String, DitavalAction>>,
    default_by_attribute: HashMap<String, DitavalAction>,
    global_default: DitavalAction,
    tracked_attributes: BTreeSet<String>,
}

impl Default for DitavalFilter {
    fn default() -> Self {
        Self::include_all()
    }
}

impl DitavalFilter {
    /// Returns a filter that includes every element.
    #[must_use]
    pub fn include_all() -> Self {
        Self {
            specific_rules: HashMap::new(),
            default_by_attribute: HashMap::new(),
            global_default: DitavalAction::Include,
            tracked_attributes: DEFAULT_CONDITIONAL_ATTRIBUTES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    /// Parses a DITAVAL document from UTF-8 XML bytes (DTDs prohibited), validating root `<val>`,
    /// explicit actions, and rejecting duplicate rules targeting the same `(att, val)` pair.
    pub fn parse(utf8_xml: &[u8], max_bytes: usize) -> Result<Self, PublishingError> {
        let opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: 32,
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
        let root = doc.root();
        if root.local_name() != "val" {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidXml,
                format!(
                    "Expected DITAVAL root <val>, found '{}'.",
                    root.local_name()
                ),
                None,
            ));
        }

        let mut specific: HashMap<String, HashMap<String, DitavalAction>> = HashMap::new();
        let mut default_by_att: HashMap<String, DitavalAction> = HashMap::new();
        let mut tracked: BTreeSet<String> = DEFAULT_CONDITIONAL_ATTRIBUTES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut global_default: Option<DitavalAction> = None;

        for el in root.child_elements() {
            if el.local_name() != "prop" {
                continue;
            }
            let att = el.attribute("att", "").filter(|s| !s.is_empty());
            let val = el.attribute("val", "").filter(|s| !s.is_empty());
            let action_text = el.attribute("action", "");
            let action = match action_text {
                Some("include") => DitavalAction::Include,
                Some("exclude") => DitavalAction::Exclude,
                Some("passthrough") => DitavalAction::Passthrough,
                Some("flag") => DitavalAction::Flag,
                other => {
                    return Err(PublishingError::new(
                        PublishingFailureKind::InvalidXml,
                        format!(
                            "Invalid or missing DITAVAL action '{}'.",
                            other.unwrap_or("<missing>")
                        ),
                        None,
                    ));
                }
            };

            match (att, val) {
                (None, Some(_)) => {
                    return Err(PublishingError::new(
                        PublishingFailureKind::InvalidXml,
                        "DITAVAL <prop> with 'val' must also specify 'att'.",
                        None,
                    ));
                }
                (None, None) => {
                    if global_default.is_some() {
                        return Err(PublishingError::new(
                            PublishingFailureKind::DuplicateDefinition,
                            "Duplicate global default DITAVAL <prop> rule.",
                            None,
                        ));
                    }
                    global_default = Some(action);
                }
                (Some(a), None) => {
                    tracked.insert(a.to_owned());
                    if default_by_att.insert(a.to_owned(), action).is_some() {
                        return Err(PublishingError::new(
                            PublishingFailureKind::DuplicateDefinition,
                            format!("Duplicate default DITAVAL <prop> rule for attribute '{a}'."),
                            None,
                        ));
                    }
                }
                (Some(a), Some(v)) => {
                    tracked.insert(a.to_owned());
                    let by_val = specific.entry(a.to_owned()).or_default();
                    if by_val.insert(v.to_owned(), action).is_some() {
                        return Err(PublishingError::new(
                            PublishingFailureKind::DuplicateDefinition,
                            format!("Duplicate DITAVAL <prop> rule for '{a}={v}'."),
                            None,
                        ));
                    }
                }
            }
        }

        Ok(Self {
            specific_rules: specific,
            default_by_attribute: default_by_att,
            global_default: global_default.unwrap_or(DitavalAction::Include),
            tracked_attributes: tracked,
        })
    }

    /// Parses a DITAVAL document from a UTF-8 string slice (DTDs prohibited).
    pub fn parse_str(xml: &str, max_bytes: usize) -> Result<Self, PublishingError> {
        Self::parse(xml.as_bytes(), max_bytes)
    }

    /// Returns `true` when `element` is included under these DITAVAL rules.
    #[must_use]
    pub fn should_include(&self, element: XmlElementView<'_>) -> bool {
        if self.specific_rules.is_empty()
            && self.default_by_attribute.is_empty()
            && self.global_default == DitavalAction::Include
        {
            return true;
        }
        for attr_name in &self.tracked_attributes {
            let Some(val) = element.attribute(attr_name, "") else {
                continue;
            };
            let tokens: Vec<&str> = val.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            let any_included = tokens
                .iter()
                .any(|tok| self.token_action(attr_name, tok) != DitavalAction::Exclude);
            if !any_included {
                return false;
            }
        }
        true
    }

    fn token_action(&self, attr_name: &str, value: &str) -> DitavalAction {
        if let Some(by_val) = self.specific_rules.get(attr_name)
            && let Some(&action) = by_val.get(value)
        {
            return action;
        }
        if let Some(&att_default) = self.default_by_attribute.get(attr_name) {
            return att_default;
        }
        self.global_default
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
    /// Effective root-visible key table (including upward-propagated scope-qualified keys).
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

impl DitaMapOptions {
    fn validate(&self) -> Result<(), PublishingError> {
        if self.max_document_bytes == 0
            || self.max_xml_depth == 0
            || self.max_xml_depth > 1_024
            || self.max_depth == 0
            || self.max_depth > 1_024
            || self.max_topics == 0
            || self.max_keys == 0
            || self.max_keyscope_depth == 0
            || self.max_keyscope_depth > 1_024
            || self.max_conref_expansions == 0
            || self.max_characters_from_entities == 0
        {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidProfile,
                "DitaMapOptions quotas must be positive and within bounds (depths <= 1024).",
                None,
            ));
        }
        Ok(())
    }
}

struct KeyScopeNode {
    parent: Option<usize>,
    scope_name: Option<String>,
    scope_path: String,
    local_keys: BTreeMap<String, DitaKeyDefinition>,
    children: HashMap<(String, NodeId), usize>,
}

struct KeyScopeArena {
    nodes: Vec<KeyScopeNode>,
    total_keys: usize,
    max_keys: usize,
}

impl KeyScopeArena {
    fn new(root_scope_name: Option<String>, max_keys: usize) -> Self {
        let scope_path = root_scope_name.clone().unwrap_or_default();
        Self {
            nodes: vec![KeyScopeNode {
                parent: None,
                scope_name: root_scope_name,
                scope_path,
                local_keys: BTreeMap::new(),
                children: HashMap::new(),
            }],
            total_keys: 0,
            max_keys,
        }
    }

    fn scope_path(&self, id: usize) -> String {
        self.nodes
            .get(id)
            .map(|n| n.scope_path.clone())
            .unwrap_or_default()
    }

    fn get_or_create_child(
        &mut self,
        parent_id: usize,
        doc_uri: &str,
        element_id: NodeId,
        scope_name: Option<String>,
    ) -> usize {
        let key = (doc_uri.to_owned(), element_id);
        if let Some(existing) = self
            .nodes
            .get(parent_id)
            .and_then(|n| n.children.get(&key).copied())
        {
            return existing;
        }
        let parent_path = self.scope_path(parent_id);
        let scope_path = match scope_name.as_deref() {
            Some(sn) if !sn.is_empty() => {
                if parent_path.is_empty() {
                    sn.to_owned()
                } else {
                    format!("{parent_path}.{sn}")
                }
            }
            _ => parent_path,
        };
        let child_id = self.nodes.len();
        self.nodes.push(KeyScopeNode {
            parent: Some(parent_id),
            scope_name,
            scope_path,
            local_keys: BTreeMap::new(),
            children: HashMap::new(),
        });
        if let Some(p) = self.nodes.get_mut(parent_id) {
            p.children.insert(key, child_id);
        }
        child_id
    }

    fn register_key(
        &mut self,
        mut scope_id: usize,
        mut key_name: String,
        mut def: DitaKeyDefinition,
        base_uri: &str,
    ) -> Result<(), PublishingError> {
        loop {
            let (parent_opt, scope_name_opt) = {
                let Some(node) = self.nodes.get_mut(scope_id) else {
                    return Ok(());
                };
                if !node.local_keys.contains_key(&key_name) {
                    if self.total_keys >= self.max_keys {
                        return Err(PublishingError::new(
                            PublishingFailureKind::LimitExceeded,
                            "DITA key count exceeded max_keys.",
                            Some(base_uri.to_owned()),
                        ));
                    }
                    node.local_keys.insert(key_name.clone(), def.clone());
                    self.total_keys = self.total_keys.saturating_add(1);
                }
                (node.parent, node.scope_name.clone())
            };

            let (Some(parent_id), Some(sn)) = (parent_opt, scope_name_opt) else {
                break;
            };
            if sn.is_empty() {
                break;
            }
            key_name = format!("{sn}.{key_name}");
            def.key_name = key_name.clone();
            scope_id = parent_id;
        }
        Ok(())
    }

    /// Resolves `key_name` using OASIS DITA 1.3 §2.3.4.2 parent-wins precedence:
    /// walks from `scope_id` up to root, overwriting candidate with any ancestor match so the
    /// highest (outermost) ancestor scope wins!
    fn resolve(&self, scope_id: usize, key_name: &str) -> Option<&DitaKeyDefinition> {
        let mut found: Option<&DitaKeyDefinition> = None;
        let mut cur = Some(scope_id);
        while let Some(id) = cur {
            let Some(node) = self.nodes.get(id) else {
                break;
            };
            if let Some(candidate) = node.local_keys.get(key_name) {
                found = Some(candidate);
            }
            cur = node.parent;
        }
        found
    }

    fn root_keys(&self) -> BTreeMap<String, DitaKeyDefinition> {
        self.nodes
            .first()
            .map(|n| n.local_keys.clone())
            .unwrap_or_default()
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
        self.options.validate()?;
        let (norm_map_uri, _) = resolve_virtual_reference(None, map_uri)?;
        let bytes = (self.provider)(&norm_map_uri).ok_or_else(|| {
            PublishingError::new(
                PublishingFailureKind::UnresolvedReference,
                "DITA map resource not found.",
                Some(norm_map_uri.clone()),
            )
        })?;
        let doc = self.parse_doc(&bytes, &norm_map_uri)?;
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
                Some(norm_map_uri),
            ));
        }

        let title = root
            .attribute("title", "")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                root.child_elements()
                    .find(|c| is_title_element(*c))
                    .map(|t| t.inner_text().as_str().trim().to_owned())
            });

        let root_scope_name = first_scope_token(root.attribute("keyscope", ""));
        let mut scopes = KeyScopeArena::new(root_scope_name, self.options.max_keys);
        let mut diagnostics = Vec::new();
        let mut topics = Vec::new();
        let mut total_conref = 0usize;

        // Pass 1: collect key definitions with OASIS DITA parent-wins precedence & submap support.
        let mut active_key_maps = HashSet::new();
        active_key_maps.insert(norm_map_uri.clone());
        self.collect_keys(
            root,
            &norm_map_uri,
            0,
            0,
            0,
            &mut active_key_maps,
            &mut scopes,
        )?;

        // Pass 2: traverse topicrefs & submaps, apply DITAVAL, and expand conref/conkeyref.
        let mut active_walk_maps = HashSet::new();
        active_walk_maps.insert(norm_map_uri.clone());
        self.walk_topicrefs(
            root,
            &norm_map_uri,
            0,
            0,
            &mut scopes,
            &mut active_walk_maps,
            &mut topics,
            &mut total_conref,
            &mut diagnostics,
        )?;

        Ok(DitaResolvedMap {
            title,
            root_class,
            is_dita20_prerelease: self.options.is_prerelease_dita20,
            topics,
            keys: scopes.root_keys(),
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

    #[allow(clippy::too_many_arguments)]
    fn collect_keys(
        &self,
        parent: XmlElementView<'_>,
        base_uri: &str,
        scope_id: usize,
        scope_depth: usize,
        map_depth: usize,
        active_maps: &mut HashSet<String>,
        scopes: &mut KeyScopeArena,
    ) -> Result<(), PublishingError> {
        if map_depth > self.options.max_depth {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "DITA map recursion exceeded max_depth.",
                Some(base_uri.to_owned()),
            ));
        }

        for child in parent.child_elements() {
            let (child_scope_id, next_scope_depth) = if let Some(sn) =
                first_scope_token(child.attribute("keyscope", ""))
            {
                let d = scope_depth.saturating_add(1);
                if d > self.options.max_keyscope_depth {
                    return Err(PublishingError::new(
                        PublishingFailureKind::LimitExceeded,
                        "DITA keyscope nesting exceeded max_keyscope_depth.",
                        Some(base_uri.to_owned()),
                    ));
                }
                let cid = scopes.get_or_create_child(scope_id, base_uri, child.node_id(), Some(sn));
                (cid, d)
            } else {
                (scope_id, scope_depth)
            };

            if let Some(raw_keys) = child.attribute("keys", "")
                && !raw_keys.trim().is_empty()
            {
                let href = child.attribute("href", "").map(str::to_owned);
                let resolved_uri = match href.as_deref() {
                    Some(h) if !h.is_empty() => {
                        if child
                            .attribute("scope", "")
                            .is_some_and(|s| s.eq_ignore_ascii_case("external"))
                        {
                            Some(h.to_owned())
                        } else {
                            let (norm, frag) = resolve_virtual_reference(Some(base_uri), h)?;
                            Some(match frag {
                                Some(f) if !f.is_empty() => format!("{norm}#{f}"),
                                _ => norm,
                            })
                        }
                    }
                    _ => None,
                };
                let kw = child
                    .descendants(false)
                    .find(|d| {
                        d.local_name() == "keyword"
                            || DitaElementClassifier::has_class(*d, "topic/keyword")
                    })
                    .map(|k| k.inner_text().as_str().trim().to_owned())
                    .filter(|s| !s.is_empty());
                let sp = scopes.scope_path(child_scope_id);

                for key in raw_keys.split_whitespace() {
                    scopes.register_key(
                        child_scope_id,
                        key.to_owned(),
                        DitaKeyDefinition {
                            key_name: key.to_owned(),
                            href: href.clone(),
                            keyword_text: kw.clone(),
                            resolved_uri: resolved_uri.clone(),
                            scope_path: sp.clone(),
                        },
                        base_uri,
                    )?;
                }
            }

            if is_submap_ref(child)
                && let Some(ref_href) = child.attribute("href", "").filter(|s| !s.is_empty())
            {
                let (sub_uri, _) = resolve_virtual_reference(Some(base_uri), ref_href)?;
                if !active_maps.insert(sub_uri.clone()) {
                    return Err(PublishingError::new(
                        PublishingFailureKind::CycleDetected,
                        format!("Cyclic DITA submap reference involving '{sub_uri}'."),
                        Some(base_uri.to_owned()),
                    ));
                }
                let sub_bytes = (self.provider)(&sub_uri).ok_or_else(|| {
                    PublishingError::new(
                        PublishingFailureKind::UnresolvedReference,
                        format!("DITA submap resource '{sub_uri}' not found offline."),
                        Some(base_uri.to_owned()),
                    )
                })?;
                let sub_doc = self.parse_doc(&sub_bytes, &sub_uri)?;
                let res = self.collect_keys(
                    sub_doc.root(),
                    &sub_uri,
                    child_scope_id,
                    next_scope_depth,
                    map_depth.saturating_add(1),
                    active_maps,
                    scopes,
                );
                active_maps.remove(&sub_uri);
                res?;
            }

            self.collect_keys(
                child,
                base_uri,
                child_scope_id,
                next_scope_depth,
                map_depth,
                active_maps,
                scopes,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_topicrefs(
        &self,
        parent: XmlElementView<'_>,
        base_uri: &str,
        scope_id: usize,
        depth: usize,
        scopes: &mut KeyScopeArena,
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
            let child_scope_id =
                if let Some(sn) = first_scope_token(child.attribute("keyscope", "")) {
                    scopes.get_or_create_child(scope_id, base_uri, child.node_id(), Some(sn))
                } else {
                    scope_id
                };

            let is_resource_only = child.local_name() == "keydef"
                || child
                    .attribute("processing-role", "")
                    .is_some_and(|r| r.eq_ignore_ascii_case("resource-only"));
            if is_resource_only {
                continue;
            }

            let is_submap = is_submap_ref(child);
            let is_topicref = is_topicref_element(child);

            if is_submap || is_topicref {
                let raw_href = child.attribute("href", "").filter(|s| !s.is_empty());
                let raw_keyref = child.attribute("keyref", "").filter(|s| !s.is_empty());
                let (effective_href, href_is_normalized) = if let Some(h) = raw_href {
                    (Some(h.to_owned()), false)
                } else if let Some(kr) = raw_keyref {
                    if let Some(def) = scopes.resolve(child_scope_id, kr) {
                        (def.resolved_uri.clone(), true)
                    } else {
                        diagnostics.push(PublishingDiagnostic::new(
                            PublishingDiagnosticSeverity::Warning,
                            "DITA_UNRESOLVED_KEYREF",
                            format!("Unresolved DITA keyref '{kr}'."),
                            Some(base_uri.to_owned()),
                        ));
                        (None, false)
                    }
                } else {
                    (None, false)
                };

                if let Some(href) = effective_href {
                    let ref_base = if href_is_normalized {
                        None
                    } else {
                        Some(base_uri)
                    };
                    let (resolved_uri, _) = resolve_virtual_reference(ref_base, &href)?;

                    if is_submap {
                        if !active_maps.insert(resolved_uri.clone()) {
                            return Err(PublishingError::new(
                                PublishingFailureKind::CycleDetected,
                                format!("Cyclic DITA submap reference involving '{resolved_uri}'."),
                                Some(base_uri.to_owned()),
                            ));
                        }
                        let sub_bytes = (self.provider)(&resolved_uri).ok_or_else(|| {
                            PublishingError::new(
                                PublishingFailureKind::UnresolvedReference,
                                format!("DITA submap resource '{resolved_uri}' not found offline."),
                                Some(base_uri.to_owned()),
                            )
                        })?;
                        let sub_doc = self.parse_doc(&sub_bytes, &resolved_uri)?;
                        let res = self.walk_topicrefs(
                            sub_doc.root(),
                            &resolved_uri,
                            child_scope_id,
                            depth.saturating_add(1),
                            scopes,
                            active_maps,
                            topics,
                            total_conref,
                            diagnostics,
                        );
                        active_maps.remove(&resolved_uri);
                        res?;
                        continue;
                    }

                    if topics.len() >= self.options.max_topics {
                        return Err(PublishingError::new(
                            PublishingFailureKind::LimitExceeded,
                            "DITA resolved topic count exceeded max_topics.",
                            Some(base_uri.to_owned()),
                        ));
                    }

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
                            .child_elements()
                            .find(|c| is_title_element(*c))
                            .map(|t| t.inner_text().as_str().trim().to_owned());
                        let mut active_conrefs = HashSet::new();
                        let exp_res = self.expand_element_text(
                            topic_doc.root(),
                            &resolved_uri,
                            child_scope_id,
                            scopes,
                            0,
                            &mut active_conrefs,
                            &mut conref_count,
                            total_conref,
                            &mut text,
                        );
                        active_maps.remove(&resolved_uri);
                        exp_res?;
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
                        keyscope_path: scopes.scope_path(child_scope_id),
                        excluded_by_ditaval: excluded,
                        resolved_text: text.trim().to_owned(),
                        conref_expansions: conref_count,
                    });
                }
            }

            self.walk_topicrefs(
                child,
                base_uri,
                child_scope_id,
                depth.saturating_add(1),
                scopes,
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
        scope_id: usize,
        scopes: &KeyScopeArena,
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

        if let Some(filter) = &self.options.ditaval_filter
            && !filter.should_include(el)
        {
            return Ok(());
        }

        if let Some(keyref) = el.attribute("keyref", "")
            && let Some(def) = scopes.resolve(scope_id, keyref)
            && let Some(kw) = &def.keyword_text
        {
            out.push_str(kw);
            out.push(' ');
            return Ok(());
        }

        let target_spec = if let Some(ckr) = el.attribute("conkeyref", "") {
            let (key, elem_id) = match ckr.split_once('/') {
                Some((k, f)) => (k, Some(f)),
                None => (ckr, None),
            };
            let Some(def) = scopes.resolve(scope_id, key) else {
                return Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    format!("Unresolved DITA conkeyref key '{key}'."),
                    Some(base_uri.to_owned()),
                ));
            };
            let Some(resolved) = &def.resolved_uri else {
                return Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    format!("DITA key '{key}' has no target href for conkeyref."),
                    Some(base_uri.to_owned()),
                ));
            };
            let (base_target, existing_frag) = match resolved.split_once('#') {
                Some((b, f)) => (b, Some(f)),
                None => (resolved.as_str(), None),
            };
            let frag = match (existing_frag, elem_id) {
                (Some(t), Some(ext)) if !t.is_empty() => Some(format!("{t}/{ext}")),
                (_, Some(ext)) => Some(ext.to_owned()),
                (Some(t), None) if !t.is_empty() => Some(t.to_owned()),
                _ => None,
            };
            Some((base_target.to_owned(), frag))
        } else if let Some(cr) = el.attribute("conref", "") {
            let (uri, frag) = resolve_virtual_reference(Some(base_uri), cr)?;
            Some((uri, frag))
        } else {
            None
        };

        if let Some((target_uri, target_frag)) = target_spec {
            *topic_count = topic_count.saturating_add(1);
            *total_count = total_count.saturating_add(1);
            if *total_count > self.options.max_conref_expansions {
                return Err(PublishingError::new(
                    PublishingFailureKind::LimitExceeded,
                    "DITA conref expansion count exceeded max_conref_expansions.",
                    Some(target_uri),
                ));
            }
            let key_id = format!("{}#{}", target_uri, target_frag.as_deref().unwrap_or(""));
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
            let matched = find_conref_target(target_doc.root(), target_frag.as_deref());
            let res = if let Some(node) = matched {
                self.expand_element_text(
                    node,
                    &target_uri,
                    scope_id,
                    scopes,
                    depth.saturating_add(1),
                    active_conrefs,
                    topic_count,
                    total_count,
                    out,
                )
            } else {
                Err(PublishingError::new(
                    PublishingFailureKind::UnresolvedReference,
                    "DITA conref target element ID was not found.",
                    Some(key_id.clone()),
                ))
            };
            active_conrefs.remove(&key_id);
            return res;
        }

        let mut has_child = false;
        for ch in el.child_elements() {
            has_child = true;
            self.expand_element_text(
                ch,
                base_uri,
                scope_id,
                scopes,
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

fn first_scope_token(attr: Option<&str>) -> Option<String> {
    attr.and_then(|s| s.split_whitespace().next())
        .map(str::to_owned)
}

fn is_title_element(el: XmlElementView<'_>) -> bool {
    el.local_name() == "title" || DitaElementClassifier::has_class(el, "topic/title")
}

fn is_submap_ref(el: XmlElementView<'_>) -> bool {
    el.local_name() == "mapref"
        || (is_topicref_element(el)
            && el
                .attribute("format", "")
                .is_some_and(|f| f.eq_ignore_ascii_case("ditamap")))
}

fn is_topicref_element(el: XmlElementView<'_>) -> bool {
    matches!(el.local_name(), "topicref" | "chapter" | "mapref")
        || DitaElementClassifier::has_class(el, "map/topicref")
}

fn find_conref_target<'d>(
    root: XmlElementView<'d>,
    fragment: Option<&str>,
) -> Option<XmlElementView<'d>> {
    let Some(frag) = fragment.filter(|f| !f.is_empty()) else {
        return Some(root);
    };
    let parts: Vec<&str> = frag.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [] => Some(root),
        [single] => find_by_id(root, single),
        [topic_id, elem_id, ..] => {
            let topic = find_by_id(root, topic_id)?;
            find_by_id(topic, elem_id)
        }
    }
}

fn find_by_id<'d>(start: XmlElementView<'d>, id: &str) -> Option<XmlElementView<'d>> {
    start
        .descendants(true)
        .find(|n| n.attribute("id", "") == Some(id))
}
