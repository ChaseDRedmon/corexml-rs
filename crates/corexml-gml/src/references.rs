//! Bounded `gml:id` / `xlink:href` index and traversal with cycle detection, diamond-DAG
//! memoization, fail-closed external reference blocking, and offline-only OASIS catalog lookup.

use std::collections::{HashMap, HashSet};

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::ScrubbedBuf;
use corexml_dom::{NodeId, XML_NS_URI, XmlDocument, XmlElementView};

use crate::error::{GML_31_NS, GML_32_NS, GML_33_NS, GmlError, GmlFailureKind, XLINK_NS};

const MAX_TRAVERSAL_DEPTH_CAP: usize = 1_024;

/// Options controlling [`GmlIdIndex`] and [`GmlReferenceResolver`].
pub struct GmlReferenceOptions<'a> {
    /// Maximum traversal depth (`1..=1024`, default `64`).
    pub max_depth: usize,
    /// Maximum expanded `xlink:href` dereferences (default 10,000).
    pub max_expanded_references: usize,
    /// Maximum indexed IDs / visited graph nodes (default 100,000).
    pub max_graph_nodes: usize,
    /// Reject duplicate `gml:id` / `xml:id` values (default `true`).
    pub reject_duplicate_ids: bool,
    /// Optional offline OASIS catalog resolver (zero network fetches ever performed).
    pub catalog_resolver: Option<&'a CatalogRestrictedResolver>,
}

impl Default for GmlReferenceOptions<'_> {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_expanded_references: 10_000,
            max_graph_nodes: 100_000,
            reject_duplicate_ids: true,
            catalog_resolver: None,
        }
    }
}

impl GmlReferenceOptions<'_> {
    /// Validates traversal and indexing quota bounds.
    pub fn validate(&self) -> Result<(), GmlError> {
        if self.max_depth == 0
            || self.max_depth > MAX_TRAVERSAL_DEPTH_CAP
            || self.max_expanded_references == 0
            || self.max_graph_nodes == 0
        {
            return Err(GmlError::new(
                GmlFailureKind::LimitExceeded,
                "GmlReferenceOptions quotas must be positive (max_depth in 1..=1024).",
                None,
            ));
        }
        Ok(())
    }
}

impl std::fmt::Debug for GmlReferenceOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmlReferenceOptions")
            .field("max_depth", &self.max_depth)
            .field("max_expanded_references", &self.max_expanded_references)
            .field("max_graph_nodes", &self.max_graph_nodes)
            .field("reject_duplicate_ids", &self.reject_duplicate_ids)
            .field("has_catalog_resolver", &self.catalog_resolver.is_some())
            .finish()
    }
}

/// Maps `gml:id` / `xml:id` attributes to DOM [`NodeId`] handles.
#[derive(Debug, Clone)]
pub struct GmlIdIndex {
    entries: HashMap<String, NodeId>,
}

impl GmlIdIndex {
    /// Builds a bounded `gml:id` / `xml:id` index across `document`.
    pub fn build(
        document: &XmlDocument,
        options: &GmlReferenceOptions<'_>,
    ) -> Result<Self, GmlError> {
        options.validate()?;
        let mut entries = HashMap::new();
        for el in document.root().descendants(true) {
            let id = el
                .attribute("id", GML_32_NS)
                .or_else(|| el.attribute("id", GML_31_NS))
                .or_else(|| el.attribute("id", GML_33_NS))
                .or_else(|| el.attribute("id", XML_NS_URI));
            if let Some(id_val) = id
                && !id_val.is_empty()
            {
                if entries.contains_key(id_val) {
                    if options.reject_duplicate_ids {
                        return Err(GmlError::new(
                            GmlFailureKind::DuplicateId,
                            format!("Duplicate gml:id/xml:id '{id_val}'."),
                            Some(id_val.to_owned()),
                        ));
                    }
                    continue;
                }
                if entries.len() >= options.max_graph_nodes {
                    return Err(GmlError::new(
                        GmlFailureKind::LimitExceeded,
                        "GML ID index exceeded max_graph_nodes.",
                        Some(id_val.to_owned()),
                    ));
                }
                entries.insert(id_val.to_owned(), el.node_id());
            }
        }
        Ok(Self { entries })
    }

    /// Number of indexed IDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Attempts to resolve a bare ID or `#fragment` reference.
    #[must_use]
    pub fn try_resolve(&self, fragment_or_id: &str) -> Option<NodeId> {
        let key = fragment_or_id.strip_prefix('#').unwrap_or(fragment_or_id);
        self.entries.get(key).copied()
    }

    /// Resolves a bare ID or `#fragment` reference, returning [`GmlError`] if missing.
    pub fn resolve(&self, fragment_or_id: &str) -> Result<NodeId, GmlError> {
        self.try_resolve(fragment_or_id).ok_or_else(|| {
            GmlError::new(
                GmlFailureKind::ReferenceResolutionFailed,
                format!("GML target '{fragment_or_id}' was not found."),
                Some(fragment_or_id.to_owned()),
            )
        })
    }
}

/// Traversal telemetry returned by [`GmlReferenceResolver::traverse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmlTraversalResult {
    /// Node IDs visited in preorder.
    pub visited_node_ids: Vec<NodeId>,
    /// Number of `xlink:href` edges expanded.
    pub expanded_references: usize,
    /// Number of shared diamond-DAG memoization hits.
    pub shared_dag_hits: usize,
    /// Maximum recursion depth reached.
    pub max_depth_reached: usize,
}

/// Bounded `#gml:id` and `xlink:href` resolver with cycle detection and diamond-DAG guards.
#[derive(Debug)]
pub struct GmlReferenceResolver<'a> {
    document: &'a XmlDocument,
    id_index: GmlIdIndex,
    options: &'a GmlReferenceOptions<'a>,
}

impl<'a> GmlReferenceResolver<'a> {
    /// Builds a resolver over `document`.
    pub fn new(
        document: &'a XmlDocument,
        options: &'a GmlReferenceOptions<'a>,
    ) -> Result<Self, GmlError> {
        options.validate()?;
        let id_index = GmlIdIndex::build(document, options)?;
        Ok(Self {
            document,
            id_index,
            options,
        })
    }

    /// Returns the underlying [`GmlIdIndex`].
    #[must_use]
    pub const fn id_index(&self) -> &GmlIdIndex {
        &self.id_index
    }

    /// Traverses `root` following local `#id` `xlink:href` edges with cycle and DAG caps.
    /// Rejects all non-`#` external/relative `xlink:href` values fail-closed.
    pub fn traverse(&self, root: XmlElementView<'_>) -> Result<GmlTraversalResult, GmlError> {
        let mut active = HashSet::new();
        let mut completed = HashSet::new();
        let mut visited = Vec::new();
        let mut expanded = 0usize;
        let mut dag_hits = 0usize;
        let mut max_depth = 0usize;

        self.dfs(
            root,
            0,
            &mut active,
            &mut completed,
            &mut visited,
            &mut expanded,
            &mut dag_hits,
            &mut max_depth,
        )?;
        Ok(GmlTraversalResult {
            visited_node_ids: visited,
            expanded_references: expanded,
            shared_dag_hits: dag_hits,
            max_depth_reached: max_depth,
        })
    }

    /// Attempts to resolve an external resource strictly offline via `catalog_resolver`.
    pub fn try_resolve_offline_resource(
        &self,
        uri: &str,
    ) -> Result<Option<(String, ScrubbedBuf)>, GmlError> {
        let Some(cat) = self.options.catalog_resolver else {
            return Ok(None);
        };
        match cat.resolve_uri_or_system_bytes(uri) {
            Ok((CatalogResolutionStatus::Resolved, resolved_uri, Some(bytes))) => Ok(Some((
                resolved_uri.unwrap_or_else(|| uri.to_owned()),
                bytes,
            ))),
            Ok(_) => Ok(None),
            Err(e) => Err(GmlError::new(
                GmlFailureKind::ReferenceResolutionFailed,
                e.to_string(),
                Some(uri.to_owned()),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        &self,
        el: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<NodeId>,
        completed: &mut HashSet<NodeId>,
        visited: &mut Vec<NodeId>,
        expanded: &mut usize,
        dag_hits: &mut usize,
        max_depth: &mut usize,
    ) -> Result<(), GmlError> {
        if depth > self.options.max_depth {
            return Err(GmlError::new(
                GmlFailureKind::LimitExceeded,
                "GML reference traversal exceeded max_depth.",
                None,
            ));
        }
        let nid = el.node_id();
        if !active.insert(nid) {
            return Err(GmlError::new(
                GmlFailureKind::CycleDetected,
                "Cycle detected in GML xlink:href graph.",
                None,
            ));
        }
        if visited.len() >= self.options.max_graph_nodes {
            active.remove(&nid);
            return Err(GmlError::new(
                GmlFailureKind::LimitExceeded,
                "GML reference traversal exceeded max_graph_nodes.",
                None,
            ));
        }
        if depth > *max_depth {
            *max_depth = depth;
        }
        visited.push(nid);

        let res = (|| -> Result<(), GmlError> {
            if let Some(raw_href) = el.attribute("href", XLINK_NS) {
                let trimmed = raw_href.trim();
                if !trimmed.is_empty() {
                    self.follow_href(
                        trimmed,
                        depth.saturating_add(1),
                        active,
                        completed,
                        visited,
                        expanded,
                        dag_hits,
                        max_depth,
                    )?;
                }
            }
            for child in el.child_elements() {
                if completed.contains(&child.node_id()) {
                    continue;
                }
                if let Some(raw_href) = child.attribute("href", XLINK_NS)
                    && !raw_href.trim().is_empty()
                {
                    self.follow_href(
                        raw_href.trim(),
                        depth.saturating_add(1),
                        active,
                        completed,
                        visited,
                        expanded,
                        dag_hits,
                        max_depth,
                    )?;
                } else {
                    self.dfs(
                        child,
                        depth.saturating_add(1),
                        active,
                        completed,
                        visited,
                        expanded,
                        dag_hits,
                        max_depth,
                    )?;
                }
            }
            Ok(())
        })();

        active.remove(&nid);
        completed.insert(nid);
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn follow_href(
        &self,
        href: &str,
        next_depth: usize,
        active: &mut HashSet<NodeId>,
        completed: &mut HashSet<NodeId>,
        visited: &mut Vec<NodeId>,
        expanded: &mut usize,
        dag_hits: &mut usize,
        max_depth: &mut usize,
    ) -> Result<(), GmlError> {
        *expanded = expanded.saturating_add(1);
        if *expanded > self.options.max_expanded_references {
            return Err(GmlError::new(
                GmlFailureKind::LimitExceeded,
                "GML expanded xlink:href references exceeded limit.",
                Some(href.to_owned()),
            ));
        }
        let Some(frag) = href.strip_prefix('#') else {
            return Err(GmlError::new(
                GmlFailureKind::ReferenceResolutionFailed,
                format!(
                    "External or non-fragment xlink:href '{href}' cannot be fetched during ambient traversal."
                ),
                Some(href.to_owned()),
            ));
        };
        let target_id = self.id_index.resolve(frag)?;
        if active.contains(&target_id) {
            return Err(GmlError::new(
                GmlFailureKind::CycleDetected,
                format!("Cycle detected following xlink:href '{href}'."),
                Some(href.to_owned()),
            ));
        }
        if completed.contains(&target_id) {
            *dag_hits = dag_hits.saturating_add(1);
            return Ok(());
        }
        if let Some(target_el) = self.document.element(target_id) {
            self.dfs(
                target_el, next_depth, active, completed, visited, expanded, dag_hits, max_depth,
            )?;
        }
        Ok(())
    }
}
