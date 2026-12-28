//! Bounded `gml:id` / `xlink:href` index and traversal with cycle detection, diamond-DAG
//! memoization, and offline-only OASIS catalog resolution.

use std::collections::{HashMap, HashSet};

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::ScrubbedBuf;
use corexml_dom::{NodeId, XML_NS_URI, XmlDocument, XmlElementView};

use crate::error::{GML_31_NS, GML_32_NS, GML_33_NS, GmlError, GmlFailureKind, XLINK_NS};

/// Options controlling [`GmlIdIndex`] and [`GmlReferenceResolver`].
pub struct GmlReferenceOptions<'a> {
    /// Maximum traversal depth (default 64).
    pub max_depth: usize,
    /// Maximum expanded `xlink:href` dereferences (default 10,000).
    pub max_expanded_references: usize,
    /// Maximum visited graph nodes (default 100,000).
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
    /// Builds a `gml:id` / `xml:id` index across `document`.
    pub fn build(
        document: &XmlDocument,
        options: &GmlReferenceOptions<'_>,
    ) -> Result<Self, GmlError> {
        let mut entries = HashMap::new();
        for el in document.root().descendants(true) {
            let id = el
                .attribute("id", GML_32_NS)
                .or_else(|| el.attribute("id", GML_31_NS))
                .or_else(|| el.attribute("id", GML_33_NS))
                .or_else(|| el.attribute("id", XML_NS_URI));
            if let Some(id_val) = id
                && !id_val.is_empty()
                && entries.insert(id_val.to_owned(), el.node_id()).is_some()
                && options.reject_duplicate_ids
            {
                return Err(GmlError::new(
                    GmlFailureKind::DuplicateId,
                    format!("Duplicate gml:id/xml:id '{id_val}'."),
                    Some(id_val.to_owned()),
                ));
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

    /// Resolves a bare ID or `#fragment` reference.
    #[must_use]
    pub fn try_resolve(&self, fragment_or_id: &str) -> Option<NodeId> {
        let key = fragment_or_id.strip_prefix('#').unwrap_or(fragment_or_id);
        self.entries.get(key).copied()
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
        if active.contains(&nid) {
            return Err(GmlError::new(
                GmlFailureKind::CycleDetected,
                "Cycle detected in GML xlink:href graph.",
                None,
            ));
        }
        if completed.contains(&nid) {
            *dag_hits = dag_hits.saturating_add(1);
            return Ok(());
        }
        if visited.len() >= self.options.max_graph_nodes {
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
        active.insert(nid);

        if let Some(href) = el.attribute("href", XLINK_NS) {
            if let Some(frag) = href.strip_prefix('#') {
                *expanded = expanded.saturating_add(1);
                if *expanded > self.options.max_expanded_references {
                    return Err(GmlError::new(
                        GmlFailureKind::LimitExceeded,
                        "GML expanded xlink:href references exceeded limit.",
                        Some(href.to_owned()),
                    ));
                }
                let target_id = self.id_index.try_resolve(frag).ok_or_else(|| {
                    GmlError::new(
                        GmlFailureKind::ReferenceResolutionFailed,
                        format!("Unresolved local GML reference '{href}'."),
                        Some(href.to_owned()),
                    )
                })?;
                if let Some(target_el) = self.document.element(target_id) {
                    self.dfs(
                        target_el,
                        depth.saturating_add(1),
                        active,
                        completed,
                        visited,
                        expanded,
                        dag_hits,
                        max_depth,
                    )?;
                }
            } else if href.contains("://") {
                return Err(GmlError::new(
                    GmlFailureKind::ReferenceResolutionFailed,
                    "Remote xlink:href network fetch is prohibited in offline GML mode.",
                    Some(href.to_owned()),
                ));
            }
        }
        for child in el.child_elements() {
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

        active.remove(&nid);
        completed.insert(nid);
        Ok(())
    }
}
