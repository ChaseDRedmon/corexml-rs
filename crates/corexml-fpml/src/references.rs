//! Bounded internal `id`/`href` reference graph resolver for FpML documents built on
//! [`corexml_linking::XmlFragmentIndex`].

use std::collections::{HashMap, HashSet};

use corexml_dom::{NodeId, XML_NS_URI, XmlDocument, XmlElementView};
use corexml_linking::{LinkingFailureKind, XmlFragmentIndex, XmlIdAttrSpec};

use crate::error::{FpmlError, FpmlFailureKind, FpmlLimits, is_safe_fragment_href};

/// Summarizes the verified internal `id`/`href` graph of an FpML message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpmlReferenceValidationResult {
    /// Total unique `id` attributes indexed.
    pub id_count: usize,
    /// Total `href` attributes validated.
    pub reference_count: usize,
    /// Maximum directed edge depth encountered during DFS traversal.
    pub max_depth_reached: usize,
    /// Total non-leaf edge traversals counted toward the diamond-DAG expansion limit.
    pub expanded_traversals: usize,
}

/// Bounded internal `id`/`href` resolver rejecting duplicate IDs, external/SSRF `href` targets,
/// unresolved fragments, reference cycles, excessive depth, and exponential diamond-DAG expansion.
#[derive(Debug, Clone)]
pub struct FpmlReferenceGraph {
    fragment_index: XmlFragmentIndex,
    summary: FpmlReferenceValidationResult,
}

impl FpmlReferenceGraph {
    /// Indexes and validates every `id` and `href` reference in `document`.
    pub fn build(document: &XmlDocument, limits: &FpmlLimits) -> Result<Self, FpmlError> {
        limits.validate()?;

        let custom_specs = [XmlIdAttrSpec {
            namespace_uri: String::new(),
            local_name: "id".to_owned(),
        }];
        let fragment_index = XmlFragmentIndex::build(document, &custom_specs).map_err(|e| {
            let kind = match e.kind {
                LinkingFailureKind::DuplicateId => FpmlFailureKind::DuplicateId,
                LinkingFailureKind::LimitExceeded => FpmlFailureKind::LimitExceeded,
                _ => FpmlFailureKind::InvalidEnvelope,
            };
            FpmlError::new(kind, e.code, format!("FpML ID index error: {e}"))
        })?;

        let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
        let mut ref_count = 0usize;

        for el in document.root().descendants(true) {
            let Some(href) = el.attribute("href", "") else {
                continue;
            };
            ref_count = ref_count.saturating_add(1);
            if ref_count > limits.max_references {
                return Err(FpmlError::new(
                    FpmlFailureKind::LimitExceeded,
                    "CXML_FPML_MAX_REFS",
                    format!("Exceeded max_references ({}).", limits.max_references),
                ));
            }
            if !is_safe_fragment_href(href) {
                return Err(FpmlError::new(
                    FpmlFailureKind::ExternalReferenceProhibited,
                    "CXML_FPML_EXTERNAL_HREF",
                    "External or invalid href is prohibited in FpML documents (only internal '#id' fragments are allowed).",
                ));
            }
            let target_id = href.strip_prefix('#').unwrap_or("");
            if fragment_index
                .resolve_fragment(document, href)
                .map_err(|e| {
                    FpmlError::new(
                        FpmlFailureKind::UnresolvedReference,
                        "CXML_FPML_UNRESOLVED_HREF",
                        format!("Invalid FpML fragment reference: {e}"),
                    )
                })?
                .is_none()
            {
                return Err(FpmlError::new(
                    FpmlFailureKind::UnresolvedReference,
                    "CXML_FPML_UNRESOLVED_HREF",
                    "FpML href does not match any indexed id attribute.",
                ));
            }

            if let Some(source_id) = find_nearest_id(el) {
                adjacency
                    .entry(source_id.to_owned())
                    .or_default()
                    .push(target_id.to_owned());
            }
        }

        let mut max_depth_reached = 0usize;
        let mut expanded = 0usize;
        for start_id in adjacency.keys() {
            let mut active_path: HashSet<&str> = HashSet::new();
            let mut stack: Vec<(&str, usize, bool)> = vec![(start_id.as_str(), 0, false)];

            while let Some((curr, depth, is_exit)) = stack.pop() {
                if is_exit {
                    active_path.remove(curr);
                    continue;
                }
                if !active_path.insert(curr) {
                    return Err(FpmlError::new(
                        FpmlFailureKind::ReferenceCycle,
                        "CXML_FPML_REF_CYCLE",
                        "Cycle detected in FpML id/href reference graph.",
                    ));
                }
                if depth > max_depth_reached {
                    max_depth_reached = depth;
                }
                if depth > limits.max_reference_depth {
                    return Err(FpmlError::new(
                        FpmlFailureKind::ReferenceDepthExceeded,
                        "CXML_FPML_REF_DEPTH",
                        format!(
                            "FpML reference traversal exceeded max_reference_depth ({}).",
                            limits.max_reference_depth
                        ),
                    ));
                }

                stack.push((curr, depth, true));
                if let Some(targets) = adjacency.get(curr) {
                    for target in targets.iter().rev() {
                        let target_str = target.as_str();
                        if active_path.contains(target_str) {
                            return Err(FpmlError::new(
                                FpmlFailureKind::ReferenceCycle,
                                "CXML_FPML_REF_CYCLE",
                                "Cycle detected in FpML id/href reference graph.",
                            ));
                        }
                        let next_depth = depth.saturating_add(1);
                        if next_depth > max_depth_reached {
                            max_depth_reached = next_depth;
                        }
                        if next_depth > limits.max_reference_depth {
                            return Err(FpmlError::new(
                                FpmlFailureKind::ReferenceDepthExceeded,
                                "CXML_FPML_REF_DEPTH",
                                format!(
                                    "FpML reference traversal exceeded max_reference_depth ({}).",
                                    limits.max_reference_depth
                                ),
                            ));
                        }
                        // Only count non-leaf targets toward diamond-DAG expansion caps so
                        // large shared-party portfolios pass cleanly while exponential DAGs fail.
                        if !adjacency.contains_key(target_str) {
                            continue;
                        }
                        expanded = expanded.saturating_add(1);
                        if expanded > limits.max_expanded_references {
                            return Err(FpmlError::new(
                                FpmlFailureKind::DiamondDagLimitExceeded,
                                "CXML_FPML_DIAMOND_LIMIT",
                                format!(
                                    "FpML reference traversal exceeded max_expanded_references ({}).",
                                    limits.max_expanded_references
                                ),
                            ));
                        }
                        stack.push((target_str, next_depth, false));
                    }
                }
            }
        }

        Ok(Self {
            summary: FpmlReferenceValidationResult {
                id_count: fragment_index.len(),
                reference_count: ref_count,
                max_depth_reached,
                expanded_traversals: expanded,
            },
            fragment_index,
        })
    }

    /// Returns the number of unique IDs indexed.
    #[must_use]
    pub fn id_count(&self) -> usize {
        self.fragment_index.len()
    }

    /// Returns the graph traversal summary computed when built.
    #[must_use]
    pub const fn summary(&self) -> FpmlReferenceValidationResult {
        self.summary
    }

    /// Resolves an internal `#id` fragment to its target [`NodeId`], failing closed on external
    /// or unresolved references.
    pub fn resolve(&self, document: &XmlDocument, href: &str) -> Result<NodeId, FpmlError> {
        if !is_safe_fragment_href(href) {
            return Err(FpmlError::new(
                FpmlFailureKind::ExternalReferenceProhibited,
                "CXML_FPML_EXTERNAL_HREF",
                "External or invalid href is prohibited.",
            ));
        }
        self.fragment_index
            .resolve_fragment(document, href)
            .map_err(|e| {
                FpmlError::new(
                    FpmlFailureKind::UnresolvedReference,
                    "CXML_FPML_UNRESOLVED_HREF",
                    format!("Invalid FpML fragment reference: {e}"),
                )
            })?
            .ok_or_else(|| {
                FpmlError::new(
                    FpmlFailureKind::UnresolvedReference,
                    "CXML_FPML_UNRESOLVED_HREF",
                    "FpML href does not match any indexed id.",
                )
            })
    }

    /// Attempts to resolve an internal `#id` fragment, returning `None` if invalid or missing.
    #[must_use]
    pub fn try_resolve(&self, document: &XmlDocument, href: &str) -> Option<NodeId> {
        if !is_safe_fragment_href(href) {
            return None;
        }
        self.fragment_index
            .resolve_fragment(document, href)
            .ok()
            .flatten()
    }
}

fn find_nearest_id(element: XmlElementView<'_>) -> Option<&str> {
    let mut cur = Some(element);
    while let Some(el) = cur {
        if let Some(id) = el
            .attribute("id", "")
            .or_else(|| el.attribute("id", XML_NS_URI))
            && !id.is_empty()
        {
            return Some(id);
        }
        cur = el.parent();
    }
    None
}
