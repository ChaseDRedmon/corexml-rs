//! Iterative memoized `<use>` DAG cycle and exponential expansion-bomb validator ported from
//! `CoreXml.Svg.Sanitizer/SvgUseGraphValidator.cs`.

use std::collections::{HashMap, HashSet};

use crate::error::{SvgSanitizationError, SvgSanitizationFailureKind};

const ROOT_SCOPE_ID: &str = "";
const DEFS_SCOPE_ID: &str = "\0defs";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EdgeKey {
    target_id: String,
    is_use_edge: bool,
}

#[derive(Debug, Clone)]
struct ScopeFrame {
    depth: usize,
    scope_id: String,
}

#[derive(Debug)]
struct DfsFrame {
    node_id: String,
    current_use_depth: usize,
    best_depth: usize,
    total_expansion: u64,
    edges: Vec<(EdgeKey, usize)>,
    next_edge_idx: usize,
    pending_edge: Option<(EdgeKey, usize)>,
}

/// Tracks element `id` definitions, structural containment edges, and `<use>` reference edges
/// to defeat duplicate-`id` clobbering, cycles, and exponential DAG expansion bombs fail-closed.
#[derive(Debug, Default)]
pub struct SvgUseGraphValidator {
    seen_ids: HashSet<String>,
    scope_stack: Vec<ScopeFrame>,
    edges: HashMap<String, HashMap<EdgeKey, usize>>,
    current_scope: String,
    depth: usize,
    has_any_use_edge: bool,
}

impl SvgUseGraphValidator {
    /// Creates an empty validator initialized at the root document scope.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an element's optional `id`, pushes `<defs>` or `id` scope, and rejects duplicates.
    pub fn register_id_and_push_scope(
        &mut self,
        id: Option<&str>,
        is_defs_element: bool,
    ) -> Result<(), SvgSanitizationError> {
        self.depth = self.depth.saturating_add(1);

        let clean_id = id.map(str::trim).filter(|s| !s.is_empty());
        let Some(id_str) = clean_id else {
            if is_defs_element {
                self.scope_stack.push(ScopeFrame {
                    depth: self.depth,
                    scope_id: self.current_scope.clone(),
                });
                self.current_scope = DEFS_SCOPE_ID.to_owned();
            }
            return Ok(());
        };

        if !self.seen_ids.insert(id_str.to_owned()) {
            return Err(SvgSanitizationError::new(
                SvgSanitizationFailureKind::DuplicateId,
                "CXML_SVG_DUP_ID",
            ));
        }

        if !is_defs_element && self.current_scope != DEFS_SCOPE_ID {
            let from = self.current_scope.clone();
            self.add_edge(&from, id_str, false);
        }

        self.scope_stack.push(ScopeFrame {
            depth: self.depth,
            scope_id: self.current_scope.clone(),
        });
        self.current_scope = id_str.to_owned();
        Ok(())
    }

    /// Pops the current element scope upon closing an element.
    pub fn pop_scope(&mut self) {
        if self.depth == 0 {
            return;
        }
        if self
            .scope_stack
            .last()
            .is_some_and(|top| top.depth == self.depth)
            && let Some(top) = self.scope_stack.pop()
        {
            self.current_scope = top.scope_id;
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// Registers a `<use href="#target_id"/>` edge from the active scope.
    pub fn register_use_reference(&mut self, target_id: &str) {
        if target_id.is_empty() {
            return;
        }
        self.has_any_use_edge = true;
        let from = self.current_scope.clone();
        self.add_edge(&from, target_id, true);
    }

    fn add_edge(&mut self, from_id: &str, to_id: &str, is_use_edge: bool) {
        let map = self.edges.entry(from_id.to_owned()).or_default();
        let key = EdgeKey {
            target_id: to_id.to_owned(),
            is_use_edge,
        };
        let count = map.entry(key).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Validates all reachable and unreferenced `<defs>` `<use>` graphs via iterative memoized
    /// 3-color DFS, returning `(expanded_use_instance_count, max_observed_use_depth)`.
    pub fn validate(
        &self,
        max_use_depth: usize,
        max_expanded_use_instances: usize,
    ) -> Result<(usize, usize), SvgSanitizationError> {
        if !self.has_any_use_edge || self.edges.is_empty() {
            return Ok((0, 0));
        }

        // 0 = unvisited, 1 = visiting (on active stack), 2 = visited
        let mut state: HashMap<String, u8> = HashMap::new();
        let mut memo_depth: HashMap<String, usize> = HashMap::new();
        let mut memo_expansion: HashMap<String, u64> = HashMap::new();

        // First evaluate from root scope so reported expansion counts reflect document expansion,
        // then sweep every remaining node so unreferenced bombs/cycles inside <defs> also fail.
        let (root_depth, root_expansion) = self.evaluate_node(
            ROOT_SCOPE_ID,
            max_use_depth,
            max_expanded_use_instances,
            &mut state,
            &mut memo_depth,
            &mut memo_expansion,
        )?;
        let mut max_observed_depth = root_depth;
        let expanded_use_instances = usize::try_from(root_expansion).unwrap_or(usize::MAX);

        for node in self.edges.keys() {
            if state.get(node.as_str()).copied() == Some(2) {
                continue;
            }
            let (node_depth, _) = self.evaluate_node(
                node,
                max_use_depth,
                max_expanded_use_instances,
                &mut state,
                &mut memo_depth,
                &mut memo_expansion,
            )?;
            if node_depth > max_observed_depth {
                max_observed_depth = node_depth;
            }
        }

        Ok((expanded_use_instances, max_observed_depth))
    }

    fn evaluate_node(
        &self,
        start_node_id: &str,
        max_use_depth: usize,
        max_expanded_use_instances: usize,
        state: &mut HashMap<String, u8>,
        memo_depth: &mut HashMap<String, usize>,
        memo_expansion: &mut HashMap<String, u64>,
    ) -> Result<(usize, u64), SvgSanitizationError> {
        if let Some(&existing) = state.get(start_node_id) {
            if existing == 1 {
                return Err(SvgSanitizationError::new(
                    SvgSanitizationFailureKind::UseCycleDetected,
                    "CXML_SVG_USE_CYCLE",
                ));
            }
            let d = memo_depth.get(start_node_id).copied().unwrap_or(0);
            let e = memo_expansion.get(start_node_id).copied().unwrap_or(0);
            return Ok((d, e));
        }

        let limit = u64::try_from(max_expanded_use_instances).unwrap_or(u64::MAX);
        let mut stack = Vec::with_capacity(16);
        self.push_frame(start_node_id, 0, state, &mut stack);

        'outer: while let Some(mut frame) = stack.pop() {
            if let Some((edge, count)) = frame.pending_edge.take() {
                let target_depth = memo_depth
                    .get(edge.target_id.as_str())
                    .copied()
                    .unwrap_or(0);
                let target_expansion = memo_expansion
                    .get(edge.target_id.as_str())
                    .copied()
                    .unwrap_or(0);
                accumulate_edge_result(
                    &mut frame,
                    &edge,
                    count,
                    target_depth,
                    target_expansion,
                    max_use_depth,
                    limit,
                )?;
            }

            while let Some((edge, edge_count)) = frame.edges.get(frame.next_edge_idx).cloned() {
                frame.next_edge_idx = frame.next_edge_idx.saturating_add(1);
                if let Some(&target_state) = state.get(edge.target_id.as_str()) {
                    if target_state == 1 {
                        return Err(SvgSanitizationError::new(
                            SvgSanitizationFailureKind::UseCycleDetected,
                            "CXML_SVG_USE_CYCLE",
                        ));
                    }
                    let target_depth = memo_depth
                        .get(edge.target_id.as_str())
                        .copied()
                        .unwrap_or(0);
                    let target_expansion = memo_expansion
                        .get(edge.target_id.as_str())
                        .copied()
                        .unwrap_or(0);
                    accumulate_edge_result(
                        &mut frame,
                        &edge,
                        edge_count,
                        target_depth,
                        target_expansion,
                        max_use_depth,
                        limit,
                    )?;
                    continue;
                }

                let next_use_depth = if edge.is_use_edge {
                    frame.current_use_depth.saturating_add(1)
                } else {
                    frame.current_use_depth
                };
                if next_use_depth > max_use_depth {
                    return Err(SvgSanitizationError::new(
                        SvgSanitizationFailureKind::UseExpansionBomb,
                        "CXML_SVG_USE_DEPTH",
                    ));
                }

                let target_id = edge.target_id.clone();
                frame.pending_edge = Some((edge, edge_count));
                stack.push(frame);
                self.push_frame(&target_id, next_use_depth, state, &mut stack);
                continue 'outer;
            }

            state.insert(frame.node_id.clone(), 2);
            memo_depth.insert(frame.node_id.clone(), frame.best_depth);
            memo_expansion.insert(frame.node_id, frame.total_expansion);
        }

        let d = memo_depth.get(start_node_id).copied().unwrap_or(0);
        let e = memo_expansion.get(start_node_id).copied().unwrap_or(0);
        Ok((d, e))
    }

    fn push_frame(
        &self,
        node_id: &str,
        current_use_depth: usize,
        state: &mut HashMap<String, u8>,
        stack: &mut Vec<DfsFrame>,
    ) {
        state.insert(node_id.to_owned(), 1);
        let edges = self
            .edges
            .get(node_id)
            .map(|m| m.iter().map(|(k, &v)| (k.clone(), v)).collect())
            .unwrap_or_default();
        stack.push(DfsFrame {
            node_id: node_id.to_owned(),
            current_use_depth,
            best_depth: 0,
            total_expansion: 0,
            edges,
            next_edge_idx: 0,
            pending_edge: None,
        });
    }
}

fn accumulate_edge_result(
    frame: &mut DfsFrame,
    edge: &EdgeKey,
    edge_count: usize,
    target_depth: usize,
    target_expansion: u64,
    max_use_depth: usize,
    limit: u64,
) -> Result<(), SvgSanitizationError> {
    let candidate_depth = if edge.is_use_edge {
        target_depth.saturating_add(1)
    } else {
        target_depth
    };
    if candidate_depth > frame.best_depth {
        frame.best_depth = candidate_depth;
    }

    let effective_depth = frame.current_use_depth.saturating_add(candidate_depth);
    if frame.best_depth > max_use_depth || effective_depth > max_use_depth {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::UseExpansionBomb,
            "CXML_SVG_USE_DEPTH",
        ));
    }

    let cap = limit.saturating_add(1);
    let contribution = if edge.is_use_edge {
        let per_instance = target_expansion.saturating_add(1).min(cap);
        let count_u64 = u64::try_from(edge_count).unwrap_or(u64::MAX).min(cap);
        count_u64.saturating_mul(per_instance).min(cap)
    } else {
        target_expansion.min(cap)
    };

    frame.total_expansion = frame.total_expansion.saturating_add(contribution).min(cap);
    if frame.total_expansion > limit {
        return Err(SvgSanitizationError::new(
            SvgSanitizationFailureKind::UseExpansionBomb,
            "CXML_SVG_USE_BOMB",
        ));
    }
    Ok(())
}
