//! Bounded W3C XLink 1.0 / 1.1 graph parser and cycle-/diamond-safe traversal.

use std::collections::{HashMap, HashSet};

use corexml_dom::{NodeId, XmlDocument};

use crate::error::{LinkingError, LinkingFailureKind};

/// W3C XLink 1.0 / 1.1 XML namespace URI.
pub const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// XLink element role determined by `xlink:type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XLinkKind {
    /// `xlink:type="simple"`.
    Simple,
    /// `xlink:type="extended"`.
    Extended,
    /// `xlink:type="locator"`.
    Locator,
    /// `xlink:type="resource"`.
    Resource,
    /// `xlink:type="arc"`.
    Arc,
    /// `xlink:type="title"`.
    Title,
}

/// Extracted XLink node (simple, extended, locator, resource, or title).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkNode {
    /// Owning DOM element handle.
    pub node_id: NodeId,
    /// XLink element kind.
    pub kind: XLinkKind,
    /// Optional `xlink:label`.
    pub label: Option<String>,
    /// Optional `xlink:href`.
    pub href: Option<String>,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:title`.
    pub title: Option<String>,
}

/// Extracted XLink arc connecting `from` label to `to` label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkArc {
    /// Source `xlink:from` label.
    pub from: String,
    /// Target `xlink:to` label.
    pub to: String,
    /// Optional `xlink:arcrole`.
    pub arcrole: Option<String>,
    /// Optional `xlink:show`.
    pub show: Option<String>,
    /// Optional `xlink:actuate`.
    pub actuate: Option<String>,
}

/// Resource bounds for XLink graph parsing and DFS traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XLinkGraphOptions {
    /// Maximum XLink nodes and arcs combined (default `4_096`).
    pub max_links: usize,
    /// Maximum DFS traversal depth (default `32`).
    pub max_traversal_depth: usize,
    /// Maximum expanded path visits before rejecting diamond-DAG bombs (default `4_096`).
    pub max_visited_paths: usize,
}

impl Default for XLinkGraphOptions {
    fn default() -> Self {
        Self {
            max_links: 4_096,
            max_traversal_depth: 32,
            max_visited_paths: 4_096,
        }
    }
}

/// Parsed W3C XLink 1.0 / 1.1 graph over an [`XmlDocument`].
#[derive(Debug, Clone, Default)]
pub struct XLinkGraph {
    /// All extracted XLink nodes in document order.
    pub nodes: Vec<XLinkNode>,
    /// All extracted XLink arcs in document order.
    pub arcs: Vec<XLinkArc>,
    adj: HashMap<String, Vec<String>>,
}

impl XLinkGraph {
    /// Extracts XLink nodes and arcs from `doc`, enforcing `options.max_links`.
    pub fn parse(doc: &XmlDocument, options: XLinkGraphOptions) -> Result<Self, LinkingError> {
        let mut nodes = Vec::new();
        let mut arcs = Vec::new();
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();

        for el in doc.root().descendants(true) {
            let Some(ty) = el.attribute("type", XLINK_NS) else {
                continue;
            };
            let kind = match ty.trim() {
                "simple" => XLinkKind::Simple,
                "extended" => XLinkKind::Extended,
                "locator" => XLinkKind::Locator,
                "resource" => XLinkKind::Resource,
                "arc" => XLinkKind::Arc,
                "title" => XLinkKind::Title,
                _ => continue,
            };
            if nodes.len().saturating_add(arcs.len()) >= options.max_links {
                return Err(LinkingError::new(
                    LinkingFailureKind::LimitExceeded,
                    "CXML_LINK_LIMIT_LINKS",
                ));
            }
            if kind == XLinkKind::Arc {
                let from = el.attribute("from", XLINK_NS).unwrap_or("").to_owned();
                let to = el.attribute("to", XLINK_NS).unwrap_or("").to_owned();
                if !from.is_empty() && !to.is_empty() {
                    adj.entry(from.clone()).or_default().push(to.clone());
                    arcs.push(XLinkArc {
                        from,
                        to,
                        arcrole: el.attribute("arcrole", XLINK_NS).map(str::to_owned),
                        show: el.attribute("show", XLINK_NS).map(str::to_owned),
                        actuate: el.attribute("actuate", XLINK_NS).map(str::to_owned),
                    });
                }
            } else {
                nodes.push(XLinkNode {
                    node_id: el.node_id(),
                    kind,
                    label: el.attribute("label", XLINK_NS).map(str::to_owned),
                    href: el.attribute("href", XLINK_NS).map(str::to_owned),
                    role: el.attribute("role", XLINK_NS).map(str::to_owned),
                    title: el.attribute("title", XLINK_NS).map(str::to_owned),
                });
            }
        }
        Ok(Self { nodes, arcs, adj })
    }

    /// Performs bounded DFS traversal starting from `start_label`, rejecting cycles and
    /// diamond-DAG expansion explosions.
    pub fn traverse_from(
        &self,
        start_label: &str,
        options: XLinkGraphOptions,
    ) -> Result<Vec<String>, LinkingError> {
        let mut stack = HashSet::new();
        let mut visited_order = Vec::new();
        let mut visits = 0usize;
        self.dfs(
            start_label,
            0,
            options,
            &mut stack,
            &mut visited_order,
            &mut visits,
        )?;
        Ok(visited_order)
    }

    fn dfs(
        &self,
        label: &str,
        depth: usize,
        options: XLinkGraphOptions,
        stack: &mut HashSet<String>,
        out: &mut Vec<String>,
        visits: &mut usize,
    ) -> Result<(), LinkingError> {
        if depth > options.max_traversal_depth {
            return Err(LinkingError::new(
                LinkingFailureKind::LimitExceeded,
                "CXML_LINK_LIMIT_DEPTH",
            ));
        }
        *visits = visits.saturating_add(1);
        if *visits > options.max_visited_paths {
            return Err(LinkingError::new(
                LinkingFailureKind::LimitExceeded,
                "CXML_LINK_LIMIT_PATHS",
            ));
        }
        if !stack.insert(label.to_owned()) {
            return Err(LinkingError::new(
                LinkingFailureKind::CycleDetected,
                "CXML_LINK_CYCLE",
            ));
        }
        out.push(label.to_owned());
        if let Some(nexts) = self.adj.get(label) {
            for next in nexts {
                self.dfs(next, depth.saturating_add(1), options, stack, out, visits)?;
            }
        }
        stack.remove(label);
        Ok(())
    }
}
