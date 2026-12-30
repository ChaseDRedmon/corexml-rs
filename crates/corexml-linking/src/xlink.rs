//! Bounded W3C XLink 1.0 / 1.1 graph parser, extended-link / arc / locator / resource / title
//! model, `xml:base` inheritance, arc override precedence, and cycle-/diamond-safe traversal.

use std::collections::{HashMap, HashSet};

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{NodeId, XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};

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

/// Child `<... xlink:type="title">` element content and optional `xml:lang`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkTitle {
    /// Decoded inner text of the title element.
    pub text: String,
    /// Optional `xml:lang` attribute on the title element.
    pub language: Option<String>,
}

/// Structured `xlink:type="simple"` link with `xml:base`-resolved href and child titles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkSimpleLink {
    /// Owning DOM element handle when parsed from an [`XmlDocument`].
    pub node_id: Option<NodeId>,
    /// Zero-based element order in document order.
    pub order: usize,
    /// Raw `xlink:href` attribute value.
    pub href: Option<String>,
    /// `xlink:href` resolved against in-scope `xml:base` / `XmlLinkOptions::base_uri`.
    pub resolved_href: Option<String>,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:arcrole`.
    pub arcrole: Option<String>,
    /// Optional `xlink:title` attribute.
    pub title_attr: Option<String>,
    /// Optional `xlink:show`.
    pub show: Option<String>,
    /// Optional `xlink:actuate`.
    pub actuate: Option<String>,
    /// Child `xlink:type="title"` elements.
    pub titles: Vec<XLinkTitle>,
}

/// Structured `xlink:type="locator"` child inside an extended link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkLocator {
    /// Owning DOM element handle when parsed from an [`XmlDocument`].
    pub node_id: Option<NodeId>,
    /// Zero-based element order in document order.
    pub order: usize,
    /// Optional `xlink:label`.
    pub label: Option<String>,
    /// Raw `xlink:href`.
    pub href: Option<String>,
    /// `xlink:href` resolved against in-scope `xml:base` / `XmlLinkOptions::base_uri`.
    pub resolved_href: Option<String>,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:title` attribute.
    pub title_attr: Option<String>,
    /// Child `xlink:type="title"` elements.
    pub titles: Vec<XLinkTitle>,
}

/// Structured `xlink:type="resource"` local child inside an extended link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkResource {
    /// Owning DOM element handle when parsed from an [`XmlDocument`].
    pub node_id: Option<NodeId>,
    /// Zero-based element order in document order.
    pub order: usize,
    /// Optional `xlink:label`.
    pub label: Option<String>,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:title` attribute.
    pub title_attr: Option<String>,
    /// Captured inner text content of the resource element.
    pub text_content: String,
    /// Child `xlink:type="title"` elements.
    pub titles: Vec<XLinkTitle>,
}

/// Structured `xlink:type="arc"` inside an extended link (supporting wildcard `from`, `priority`,
/// and `use="prohibited"` override semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkExtendedArc {
    /// Zero-based arc sequence index across the graph (document order).
    pub order: usize,
    /// Index of the owning [`XLinkExtendedLink`] in [`XLinkGraph::extended_links`].
    pub owner_extended_index: usize,
    /// Optional `xlink:from` (`None` or empty acts as wildcard across labels in owning extended link).
    pub from: Option<String>,
    /// Optional `xlink:to`.
    pub to: Option<String>,
    /// Optional `xlink:arcrole`.
    pub arcrole: Option<String>,
    /// Optional `xlink:title` attribute.
    pub title_attr: Option<String>,
    /// Optional `xlink:show`.
    pub show: Option<String>,
    /// Optional `xlink:actuate`.
    pub actuate: Option<String>,
    /// Optional integer `priority` attribute (used in XBRL/XLink arc override resolution).
    pub priority: Option<i32>,
    /// Optional `use` attribute (e.g. `"optional"` or `"prohibited"`).
    pub use_attr: Option<String>,
    /// Child `xlink:type="title"` elements.
    pub titles: Vec<XLinkTitle>,
}

/// Structured `xlink:type="extended"` link grouping its locators, resources, arcs, and titles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkExtendedLink {
    /// Owning DOM element handle when parsed from an [`XmlDocument`].
    pub node_id: Option<NodeId>,
    /// Zero-based element order in document order.
    pub order: usize,
    /// Optional `xlink:role`.
    pub role: Option<String>,
    /// Optional `xlink:title` attribute.
    pub title_attr: Option<String>,
    /// Direct child locators in document order.
    pub locators: Vec<XLinkLocator>,
    /// Direct child resources in document order.
    pub resources: Vec<XLinkResource>,
    /// Direct child arcs in document order.
    pub arcs: Vec<XLinkExtendedArc>,
    /// Child `xlink:type="title"` elements.
    pub titles: Vec<XLinkTitle>,
}

/// Single step recorded during [`XLinkGraph::traverse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkTraversalStep {
    /// Source label traversed from.
    pub from: String,
    /// Target label traversed to.
    pub to: String,
    /// Arc followed for this step.
    pub arc: XLinkExtendedArc,
    /// 1-based depth reached by this step.
    pub depth: usize,
}

/// Result summary returned by [`XLinkGraph::traverse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XLinkTraversalResult {
    /// Traversed arc steps in iterative DFS discovery order.
    pub steps: Vec<XLinkTraversalStep>,
    /// Total arc expansions evaluated.
    pub expanded_links: usize,
    /// Maximum depth reached during traversal.
    pub max_depth_reached: usize,
    /// Unique set of visited labels (including `start_label`).
    pub visited_labels: HashSet<String>,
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

/// Extended options for rich XLink 1.0 / 1.1 parsing, `xml:base` resolution, and traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlLinkOptions {
    /// Maximum UTF-8 input bytes when parsing raw XML (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML elements scanned when constructing the graph (default `100_000`).
    pub max_graph_nodes: usize,
    /// Maximum arcs indexed across the graph (default `65_536`).
    pub max_arcs: usize,
    /// Maximum traversal depth (default `32`).
    pub max_link_depth: usize,
    /// Maximum expanded arc edges before aborting diamond-DAG bombs (default `4_096`).
    pub max_expanded_links: usize,
    /// Optional base URI used for relative `xlink:href` and `xml:base` resolution.
    pub base_uri: Option<String>,
}

impl Default for XmlLinkOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_graph_nodes: 100_000,
            max_arcs: 65_536,
            max_link_depth: 32,
            max_expanded_links: 4_096,
            base_uri: None,
        }
    }
}

/// Parsed W3C XLink 1.0 / 1.1 graph over an [`XmlDocument`] or UTF-8 XML payload.
#[derive(Debug, Clone, Default)]
pub struct XLinkGraph {
    /// All extracted XLink nodes in document order.
    pub nodes: Vec<XLinkNode>,
    /// All extracted XLink arcs in document order (legacy flat view).
    pub arcs: Vec<XLinkArc>,
    adj: HashMap<String, Vec<String>>,
    simple_links: Vec<XLinkSimpleLink>,
    extended_links: Vec<XLinkExtendedLink>,
    extended_arcs: Vec<XLinkExtendedArc>,
    outgoing_by_from: HashMap<String, Vec<XLinkExtendedArc>>,
    extended_link_labels: Vec<HashSet<String>>,
    scanned_node_count: usize,
}

impl XLinkGraph {
    /// Extracts XLink nodes and arcs from `doc`, enforcing `options.max_links`.
    pub fn parse(doc: &XmlDocument, options: XLinkGraphOptions) -> Result<Self, LinkingError> {
        let link_opts = XmlLinkOptions {
            max_arcs: options.max_links,
            max_link_depth: options.max_traversal_depth,
            max_expanded_links: options.max_visited_paths,
            ..XmlLinkOptions::default()
        };
        Self::parse_core(doc, &link_opts, Some(options.max_links))
    }

    /// Extracts a rich W3C XLink 1.0 / 1.1 graph from `doc` using [`XmlLinkOptions`].
    pub fn parse_with_options(
        doc: &XmlDocument,
        options: &XmlLinkOptions,
    ) -> Result<Self, LinkingError> {
        Self::parse_core(doc, options, None)
    }

    /// Parses UTF-8 XML (DTD strictly prohibited) and extracts a rich [`XLinkGraph`].
    pub fn parse_utf8(utf8_xml: &[u8], options: &XmlLinkOptions) -> Result<Self, LinkingError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(LinkingError::new(
                LinkingFailureKind::LimitExceeded,
                "CXML_LINK_MAX_BYTES",
            ));
        }
        let doc = XmlDocument::parse(
            utf8_xml,
            XmlDocumentOptions {
                reader_options: Utf8XmlReaderOptions {
                    max_document_bytes: options.max_document_bytes,
                    allow_dtd: false,
                    zero_buffers_on_drop: true,
                    ..Utf8XmlReaderOptions::default()
                },
                max_document_bytes: options.max_document_bytes,
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|e| match e.kind {
            XmlProcessingFailureKind::DtdProhibited => {
                LinkingError::new(LinkingFailureKind::DtdProhibited, "CXML_LINK_DTD")
            }
            XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded => {
                LinkingError::new(LinkingFailureKind::LimitExceeded, "CXML_LINK_LIMIT")
            }
            _ => LinkingError::new(LinkingFailureKind::InvalidXml, "CXML_LINK_INVALID_XML"),
        })?;
        Self::parse_core(&doc, options, None)
    }

    fn parse_core(
        doc: &XmlDocument,
        options: &XmlLinkOptions,
        combined_link_limit: Option<usize>,
    ) -> Result<Self, LinkingError> {
        let mut nodes = Vec::new();
        let mut arcs = Vec::new();
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        let mut simple_links = Vec::new();
        let mut extended_links: Vec<XLinkExtendedLink> = Vec::new();
        let mut extended_arcs: Vec<XLinkExtendedArc> = Vec::new();
        let mut outgoing_by_from: HashMap<String, Vec<XLinkExtendedArc>> = HashMap::new();
        let mut scanned_node_count = 0usize;
        let mut element_order = 0usize;

        let initial_base = options.base_uri.clone().unwrap_or_default();
        // Iterative pre-order walk carrying `(element, effective_base, owning_extended_idx)`.
        let mut stack: Vec<(XmlElementView<'_>, String, Option<usize>)> =
            vec![(doc.root(), initial_base, None)];

        while let Some((el, inherited_base, parent_ext_idx)) = stack.pop() {
            scanned_node_count = scanned_node_count.saturating_add(1);
            if scanned_node_count > options.max_graph_nodes {
                return Err(LinkingError::new(
                    LinkingFailureKind::LimitExceeded,
                    "CXML_LINK_MAX_NODES",
                ));
            }
            let cur_order = element_order;
            element_order = element_order.saturating_add(1);

            let effective_base = match el.attribute("base", XML_NS_URI) {
                Some(b) if !b.is_empty() => resolve_relative_href(&inherited_base, b),
                _ => inherited_base,
            };

            let mut next_ext_idx = parent_ext_idx;

            if let Some(ty) = el.attribute("type", XLINK_NS) {
                let kind = match ty.trim() {
                    "simple" => Some(XLinkKind::Simple),
                    "extended" => Some(XLinkKind::Extended),
                    "locator" => Some(XLinkKind::Locator),
                    "resource" => Some(XLinkKind::Resource),
                    "arc" => Some(XLinkKind::Arc),
                    "title" => Some(XLinkKind::Title),
                    _ => None,
                };
                if let Some(kind) = kind {
                    if let Some(limit) = combined_link_limit
                        && nodes.len().saturating_add(arcs.len()) >= limit
                    {
                        return Err(LinkingError::new(
                            LinkingFailureKind::LimitExceeded,
                            "CXML_LINK_LIMIT_LINKS",
                        ));
                    }

                    match kind {
                        XLinkKind::Simple => {
                            let href = el.attribute("href", XLINK_NS).map(str::to_owned);
                            let resolved_href = href
                                .as_deref()
                                .map(|h| resolve_relative_href(&effective_base, h));
                            let titles = collect_direct_titles(el);
                            nodes.push(make_flat_node(el, kind));
                            simple_links.push(XLinkSimpleLink {
                                node_id: Some(el.node_id()),
                                order: cur_order,
                                href,
                                resolved_href,
                                role: el.attribute("role", XLINK_NS).map(str::to_owned),
                                arcrole: el.attribute("arcrole", XLINK_NS).map(str::to_owned),
                                title_attr: el.attribute("title", XLINK_NS).map(str::to_owned),
                                show: el.attribute("show", XLINK_NS).map(str::to_owned),
                                actuate: el.attribute("actuate", XLINK_NS).map(str::to_owned),
                                titles,
                            });
                        }
                        XLinkKind::Extended => {
                            let ext_idx = extended_links.len();
                            let titles = collect_direct_titles(el);
                            nodes.push(make_flat_node(el, kind));
                            extended_links.push(XLinkExtendedLink {
                                node_id: Some(el.node_id()),
                                order: cur_order,
                                role: el.attribute("role", XLINK_NS).map(str::to_owned),
                                title_attr: el.attribute("title", XLINK_NS).map(str::to_owned),
                                locators: Vec::new(),
                                resources: Vec::new(),
                                arcs: Vec::new(),
                                titles,
                            });
                            next_ext_idx = Some(ext_idx);
                        }
                        XLinkKind::Locator => {
                            nodes.push(make_flat_node(el, kind));
                            if let Some(ext_idx) = parent_ext_idx
                                && let Some(ext) = extended_links.get_mut(ext_idx)
                            {
                                let href = el.attribute("href", XLINK_NS).map(str::to_owned);
                                let resolved_href = href
                                    .as_deref()
                                    .map(|h| resolve_relative_href(&effective_base, h));
                                ext.locators.push(XLinkLocator {
                                    node_id: Some(el.node_id()),
                                    order: cur_order,
                                    label: el.attribute("label", XLINK_NS).map(str::to_owned),
                                    href,
                                    resolved_href,
                                    role: el.attribute("role", XLINK_NS).map(str::to_owned),
                                    title_attr: el.attribute("title", XLINK_NS).map(str::to_owned),
                                    titles: collect_direct_titles(el),
                                });
                            }
                        }
                        XLinkKind::Resource => {
                            nodes.push(make_flat_node(el, kind));
                            if let Some(ext_idx) = parent_ext_idx
                                && let Some(ext) = extended_links.get_mut(ext_idx)
                            {
                                ext.resources.push(XLinkResource {
                                    node_id: Some(el.node_id()),
                                    order: cur_order,
                                    label: el.attribute("label", XLINK_NS).map(str::to_owned),
                                    role: el.attribute("role", XLINK_NS).map(str::to_owned),
                                    title_attr: el.attribute("title", XLINK_NS).map(str::to_owned),
                                    text_content: collect_element_text(el),
                                    titles: collect_direct_titles(el),
                                });
                            }
                        }
                        XLinkKind::Arc => {
                            let from_opt = el
                                .attribute("from", XLINK_NS)
                                .map(str::to_owned)
                                .filter(|s| !s.is_empty());
                            let to_opt = el
                                .attribute("to", XLINK_NS)
                                .map(str::to_owned)
                                .filter(|s| !s.is_empty());
                            let arcrole = el.attribute("arcrole", XLINK_NS).map(str::to_owned);
                            let show = el.attribute("show", XLINK_NS).map(str::to_owned);
                            let actuate = el.attribute("actuate", XLINK_NS).map(str::to_owned);

                            if let (Some(f), Some(t)) = (from_opt.as_ref(), to_opt.as_ref()) {
                                adj.entry(f.clone()).or_default().push(t.clone());
                                arcs.push(XLinkArc {
                                    from: f.clone(),
                                    to: t.clone(),
                                    arcrole: arcrole.clone(),
                                    show: show.clone(),
                                    actuate: actuate.clone(),
                                });
                            }

                            if let Some(ext_idx) = parent_ext_idx {
                                let arc_order = extended_arcs.len();
                                if arc_order >= options.max_arcs {
                                    return Err(LinkingError::new(
                                        LinkingFailureKind::LimitExceeded,
                                        "CXML_LINK_MAX_ARCS",
                                    ));
                                }
                                let priority = el
                                    .attribute("priority", "")
                                    .and_then(|s| s.trim().parse::<i32>().ok());
                                let use_attr = el.attribute("use", "").map(str::to_owned);
                                let ext_arc = XLinkExtendedArc {
                                    order: arc_order,
                                    owner_extended_index: ext_idx,
                                    from: from_opt.clone(),
                                    to: to_opt,
                                    arcrole,
                                    title_attr: el.attribute("title", XLINK_NS).map(str::to_owned),
                                    show,
                                    actuate,
                                    priority,
                                    use_attr,
                                    titles: collect_direct_titles(el),
                                };
                                if let Some(ext) = extended_links.get_mut(ext_idx) {
                                    ext.arcs.push(ext_arc.clone());
                                }
                                if let Some(f) = from_opt {
                                    outgoing_by_from.entry(f).or_default().push(ext_arc.clone());
                                }
                                extended_arcs.push(ext_arc);
                            }
                        }
                        XLinkKind::Title => {
                            nodes.push(make_flat_node(el, kind));
                        }
                    }
                }
            }

            let children: Vec<XmlElementView<'_>> = el.child_elements().collect();
            for child in children.into_iter().rev() {
                stack.push((child, effective_base.clone(), next_ext_idx));
            }
        }

        // Expand wildcard-`from` arcs across labels defined in their owning extended link only.
        let mut extended_link_labels = Vec::with_capacity(extended_links.len());
        let mut dirty_labels: HashSet<String> = HashSet::new();
        for ext in &extended_links {
            let mut local_labels = HashSet::new();
            for loc in &ext.locators {
                if let Some(lbl) = loc.label.as_deref()
                    && !lbl.is_empty()
                {
                    local_labels.insert(lbl.to_owned());
                }
            }
            for res in &ext.resources {
                if let Some(lbl) = res.label.as_deref()
                    && !lbl.is_empty()
                {
                    local_labels.insert(lbl.to_owned());
                }
            }
            let wildcards: Vec<XLinkExtendedArc> = ext
                .arcs
                .iter()
                .filter(|a| a.from.as_deref().is_none_or(str::is_empty))
                .cloned()
                .collect();
            if !wildcards.is_empty() {
                for label in &local_labels {
                    let list = outgoing_by_from.entry(label.clone()).or_default();
                    list.extend(wildcards.iter().cloned());
                    if list.len() > 1 {
                        dirty_labels.insert(label.clone());
                    }
                }
            }
            extended_link_labels.push(local_labels);
        }
        for label in dirty_labels {
            if let Some(list) = outgoing_by_from.get_mut(&label) {
                list.sort_by_key(|a| a.order);
            }
        }

        Ok(Self {
            nodes,
            arcs,
            adj,
            simple_links,
            extended_links,
            extended_arcs,
            outgoing_by_from,
            extended_link_labels,
            scanned_node_count,
        })
    }

    /// Returns all `xlink:type="simple"` links discovered in document order.
    #[must_use]
    pub fn simple_links(&self) -> &[XLinkSimpleLink] {
        &self.simple_links
    }

    /// Returns all `xlink:type="extended"` links discovered in document order.
    #[must_use]
    pub fn extended_links(&self) -> &[XLinkExtendedLink] {
        &self.extended_links
    }

    /// Returns all extended-link arcs indexed in document order.
    #[must_use]
    pub fn extended_arcs(&self) -> &[XLinkExtendedArc] {
        &self.extended_arcs
    }

    /// Returns total XML elements scanned when building this graph.
    #[must_use]
    pub const fn scanned_node_count(&self) -> usize {
        self.scanned_node_count
    }

    /// Returns outgoing extended-link arcs for `label` (including wildcard-`from` arcs scoped to
    /// extended links that define `label`), ordered by document order.
    #[must_use]
    pub fn outgoing_arcs(&self, label: &str) -> &[XLinkExtendedArc] {
        self.outgoing_by_from.get(label).map_or(&[], Vec::as_slice)
    }

    /// Resolves arc override precedence and `use="prohibited"` suppression across all extended
    /// arcs (higher `priority` wins, ties break by later document order; wildcard-`from` arcs are
    /// scoped per owning extended link).
    #[must_use]
    pub fn resolve_arc_overrides(&self, arcrole: Option<&str>) -> Vec<XLinkExtendedArc> {
        self.resolve_arc_overrides_with(
            arcrole,
            |a| a.priority.unwrap_or(0),
            |a| a.use_attr.as_deref() == Some("prohibited"),
        )
    }

    /// Resolves arc overrides using custom `priority_fn` and `is_prohibited_fn` selectors.
    #[must_use]
    pub fn resolve_arc_overrides_with<P, H>(
        &self,
        arcrole: Option<&str>,
        priority_fn: P,
        is_prohibited_fn: H,
    ) -> Vec<XLinkExtendedArc>
    where
        P: Fn(&XLinkExtendedArc) -> i32,
        H: Fn(&XLinkExtendedArc) -> bool,
    {
        if self.extended_arcs.is_empty() {
            return Vec::new();
        }
        type ArcOverrideKey = (Option<usize>, String, String, String);
        let mut winners: HashMap<ArcOverrideKey, (&XLinkExtendedArc, i32)> = HashMap::new();
        for arc in &self.extended_arcs {
            if let Some(filter) = arcrole
                && arc.arcrole.as_deref() != Some(filter)
            {
                continue;
            }
            let is_wildcard = arc.from.as_deref().is_none_or(str::is_empty);
            let owner_key = if is_wildcard {
                Some(arc.owner_extended_index)
            } else {
                None
            };
            let key = (
                owner_key,
                arc.from.clone().unwrap_or_default(),
                arc.to.clone().unwrap_or_default(),
                arc.arcrole.clone().unwrap_or_default(),
            );
            let prio = priority_fn(arc);
            let replace = match winners.get(&key) {
                None => true,
                Some(&(existing, existing_prio)) => {
                    prio > existing_prio || (prio == existing_prio && arc.order >= existing.order)
                }
            };
            if replace {
                winners.insert(key, (arc, prio));
            }
        }
        let mut out: Vec<XLinkExtendedArc> = winners
            .into_values()
            .filter_map(|(arc, _)| {
                if is_prohibited_fn(arc) {
                    None
                } else {
                    Some(arc.clone())
                }
            })
            .collect();
        out.sort_by_key(|a| a.order);
        out
    }

    /// Performs bounded, iterative DFS traversal over extended-link arcs starting from
    /// `start_label`, supporting optional `arcrole` filtering and `apply_arc_overrides`.
    pub fn traverse(
        &self,
        start_label: &str,
        options: &XmlLinkOptions,
        arcrole: Option<&str>,
        apply_arc_overrides: bool,
    ) -> Result<XLinkTraversalResult, LinkingError> {
        let override_index = if apply_arc_overrides {
            Some(self.build_override_outgoing_index(arcrole))
        } else {
            None
        };

        let mut steps = Vec::new();
        let mut visited_labels = HashSet::new();
        visited_labels.insert(start_label.to_owned());
        let mut active_path = HashSet::new();
        active_path.insert(start_label.to_owned());

        let mut stack: Vec<(String, usize, bool)> = vec![(start_label.to_owned(), 0, false)];
        let mut expanded_links = 0usize;
        let mut max_depth_reached = 0usize;

        while let Some((current, depth, is_exit)) = stack.pop() {
            if is_exit {
                active_path.remove(&current);
                continue;
            }
            if depth > 0 {
                active_path.insert(current.clone());
            }
            stack.push((current.clone(), depth, true));

            let outgoing: Vec<&XLinkExtendedArc> = if let Some(ref idx) = override_index {
                idx.get(&current)
                    .map(|v| v.iter().collect())
                    .unwrap_or_default()
            } else {
                self.outgoing_arcs(&current)
                    .iter()
                    .filter(|a| arcrole.is_none_or(|f| a.arcrole.as_deref() == Some(f)))
                    .collect()
            };

            for arc in outgoing.into_iter().rev() {
                let Some(target) = arc.to.as_deref().filter(|s| !s.is_empty()) else {
                    continue;
                };
                expanded_links = expanded_links.saturating_add(1);
                if expanded_links > options.max_expanded_links {
                    return Err(LinkingError::new(
                        LinkingFailureKind::LimitExceeded,
                        "CXML_LINK_MAX_EXPANDED",
                    ));
                }
                let next_depth = depth.saturating_add(1);
                if next_depth > options.max_link_depth {
                    return Err(LinkingError::new(
                        LinkingFailureKind::LimitExceeded,
                        "CXML_LINK_MAX_DEPTH",
                    ));
                }
                if active_path.contains(target) {
                    return Err(LinkingError::new(
                        LinkingFailureKind::CycleDetected,
                        "CXML_LINK_CYCLE_DETECTED",
                    ));
                }
                steps.push(XLinkTraversalStep {
                    from: current.clone(),
                    to: target.to_owned(),
                    arc: arc.clone(),
                    depth: next_depth,
                });
                visited_labels.insert(target.to_owned());
                if next_depth > max_depth_reached {
                    max_depth_reached = next_depth;
                }
                stack.push((target.to_owned(), next_depth, false));
            }
        }

        Ok(XLinkTraversalResult {
            steps,
            expanded_links,
            max_depth_reached,
            visited_labels,
        })
    }

    fn build_override_outgoing_index(
        &self,
        arcrole: Option<&str>,
    ) -> HashMap<String, Vec<XLinkExtendedArc>> {
        let resolved = self.resolve_arc_overrides(arcrole);
        let mut index: HashMap<String, Vec<XLinkExtendedArc>> = HashMap::new();
        let mut dirty: HashSet<String> = HashSet::new();
        for arc in resolved {
            if let Some(ref from) = arc.from
                && !from.is_empty()
            {
                index.entry(from.clone()).or_default().push(arc);
            } else if let Some(local_labels) =
                self.extended_link_labels.get(arc.owner_extended_index)
            {
                for label in local_labels {
                    let list = index.entry(label.clone()).or_default();
                    list.push(arc.clone());
                    if list.len() > 1 {
                        dirty.insert(label.clone());
                    }
                }
            }
        }
        for label in dirty {
            if let Some(list) = index.get_mut(&label) {
                list.sort_by_key(|a| a.order);
            }
        }
        index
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

fn make_flat_node(el: XmlElementView<'_>, kind: XLinkKind) -> XLinkNode {
    XLinkNode {
        node_id: el.node_id(),
        kind,
        label: el.attribute("label", XLINK_NS).map(str::to_owned),
        href: el.attribute("href", XLINK_NS).map(str::to_owned),
        role: el.attribute("role", XLINK_NS).map(str::to_owned),
        title: el.attribute("title", XLINK_NS).map(str::to_owned),
    }
}

fn collect_direct_titles(el: XmlElementView<'_>) -> Vec<XLinkTitle> {
    let mut out = Vec::new();
    for child in el.child_elements() {
        if child.attribute("type", XLINK_NS).map(str::trim) == Some("title") {
            out.push(XLinkTitle {
                text: collect_element_text(child),
                language: child.attribute("lang", XML_NS_URI).map(str::to_owned),
            });
        }
    }
    out
}

fn collect_element_text(el: XmlElementView<'_>) -> String {
    let mut out = String::new();
    for child in el.child_nodes() {
        match child.kind() {
            corexml_dom::XmlDomNodeKind::Text
            | corexml_dom::XmlDomNodeKind::CData
            | corexml_dom::XmlDomNodeKind::Whitespace => {
                out.push_str(child.text());
            }
            _ => {}
        }
    }
    out
}

/// Resolves a relative `href` against an inherited `xml:base` URI per RFC 3986 path merging.
pub(crate) fn resolve_relative_href(base: &str, href: &str) -> String {
    if href.is_empty() {
        return base.to_owned();
    }
    if base.is_empty() || has_uri_scheme(href) || href.starts_with("//") {
        return href.to_owned();
    }
    if href.starts_with('#') {
        let base_no_frag = base.split('#').next().unwrap_or(base);
        return format!("{base_no_frag}{href}");
    }
    if let Some(scheme_sep) = base.find("://") {
        let after_scheme = scheme_sep.saturating_add(3);
        let rest = base.get(after_scheme..).unwrap_or("");
        let (authority, base_path) = match rest.find('/') {
            Some(slash) => (
                base.get(..after_scheme.saturating_add(slash))
                    .unwrap_or(base),
                rest.get(slash..).unwrap_or("/"),
            ),
            None => (base, "/"),
        };
        let base_no_q = base_path.split(['?', '#']).next().unwrap_or("/");
        let (href_path, href_suffix) = split_path_suffix(href);
        let merged = if href_path.starts_with('/') {
            remove_dot_segments(href_path)
        } else {
            let dir = match base_no_q.rfind('/') {
                Some(idx) => base_no_q.get(..idx.saturating_add(1)).unwrap_or("/"),
                None => "/",
            };
            remove_dot_segments(&format!("{dir}{href_path}"))
        };
        if merged.starts_with('/') {
            format!("{authority}{merged}{href_suffix}")
        } else {
            format!("{authority}/{merged}{href_suffix}")
        }
    } else {
        let dir = match base.rfind('/') {
            Some(idx) => base.get(..idx.saturating_add(1)).unwrap_or(""),
            None => "",
        };
        let (href_path, href_suffix) = split_path_suffix(href);
        let merged = remove_dot_segments(&format!("{dir}{href_path}"));
        format!("{merged}{href_suffix}")
    }
}

fn split_path_suffix(uri: &str) -> (&str, &str) {
    match uri.find(['?', '#']) {
        Some(idx) => (uri.get(..idx).unwrap_or(""), uri.get(idx..).unwrap_or("")),
        None => (uri, ""),
    }
}

fn has_uri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    if scheme.is_empty() || scheme.contains('/') || scheme.contains('?') || scheme.contains('#') {
        return false;
    }
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn remove_dot_segments(path: &str) -> String {
    let rooted = path.starts_with('/');
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
        } else {
            segs.push(seg);
        }
    }
    let mut out = String::new();
    if rooted {
        out.push('/');
    }
    out.push_str(&segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}
