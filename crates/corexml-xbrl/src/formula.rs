//! XBRL Formula 1.0 evaluator (value, existence, consistency assertions over `corexml-xpath2`)
//! and Table Linkbase 1.0 extractor.

use std::collections::BTreeMap;
use std::sync::Arc;

use corexml_dom::XmlDocument;
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeRef,
};
use corexml_xpath2::{
    XdmAtomic, XdmSequence, XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options,
};

use crate::dts::XbrlDts;
use crate::error::{
    NS_TABLE, XbrlDecimal, XbrlError, XbrlFailureKind, XbrlLimits, parse_doc_strict,
};
use crate::model::{XbrlExpandedName, XbrlFact, XbrlFactKind, XbrlInstance};

/// Classifies an XBRL Formula 1.0 assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XbrlAssertionKind {
    /// Value assertion evaluated over bound fact variables per context.
    Value,
    /// Existence assertion evaluated over matched fact counts.
    Existence,
    /// Consistency assertion comparing an evaluated expression against a target fact.
    Consistency,
}

/// Formula 1.0 assertion backed by an XPath 2.0 test expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlFormulaAssertion {
    /// Assertion identifier.
    pub id: String,
    /// Assertion kind.
    pub kind: XbrlAssertionKind,
    /// XPath 2.0 expression.
    pub test_expression: String,
    /// Diagnostic message.
    pub message: String,
    /// Variable bindings `(var_name -> concept)`.
    pub fact_variables: BTreeMap<String, XbrlExpandedName>,
    /// Target fact concept (for `Consistency`).
    pub consistency_target_concept: Option<XbrlExpandedName>,
    /// Exact tolerance (for `Consistency`).
    pub tolerance: XbrlDecimal,
}

/// Outcome of evaluating a Formula 1.0 assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlFormulaResult {
    /// Assertion identifier.
    pub assertion_id: String,
    /// Assertion kind.
    pub kind: XbrlAssertionKind,
    /// Whether the assertion passed.
    pub passed: bool,
    /// Number of contexts or facts evaluated.
    pub evaluated_count: usize,
    /// Diagnostic message.
    pub message: String,
    /// First failing context ID, if any.
    pub context_ref: Option<String>,
}

/// Evaluates XBRL Formula 1.0 assertions via `corexml-xpath2` with exact decimal comparisons.
#[derive(Debug, Clone, Copy)]
pub struct XbrlFormulaEvaluator;

impl XbrlFormulaEvaluator {
    /// Evaluates `assertions` against `instance`.
    pub fn evaluate(
        instance: &XbrlInstance,
        assertions: &[XbrlFormulaAssertion],
        namespaces: Option<&XmlNamespaceContext>,
        xpath_options: Option<&XmlXPath2Options>,
    ) -> Result<Vec<XbrlFormulaResult>, XbrlError> {
        let empty_doc =
            XmlDocument::parse(b"<xbrl-eval/>", corexml_dom::XmlDocumentOptions::default())
                .map_err(|e| {
                    XbrlError::new(
                        XbrlFailureKind::FormulaError,
                        "CXML_XBRL_FORMULA_CTX",
                        format!("Failed to initialize formula context document: {e}"),
                    )
                })?;
        let xp_doc = XmlXPathDocument::from_document(&empty_doc);
        let opts = xpath_options.copied().unwrap_or_default();

        let mut by_concept_and_ctx: BTreeMap<(&XbrlExpandedName, &str), Vec<&XbrlFact>> =
            BTreeMap::new();
        let mut by_concept: BTreeMap<&XbrlExpandedName, Vec<&XbrlFact>> = BTreeMap::new();
        for f in &instance.facts {
            by_concept.entry(&f.name).or_default().push(f);
            if let Some(c) = &f.context_ref {
                by_concept_and_ctx
                    .entry((&f.name, c.as_str()))
                    .or_default()
                    .push(f);
            }
        }

        let mut results = Vec::with_capacity(assertions.len());
        for a in assertions {
            let expr = XmlXPath2Expression::compile(&a.test_expression, namespaces, xpath_options)
                .map_err(|e| {
                    XbrlError::new(
                        XbrlFailureKind::FormulaError,
                        "CXML_XBRL_FORMULA_COMPILE",
                        format!("Failed to compile formula '{}': {e}", a.id),
                    )
                })?;
            match a.kind {
                XbrlAssertionKind::Value => {
                    let mut evaluated = 0usize;
                    let mut passed_all = true;
                    let mut failed_ctx = None;
                    for ctx_id in instance.contexts.keys() {
                        let mut ctx = XmlXPath2Context::new();
                        ctx.options = opts;
                        let mut bound_all = true;
                        for (var, concept) in &a.fact_variables {
                            if let Some(list) = by_concept_and_ctx.get(&(concept, ctx_id.as_str()))
                                && let Some(&first) = list.first()
                            {
                                ctx.set_variable(var, fact_to_xdm(first));
                            } else {
                                bound_all = false;
                                break;
                            }
                        }
                        if !bound_all {
                            continue;
                        }
                        evaluated = evaluated.saturating_add(1);
                        let passed = expr
                            .evaluate(&xp_doc, XmlXPathNodeRef::Node(0), &ctx)
                            .and_then(|s| s.effective_boolean_value())
                            .map_err(|e| {
                                XbrlError::new(
                                    XbrlFailureKind::FormulaError,
                                    "CXML_XBRL_FORMULA_EVAL",
                                    format!("Failed to evaluate formula '{}': {e}", a.id),
                                )
                            })?;
                        if !passed && passed_all {
                            passed_all = false;
                            failed_ctx = Some(ctx_id.clone());
                        }
                    }
                    results.push(XbrlFormulaResult {
                        assertion_id: a.id.clone(),
                        kind: a.kind,
                        passed: passed_all,
                        evaluated_count: evaluated,
                        message: a.message.clone(),
                        context_ref: failed_ctx,
                    });
                }
                XbrlAssertionKind::Existence => {
                    let mut ctx = XmlXPath2Context::new();
                    ctx.options = opts;
                    let mut count = 0usize;
                    for (var, concept) in &a.fact_variables {
                        let c = by_concept.get(concept).map_or(0, Vec::len);
                        ctx.set_variable(var, XdmSequence::int_val(c as i128));
                        count = count.saturating_add(c);
                    }
                    ctx.set_variable("count", XdmSequence::int_val(count as i128));
                    let passed = expr
                        .evaluate(&xp_doc, XmlXPathNodeRef::Node(0), &ctx)
                        .and_then(|s| s.effective_boolean_value())
                        .map_err(|e| {
                            XbrlError::new(
                                XbrlFailureKind::FormulaError,
                                "CXML_XBRL_FORMULA_EVAL",
                                format!("Failed to evaluate formula '{}': {e}", a.id),
                            )
                        })?;
                    results.push(XbrlFormulaResult {
                        assertion_id: a.id.clone(),
                        kind: a.kind,
                        passed,
                        evaluated_count: count,
                        message: a.message.clone(),
                        context_ref: None,
                    });
                }
                XbrlAssertionKind::Consistency => {
                    let target_concept =
                        a.consistency_target_concept.as_ref().ok_or_else(|| {
                            XbrlError::new(
                                XbrlFailureKind::FormulaError,
                                "CXML_XBRL_CONSISTENCY_TARGET",
                                "Consistency assertion requires consistency_target_concept.",
                            )
                        })?;
                    let mut evaluated = 0usize;
                    let mut passed_all = true;
                    let mut failed_ctx = None;
                    for ctx_id in instance.contexts.keys() {
                        let Some(target_fact) = by_concept_and_ctx
                            .get(&(target_concept, ctx_id.as_str()))
                            .and_then(|l| l.first())
                            .copied()
                        else {
                            continue;
                        };
                        let Some(reported) = target_fact.decimal_value else {
                            continue;
                        };
                        let mut ctx = XmlXPath2Context::new();
                        ctx.options = opts;
                        let mut bound_all = true;
                        for (var, concept) in &a.fact_variables {
                            if let Some(list) = by_concept_and_ctx.get(&(concept, ctx_id.as_str()))
                                && let Some(&first) = list.first()
                            {
                                ctx.set_variable(var, fact_to_xdm(first));
                            } else {
                                bound_all = false;
                                break;
                            }
                        }
                        if !bound_all {
                            continue;
                        }
                        evaluated = evaluated.saturating_add(1);
                        let budget = Arc::new(XmlXPathExecutionBudget::new(
                            opts.max_evaluation_steps,
                            opts.max_total_string_chars,
                        ));
                        ctx.budget = Some(Arc::clone(&budget));
                        let seq = expr
                            .evaluate(&xp_doc, XmlXPathNodeRef::Node(0), &ctx)
                            .map_err(|e| {
                                XbrlError::new(
                                    XbrlFailureKind::FormulaError,
                                    "CXML_XBRL_FORMULA_EVAL",
                                    format!(
                                        "Failed to evaluate consistency formula '{}': {e}",
                                        a.id
                                    ),
                                )
                            })?;
                        let val_str = seq
                            .to_string_value(&xp_doc, &budget, opts.max_string_length)
                            .map_err(|e| {
                                XbrlError::new(
                                    XbrlFailureKind::FormulaError,
                                    "CXML_XBRL_FORMULA_EVAL",
                                    format!("Failed to convert formula result: {e}"),
                                )
                            })?;
                        let computed = XbrlDecimal::parse(&val_str)?;
                        let diff = computed.abs_diff(reported)?;
                        if diff > a.tolerance && passed_all {
                            passed_all = false;
                            failed_ctx = Some(ctx_id.clone());
                        }
                    }
                    results.push(XbrlFormulaResult {
                        assertion_id: a.id.clone(),
                        kind: a.kind,
                        passed: passed_all,
                        evaluated_count: evaluated,
                        message: a.message.clone(),
                        context_ref: failed_ctx,
                    });
                }
            }
        }
        Ok(results)
    }
}

fn fact_to_xdm(fact: &XbrlFact) -> XdmSequence {
    if fact.is_nil {
        return XdmSequence::empty();
    }
    if fact.kind == XbrlFactKind::Numeric {
        XdmSequence::atomic(XdmAtomic::Decimal(fact.raw_value.clone()))
    } else {
        XdmSequence::string_val(&fact.raw_value)
    }
}

/// Extracted Table Linkbase 1.0 definition node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XbrlTableNode {
    /// `table:ruleNode`.
    Rule {
        /// Optional `id`.
        id: Option<String>,
        /// Whether `abstract="true"`.
        is_abstract: bool,
    },
    /// `table:conceptRelationshipNode`.
    ConceptRelationship {
        /// Optional `id`.
        id: Option<String>,
    },
    /// `table:dimensionRelationshipNode`.
    DimensionRelationship {
        /// Optional `id`.
        id: Option<String>,
    },
}

/// Table Linkbase 1.0 breakdown (`table:breakdown`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTableBreakdown {
    /// Optional breakdown `id`.
    pub id: Option<String>,
    /// Extracted child nodes.
    pub nodes: Vec<XbrlTableNode>,
}

/// Table Linkbase 1.0 definition (`table:table`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTableDefinition {
    /// Optional table `id`.
    pub id: Option<String>,
    /// Optional `parentChildOrder` attribute.
    pub parent_child_order: Option<String>,
    /// Extracted breakdowns.
    pub breakdowns: Vec<XbrlTableBreakdown>,
}

/// Extracts Table Linkbase 1.0 definitions (`table:table` / `table:breakdown` / nodes) from a DTS.
pub fn extract_table_linkbases(
    dts: &XbrlDts,
    limits: &XbrlLimits,
) -> Result<Vec<XbrlTableDefinition>, XbrlError> {
    limits.validate()?;
    let mut tables = Vec::new();
    for (_, payload) in &dts.linkbase_payloads {
        let doc = parse_doc_strict(payload.as_slice(), limits)?;
        for el in doc.root().descendants(false) {
            if el.namespace_uri() != NS_TABLE || el.local_name() != "table" {
                continue;
            }
            let mut breakdowns = Vec::new();
            for ch in el.parent().into_iter().flat_map(|p| p.child_elements()) {
                if ch.namespace_uri() != NS_TABLE || ch.local_name() != "breakdown" {
                    continue;
                }
                breakdowns.push(XbrlTableBreakdown {
                    id: ch.attribute("id", "").map(str::to_owned),
                    nodes: Vec::new(),
                });
            }
            let mut nodes = Vec::new();
            if let Some(parent) = el.parent() {
                for ch in parent.child_elements() {
                    if ch.namespace_uri() != NS_TABLE {
                        continue;
                    }
                    match ch.local_name() {
                        "ruleNode" => nodes.push(XbrlTableNode::Rule {
                            id: ch.attribute("id", "").map(str::to_owned),
                            is_abstract: matches!(ch.attribute("abstract", ""), Some("true" | "1")),
                        }),
                        "conceptRelationshipNode" => {
                            nodes.push(XbrlTableNode::ConceptRelationship {
                                id: ch.attribute("id", "").map(str::to_owned),
                            });
                        }
                        "dimensionRelationshipNode" => {
                            nodes.push(XbrlTableNode::DimensionRelationship {
                                id: ch.attribute("id", "").map(str::to_owned),
                            });
                        }
                        _ => {}
                    }
                }
            }
            if let Some(first_bd) = breakdowns.first_mut() {
                first_bd.nodes = nodes;
            }
            tables.push(XbrlTableDefinition {
                id: el.attribute("id", "").map(str::to_owned),
                parent_child_order: el.attribute("parentChildOrder", "").map(str::to_owned),
                breakdowns,
            });
        }
    }
    Ok(tables)
}

/// Axis rule node used by [`XbrlTableRenderer`] to filter facts onto a 2D table row or column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTableRuleNode {
    /// Axis header identifier/label.
    pub id: String,
    /// Optional required concept name.
    pub concept: Option<XbrlExpandedName>,
    /// Optional required OIM period string (e.g., `"2026-12-31"` or `"2026-01-01/2026-12-31"`).
    pub period: Option<String>,
    /// Required explicit dimension `(dimension -> member)` bindings.
    pub dimensions: BTreeMap<XbrlExpandedName, XbrlExpandedName>,
}

/// Single rendered cell in an [`XbrlTableResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTableCell {
    /// Zero-based row index.
    pub row_index: usize,
    /// Zero-based column index.
    pub column_index: usize,
    /// Row rule node identifier.
    pub row_id: String,
    /// Column rule node identifier.
    pub column_id: String,
    /// First matching fact, if any.
    pub fact: Option<XbrlFact>,
    /// Display string (`fact.raw_value` when non-nil, else `""`).
    pub display_value: String,
}

/// 2D table grid rendered by [`XbrlTableRenderer::render`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlTableResult {
    /// Table identifier.
    pub table_id: String,
    /// Ordered row header labels.
    pub row_headers: Vec<String>,
    /// Ordered column header labels.
    pub column_headers: Vec<String>,
    /// Matrix of cells (`row_headers.len()` × `column_headers.len()`).
    pub cells: Vec<Vec<XbrlTableCell>>,
}

/// Renders 2D XBRL Table Linkbase grids from row/column [`XbrlTableRuleNode`] definitions.
#[derive(Debug, Default, Clone, Copy)]
pub struct XbrlTableRenderer;

impl XbrlTableRenderer {
    /// Renders a 2D table matching `instance` facts against every `(row, column)` rule pair.
    #[must_use]
    pub fn render(
        table_id: impl Into<String>,
        rows: &[XbrlTableRuleNode],
        columns: &[XbrlTableRuleNode],
        instance: &XbrlInstance,
    ) -> XbrlTableResult {
        let row_headers: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        let column_headers: Vec<String> = columns.iter().map(|c| c.id.clone()).collect();
        let mut cells = Vec::with_capacity(rows.len());

        for (row_index, row) in rows.iter().enumerate() {
            let mut row_cells = Vec::with_capacity(columns.len());
            for (column_index, col) in columns.iter().enumerate() {
                let matched = find_matching_fact(row, col, instance).cloned();
                let display_value = matched
                    .as_ref()
                    .filter(|f| !f.is_nil)
                    .map(|f| f.raw_value.clone())
                    .unwrap_or_default();
                row_cells.push(XbrlTableCell {
                    row_index,
                    column_index,
                    row_id: row.id.clone(),
                    column_id: col.id.clone(),
                    fact: matched,
                    display_value,
                });
            }
            cells.push(row_cells);
        }

        XbrlTableResult {
            table_id: table_id.into(),
            row_headers,
            column_headers,
            cells,
        }
    }
}

fn find_matching_fact<'a>(
    row: &XbrlTableRuleNode,
    col: &XbrlTableRuleNode,
    instance: &'a XbrlInstance,
) -> Option<&'a XbrlFact> {
    if let (Some(rc), Some(cc)) = (&row.concept, &col.concept)
        && rc != cc
    {
        return None;
    }
    if let (Some(rp), Some(cp)) = (&row.period, &col.period)
        && rp != cp
    {
        return None;
    }
    let req_concept = col.concept.as_ref().or(row.concept.as_ref());
    let req_period = col.period.as_deref().or(row.period.as_deref());

    let mut req_dims: BTreeMap<&XbrlExpandedName, &XbrlExpandedName> = BTreeMap::new();
    for (dim, mem) in &row.dimensions {
        req_dims.insert(dim, mem);
    }
    for (dim, mem) in &col.dimensions {
        if let Some(&existing) = req_dims.get(dim)
            && existing != mem
        {
            return None;
        }
        req_dims.insert(dim, mem);
    }

    for fact in &instance.facts {
        if fact.kind == XbrlFactKind::Tuple {
            continue;
        }
        if let Some(c) = req_concept
            && &fact.name != c
        {
            continue;
        }
        let Some(ctx_ref) = &fact.context_ref else {
            continue;
        };
        let Some(ctx) = instance.contexts.get(ctx_ref) else {
            continue;
        };
        if let Some(p) = req_period
            && ctx.period.to_oim_string() != p
        {
            continue;
        }
        let dims_ok = req_dims.iter().all(|(dim, mem)| {
            ctx.all_dimensions().any(|d| {
                !d.is_typed && &d.dimension == *dim && d.explicit_member.as_ref() == Some(*mem)
            })
        });
        if dims_ok {
            return Some(fact);
        }
    }
    None
}
