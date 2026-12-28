//! Bounded W3C XPath 1.0 evaluator implementing all 13 axes and all 27 core functions.

use std::sync::Arc;

use corexml_core::{ScrubbedString, is_xml_whitespace};
use corexml_dom::{XML_NS_URI, XmlDocument};

use crate::ast::{XPathAxis, XPathBinaryOp, XPathExpr, XPathNodeTest, XPathStep};
use crate::document::{XmlXPathDocument, XmlXPathNodeKind, XmlXPathNodeRef};
use crate::error::{XmlXPathError, XmlXPathFailureKind};
use crate::options::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathExecutionBudget, XmlXPathOptions,
};
use crate::parser::parse_xpath;
use crate::value::{XmlXPathValue, xpath_round, xpath_string_to_number};

/// Compiled, immutable, reusable W3C XPath 1.0 expression.
#[derive(Debug, Clone)]
pub struct XmlXPathExpression {
    source: String,
    root: XPathExpr,
}

impl XmlXPathExpression {
    /// Compiles `expression` using optional `namespaces` and `options`.
    pub fn compile(
        expression: &str,
        namespaces: Option<&XmlNamespaceContext>,
        options: Option<&XmlXPathOptions>,
    ) -> Result<Self, XmlXPathError> {
        let effective_opts = options.copied().unwrap_or_default();
        effective_opts.validate()?;
        if expression.len() > effective_opts.max_expression_length {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_EXPR_LENGTH",
                "XPath expression exceeded max_expression_length.",
            ));
        }
        let empty_ns = XmlNamespaceContext::empty();
        let ns_ctx = namespaces.unwrap_or(&empty_ns);
        let root = parse_xpath(expression, ns_ctx, effective_opts.max_ast_depth)?;
        Ok(Self {
            source: expression.to_owned(),
            root,
        })
    }

    /// Returns the original source string from which this expression was compiled.
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.source
    }

    /// Evaluates this expression against the root node of `document`.
    pub fn evaluate_document(
        &self,
        document: &XmlDocument,
        context: &XmlXPathContext<'_>,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        let xpath_doc = XmlXPathDocument::from_document(document);
        self.evaluate(&xpath_doc, xpath_doc.root_node(), context)
    }

    /// Evaluates this expression against `context_node` inside `doc`.
    pub fn evaluate(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPathContext<'_>,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        context.options.validate()?;
        let budget = context.budget.clone().unwrap_or_else(|| {
            Arc::new(XmlXPathExecutionBudget::new(
                context.options.max_evaluation_steps,
                context.options.max_total_string_chars,
            ))
        });
        let mut eval = Evaluator {
            doc,
            ctx: context,
            budget,
            depth: 0,
        };
        let frame = EvalFrame {
            node: context_node,
            position: 1,
            size: 1,
        };
        eval.eval_expr(&self.root, frame)
    }

    /// Evaluates this expression and returns a deduplicated document-order node-set.
    pub fn evaluate_node_set(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPathContext<'_>,
    ) -> Result<Vec<XmlXPathNodeRef>, XmlXPathError> {
        match self.evaluate(doc, context_node, context)? {
            XmlXPathValue::NodeSet(nodes) => Ok(nodes),
            _ => Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidType,
                "CXML_XPATH_EXPECTED_NODESET",
                "XPath expression did not evaluate to a node-set.",
            )),
        }
    }

    /// Evaluates this expression and coerces the result to boolean.
    pub fn evaluate_boolean(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPathContext<'_>,
    ) -> Result<bool, XmlXPathError> {
        Ok(self.evaluate(doc, context_node, context)?.as_boolean())
    }

    /// Evaluates this expression and coerces the result to an IEEE-754 number.
    pub fn evaluate_number(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPathContext<'_>,
    ) -> Result<f64, XmlXPathError> {
        let budget = context.budget.clone().unwrap_or_else(|| {
            Arc::new(XmlXPathExecutionBudget::new(
                context.options.max_evaluation_steps,
                context.options.max_total_string_chars,
            ))
        });
        let val = self.evaluate(doc, context_node, context)?;
        val.as_number(doc, &budget, context.options.max_string_length)
    }

    /// Evaluates this expression and coerces the result to a [`ScrubbedString`].
    pub fn evaluate_string(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPathContext<'_>,
    ) -> Result<ScrubbedString, XmlXPathError> {
        let budget = context.budget.clone().unwrap_or_else(|| {
            Arc::new(XmlXPathExecutionBudget::new(
                context.options.max_evaluation_steps,
                context.options.max_total_string_chars,
            ))
        });
        let val = self.evaluate(doc, context_node, context)?;
        val.as_string(doc, &budget, context.options.max_string_length)
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalFrame {
    node: XmlXPathNodeRef,
    position: usize,
    size: usize,
}

struct Evaluator<'a, 'doc> {
    doc: &'a XmlXPathDocument<'doc>,
    ctx: &'a XmlXPathContext<'a>,
    budget: Arc<XmlXPathExecutionBudget>,
    depth: usize,
}

impl<'doc> Evaluator<'_, 'doc> {
    fn enter_depth(&mut self) -> Result<(), XmlXPathError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.ctx.options.max_evaluation_depth {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_EVAL_DEPTH",
                "XPath evaluation exceeded max_evaluation_depth.",
            ));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn check_result_len(&self, len: usize) -> Result<(), XmlXPathError> {
        if len > self.ctx.options.max_result_nodes {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_RESULT_NODES",
                "XPath node-set exceeded max_result_nodes.",
            ));
        }
        Ok(())
    }

    fn check_string_len(&self, len: usize) -> Result<(), XmlXPathError> {
        if len > self.ctx.options.max_string_length {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_STRING_LENGTH",
                "Materialized XPath string exceeded max_string_length.",
            ));
        }
        self.budget.charge_string_chars(len as u64)
    }

    fn eval_expr(
        &mut self,
        expr: &XPathExpr,
        frame: EvalFrame,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        self.budget.charge_steps(1)?;
        self.enter_depth()?;
        let res = self.eval_expr_inner(expr, frame);
        self.exit_depth();
        res
    }

    fn eval_expr_inner(
        &mut self,
        expr: &XPathExpr,
        frame: EvalFrame,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        match expr {
            XPathExpr::Literal(s) => {
                self.check_string_len(s.len())?;
                Ok(XmlXPathValue::from_string(s))
            }
            XPathExpr::Number(n) => Ok(XmlXPathValue::Number(*n)),
            XPathExpr::Variable {
                namespace_uri,
                local_name,
            } => {
                if let Some(val) = self
                    .ctx
                    .variables
                    .get(&(namespace_uri.clone(), local_name.clone()))
                {
                    return Ok(val.clone());
                }
                if let Some(resolver) = self.ctx.variable_resolver
                    && let Some(val) = resolver.resolve_variable(namespace_uri, local_name)
                {
                    return Ok(val);
                }
                Err(XmlXPathError::new(
                    XmlXPathFailureKind::UnknownVariable,
                    "CXML_XPATH_UNKNOWN_VARIABLE",
                    "Referenced XPath variable is not bound.",
                ))
            }
            XPathExpr::Negate(inner) => {
                let n = self.eval_expr(inner, frame)?.as_number(
                    self.doc,
                    &self.budget,
                    self.ctx.options.max_string_length,
                )?;
                Ok(XmlXPathValue::Number(-n))
            }
            XPathExpr::Binary { op, left, right } => self.eval_binary(*op, left, right, frame),
            XPathExpr::FunctionCall {
                namespace_uri,
                local_name,
                args,
            } => self.eval_function(namespace_uri, local_name, args, frame),
            XPathExpr::LocationPath { is_absolute, steps } => {
                let start = if *is_absolute {
                    self.doc.root_node()
                } else {
                    frame.node
                };
                let nodes = self.eval_steps(vec![start], steps)?;
                Ok(XmlXPathValue::NodeSet(nodes))
            }
            XPathExpr::Filter {
                primary,
                predicates,
                trailing_steps,
            } => {
                let mut nodes = match self.eval_expr(primary, frame)? {
                    XmlXPathValue::NodeSet(n) => n,
                    _ => {
                        return Err(XmlXPathError::new(
                            XmlXPathFailureKind::InvalidType,
                            "CXML_XPATH_EXPECTED_NODESET",
                            "Filter expression primary did not evaluate to a node-set.",
                        ));
                    }
                };
                for pred in predicates {
                    nodes = self.apply_predicate(nodes, pred)?;
                }
                if !trailing_steps.is_empty() {
                    nodes = self.eval_steps(nodes, trailing_steps)?;
                }
                Ok(XmlXPathValue::NodeSet(nodes))
            }
        }
    }

    fn eval_binary(
        &mut self,
        op: XPathBinaryOp,
        left_expr: &XPathExpr,
        right_expr: &XPathExpr,
        frame: EvalFrame,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        match op {
            XPathBinaryOp::Or => {
                if self.eval_expr(left_expr, frame)?.as_boolean() {
                    return Ok(XmlXPathValue::Boolean(true));
                }
                Ok(XmlXPathValue::Boolean(
                    self.eval_expr(right_expr, frame)?.as_boolean(),
                ))
            }
            XPathBinaryOp::And => {
                if !self.eval_expr(left_expr, frame)?.as_boolean() {
                    return Ok(XmlXPathValue::Boolean(false));
                }
                Ok(XmlXPathValue::Boolean(
                    self.eval_expr(right_expr, frame)?.as_boolean(),
                ))
            }
            XPathBinaryOp::Union => {
                let mut left = self.eval_expr(left_expr, frame)?.as_node_set()?.to_vec();
                let right = self.eval_expr(right_expr, frame)?;
                let right_nodes = right.as_node_set()?;
                self.check_result_len(left.len().saturating_add(right_nodes.len()))?;
                left.extend_from_slice(right_nodes);
                left.sort_unstable();
                left.dedup();
                self.check_result_len(left.len())?;
                Ok(XmlXPathValue::NodeSet(left))
            }
            XPathBinaryOp::Add
            | XPathBinaryOp::Subtract
            | XPathBinaryOp::Multiply
            | XPathBinaryOp::Divide
            | XPathBinaryOp::Modulo => {
                let a = self.eval_expr(left_expr, frame)?.as_number(
                    self.doc,
                    &self.budget,
                    self.ctx.options.max_string_length,
                )?;
                let b = self.eval_expr(right_expr, frame)?.as_number(
                    self.doc,
                    &self.budget,
                    self.ctx.options.max_string_length,
                )?;
                let out = match op {
                    XPathBinaryOp::Add => a + b,
                    XPathBinaryOp::Subtract => a - b,
                    XPathBinaryOp::Multiply => a * b,
                    XPathBinaryOp::Divide => a / b,
                    XPathBinaryOp::Modulo => a % b,
                    _ => f64::NAN,
                };
                Ok(XmlXPathValue::Number(out))
            }
            XPathBinaryOp::Equal
            | XPathBinaryOp::NotEqual
            | XPathBinaryOp::LessThan
            | XPathBinaryOp::LessOrEqual
            | XPathBinaryOp::GreaterThan
            | XPathBinaryOp::GreaterOrEqual => {
                let left = self.eval_expr(left_expr, frame)?;
                let right = self.eval_expr(right_expr, frame)?;
                let matched = self.compare_values(op, &left, &right)?;
                Ok(XmlXPathValue::Boolean(matched))
            }
        }
    }

    fn compare_values(
        &mut self,
        op: XPathBinaryOp,
        left: &XmlXPathValue,
        right: &XmlXPathValue,
    ) -> Result<bool, XmlXPathError> {
        let is_rel = matches!(
            op,
            XPathBinaryOp::LessThan
                | XPathBinaryOp::LessOrEqual
                | XPathBinaryOp::GreaterThan
                | XPathBinaryOp::GreaterOrEqual
        );

        match (left, right) {
            (XmlXPathValue::NodeSet(ls), XmlXPathValue::NodeSet(rs)) => {
                let mut l_strs = Vec::with_capacity(ls.len());
                for &n in ls {
                    self.budget.charge_steps(1)?;
                    l_strs.push(self.doc.string_value(
                        n,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?);
                }
                let mut r_strs = Vec::with_capacity(rs.len());
                for &n in rs {
                    self.budget.charge_steps(1)?;
                    r_strs.push(self.doc.string_value(
                        n,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?);
                }
                for l in &l_strs {
                    for r in &r_strs {
                        self.budget.charge_steps(1)?;
                        let ok = if is_rel {
                            compare_f64(
                                op,
                                xpath_string_to_number(l.as_str()),
                                xpath_string_to_number(r.as_str()),
                            )
                        } else {
                            compare_str(op, l.as_str(), r.as_str())
                        };
                        if ok {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            (XmlXPathValue::NodeSet(ns), other) | (other, XmlXPathValue::NodeSet(ns)) => {
                let lhs_is_nodeset = matches!(left, XmlXPathValue::NodeSet(_));
                if !is_rel && let XmlXPathValue::Boolean(b) = other {
                    let nb = !ns.is_empty();
                    return Ok(if lhs_is_nodeset {
                        compare_bool(op, nb, *b)
                    } else {
                        compare_bool(op, *b, nb)
                    });
                }
                match other {
                    XmlXPathValue::Number(num) => {
                        for &n in ns {
                            self.budget.charge_steps(1)?;
                            let s = self.doc.string_value(
                                n,
                                &self.budget,
                                self.ctx.options.max_string_length,
                            )?;
                            let nv = xpath_string_to_number(s.as_str());
                            let ok = if lhs_is_nodeset {
                                compare_f64(op, nv, *num)
                            } else {
                                compare_f64(op, *num, nv)
                            };
                            if ok {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    }
                    XmlXPathValue::String(st) => {
                        let other_num = if is_rel {
                            xpath_string_to_number(st.as_str())
                        } else {
                            0.0
                        };
                        for &n in ns {
                            self.budget.charge_steps(1)?;
                            let s = self.doc.string_value(
                                n,
                                &self.budget,
                                self.ctx.options.max_string_length,
                            )?;
                            let ok = if is_rel {
                                let nv = xpath_string_to_number(s.as_str());
                                if lhs_is_nodeset {
                                    compare_f64(op, nv, other_num)
                                } else {
                                    compare_f64(op, other_num, nv)
                                }
                            } else if lhs_is_nodeset {
                                compare_str(op, s.as_str(), st.as_str())
                            } else {
                                compare_str(op, st.as_str(), s.as_str())
                            };
                            if ok {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    }
                    XmlXPathValue::Boolean(_) => {
                        // Relational comparison with boolean coerces both sides to numbers.
                        let a = left.as_number(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        let b = right.as_number(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        Ok(compare_f64(op, a, b))
                    }
                    XmlXPathValue::NodeSet(_) => Ok(false),
                }
            }
            _ => {
                if is_rel {
                    let a =
                        left.as_number(self.doc, &self.budget, self.ctx.options.max_string_length)?;
                    let b = right.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    return Ok(compare_f64(op, a, b));
                }
                if matches!(left, XmlXPathValue::Boolean(_))
                    || matches!(right, XmlXPathValue::Boolean(_))
                {
                    return Ok(compare_bool(op, left.as_boolean(), right.as_boolean()));
                }
                if matches!(left, XmlXPathValue::Number(_))
                    || matches!(right, XmlXPathValue::Number(_))
                {
                    let a =
                        left.as_number(self.doc, &self.budget, self.ctx.options.max_string_length)?;
                    let b = right.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    return Ok(compare_f64(op, a, b));
                }
                let a =
                    left.as_string(self.doc, &self.budget, self.ctx.options.max_string_length)?;
                let b =
                    right.as_string(self.doc, &self.budget, self.ctx.options.max_string_length)?;
                Ok(compare_str(op, a.as_str(), b.as_str()))
            }
        }
    }

    fn eval_steps(
        &mut self,
        mut current: Vec<XmlXPathNodeRef>,
        steps: &[XPathStep],
    ) -> Result<Vec<XmlXPathNodeRef>, XmlXPathError> {
        for step in steps {
            if current.is_empty() {
                break;
            }
            let mut next_set: Vec<XmlXPathNodeRef> = Vec::new();
            for origin in current {
                self.budget.charge_steps(1)?;
                let mut candidates = self.collect_axis(origin, step.axis, &step.node_test)?;
                for pred in &step.predicates {
                    // Reverse axes evaluate predicate position() in reverse document order.
                    candidates = self.apply_predicate(candidates, pred)?;
                }
                self.check_result_len(next_set.len().saturating_add(candidates.len()))?;
                next_set.extend(candidates);
            }
            next_set.sort_unstable();
            next_set.dedup();
            self.check_result_len(next_set.len())?;
            current = next_set;
        }
        Ok(current)
    }

    fn apply_predicate(
        &mut self,
        candidates: Vec<XmlXPathNodeRef>,
        pred: &XPathExpr,
    ) -> Result<Vec<XmlXPathNodeRef>, XmlXPathError> {
        let size = candidates.len();
        let mut kept = Vec::with_capacity(size);
        for (idx, node) in candidates.into_iter().enumerate() {
            let position = idx.saturating_add(1);
            let val = self.eval_expr(
                pred,
                EvalFrame {
                    node,
                    position,
                    size,
                },
            )?;
            let keep = match val {
                XmlXPathValue::Number(n) => n == position as f64,
                other => other.as_boolean(),
            };
            if keep {
                kept.push(node);
            }
        }
        Ok(kept)
    }

    fn collect_axis(
        &mut self,
        origin: XmlXPathNodeRef,
        axis: XPathAxis,
        test: &XPathNodeTest,
    ) -> Result<Vec<XmlXPathNodeRef>, XmlXPathError> {
        let mut out = Vec::new();
        match axis {
            XPathAxis::SelfAxis => {
                self.push_if_match(&mut out, origin, axis, test)?;
            }
            XPathAxis::Parent => {
                if let Some(p) = self.doc.parent(origin) {
                    self.push_if_match(&mut out, p, axis, test)?;
                }
            }
            XPathAxis::Child => {
                let mut cur = self.doc.first_child(origin);
                while let Some(c) = cur {
                    self.budget.charge_steps(1)?;
                    self.push_if_match(&mut out, c, axis, test)?;
                    cur = self.doc.next_sibling(c);
                }
            }
            XPathAxis::Descendant => {
                if let XmlXPathNodeRef::Node(order) = origin {
                    let kind = self.doc.node_kind(origin);
                    if matches!(kind, XmlXPathNodeKind::Root | XmlXPathNodeKind::Element) {
                        let start = order.saturating_add(1);
                        let end = self.doc.subtree_end(origin);
                        for idx in start..end {
                            self.budget.charge_steps(1)?;
                            let candidate = XmlXPathNodeRef::Node(idx);
                            if self.doc.node_kind(candidate) != XmlXPathNodeKind::Attribute {
                                self.push_if_match(&mut out, candidate, axis, test)?;
                            }
                        }
                    }
                }
            }
            XPathAxis::DescendantOrSelf => {
                self.push_if_match(&mut out, origin, axis, test)?;
                if let XmlXPathNodeRef::Node(order) = origin {
                    let kind = self.doc.node_kind(origin);
                    if matches!(kind, XmlXPathNodeKind::Root | XmlXPathNodeKind::Element) {
                        let start = order.saturating_add(1);
                        let end = self.doc.subtree_end(origin);
                        for idx in start..end {
                            self.budget.charge_steps(1)?;
                            let candidate = XmlXPathNodeRef::Node(idx);
                            if self.doc.node_kind(candidate) != XmlXPathNodeKind::Attribute {
                                self.push_if_match(&mut out, candidate, axis, test)?;
                            }
                        }
                    }
                }
            }
            XPathAxis::Ancestor => {
                let mut cur = self.doc.parent(origin);
                while let Some(a) = cur {
                    self.budget.charge_steps(1)?;
                    self.push_if_match(&mut out, a, axis, test)?;
                    cur = self.doc.parent(a);
                }
            }
            XPathAxis::AncestorOrSelf => {
                let mut cur = Some(origin);
                while let Some(a) = cur {
                    self.budget.charge_steps(1)?;
                    self.push_if_match(&mut out, a, axis, test)?;
                    cur = self.doc.parent(a);
                }
            }
            XPathAxis::FollowingSibling => {
                let mut cur = self.doc.next_sibling(origin);
                while let Some(s) = cur {
                    self.budget.charge_steps(1)?;
                    self.push_if_match(&mut out, s, axis, test)?;
                    cur = self.doc.next_sibling(s);
                }
            }
            XPathAxis::PrecedingSibling => {
                let mut cur = self.doc.prev_sibling(origin);
                while let Some(s) = cur {
                    self.budget.charge_steps(1)?;
                    self.push_if_match(&mut out, s, axis, test)?;
                    cur = self.doc.prev_sibling(s);
                }
            }
            XPathAxis::Following => {
                let start = match self.doc.node_kind(origin) {
                    XmlXPathNodeKind::Attribute | XmlXPathNodeKind::Namespace => {
                        match self.doc.parent(origin) {
                            Some(p) => self.doc.subtree_end(p),
                            None => self.doc.node_count() as u32,
                        }
                    }
                    _ => self.doc.subtree_end(origin),
                };
                let end = u32::try_from(self.doc.node_count()).unwrap_or(u32::MAX);
                for idx in start..end {
                    self.budget.charge_steps(1)?;
                    let candidate = XmlXPathNodeRef::Node(idx);
                    if self.doc.node_kind(candidate) != XmlXPathNodeKind::Attribute {
                        self.push_if_match(&mut out, candidate, axis, test)?;
                    }
                }
            }
            XPathAxis::Preceding => {
                let mut ancestors = Vec::new();
                let mut p = self.doc.parent(origin);
                while let Some(anc) = p {
                    ancestors.push(anc.document_order());
                    p = self.doc.parent(anc);
                }
                let upper = match self.doc.node_kind(origin) {
                    XmlXPathNodeKind::Attribute | XmlXPathNodeKind::Namespace => {
                        origin.document_order()
                    }
                    _ => origin.document_order(),
                };
                for idx in (1..upper).rev() {
                    self.budget.charge_steps(1)?;
                    if ancestors.contains(&idx) {
                        continue;
                    }
                    let candidate = XmlXPathNodeRef::Node(idx);
                    if self.doc.node_kind(candidate) != XmlXPathNodeKind::Attribute {
                        self.push_if_match(&mut out, candidate, axis, test)?;
                    }
                }
            }
            XPathAxis::Attribute => {
                let (first, count) = self.doc.attribute_range(origin);
                for offset in 0..count {
                    self.budget.charge_steps(1)?;
                    let candidate = XmlXPathNodeRef::Node(first.saturating_add(offset));
                    self.push_if_match(&mut out, candidate, axis, test)?;
                }
            }
            XPathAxis::Namespace => {
                if let XmlXPathNodeRef::Node(owner_order) = origin {
                    let count = self.doc.namespace_count(origin);
                    for ns_index in 0..count {
                        self.budget.charge_steps(1)?;
                        let candidate = XmlXPathNodeRef::Namespace {
                            owner_order,
                            ns_index,
                        };
                        self.push_if_match(&mut out, candidate, axis, test)?;
                    }
                }
            }
        }
        let _ = axis.is_reverse();
        Ok(out)
    }

    fn push_if_match(
        &self,
        out: &mut Vec<XmlXPathNodeRef>,
        candidate: XmlXPathNodeRef,
        axis: XPathAxis,
        test: &XPathNodeTest,
    ) -> Result<(), XmlXPathError> {
        if self.matches_node_test(candidate, axis, test) {
            self.check_result_len(out.len().saturating_add(1))?;
            out.push(candidate);
        }
        Ok(())
    }

    fn matches_node_test(
        &self,
        node: XmlXPathNodeRef,
        axis: XPathAxis,
        test: &XPathNodeTest,
    ) -> bool {
        let kind = self.doc.node_kind(node);
        match test {
            XPathNodeTest::AnyNode => true,
            XPathNodeTest::Text => kind == XmlXPathNodeKind::Text,
            XPathNodeTest::Comment => kind == XmlXPathNodeKind::Comment,
            XPathNodeTest::ProcessingInstruction(target) => {
                if kind != XmlXPathNodeKind::ProcessingInstruction {
                    return false;
                }
                match target {
                    Some(expected) => self.doc.local_name(node) == expected,
                    None => true,
                }
            }
            XPathNodeTest::PrincipalWildcard => kind == principal_kind(axis),
            XPathNodeTest::NamespaceWildcard { namespace_uri } => {
                kind == principal_kind(axis)
                    && kind != XmlXPathNodeKind::Namespace
                    && self.doc.namespace_uri(node) == namespace_uri
            }
            XPathNodeTest::ExpandedName {
                namespace_uri,
                local_name,
            } => {
                if kind != principal_kind(axis) {
                    return false;
                }
                if kind == XmlXPathNodeKind::Namespace {
                    namespace_uri.is_empty() && self.doc.local_name(node) == local_name
                } else {
                    self.doc.namespace_uri(node) == namespace_uri
                        && self.doc.local_name(node) == local_name
                }
            }
        }
    }

    fn eval_function(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        args: &[XPathExpr],
        frame: EvalFrame,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        if namespace_uri.is_empty() {
            match local_name {
                "last" => {
                    require_arity(args, 0, 0)?;
                    return Ok(XmlXPathValue::Number(frame.size as f64));
                }
                "position" => {
                    require_arity(args, 0, 0)?;
                    return Ok(XmlXPathValue::Number(frame.position as f64));
                }
                "count" => {
                    require_arity(args, 1, 1)?;
                    let v = self.eval_arg(args, 0, frame)?;
                    return Ok(XmlXPathValue::Number(v.as_node_set()?.len() as f64));
                }
                "id" => {
                    require_arity(args, 1, 1)?;
                    let v = self.eval_arg(args, 0, frame)?;
                    let mut matched = Vec::new();
                    match v {
                        XmlXPathValue::NodeSet(nodes) => {
                            for n in nodes {
                                let s = self.doc.string_value(
                                    n,
                                    &self.budget,
                                    self.ctx.options.max_string_length,
                                )?;
                                for tok in s.as_str().split([' ', '\t', '\r', '\n']) {
                                    if !tok.is_empty()
                                        && let Some(el) = self.doc.element_by_id(tok)
                                    {
                                        matched.push(el);
                                    }
                                }
                            }
                        }
                        other => {
                            let s = other.as_string(
                                self.doc,
                                &self.budget,
                                self.ctx.options.max_string_length,
                            )?;
                            for tok in s.as_str().split([' ', '\t', '\r', '\n']) {
                                if !tok.is_empty()
                                    && let Some(el) = self.doc.element_by_id(tok)
                                {
                                    matched.push(el);
                                }
                            }
                        }
                    }
                    return Ok(XmlXPathValue::from_node_set(matched));
                }
                "local-name" => {
                    require_arity(args, 0, 1)?;
                    let target = self.optional_first_node(args, frame)?;
                    let s = target.map_or("", |n| self.doc.local_name(n));
                    self.check_string_len(s.len())?;
                    return Ok(XmlXPathValue::from_string(s));
                }
                "namespace-uri" => {
                    require_arity(args, 0, 1)?;
                    let target = self.optional_first_node(args, frame)?;
                    let s = target.map_or("", |n| self.doc.namespace_uri(n));
                    self.check_string_len(s.len())?;
                    return Ok(XmlXPathValue::from_string(s));
                }
                "name" => {
                    require_arity(args, 0, 1)?;
                    let target = self.optional_first_node(args, frame)?;
                    let s = target.map_or_else(String::new, |n| self.doc.qname(n));
                    self.check_string_len(s.len())?;
                    return Ok(XmlXPathValue::from_string(&s));
                }
                "string" => {
                    require_arity(args, 0, 1)?;
                    let s = if args.is_empty() {
                        self.doc.string_value(
                            frame.node,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?
                    } else {
                        self.eval_arg(args, 0, frame)?.as_string(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?
                    };
                    return Ok(XmlXPathValue::String(s));
                }
                "concat" => {
                    if args.len() < 2 {
                        return Err(XmlXPathError::new(
                            XmlXPathFailureKind::InvalidArgumentCount,
                            "CXML_XPATH_INVALID_ARITY",
                            "concat() requires at least 2 arguments.",
                        ));
                    }
                    let mut out = ScrubbedString::new();
                    for arg in args {
                        let s = self.eval_expr(arg, frame)?.as_string(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        let next_len = out.len().saturating_add(s.len());
                        self.check_string_len(next_len)?;
                        out.push_str(s.as_str());
                    }
                    return Ok(XmlXPathValue::String(out));
                }
                "starts-with" => {
                    require_arity(args, 2, 2)?;
                    let a = self.eval_arg_str(args, 0, frame)?;
                    let b = self.eval_arg_str(args, 1, frame)?;
                    return Ok(XmlXPathValue::Boolean(a.as_str().starts_with(b.as_str())));
                }
                "contains" => {
                    require_arity(args, 2, 2)?;
                    let a = self.eval_arg_str(args, 0, frame)?;
                    let b = self.eval_arg_str(args, 1, frame)?;
                    return Ok(XmlXPathValue::Boolean(a.as_str().contains(b.as_str())));
                }
                "substring-before" => {
                    require_arity(args, 2, 2)?;
                    let a = self.eval_arg_str(args, 0, frame)?;
                    let b = self.eval_arg_str(args, 1, frame)?;
                    let slice = match a.as_str().find(b.as_str()) {
                        Some(idx) => a.as_str().get(..idx).unwrap_or(""),
                        None => "",
                    };
                    self.check_string_len(slice.len())?;
                    return Ok(XmlXPathValue::from_string(slice));
                }
                "substring-after" => {
                    require_arity(args, 2, 2)?;
                    let a = self.eval_arg_str(args, 0, frame)?;
                    let b = self.eval_arg_str(args, 1, frame)?;
                    let slice = match a.as_str().find(b.as_str()) {
                        Some(idx) => a.as_str().get(idx.saturating_add(b.len())..).unwrap_or(""),
                        None => "",
                    };
                    self.check_string_len(slice.len())?;
                    return Ok(XmlXPathValue::from_string(slice));
                }
                "substring" => {
                    require_arity(args, 2, 3)?;
                    let s = self.eval_arg_str(args, 0, frame)?;
                    let start_n = self.eval_arg(args, 1, frame)?.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    let start_r = xpath_round(start_n);
                    let end_r = if args.len() == 3 {
                        let len_n = self.eval_arg(args, 2, frame)?.as_number(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        start_r + xpath_round(len_n)
                    } else {
                        f64::INFINITY
                    };
                    let mut out = ScrubbedString::new();
                    if !start_r.is_nan() && !end_r.is_nan() && start_r < end_r {
                        for (zero_idx, ch) in s.as_str().chars().enumerate() {
                            let pos_1 = zero_idx.saturating_add(1) as f64;
                            if pos_1 >= start_r && pos_1 < end_r {
                                let mut tmp = [0u8; 4];
                                let encoded = ch.encode_utf8(&mut tmp);
                                out.push_str(encoded);
                            }
                        }
                    }
                    self.check_string_len(out.len())?;
                    return Ok(XmlXPathValue::String(out));
                }
                "string-length" => {
                    require_arity(args, 0, 1)?;
                    let s = if args.is_empty() {
                        self.doc.string_value(
                            frame.node,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?
                    } else {
                        self.eval_arg_str(args, 0, frame)?
                    };
                    return Ok(XmlXPathValue::Number(s.as_str().chars().count() as f64));
                }
                "normalize-space" => {
                    require_arity(args, 0, 1)?;
                    let s = if args.is_empty() {
                        self.doc.string_value(
                            frame.node,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?
                    } else {
                        self.eval_arg_str(args, 0, frame)?
                    };
                    let mut out = ScrubbedString::new();
                    let mut pending_space = false;
                    let mut started = false;
                    for ch in s.as_str().chars() {
                        let is_ws = ch.is_ascii() && is_xml_whitespace(ch as u8);
                        if is_ws {
                            if started {
                                pending_space = true;
                            }
                        } else {
                            if pending_space {
                                out.push_str(" ");
                                pending_space = false;
                            }
                            let mut tmp = [0u8; 4];
                            out.push_str(ch.encode_utf8(&mut tmp));
                            started = true;
                        }
                    }
                    self.check_string_len(out.len())?;
                    return Ok(XmlXPathValue::String(out));
                }
                "translate" => {
                    require_arity(args, 3, 3)?;
                    let s = self.eval_arg_str(args, 0, frame)?;
                    let from = self.eval_arg_str(args, 1, frame)?;
                    let to = self.eval_arg_str(args, 2, frame)?;
                    let from_chars: Vec<char> = from.as_str().chars().collect();
                    let to_chars: Vec<char> = to.as_str().chars().collect();
                    let mut out = ScrubbedString::new();
                    for ch in s.as_str().chars() {
                        self.budget.charge_steps(1)?;
                        if let Some(pos) = from_chars.iter().position(|&c| c == ch) {
                            if let Some(&repl) = to_chars.get(pos) {
                                let mut tmp = [0u8; 4];
                                out.push_str(repl.encode_utf8(&mut tmp));
                            }
                        } else {
                            let mut tmp = [0u8; 4];
                            out.push_str(ch.encode_utf8(&mut tmp));
                        }
                    }
                    self.check_string_len(out.len())?;
                    return Ok(XmlXPathValue::String(out));
                }
                "boolean" => {
                    require_arity(args, 1, 1)?;
                    return Ok(XmlXPathValue::Boolean(
                        self.eval_arg(args, 0, frame)?.as_boolean(),
                    ));
                }
                "not" => {
                    require_arity(args, 1, 1)?;
                    return Ok(XmlXPathValue::Boolean(
                        !self.eval_arg(args, 0, frame)?.as_boolean(),
                    ));
                }
                "true" => {
                    require_arity(args, 0, 0)?;
                    return Ok(XmlXPathValue::Boolean(true));
                }
                "false" => {
                    require_arity(args, 0, 0)?;
                    return Ok(XmlXPathValue::Boolean(false));
                }
                "lang" => {
                    require_arity(args, 1, 1)?;
                    let target = self.eval_arg_str(args, 0, frame)?;
                    return Ok(XmlXPathValue::Boolean(
                        self.eval_lang(frame.node, target.as_str()),
                    ));
                }
                "number" => {
                    require_arity(args, 0, 1)?;
                    let n = if args.is_empty() {
                        let s = self.doc.string_value(
                            frame.node,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        xpath_string_to_number(s.as_str())
                    } else {
                        self.eval_arg(args, 0, frame)?.as_number(
                            self.doc,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?
                    };
                    return Ok(XmlXPathValue::Number(n));
                }
                "sum" => {
                    require_arity(args, 1, 1)?;
                    let v = self.eval_arg(args, 0, frame)?;
                    let mut total = 0.0_f64;
                    for &n in v.as_node_set()? {
                        self.budget.charge_steps(1)?;
                        let s = self.doc.string_value(
                            n,
                            &self.budget,
                            self.ctx.options.max_string_length,
                        )?;
                        total += xpath_string_to_number(s.as_str());
                    }
                    return Ok(XmlXPathValue::Number(total));
                }
                "floor" => {
                    require_arity(args, 1, 1)?;
                    let n = self.eval_arg(args, 0, frame)?.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    return Ok(XmlXPathValue::Number(n.floor()));
                }
                "ceiling" => {
                    require_arity(args, 1, 1)?;
                    let n = self.eval_arg(args, 0, frame)?.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    return Ok(XmlXPathValue::Number(n.ceil()));
                }
                "round" => {
                    require_arity(args, 1, 1)?;
                    let n = self.eval_arg(args, 0, frame)?.as_number(
                        self.doc,
                        &self.budget,
                        self.ctx.options.max_string_length,
                    )?;
                    return Ok(XmlXPathValue::Number(xpath_round(n)));
                }
                _ => {}
            }
        }

        if let Some(resolver) = self.ctx.function_resolver {
            let mut evaled = Vec::with_capacity(args.len());
            for arg in args {
                evaled.push(self.eval_expr(arg, frame)?);
            }
            if let Some(val) =
                resolver.invoke_function(namespace_uri, local_name, &evaled, frame.node)?
            {
                return Ok(val);
            }
        }

        Err(XmlXPathError::new(
            XmlXPathFailureKind::UnknownFunction,
            "CXML_XPATH_UNKNOWN_FUNCTION",
            "Unknown or unregistered XPath function.",
        ))
    }

    fn eval_arg(
        &mut self,
        args: &[XPathExpr],
        idx: usize,
        frame: EvalFrame,
    ) -> Result<XmlXPathValue, XmlXPathError> {
        let expr = args.get(idx).ok_or_else(|| {
            XmlXPathError::new(
                XmlXPathFailureKind::InvalidArgumentCount,
                "CXML_XPATH_INVALID_ARITY",
                "Missing required XPath function argument.",
            )
        })?;
        self.eval_expr(expr, frame)
    }

    fn eval_arg_str(
        &mut self,
        args: &[XPathExpr],
        idx: usize,
        frame: EvalFrame,
    ) -> Result<ScrubbedString, XmlXPathError> {
        self.eval_arg(args, idx, frame)?.as_string(
            self.doc,
            &self.budget,
            self.ctx.options.max_string_length,
        )
    }

    fn optional_first_node(
        &mut self,
        args: &[XPathExpr],
        frame: EvalFrame,
    ) -> Result<Option<XmlXPathNodeRef>, XmlXPathError> {
        if args.is_empty() {
            Ok(Some(frame.node))
        } else {
            let v = self.eval_arg(args, 0, frame)?;
            Ok(v.as_node_set()?.first().copied())
        }
    }

    fn eval_lang(&self, node: XmlXPathNodeRef, target: &str) -> bool {
        let mut cur = Some(node);
        while let Some(n) = cur {
            if self.doc.node_kind(n) == XmlXPathNodeKind::Element
                && let Some(val) = self.doc.element_attribute(n, XML_NS_URI, "lang")
            {
                let v_low = val.to_ascii_lowercase();
                let t_low = target.to_ascii_lowercase();
                if v_low == t_low {
                    return true;
                }
                if let Some(rest) = v_low.strip_prefix(t_low.as_str())
                    && rest.starts_with('-')
                {
                    return true;
                }
                return false;
            }
            cur = self.doc.parent(n);
        }
        false
    }
}

const fn principal_kind(axis: XPathAxis) -> XmlXPathNodeKind {
    match axis {
        XPathAxis::Attribute => XmlXPathNodeKind::Attribute,
        XPathAxis::Namespace => XmlXPathNodeKind::Namespace,
        _ => XmlXPathNodeKind::Element,
    }
}

const fn require_arity(args: &[XPathExpr], min: usize, max: usize) -> Result<(), XmlXPathError> {
    if args.len() < min || args.len() > max {
        Err(XmlXPathError::new(
            XmlXPathFailureKind::InvalidArgumentCount,
            "CXML_XPATH_INVALID_ARITY",
            "Invalid number of arguments passed to XPath function.",
        ))
    } else {
        Ok(())
    }
}

const fn compare_bool(op: XPathBinaryOp, a: bool, b: bool) -> bool {
    match op {
        XPathBinaryOp::Equal => a == b,
        XPathBinaryOp::NotEqual => a != b,
        _ => false,
    }
}

fn compare_str(op: XPathBinaryOp, a: &str, b: &str) -> bool {
    match op {
        XPathBinaryOp::Equal => a == b,
        XPathBinaryOp::NotEqual => a != b,
        _ => false,
    }
}

fn compare_f64(op: XPathBinaryOp, a: f64, b: f64) -> bool {
    match op {
        XPathBinaryOp::Equal => a == b,
        XPathBinaryOp::NotEqual => a != b,
        XPathBinaryOp::LessThan => a < b,
        XPathBinaryOp::LessOrEqual => a <= b,
        XPathBinaryOp::GreaterThan => a > b,
        XPathBinaryOp::GreaterOrEqual => a >= b,
        _ => false,
    }
}
