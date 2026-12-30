//! Bounded W3C XPath 2.0 / 3.1 expression compiler and evaluator over `corexml-xpath`.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use corexml_dom::XmlDocument;
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeKind,
    XmlXPathNodeRef,
};

use crate::ast::{Axis2, BinOp2, Expr2, NodeTest2, Occurrence2, SequenceType2};
use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::functions::{CallFrame, call_function};
use crate::lexer::tokenize;
use crate::options::{XmlXPath2Context, XmlXPath2DocumentResolver, XmlXPath2Options};
use crate::parser::parse_xpath2;
use crate::xdm::{
    XdmAtomic, XdmItem, XdmSequence, add_months_to_datetime, compare_atomic, datetime_to_utc_nanos,
    format_decimal_f64, parse_date_parts, parse_time_parts, time_to_utc_nanos,
    utc_nanos_to_datetime, xsd_duration_to_dt_nanos, xsd_duration_to_ym,
};

/// Compiled, immutable, thread-safe W3C XPath 2.0 / 3.1 expression.
#[derive(Debug, Clone)]
pub struct XmlXPath2Expression {
    source: String,
    root: Expr2,
}

impl XmlXPath2Expression {
    /// Compiles `expression` using optional namespace bindings and bounded options.
    pub fn compile(
        expression: &str,
        namespaces: Option<&XmlNamespaceContext>,
        options: Option<&XmlXPath2Options>,
    ) -> Result<Self, XmlXPath2Error> {
        let opts = options.copied().unwrap_or_default();
        opts.validate()?;
        if expression.len() > opts.max_expression_length {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_EXPR_LEN",
                "XPath 2.0/3.1 expression exceeded max_expression_length.",
            ));
        }
        let tokens = tokenize(expression)?;
        let empty = XmlNamespaceContext::empty();
        let root = parse_xpath2(&tokens, namespaces.unwrap_or(&empty), &opts)?;
        Ok(Self {
            source: expression.to_owned(),
            root,
        })
    }

    /// Returns the original expression source string.
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.source
    }

    /// Evaluates this expression against the document root node (`/`).
    pub fn evaluate_document(
        &self,
        document: &XmlDocument,
        context: &XmlXPath2Context<'_>,
    ) -> Result<XdmSequence, XmlXPath2Error> {
        let xp_doc = XmlXPathDocument::from_document(document);
        self.evaluate(&xp_doc, XmlXPathNodeRef::Node(0), context)
    }

    /// Evaluates this expression relative to `context_node` inside `doc`.
    pub fn evaluate(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        context: &XmlXPath2Context<'_>,
    ) -> Result<XdmSequence, XmlXPath2Error> {
        context.options.validate()?;
        let budget = context.budget.clone().unwrap_or_else(|| {
            Arc::new(XmlXPathExecutionBudget::new(
                context.options.max_evaluation_steps,
                context.options.max_total_string_chars,
            ))
        });
        let state = EvalState {
            options: context.options,
            budget,
            doc_resolver: context.document_resolver,
            current_node: context.current_node,
            evaluation_time_unix: context.evaluation_time_unix,
            implicit_timezone_minutes: context.implicit_timezone_minutes,
        };
        let root_item = XdmItem::Node(context_node);
        let ctx = EvalCtx {
            ctx_node: context_node,
            ctx_item: &root_item,
            pos: 1,
            last: 1,
            depth: 0,
        };
        let mut vars = context.variables.clone();
        eval_expr(&state, &self.root, doc, &ctx, &mut vars)
    }
}

pub(crate) struct EvalState<'a> {
    pub(crate) options: XmlXPath2Options,
    pub(crate) budget: Arc<XmlXPathExecutionBudget>,
    pub(crate) doc_resolver: Option<&'a dyn XmlXPath2DocumentResolver>,
    pub(crate) current_node: Option<XmlXPathNodeRef>,
    pub(crate) evaluation_time_unix: Option<i64>,
    pub(crate) implicit_timezone_minutes: i32,
}

impl EvalState<'_> {
    pub(crate) fn step(&self, depth: usize) -> Result<usize, XmlXPath2Error> {
        let next = depth.saturating_add(1);
        if next > self.options.max_evaluation_depth {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_EVAL_DEPTH",
                "XPath 2.0/3.1 evaluation exceeded max_evaluation_depth.",
            ));
        }
        self.budget.charge_steps(1).map_err(|_| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_STEPS",
                "XPath 2.0/3.1 evaluation exceeded step budget.",
            )
        })?;
        Ok(next)
    }

    pub(crate) fn check_seq_len(&self, len: usize) -> Result<(), XmlXPath2Error> {
        if len > self.options.max_sequence_length {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_SEQ_LEN",
                "XPath 2.0/3.1 sequence exceeded max_sequence_length.",
            ));
        }
        Ok(())
    }

    pub(crate) fn charge_str(&self, len: usize) -> Result<(), XmlXPath2Error> {
        self.budget.charge_string_chars(len as u64).map_err(|_| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_TOTAL_CHARS",
                "XPath 2.0/3.1 cumulative string budget exceeded.",
            )
        })
    }
}

#[derive(Clone, Copy)]
struct EvalCtx<'a> {
    ctx_node: XmlXPathNodeRef,
    ctx_item: &'a XdmItem,
    pos: usize,
    last: usize,
    depth: usize,
}

impl<'a> EvalCtx<'a> {
    const fn with_depth(self, depth: usize) -> Self {
        Self { depth, ..self }
    }
}

fn eval_expr(
    state: &EvalState<'_>,
    expr: &Expr2,
    doc: &XmlXPathDocument<'_>,
    ctx: &EvalCtx<'_>,
    vars: &mut HashMap<(String, String), XdmSequence>,
) -> Result<XdmSequence, XmlXPath2Error> {
    let d = state.step(ctx.depth)?;
    let next = ctx.with_depth(d);
    match expr {
        Expr2::Literal(a) => Ok(XdmSequence::atomic(a.clone())),
        Expr2::ContextItem => Ok(XdmSequence::singleton(ctx.ctx_item.clone())),
        Expr2::VarRef { ns, local } => {
            vars.get(&(ns.clone(), local.clone()))
                .cloned()
                .ok_or_else(|| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::UnknownVariable,
                        "XPST0008",
                        format!("Unbound XPath variable '${local}'."),
                    )
                })
        }
        Expr2::Sequence(items) => {
            let mut out = Vec::new();
            for item_expr in items {
                let seq = eval_expr(state, item_expr, doc, &next, vars)?;
                out.extend_from_slice(seq.items());
                state.check_seq_len(out.len())?;
            }
            Ok(XdmSequence(out))
        }
        Expr2::If {
            cond,
            then_expr,
            else_expr,
        } => {
            let c = eval_expr(state, cond, doc, &next, vars)?.effective_boolean_value()?;
            if c {
                eval_expr(state, then_expr, doc, &next, vars)
            } else {
                eval_expr(state, else_expr, doc, &next, vars)
            }
        }
        Expr2::For { bindings, body } => {
            let mut out = Vec::new();
            eval_for(state, bindings, 0, body, doc, &next, vars, &mut out)?;
            Ok(XdmSequence(out))
        }
        Expr2::Let { bindings, body } => {
            let mut child_vars = vars.clone();
            for (name, bexpr) in bindings {
                let val = eval_expr(state, bexpr, doc, &next, &mut child_vars)?;
                child_vars.insert((String::new(), name.clone()), val);
            }
            eval_expr(state, body, doc, &next, &mut child_vars)
        }
        Expr2::Quantified {
            every,
            bindings,
            satisfies,
        } => {
            let matched = eval_quantified(state, *every, bindings, 0, satisfies, doc, &next, vars)?;
            Ok(XdmSequence::bool_val(matched))
        }
        Expr2::UnaryMinus(inner) => {
            let v = eval_expr(state, inner, doc, &next, vars)?;
            let n = v.to_number(doc, state.budget.as_ref(), state.options.max_string_length)?;
            Ok(XdmSequence::atomic(XdmAtomic::Double(-n)))
        }
        Expr2::UnaryPlus(inner) => {
            let v = eval_expr(state, inner, doc, &next, vars)?;
            let n = v.to_number(doc, state.budget.as_ref(), state.options.max_string_length)?;
            Ok(XdmSequence::atomic(XdmAtomic::Double(n)))
        }
        Expr2::Binary { op, left, right } => eval_binary(state, *op, left, right, doc, &next, vars),
        Expr2::SimpleMap { left, right } => {
            let lseq = eval_expr(state, left, doc, &next, vars)?;
            let total = lseq.len();
            let mut out = Vec::new();
            for (idx, item) in lseq.items().iter().enumerate() {
                let item_node = match item {
                    XdmItem::Node(n) => *n,
                    XdmItem::Atomic(_) => ctx.ctx_node,
                };
                let item_ctx = EvalCtx {
                    ctx_node: item_node,
                    ctx_item: item,
                    pos: idx.saturating_add(1),
                    last: total,
                    depth: d,
                };
                let rseq = eval_expr(state, right, doc, &item_ctx, vars)?;
                out.extend_from_slice(rseq.items());
                state.check_seq_len(out.len())?;
            }
            Ok(XdmSequence(out))
        }
        Expr2::InstanceOf { expr, ty } => {
            let seq = eval_expr(state, expr, doc, &next, vars)?;
            Ok(XdmSequence::bool_val(matches_sequence_type(&seq, ty, doc)))
        }
        Expr2::TreatAs { expr, ty } => {
            let seq = eval_expr(state, expr, doc, &next, vars)?;
            if !matches_sequence_type(&seq, ty, doc) {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "XPDY0050",
                    "Dynamic type of operand does not match `treat as` sequence type.",
                ));
            }
            Ok(seq)
        }
        Expr2::CastAs {
            expr,
            target_local,
            optional,
        } => {
            let seq = eval_expr(state, expr, doc, &next, vars)?;
            let atomics =
                seq.atomize(doc, state.budget.as_ref(), state.options.max_string_length)?;
            let Some(first) = atomics.first() else {
                return if *optional {
                    Ok(XdmSequence::empty())
                } else {
                    Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "XPTY0004",
                        "Cannot cast empty sequence to non-optional target type.",
                    ))
                };
            };
            first.cast_to(target_local).map(XdmSequence::atomic)
        }
        Expr2::CastableAs {
            expr,
            target_local,
            optional,
        } => {
            let seq = eval_expr(state, expr, doc, &next, vars)?;
            let atomics =
                seq.atomize(doc, state.budget.as_ref(), state.options.max_string_length)?;
            let ok = match atomics.first() {
                None => *optional,
                Some(first) => first.cast_to(target_local).is_ok(),
            };
            Ok(XdmSequence::bool_val(ok))
        }
        Expr2::Path {
            absolute,
            base,
            steps,
        } => {
            let mut current_nodes: Vec<XmlXPathNodeRef> = if let Some(b) = base {
                let bseq = eval_expr(state, b, doc, &next, vars)?;
                bseq.as_nodes()?
            } else if *absolute {
                vec![XmlXPathNodeRef::Node(0)]
            } else {
                vec![ctx.ctx_node]
            };
            for step in steps {
                let mut next_nodes = Vec::new();
                let mut seen = HashSet::new();
                for n in current_nodes {
                    let candidates = collect_axis(doc, n, step.axis, &step.test)?;
                    state.check_seq_len(candidates.len())?;
                    let filtered =
                        apply_predicates(state, candidates, &step.predicates, doc, d, vars)?;
                    for f in filtered {
                        if seen.insert(f) {
                            next_nodes.push(f);
                            state.check_seq_len(next_nodes.len())?;
                        }
                    }
                }
                next_nodes.sort();
                current_nodes = next_nodes;
            }
            Ok(XdmSequence::nodes(current_nodes))
        }
        Expr2::Filter { base, predicates } => {
            let seq = eval_expr(state, base, doc, &next, vars)?;
            let mut items = seq.items().to_vec();
            for pred in predicates {
                let total = items.len();
                let mut kept = Vec::new();
                for (i, item) in items.into_iter().enumerate() {
                    let item_pos = i.saturating_add(1);
                    let node_ctx = match item {
                        XdmItem::Node(n) => n,
                        XdmItem::Atomic(_) => ctx.ctx_node,
                    };
                    let item_ctx = EvalCtx {
                        ctx_node: node_ctx,
                        ctx_item: &item,
                        pos: item_pos,
                        last: total,
                        depth: d,
                    };
                    let val = eval_expr(state, pred, doc, &item_ctx, vars)?;
                    let keep = if let Some(XdmItem::Atomic(a)) = val.items().first()
                        && val.len() == 1
                        && a.is_numeric()
                    {
                        a.as_f64() == Some(item_pos as f64)
                    } else {
                        val.effective_boolean_value()?
                    };
                    if keep {
                        kept.push(item);
                    }
                }
                items = kept;
            }
            Ok(XdmSequence(items))
        }
        Expr2::FunctionCall { ns, local, args } => {
            let mut eval_args = Vec::with_capacity(args.len());
            for a in args {
                eval_args.push(eval_expr(state, a, doc, &next, vars)?);
            }
            let frame = CallFrame {
                ctx_node: ctx.ctx_node,
                ctx_item: ctx.ctx_item,
                pos: ctx.pos,
                last: ctx.last,
            };
            call_function(state, ns, local, eval_args, doc, frame)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_for(
    state: &EvalState<'_>,
    bindings: &[(String, Expr2)],
    idx: usize,
    body: &Expr2,
    doc: &XmlXPathDocument<'_>,
    ctx: &EvalCtx<'_>,
    vars: &mut HashMap<(String, String), XdmSequence>,
    out: &mut Vec<XdmItem>,
) -> Result<(), XmlXPath2Error> {
    let Some((name, seq_expr)) = bindings.get(idx) else {
        let res = eval_expr(state, body, doc, ctx, vars)?;
        out.extend_from_slice(res.items());
        state.check_seq_len(out.len())?;
        return Ok(());
    };
    let seq = eval_expr(state, seq_expr, doc, ctx, vars)?;
    let key = (String::new(), name.clone());
    let prev = vars.get(&key).cloned();
    for item in seq.items() {
        vars.insert(key.clone(), XdmSequence::singleton(item.clone()));
        eval_for(
            state,
            bindings,
            idx.saturating_add(1),
            body,
            doc,
            ctx,
            vars,
            out,
        )?;
    }
    if let Some(old) = prev {
        vars.insert(key, old);
    } else {
        vars.remove(&key);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn eval_quantified(
    state: &EvalState<'_>,
    every: bool,
    bindings: &[(String, Expr2)],
    idx: usize,
    satisfies: &Expr2,
    doc: &XmlXPathDocument<'_>,
    ctx: &EvalCtx<'_>,
    vars: &mut HashMap<(String, String), XdmSequence>,
) -> Result<bool, XmlXPath2Error> {
    let Some((name, seq_expr)) = bindings.get(idx) else {
        return eval_expr(state, satisfies, doc, ctx, vars)?.effective_boolean_value();
    };
    let seq = eval_expr(state, seq_expr, doc, ctx, vars)?;
    let key = (String::new(), name.clone());
    let prev = vars.get(&key).cloned();
    let mut result = every;
    for item in seq.items() {
        vars.insert(key.clone(), XdmSequence::singleton(item.clone()));
        let ok = eval_quantified(
            state,
            every,
            bindings,
            idx.saturating_add(1),
            satisfies,
            doc,
            ctx,
            vars,
        )?;
        if every && !ok {
            result = false;
            break;
        }
        if !every && ok {
            result = true;
            break;
        }
    }
    if let Some(old) = prev {
        vars.insert(key, old);
    } else {
        vars.remove(&key);
    }
    Ok(result)
}

fn eval_binary(
    state: &EvalState<'_>,
    op: BinOp2,
    left: &Expr2,
    right: &Expr2,
    doc: &XmlXPathDocument<'_>,
    ctx: &EvalCtx<'_>,
    vars: &mut HashMap<(String, String), XdmSequence>,
) -> Result<XdmSequence, XmlXPath2Error> {
    if op == BinOp2::Or {
        if eval_expr(state, left, doc, ctx, vars)?.effective_boolean_value()? {
            return Ok(XdmSequence::bool_val(true));
        }
        return eval_expr(state, right, doc, ctx, vars)?
            .effective_boolean_value()
            .map(XdmSequence::bool_val);
    }
    if op == BinOp2::And {
        if !eval_expr(state, left, doc, ctx, vars)?.effective_boolean_value()? {
            return Ok(XdmSequence::bool_val(false));
        }
        return eval_expr(state, right, doc, ctx, vars)?
            .effective_boolean_value()
            .map(XdmSequence::bool_val);
    }

    let lv = eval_expr(state, left, doc, ctx, vars)?;
    let rv = eval_expr(state, right, doc, ctx, vars)?;
    let b = state.budget.as_ref();
    let max_s = state.options.max_string_length;

    match op {
        BinOp2::Concat => {
            let ls = lv.to_string_value(doc, b, max_s)?;
            let rs = rv.to_string_value(doc, b, max_s)?;
            if ls.len().saturating_add(rs.len()) > max_s {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::LimitExceeded,
                    "CXML_XP2_LIMIT_STRING",
                    "|| concatenation exceeded max_string_length.",
                ));
            }
            let out = format!("{ls}{rs}");
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        BinOp2::Range => {
            let la = lv.atomize(doc, b, max_s)?;
            let ra = rv.atomize(doc, b, max_s)?;
            let (Some(a), Some(c)) = (la.first(), ra.first()) else {
                return Ok(XdmSequence::empty());
            };
            let start = a.as_f64().unwrap_or(0.0).trunc() as i128;
            let end = c.as_f64().unwrap_or(-1.0).trunc() as i128;
            if end < start {
                return Ok(XdmSequence::empty());
            }
            let count = end.saturating_sub(start).saturating_add(1);
            if count > state.options.max_sequence_length as i128 {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::LimitExceeded,
                    "CXML_XP2_LIMIT_SEQ_LEN",
                    "Range expression exceeded max_sequence_length.",
                ));
            }
            let mut items = Vec::with_capacity(count as usize);
            let mut cur = start;
            while cur <= end {
                items.push(XdmItem::Atomic(XdmAtomic::Integer(cur)));
                cur = cur.saturating_add(1);
            }
            Ok(XdmSequence(items))
        }
        BinOp2::Add | BinOp2::Sub | BinOp2::Mul | BinOp2::Div | BinOp2::Idiv | BinOp2::Mod => {
            eval_arithmetic(op, &lv, &rv, doc, b, max_s, state.implicit_timezone_minutes)
        }
        BinOp2::GenEq
        | BinOp2::GenNe
        | BinOp2::GenLt
        | BinOp2::GenLe
        | BinOp2::GenGt
        | BinOp2::GenGe => {
            let la = lv.atomize(doc, b, max_s)?;
            let ra = rv.atomize(doc, b, max_s)?;
            let mut hit = false;
            'outer: for x in &la {
                for y in &ra {
                    if matches_cmp(op, compare_atomic(x, y)) {
                        hit = true;
                        break 'outer;
                    }
                }
            }
            Ok(XdmSequence::bool_val(hit))
        }
        BinOp2::ValEq
        | BinOp2::ValNe
        | BinOp2::ValLt
        | BinOp2::ValLe
        | BinOp2::ValGt
        | BinOp2::ValGe => {
            let la = lv.atomize(doc, b, max_s)?;
            let ra = rv.atomize(doc, b, max_s)?;
            let (Some(x), Some(y)) = (la.first(), ra.first()) else {
                return Ok(XdmSequence::empty());
            };
            if la.len() > 1 || ra.len() > 1 {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "XPTY0004",
                    "Value comparison requires singleton operands.",
                ));
            }
            Ok(XdmSequence::bool_val(matches_cmp(op, compare_atomic(x, y))))
        }
        BinOp2::Is | BinOp2::Precedes | BinOp2::Follows => {
            let ln = lv.as_nodes()?;
            let rn = rv.as_nodes()?;
            let (Some(&a), Some(&c)) = (ln.first(), rn.first()) else {
                return Ok(XdmSequence::empty());
            };
            let res = match op {
                BinOp2::Is => a == c,
                BinOp2::Precedes => a < c,
                BinOp2::Follows => a > c,
                _ => false,
            };
            Ok(XdmSequence::bool_val(res))
        }
        BinOp2::Union | BinOp2::Intersect | BinOp2::Except => {
            let ln = lv.as_nodes()?;
            let rn = rv.as_nodes()?;
            let rset: HashSet<XmlXPathNodeRef> = rn.iter().copied().collect();
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            match op {
                BinOp2::Union => {
                    for n in ln.into_iter().chain(rn) {
                        if seen.insert(n) {
                            out.push(n);
                        }
                    }
                }
                BinOp2::Intersect => {
                    for n in ln {
                        if rset.contains(&n) && seen.insert(n) {
                            out.push(n);
                        }
                    }
                }
                BinOp2::Except => {
                    for n in ln {
                        if !rset.contains(&n) && seen.insert(n) {
                            out.push(n);
                        }
                    }
                }
                _ => {}
            }
            out.sort();
            state.check_seq_len(out.len())?;
            Ok(XdmSequence::nodes(out))
        }
        BinOp2::Or | BinOp2::And => Ok(XdmSequence::empty()),
    }
}

const fn matches_cmp(op: BinOp2, ord: Option<Ordering>) -> bool {
    matches!(
        (op, ord),
        (BinOp2::GenEq | BinOp2::ValEq, Some(Ordering::Equal))
            | (
                BinOp2::GenNe | BinOp2::ValNe,
                Some(Ordering::Less | Ordering::Greater)
            )
            | (BinOp2::GenLt | BinOp2::ValLt, Some(Ordering::Less))
            | (
                BinOp2::GenLe | BinOp2::ValLe,
                Some(Ordering::Less | Ordering::Equal)
            )
            | (BinOp2::GenGt | BinOp2::ValGt, Some(Ordering::Greater))
            | (
                BinOp2::GenGe | BinOp2::ValGe,
                Some(Ordering::Greater | Ordering::Equal)
            )
    )
}

fn matches_sequence_type(
    seq: &XdmSequence,
    ty: &SequenceType2,
    doc: &XmlXPathDocument<'_>,
) -> bool {
    if ty.is_empty {
        return seq.is_empty();
    }
    let count_ok = match ty.occurrence {
        Occurrence2::One => seq.len() == 1,
        Occurrence2::Optional => seq.len() <= 1,
        Occurrence2::ZeroOrMore => true,
        Occurrence2::OneOrMore => !seq.is_empty(),
    };
    if !count_ok {
        return false;
    }
    seq.items()
        .iter()
        .all(|item| match (ty.is_node_kind, item) {
            (true, XdmItem::Node(n)) => match ty.local_name.as_str() {
                "node" => true,
                "element" => doc.node_kind(*n) == XmlXPathNodeKind::Element,
                "attribute" => doc.node_kind(*n) == XmlXPathNodeKind::Attribute,
                "text" => doc.node_kind(*n) == XmlXPathNodeKind::Text,
                "comment" => doc.node_kind(*n) == XmlXPathNodeKind::Comment,
                "document-node" => doc.node_kind(*n) == XmlXPathNodeKind::Root,
                "processing-instruction" => {
                    doc.node_kind(*n) == XmlXPathNodeKind::ProcessingInstruction
                }
                _ => false,
            },
            (false, XdmItem::Atomic(a)) => a.matches_type_name(&ty.local_name),
            (false, XdmItem::Node(_)) => ty.local_name == "item",
            _ => false,
        })
}

fn apply_predicates(
    state: &EvalState<'_>,
    mut nodes: Vec<XmlXPathNodeRef>,
    predicates: &[Expr2],
    doc: &XmlXPathDocument<'_>,
    depth: usize,
    vars: &mut HashMap<(String, String), XdmSequence>,
) -> Result<Vec<XmlXPathNodeRef>, XmlXPath2Error> {
    for pred in predicates {
        let total = nodes.len();
        let mut kept = Vec::new();
        for (i, n) in nodes.into_iter().enumerate() {
            let p = i.saturating_add(1);
            let node_item = XdmItem::Node(n);
            let node_ctx = EvalCtx {
                ctx_node: n,
                ctx_item: &node_item,
                pos: p,
                last: total,
                depth,
            };
            let val = eval_expr(state, pred, doc, &node_ctx, vars)?;
            let keep = if let Some(XdmItem::Atomic(a)) = val.items().first()
                && val.len() == 1
                && a.is_numeric()
            {
                a.as_f64() == Some(p as f64)
            } else {
                val.effective_boolean_value()?
            };
            if keep {
                kept.push(n);
            }
        }
        nodes = kept;
    }
    Ok(nodes)
}

fn collect_axis(
    doc: &XmlXPathDocument<'_>,
    node: XmlXPathNodeRef,
    axis: Axis2,
    test: &NodeTest2,
) -> Result<Vec<XmlXPathNodeRef>, XmlXPath2Error> {
    let mut raw = Vec::new();
    match axis {
        Axis2::SelfAxis => raw.push(node),
        Axis2::Child => {
            let mut c = doc.first_child(node);
            while let Some(child) = c {
                raw.push(child);
                c = doc.next_sibling(child);
            }
        }
        Axis2::Parent => {
            if let Some(p) = doc.parent(node) {
                raw.push(p);
            }
        }
        Axis2::Attribute => {
            let (first, count) = doc.attribute_range(node);
            for offset in 0..count {
                raw.push(XmlXPathNodeRef::Node(first.saturating_add(offset)));
            }
        }
        Axis2::Namespace => {
            if let XmlXPathNodeRef::Node(owner_order) = node {
                let count = doc.namespace_count(node);
                for ns_index in 0..count {
                    raw.push(XmlXPathNodeRef::Namespace {
                        owner_order,
                        ns_index,
                    });
                }
            }
        }
        Axis2::Descendant | Axis2::DescendantOrSelf => {
            if axis == Axis2::DescendantOrSelf {
                raw.push(node);
            }
            if let XmlXPathNodeRef::Node(order) = node {
                let end = doc.subtree_end(node);
                for idx in order.saturating_add(1)..end {
                    let cand = XmlXPathNodeRef::Node(idx);
                    if doc.node_kind(cand) != XmlXPathNodeKind::Attribute {
                        raw.push(cand);
                    }
                }
            }
        }
        Axis2::Ancestor | Axis2::AncestorOrSelf => {
            if axis == Axis2::AncestorOrSelf {
                raw.push(node);
            }
            let mut cur = doc.parent(node);
            while let Some(p) = cur {
                raw.push(p);
                cur = doc.parent(p);
            }
        }
        Axis2::FollowingSibling => {
            let mut s = doc.next_sibling(node);
            while let Some(sib) = s {
                raw.push(sib);
                s = doc.next_sibling(sib);
            }
        }
        Axis2::PrecedingSibling => {
            let mut s = doc.prev_sibling(node);
            while let Some(sib) = s {
                raw.push(sib);
                s = doc.prev_sibling(sib);
            }
        }
        Axis2::Following => {
            if let XmlXPathNodeRef::Node(_) = node {
                let start = doc.subtree_end(node);
                let total = doc.node_count() as u32;
                for idx in start..total {
                    let cand = XmlXPathNodeRef::Node(idx);
                    if doc.node_kind(cand) != XmlXPathNodeKind::Attribute {
                        raw.push(cand);
                    }
                }
            }
        }
        Axis2::Preceding => {
            let mut anc = HashSet::new();
            let mut p = Some(node);
            while let Some(a) = p {
                anc.insert(a);
                p = doc.parent(a);
            }
            let limit = node.document_order();
            for idx in 1..limit {
                let cand = XmlXPathNodeRef::Node(idx);
                if doc.node_kind(cand) != XmlXPathNodeKind::Attribute && !anc.contains(&cand) {
                    raw.push(cand);
                }
            }
        }
    }
    Ok(raw
        .into_iter()
        .filter(|&n| node_matches(doc, n, axis, test))
        .collect())
}

fn node_matches(
    doc: &XmlXPathDocument<'_>,
    node: XmlXPathNodeRef,
    axis: Axis2,
    test: &NodeTest2,
) -> bool {
    let kind = doc.node_kind(node);
    let principal_kind = match axis {
        Axis2::Attribute => XmlXPathNodeKind::Attribute,
        Axis2::Namespace => XmlXPathNodeKind::Namespace,
        _ => XmlXPathNodeKind::Element,
    };
    match test {
        NodeTest2::Node => true,
        NodeTest2::Text => kind == XmlXPathNodeKind::Text,
        NodeTest2::Comment => kind == XmlXPathNodeKind::Comment,
        NodeTest2::DocumentNode => kind == XmlXPathNodeKind::Root,
        NodeTest2::ProcessingInstruction(None) => kind == XmlXPathNodeKind::ProcessingInstruction,
        NodeTest2::ProcessingInstruction(Some(t)) => {
            kind == XmlXPathNodeKind::ProcessingInstruction && doc.local_name(node) == t
        }
        NodeTest2::Any => kind == principal_kind,
        NodeTest2::AnyElement => kind == XmlXPathNodeKind::Element,
        NodeTest2::AnyAttribute => kind == XmlXPathNodeKind::Attribute,
        NodeTest2::WildcardPrefix(ns) => kind == principal_kind && doc.namespace_uri(node) == ns,
        NodeTest2::WildcardLocal(local) => kind == principal_kind && doc.local_name(node) == local,
        NodeTest2::QName { ns, local } => {
            kind == principal_kind && doc.namespace_uri(node) == ns && doc.local_name(node) == local
        }
        NodeTest2::ElementName(Some((ns, local))) => {
            kind == XmlXPathNodeKind::Element
                && doc.namespace_uri(node) == ns
                && doc.local_name(node) == local
        }
        NodeTest2::ElementName(None) => kind == XmlXPathNodeKind::Element,
        NodeTest2::AttributeName(Some((ns, local))) => {
            kind == XmlXPathNodeKind::Attribute
                && doc.namespace_uri(node) == ns
                && doc.local_name(node) == local
        }
        NodeTest2::AttributeName(None) => kind == XmlXPathNodeKind::Attribute,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NumericRank {
    Integer,
    Decimal,
    Float,
    Double,
}

fn numeric_rank(a: &XdmAtomic) -> Option<NumericRank> {
    match a {
        XdmAtomic::Integer(_) => Some(NumericRank::Integer),
        XdmAtomic::Decimal(_) => Some(NumericRank::Decimal),
        XdmAtomic::Float(_) => Some(NumericRank::Float),
        XdmAtomic::Double(_) | XdmAtomic::UntypedAtomic(_) => Some(NumericRank::Double),
        _ => None,
    }
}

fn eval_arithmetic(
    op: BinOp2,
    lv: &XdmSequence,
    rv: &XdmSequence,
    doc: &XmlXPathDocument<'_>,
    budget: &XmlXPathExecutionBudget,
    max_s: usize,
    implicit_tz_minutes: i32,
) -> Result<XdmSequence, XmlXPath2Error> {
    let la = lv.atomize(doc, budget, max_s)?;
    let ra = rv.atomize(doc, budget, max_s)?;
    let (Some(l), Some(r)) = (la.first(), ra.first()) else {
        return Ok(XdmSequence::empty());
    };
    if la.len() > 1 || ra.len() > 1 {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            "Arithmetic operand must be a single atomic value.",
        ));
    }

    // 1. Temporal and duration arithmetic.
    if let Some(res) = try_temporal_arithmetic(op, l, r, implicit_tz_minutes)? {
        return Ok(XdmSequence::atomic(res));
    }

    // 2. Numeric subtype promotion: Integer -> Decimal -> Float -> Double.
    let (Some(lr), Some(rr)) = (numeric_rank(l), numeric_rank(r)) else {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            "Unsupported operand types for arithmetic operator.",
        ));
    };
    let promoted = lr.max(rr);

    if promoted == NumericRank::Integer
        && let (XdmAtomic::Integer(a), XdmAtomic::Integer(b)) = (l, r)
    {
        return match op {
            BinOp2::Add => a
                .checked_add(*b)
                .map(XdmSequence::int_val)
                .ok_or_else(overflow_err),
            BinOp2::Sub => a
                .checked_sub(*b)
                .map(XdmSequence::int_val)
                .ok_or_else(overflow_err),
            BinOp2::Mul => a
                .checked_mul(*b)
                .map(XdmSequence::int_val)
                .ok_or_else(overflow_err),
            BinOp2::Div => {
                if *b == 0 {
                    return Err(div_zero_err());
                }
                Ok(XdmSequence::atomic(XdmAtomic::Decimal(format_decimal_f64(
                    (*a as f64) / (*b as f64),
                ))))
            }
            BinOp2::Idiv => {
                if *b == 0 {
                    return Err(div_zero_err());
                }
                a.checked_div(*b)
                    .map(XdmSequence::int_val)
                    .ok_or_else(overflow_err)
            }
            BinOp2::Mod => {
                if *b == 0 {
                    return Err(div_zero_err());
                }
                a.checked_rem(*b)
                    .map(XdmSequence::int_val)
                    .ok_or_else(overflow_err)
            }
            _ => Ok(XdmSequence::empty()),
        };
    }

    let ln = l.as_f64().ok_or_else(|| {
        XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FORG0001",
            "Cannot convert left arithmetic operand to numeric value.",
        )
    })?;
    let rn = r.as_f64().ok_or_else(|| {
        XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FORG0001",
            "Cannot convert right arithmetic operand to numeric value.",
        )
    })?;

    if op == BinOp2::Idiv {
        if rn == 0.0 || rn.is_nan() || ln.is_nan() || ln.is_infinite() {
            return Err(div_zero_err());
        }
        return Ok(XdmSequence::int_val((ln / rn).trunc() as i128));
    }

    match promoted {
        NumericRank::Decimal => {
            if matches!(op, BinOp2::Div | BinOp2::Mod) && rn == 0.0 {
                return Err(div_zero_err());
            }
            let v = match op {
                BinOp2::Add => ln + rn,
                BinOp2::Sub => ln - rn,
                BinOp2::Mul => ln * rn,
                BinOp2::Div => ln / rn,
                BinOp2::Mod => ln % rn,
                _ => 0.0,
            };
            if !v.is_finite() {
                return Err(overflow_err());
            }
            Ok(XdmSequence::atomic(XdmAtomic::Decimal(format_decimal_f64(
                v,
            ))))
        }
        NumericRank::Float => {
            let lf = ln as f32;
            let rf = rn as f32;
            let v = match op {
                BinOp2::Add => lf + rf,
                BinOp2::Sub => lf - rf,
                BinOp2::Mul => lf * rf,
                BinOp2::Div => lf / rf,
                BinOp2::Mod => lf % rf,
                _ => 0.0,
            };
            Ok(XdmSequence::atomic(XdmAtomic::Float(v)))
        }
        NumericRank::Double | NumericRank::Integer => {
            let v = match op {
                BinOp2::Add => ln + rn,
                BinOp2::Sub => ln - rn,
                BinOp2::Mul => ln * rn,
                BinOp2::Div => ln / rn,
                BinOp2::Mod => ln % rn,
                _ => 0.0,
            };
            Ok(XdmSequence::atomic(XdmAtomic::Double(v)))
        }
    }
}

fn try_temporal_arithmetic(
    op: BinOp2,
    l: &XdmAtomic,
    r: &XdmAtomic,
    implicit_tz_minutes: i32,
) -> Result<Option<XdmAtomic>, XmlXPath2Error> {
    match (op, l, r) {
        (BinOp2::Add, XdmAtomic::YearMonthDuration(a), XdmAtomic::YearMonthDuration(b)) => {
            Ok(Some(XdmAtomic::YearMonthDuration(
                a.checked_add(*b).ok_or_else(overflow_err)?,
            )))
        }
        (BinOp2::Sub, XdmAtomic::YearMonthDuration(a), XdmAtomic::YearMonthDuration(b)) => {
            Ok(Some(XdmAtomic::YearMonthDuration(
                a.checked_sub(*b).ok_or_else(overflow_err)?,
            )))
        }
        (BinOp2::Mul, XdmAtomic::YearMonthDuration(m), n)
        | (BinOp2::Mul, n, XdmAtomic::YearMonthDuration(m))
            if n.is_numeric() =>
        {
            let factor = n.as_f64().unwrap_or(f64::NAN);
            if !factor.is_finite() {
                return Err(overflow_err());
            }
            Ok(Some(XdmAtomic::YearMonthDuration(
                ((*m as f64) * factor).round() as i64,
            )))
        }
        (BinOp2::Div, XdmAtomic::YearMonthDuration(m), n) if n.is_numeric() => {
            let d = n.as_f64().unwrap_or(0.0);
            if d == 0.0 || d.is_nan() {
                return Err(div_zero_err());
            }
            Ok(Some(XdmAtomic::YearMonthDuration(
                ((*m as f64) / d).round() as i64,
            )))
        }
        (BinOp2::Div, XdmAtomic::YearMonthDuration(a), XdmAtomic::YearMonthDuration(b)) => {
            if *b == 0 {
                return Err(div_zero_err());
            }
            Ok(Some(XdmAtomic::Decimal(format_decimal_f64(
                (*a as f64) / (*b as f64),
            ))))
        }
        (BinOp2::Add, XdmAtomic::DayTimeDuration(a), XdmAtomic::DayTimeDuration(b)) => Ok(Some(
            XdmAtomic::DayTimeDuration(a.checked_add(*b).ok_or_else(overflow_err)?),
        )),
        (BinOp2::Sub, XdmAtomic::DayTimeDuration(a), XdmAtomic::DayTimeDuration(b)) => Ok(Some(
            XdmAtomic::DayTimeDuration(a.checked_sub(*b).ok_or_else(overflow_err)?),
        )),
        (BinOp2::Mul, XdmAtomic::DayTimeDuration(ns), n)
        | (BinOp2::Mul, n, XdmAtomic::DayTimeDuration(ns))
            if n.is_numeric() =>
        {
            let factor = n.as_f64().unwrap_or(f64::NAN);
            if !factor.is_finite() {
                return Err(overflow_err());
            }
            Ok(Some(XdmAtomic::DayTimeDuration(
                ((*ns as f64) * factor).round() as i128,
            )))
        }
        (BinOp2::Div, XdmAtomic::DayTimeDuration(ns), n) if n.is_numeric() => {
            let d = n.as_f64().unwrap_or(0.0);
            if d == 0.0 || d.is_nan() {
                return Err(div_zero_err());
            }
            Ok(Some(XdmAtomic::DayTimeDuration(
                ((*ns as f64) / d).round() as i128
            )))
        }
        (BinOp2::Div, XdmAtomic::DayTimeDuration(a), XdmAtomic::DayTimeDuration(b)) => {
            if *b == 0 {
                return Err(div_zero_err());
            }
            Ok(Some(XdmAtomic::Decimal(format_decimal_f64(
                (*a as f64) / (*b as f64),
            ))))
        }
        (BinOp2::Sub, XdmAtomic::DateTime(a), XdmAtomic::DateTime(b)) => {
            let diff = datetime_to_utc_nanos(a, implicit_tz_minutes)
                .saturating_sub(datetime_to_utc_nanos(b, implicit_tz_minutes));
            Ok(Some(XdmAtomic::DayTimeDuration(diff)))
        }
        (BinOp2::Add, XdmAtomic::DateTime(dt), XdmAtomic::YearMonthDuration(m))
        | (BinOp2::Add, XdmAtomic::YearMonthDuration(m), XdmAtomic::DateTime(dt)) => {
            Ok(Some(XdmAtomic::DateTime(add_months_to_datetime(dt, *m))))
        }
        (BinOp2::Sub, XdmAtomic::DateTime(dt), XdmAtomic::YearMonthDuration(m)) => {
            Ok(Some(XdmAtomic::DateTime(add_months_to_datetime(dt, -*m))))
        }
        (BinOp2::Add, XdmAtomic::DateTime(dt), XdmAtomic::DayTimeDuration(ns))
        | (BinOp2::Add, XdmAtomic::DayTimeDuration(ns), XdmAtomic::DateTime(dt)) => {
            let utc = datetime_to_utc_nanos(dt, implicit_tz_minutes).saturating_add(*ns);
            Ok(Some(XdmAtomic::DateTime(utc_nanos_to_datetime(
                utc,
                dt.offset_minutes,
            ))))
        }
        (BinOp2::Sub, XdmAtomic::DateTime(dt), XdmAtomic::DayTimeDuration(ns)) => {
            let utc = datetime_to_utc_nanos(dt, implicit_tz_minutes).saturating_sub(*ns);
            Ok(Some(XdmAtomic::DateTime(utc_nanos_to_datetime(
                utc,
                dt.offset_minutes,
            ))))
        }
        (BinOp2::Add, XdmAtomic::DateTime(dt), XdmAtomic::Duration(dur))
        | (BinOp2::Add, XdmAtomic::Duration(dur), XdmAtomic::DateTime(dt)) => {
            let shifted = add_months_to_datetime(dt, xsd_duration_to_ym(dur));
            let utc = datetime_to_utc_nanos(&shifted, implicit_tz_minutes)
                .saturating_add(xsd_duration_to_dt_nanos(dur));
            Ok(Some(XdmAtomic::DateTime(utc_nanos_to_datetime(
                utc,
                dt.offset_minutes,
            ))))
        }
        (BinOp2::Sub, XdmAtomic::DateTime(dt), XdmAtomic::Duration(dur)) => {
            let shifted = add_months_to_datetime(dt, -xsd_duration_to_ym(dur));
            let utc = datetime_to_utc_nanos(&shifted, implicit_tz_minutes)
                .saturating_sub(xsd_duration_to_dt_nanos(dur));
            Ok(Some(XdmAtomic::DateTime(utc_nanos_to_datetime(
                utc,
                dt.offset_minutes,
            ))))
        }
        (BinOp2::Sub, XdmAtomic::Date(a), XdmAtomic::Date(b)) => {
            if let (Some(pa), Some(pb)) = (parse_date_parts(a), parse_date_parts(b)) {
                let da = corexml_core::XsdDateTime {
                    year: pa.year,
                    month: pa.month,
                    day: pa.day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    nanoseconds: 0,
                    offset_minutes: pa.offset_minutes,
                };
                let db = corexml_core::XsdDateTime {
                    year: pb.year,
                    month: pb.month,
                    day: pb.day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    nanoseconds: 0,
                    offset_minutes: pb.offset_minutes,
                };
                let diff = datetime_to_utc_nanos(&da, implicit_tz_minutes)
                    .saturating_sub(datetime_to_utc_nanos(&db, implicit_tz_minutes));
                Ok(Some(XdmAtomic::DayTimeDuration(diff)))
            } else {
                Ok(None)
            }
        }
        (BinOp2::Sub, XdmAtomic::Time(a), XdmAtomic::Time(b)) => {
            if let (Some(pa), Some(pb)) = (parse_time_parts(a), parse_time_parts(b)) {
                let diff = time_to_utc_nanos(&pa, implicit_tz_minutes)
                    .saturating_sub(time_to_utc_nanos(&pb, implicit_tz_minutes));
                Ok(Some(XdmAtomic::DayTimeDuration(diff)))
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

fn div_zero_err() -> XmlXPath2Error {
    XmlXPath2Error::new(
        XmlXPath2FailureKind::DynamicError,
        "FOAR0001",
        "Division by zero.",
    )
}

fn overflow_err() -> XmlXPath2Error {
    XmlXPath2Error::new(
        XmlXPath2FailureKind::DynamicError,
        "FOAR0002",
        "Numeric or duration arithmetic overflow.",
    )
}
