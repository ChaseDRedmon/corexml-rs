//! Built-in W3C XPath 2.0 / 3.1 function library with bounded linear-time regex support.

use std::collections::HashSet;

use corexml_core::is_xml_whitespace;
use corexml_xpath::{XmlXPathDocument, XmlXPathNodeKind, XmlXPathNodeRef, xpath_round};
use regex::{Regex, RegexBuilder};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::evaluator::EvalState;
use crate::xdm::{XdmAtomic, XdmItem, XdmSequence, atomic_eq, compare_atomic};

const XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
const FN_NS: &str = "http://www.w3.org/2005/xpath-functions";

pub(crate) struct CallFrame<'a> {
    pub(crate) ctx_node: XmlXPathNodeRef,
    pub(crate) ctx_item: &'a XdmItem,
    pub(crate) pos: usize,
    pub(crate) last: usize,
}

pub(crate) fn call_function(
    state: &EvalState<'_>,
    ns: &str,
    local: &str,
    args: Vec<XdmSequence>,
    doc: &XmlXPathDocument<'_>,
    frame: CallFrame<'_>,
) -> Result<XdmSequence, XmlXPath2Error> {
    let CallFrame {
        ctx_node,
        ctx_item,
        pos,
        last,
    } = frame;
    if ns == XS_NS {
        let arg = require_one_arg(local, &args)?;
        let atomics = arg.atomize(doc, state.budget.as_ref(), state.options.max_string_length)?;
        let Some(first) = atomics.first() else {
            return Ok(XdmSequence::empty());
        };
        return first.cast_to(local).map(XdmSequence::atomic);
    }
    if !ns.is_empty() && ns != FN_NS {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::UnknownFunction,
            "XPST0017",
            "Unknown function namespace URI.",
        ));
    }

    let b = state.budget.as_ref();
    let max_s = state.options.max_string_length;
    let s_arg = |i: usize| -> Result<String, XmlXPath2Error> {
        match args.get(i) {
            Some(seq) => seq.to_string_value(doc, b, max_s),
            None => Ok(String::new()),
        }
    };
    let n_arg = |i: usize| -> Result<f64, XmlXPath2Error> {
        match args.get(i) {
            Some(seq) => seq.to_number(doc, b, max_s),
            None => Ok(f64::NAN),
        }
    };

    match local {
        "true" => Ok(XdmSequence::bool_val(true)),
        "false" => Ok(XdmSequence::bool_val(false)),
        "not" => Ok(XdmSequence::bool_val(
            !require_one_arg(local, &args)?.effective_boolean_value()?,
        )),
        "boolean" => Ok(XdmSequence::bool_val(
            require_one_arg(local, &args)?.effective_boolean_value()?,
        )),
        "empty" => Ok(XdmSequence::bool_val(
            require_one_arg(local, &args)?.is_empty(),
        )),
        "exists" => Ok(XdmSequence::bool_val(
            !require_one_arg(local, &args)?.is_empty(),
        )),
        "count" => Ok(XdmSequence::int_val(
            require_one_arg(local, &args)?.len() as i128
        )),
        "head" => Ok(require_one_arg(local, &args)?
            .items()
            .first()
            .cloned()
            .map(XdmSequence::singleton)
            .unwrap_or_else(XdmSequence::empty)),
        "tail" => {
            let seq = require_one_arg(local, &args)?;
            Ok(XdmSequence(seq.items().get(1..).unwrap_or(&[]).to_vec()))
        }
        "reverse" => {
            let mut items = require_one_arg(local, &args)?.items().to_vec();
            items.reverse();
            Ok(XdmSequence(items))
        }
        "subsequence" => {
            let seq = args.first().ok_or_else(|| arity_err(local))?;
            let start = n_arg(1)?.round() as i64;
            let len = if args.len() >= 3 {
                Some(n_arg(2)?.round() as i64)
            } else {
                None
            };
            let mut out = Vec::new();
            for (i, item) in seq.items().iter().enumerate() {
                let p = (i as i64).saturating_add(1);
                let ok_start = p >= start;
                let ok_end = len.is_none_or(|l| p < start.saturating_add(l));
                if ok_start && ok_end {
                    out.push(item.clone());
                }
            }
            Ok(XdmSequence(out))
        }
        "insert-before" => {
            let target = args.first().ok_or_else(|| arity_err(local))?;
            let p = (n_arg(1)?.max(1.0) as usize)
                .saturating_sub(1)
                .min(target.len());
            let inserts = args.get(2).ok_or_else(|| arity_err(local))?;
            let mut out = Vec::with_capacity(target.len().saturating_add(inserts.len()));
            out.extend_from_slice(target.items().get(..p).unwrap_or(&[]));
            out.extend_from_slice(inserts.items());
            out.extend_from_slice(target.items().get(p..).unwrap_or(&[]));
            state.check_seq_len(out.len())?;
            Ok(XdmSequence(out))
        }
        "remove" => {
            let target = args.first().ok_or_else(|| arity_err(local))?;
            let idx = n_arg(1)? as i64;
            let out: Vec<XdmItem> = target
                .items()
                .iter()
                .enumerate()
                .filter(|(i, _)| (*i as i64).saturating_add(1) != idx)
                .map(|(_, item)| item.clone())
                .collect();
            Ok(XdmSequence(out))
        }
        "distinct-values" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let mut out: Vec<XdmAtomic> = Vec::new();
            for a in atomics {
                if !out.iter().any(|prev| atomic_eq(prev, &a)) {
                    out.push(a);
                }
            }
            Ok(XdmSequence(out.into_iter().map(XdmItem::Atomic).collect()))
        }
        "index-of" => {
            let seq = args
                .first()
                .ok_or_else(|| arity_err(local))?
                .atomize(doc, b, max_s)?;
            let needle_seq = args
                .get(1)
                .ok_or_else(|| arity_err(local))?
                .atomize(doc, b, max_s)?;
            let Some(needle) = needle_seq.first() else {
                return Ok(XdmSequence::empty());
            };
            let mut out = Vec::new();
            for (i, a) in seq.iter().enumerate() {
                if atomic_eq(a, needle) {
                    out.push(XdmItem::Atomic(XdmAtomic::Integer(
                        (i as i128).saturating_add(1),
                    )));
                }
            }
            Ok(XdmSequence(out))
        }
        "zero-or-one" => {
            let seq = require_one_arg(local, &args)?;
            if seq.len() > 1 {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "FORG0003",
                    "zero-or-one() received more than one item.",
                ));
            }
            Ok(seq.clone())
        }
        "one-or-more" => {
            let seq = require_one_arg(local, &args)?;
            if seq.is_empty() {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "FORG0004",
                    "one-or-more() received an empty sequence.",
                ));
            }
            Ok(seq.clone())
        }
        "exactly-one" => {
            let seq = require_one_arg(local, &args)?;
            if seq.len() != 1 {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "FORG0005",
                    "exactly-one() requires exactly one item.",
                ));
            }
            Ok(seq.clone())
        }
        "deep-equal" => {
            let a = args
                .first()
                .ok_or_else(|| arity_err(local))?
                .atomize(doc, b, max_s)?;
            let c = args
                .get(1)
                .ok_or_else(|| arity_err(local))?
                .atomize(doc, b, max_s)?;
            let eq = a.len() == c.len() && a.iter().zip(c.iter()).all(|(x, y)| atomic_eq(x, y));
            Ok(XdmSequence::bool_val(eq))
        }
        "number" => {
            let val = if args.is_empty() {
                XdmSequence::singleton(ctx_item.clone()).to_number(doc, b, max_s)?
            } else {
                n_arg(0)?
            };
            Ok(XdmSequence::atomic(XdmAtomic::Double(val)))
        }
        "abs" => Ok(XdmSequence::atomic(XdmAtomic::Double(n_arg(0)?.abs()))),
        "ceiling" => Ok(XdmSequence::atomic(XdmAtomic::Double(n_arg(0)?.ceil()))),
        "floor" => Ok(XdmSequence::atomic(XdmAtomic::Double(n_arg(0)?.floor()))),
        "round" => Ok(XdmSequence::atomic(XdmAtomic::Double(xpath_round(n_arg(
            0,
        )?)))),
        "round-half-to-even" => {
            let val = n_arg(0)?;
            let prec = if args.len() >= 2 { n_arg(1)? as i32 } else { 0 };
            let factor = 10f64.powi(prec);
            let rounded = (val * factor).round_ties_even() / factor;
            Ok(XdmSequence::atomic(XdmAtomic::Double(rounded)))
        }
        "sum" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let mut acc = 0.0f64;
            for a in &atomics {
                let Some(f) = a.as_f64() else {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "FORG0006",
                        "Non-numeric item in sum().",
                    ));
                };
                acc += f;
            }
            Ok(XdmSequence::atomic(XdmAtomic::Double(acc)))
        }
        "avg" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            if atomics.is_empty() {
                return Ok(XdmSequence::empty());
            }
            let mut acc = 0.0f64;
            for a in &atomics {
                acc += a.as_f64().ok_or_else(|| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "FORG0006",
                        "Non-numeric item in avg().",
                    )
                })?;
            }
            Ok(XdmSequence::atomic(XdmAtomic::Double(
                acc / (atomics.len() as f64),
            )))
        }
        "min" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let mut best: Option<XdmAtomic> = None;
            for a in atomics {
                best = match best {
                    None => Some(a),
                    Some(ref cur) if compare_atomic(&a, cur) == Some(std::cmp::Ordering::Less) => {
                        Some(a)
                    }
                    Some(cur) => Some(cur),
                };
            }
            Ok(best
                .map(XdmSequence::atomic)
                .unwrap_or_else(XdmSequence::empty))
        }
        "max" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let mut best: Option<XdmAtomic> = None;
            for a in atomics {
                best = match best {
                    None => Some(a),
                    Some(ref cur)
                        if compare_atomic(&a, cur) == Some(std::cmp::Ordering::Greater) =>
                    {
                        Some(a)
                    }
                    Some(cur) => Some(cur),
                };
            }
            Ok(best
                .map(XdmSequence::atomic)
                .unwrap_or_else(XdmSequence::empty))
        }
        "string" => {
            let s = if args.is_empty() {
                XdmSequence::singleton(ctx_item.clone()).to_string_value(doc, b, max_s)?
            } else {
                s_arg(0)?
            };
            state.charge_str(s.len())?;
            Ok(XdmSequence::string_val(&s))
        }
        "concat" => {
            let mut out = String::new();
            for i in 0..args.len() {
                let piece = s_arg(i)?;
                if out.len().saturating_add(piece.len()) > max_s {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::LimitExceeded,
                        "CXML_XP2_LIMIT_STRING",
                        "concat() result exceeded max_string_length.",
                    ));
                }
                out.push_str(&piece);
            }
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        "string-join" => {
            let seq = args.first().ok_or_else(|| arity_err(local))?;
            let sep = if args.len() >= 2 {
                s_arg(1)?
            } else {
                String::new()
            };
            let mut out = String::new();
            for (i, item) in seq.items().iter().enumerate() {
                if i > 0 {
                    out.push_str(&sep);
                }
                let piece = XdmSequence::singleton(item.clone()).to_string_value(doc, b, max_s)?;
                if out.len().saturating_add(piece.len()) > max_s {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::LimitExceeded,
                        "CXML_XP2_LIMIT_STRING",
                        "string-join() result exceeded max_string_length.",
                    ));
                }
                out.push_str(&piece);
            }
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        "substring" => {
            let s = s_arg(0)?;
            let chars: Vec<char> = s.chars().collect();
            let start = n_arg(1)?.round() as i64;
            let len = if args.len() >= 3 {
                Some(n_arg(2)?.round() as i64)
            } else {
                None
            };
            let mut out = String::new();
            for (i, ch) in chars.into_iter().enumerate() {
                let p = (i as i64).saturating_add(1);
                if p >= start && len.is_none_or(|l| p < start.saturating_add(l)) {
                    out.push(ch);
                }
            }
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        "string-length" => {
            let s = if args.is_empty() {
                XdmSequence::singleton(ctx_item.clone()).to_string_value(doc, b, max_s)?
            } else {
                s_arg(0)?
            };
            Ok(XdmSequence::int_val(s.chars().count() as i128))
        }
        "normalize-space" => {
            let s = if args.is_empty() {
                XdmSequence::singleton(ctx_item.clone()).to_string_value(doc, b, max_s)?
            } else {
                s_arg(0)?
            };
            let norm = s
                .split(|c: char| c.is_ascii() && is_xml_whitespace(c as u8))
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            Ok(XdmSequence::string_val(&norm))
        }
        "upper-case" => Ok(XdmSequence::string_val(&s_arg(0)?.to_uppercase())),
        "lower-case" => Ok(XdmSequence::string_val(&s_arg(0)?.to_lowercase())),
        "translate" => {
            let src = s_arg(0)?;
            let map_str: Vec<char> = s_arg(1)?.chars().collect();
            let trans: Vec<char> = s_arg(2)?.chars().collect();
            let mut out = String::with_capacity(src.len());
            for ch in src.chars() {
                if let Some(idx) = map_str.iter().position(|&c| c == ch) {
                    if let Some(&rep) = trans.get(idx) {
                        out.push(rep);
                    }
                } else {
                    out.push(ch);
                }
            }
            Ok(XdmSequence::string_val(&out))
        }
        "contains" => Ok(XdmSequence::bool_val(s_arg(0)?.contains(&s_arg(1)?))),
        "starts-with" => Ok(XdmSequence::bool_val(s_arg(0)?.starts_with(&s_arg(1)?))),
        "ends-with" => Ok(XdmSequence::bool_val(s_arg(0)?.ends_with(&s_arg(1)?))),
        "substring-before" => {
            let h = s_arg(0)?;
            let n = s_arg(1)?;
            let out = h.find(&n).and_then(|i| h.get(..i)).unwrap_or("");
            Ok(XdmSequence::string_val(out))
        }
        "substring-after" => {
            let h = s_arg(0)?;
            let n = s_arg(1)?;
            let out = h
                .find(&n)
                .and_then(|i| h.get(i.saturating_add(n.len())..))
                .unwrap_or("");
            Ok(XdmSequence::string_val(out))
        }
        "compare" => {
            let a = s_arg(0)?;
            let c = s_arg(1)?;
            let v = match a.cmp(&c) {
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            Ok(XdmSequence::int_val(v))
        }
        "codepoints-to-string" => {
            let seq = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let mut out = String::new();
            for a in seq {
                let code = a.as_f64().unwrap_or(-1.0) as i64;
                let u = u32::try_from(code)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOCH0001",
                            "Invalid Unicode code point in codepoints-to-string().",
                        )
                    })?;
                out.push(u);
            }
            Ok(XdmSequence::string_val(&out))
        }
        "string-to-codepoints" => {
            let s = s_arg(0)?;
            let items = s
                .chars()
                .map(|c| XdmItem::Atomic(XdmAtomic::Integer(i128::from(c as u32))))
                .collect();
            Ok(XdmSequence(items))
        }
        "encode-for-uri" => {
            let s = s_arg(0)?;
            let mut out = String::with_capacity(s.len());
            for &byte in s.as_bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    out.push(char::from(byte));
                } else {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
            Ok(XdmSequence::string_val(&out))
        }
        "matches" => {
            let input = s_arg(0)?;
            let pattern = s_arg(1)?;
            let flags = if args.len() >= 3 {
                s_arg(2)?
            } else {
                String::new()
            };
            let re = compile_bounded_regex(
                &pattern,
                &flags,
                state.options.max_regex_pattern_length,
                state.options.max_regex_quantifier,
            )?;
            Ok(XdmSequence::bool_val(re.is_match(&input)))
        }
        "replace" => {
            let input = s_arg(0)?;
            let pattern = s_arg(1)?;
            let replacement = s_arg(2)?;
            let flags = if args.len() >= 4 {
                s_arg(3)?
            } else {
                String::new()
            };
            let re = compile_bounded_regex(
                &pattern,
                &flags,
                state.options.max_regex_pattern_length,
                state.options.max_regex_quantifier,
            )?;
            let replaced = re.replace_all(&input, replacement.as_str()).into_owned();
            if replaced.len() > max_s {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::LimitExceeded,
                    "CXML_XP2_LIMIT_STRING",
                    "replace() output exceeded max_string_length.",
                ));
            }
            state.charge_str(replaced.len())?;
            Ok(XdmSequence::string_val(&replaced))
        }
        "tokenize" => {
            let input = s_arg(0)?;
            let pattern = s_arg(1)?;
            let flags = if args.len() >= 3 {
                s_arg(2)?
            } else {
                String::new()
            };
            let re = compile_bounded_regex(
                &pattern,
                &flags,
                state.options.max_regex_pattern_length,
                state.options.max_regex_quantifier,
            )?;
            let parts: Vec<XdmItem> = re
                .split(&input)
                .map(|p| XdmItem::Atomic(XdmAtomic::string(p)))
                .collect();
            state.check_seq_len(parts.len())?;
            Ok(XdmSequence(parts))
        }
        "position" => Ok(XdmSequence::int_val(pos as i128)),
        "last" => Ok(XdmSequence::int_val(last as i128)),
        "current" => Ok(XdmSequence::node_val(
            state.current_node.unwrap_or(ctx_node),
        )),
        "name" => {
            let target = first_node_or(args.first(), ctx_node)?;
            Ok(XdmSequence::string_val(&doc.qname(target)))
        }
        "local-name" => {
            let target = first_node_or(args.first(), ctx_node)?;
            Ok(XdmSequence::string_val(doc.local_name(target)))
        }
        "namespace-uri" => {
            let target = first_node_or(args.first(), ctx_node)?;
            Ok(XdmSequence::string_val(doc.namespace_uri(target)))
        }
        "root" => {
            let mut cur = first_node_or(args.first(), ctx_node)?;
            while let Some(p) = doc.parent(cur) {
                cur = p;
            }
            Ok(XdmSequence::node_val(cur))
        }
        "data" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            Ok(XdmSequence(
                atomics.into_iter().map(XdmItem::Atomic).collect(),
            ))
        }
        "id" => {
            let raw = s_arg(0)?;
            let mut seen = HashSet::new();
            let mut nodes = Vec::new();
            for tok in raw.split([' ', '\t', '\r', '\n']) {
                if !tok.is_empty()
                    && let Some(n) = doc.element_by_id(tok)
                    && seen.insert(n)
                {
                    nodes.push(n);
                }
            }
            nodes.sort();
            Ok(XdmSequence::nodes(nodes))
        }
        "lang" => {
            let target_lang = s_arg(0)?.to_ascii_lowercase();
            let mut cur = Some(ctx_node);
            while let Some(n) = cur {
                if doc.node_kind(n) == XmlXPathNodeKind::Element
                    && let Some(val) =
                        doc.element_attribute(n, "http://www.w3.org/XML/1998/namespace", "lang")
                {
                    let lower = val.to_ascii_lowercase();
                    let matches = lower == target_lang
                        || lower
                            .strip_prefix(&target_lang)
                            .is_some_and(|rest| rest.starts_with('-'));
                    return Ok(XdmSequence::bool_val(matches));
                }
                cur = doc.parent(n);
            }
            Ok(XdmSequence::bool_val(false))
        }
        "doc-available" => {
            let uri = s_arg(0)?;
            let ok = state
                .doc_resolver
                .is_some_and(|r| r.resolve_document(&uri).is_some());
            Ok(XdmSequence::bool_val(ok))
        }
        "doc" | "document" => {
            let uri = s_arg(0)?;
            let Some(resolver) = state.doc_resolver else {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::DynamicError,
                    "FODC0002",
                    "External document resolution is disabled (no XmlXPath2DocumentResolver supplied).",
                ));
            };
            if resolver.resolve_document(&uri).is_none() {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::DynamicError,
                    "FODC0002",
                    "Document could not be resolved offline.",
                ));
            }
            // Return document root node (full cross-doc evaluation handled by callers holding the Arc).
            Ok(XdmSequence::node_val(XmlXPathNodeRef::Node(0)))
        }
        _ => Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::UnknownFunction,
            "XPST0017",
            format!("Unknown XPath 2.0/3.1 function '{local}'."),
        )),
    }
}

fn arity_err(name: &str) -> XmlXPath2Error {
    XmlXPath2Error::new(
        XmlXPath2FailureKind::UnknownFunction,
        "XPST0017",
        format!("Wrong number of arguments to '{name}'."),
    )
}

fn require_one_arg<'a>(
    name: &str,
    args: &'a [XdmSequence],
) -> Result<&'a XdmSequence, XmlXPath2Error> {
    args.first().ok_or_else(|| arity_err(name))
}

fn first_node_or(
    arg: Option<&XdmSequence>,
    fallback: XmlXPathNodeRef,
) -> Result<XmlXPathNodeRef, XmlXPath2Error> {
    let Some(seq) = arg else {
        return Ok(fallback);
    };
    match seq.items().first() {
        Some(XdmItem::Node(n)) => Ok(*n),
        Some(XdmItem::Atomic(_)) => Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            "Expected node argument.",
        )),
        None => Ok(fallback),
    }
}

/// Validates regex pattern length, finite quantifier bounds, and compiles using linear-time `regex`.
pub(crate) fn compile_bounded_regex(
    pattern: &str,
    flags: &str,
    max_len: usize,
    max_quantifier: u64,
) -> Result<Regex, XmlXPath2Error> {
    if pattern.len() > max_len {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::LimitExceeded,
            "CXML_XP2_LIMIT_REGEX_LEN",
            "Regex pattern exceeded max_regex_pattern_length.",
        ));
    }
    check_regex_quantifiers(pattern, max_quantifier)?;

    let mut case_insensitive = false;
    let mut multi_line = false;
    let mut dot_all = false;
    let mut ignore_ws = false;
    for ch in flags.chars() {
        match ch {
            'i' => case_insensitive = true,
            'm' => multi_line = true,
            's' => dot_all = true,
            'x' => ignore_ws = true,
            _ => {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::InvalidRegex,
                    "FORX0001",
                    "Invalid regex flag in XPath 2.0 regex function.",
                ));
            }
        }
    }

    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .multi_line(multi_line)
        .dot_matches_new_line(dot_all)
        .ignore_whitespace(ignore_ws)
        .size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|_| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::InvalidRegex,
                "FORX0002",
                "Invalid regular expression in XPath 2.0 regex function.",
            )
        })
}

fn check_regex_quantifiers(pattern: &str, max_quant: u64) -> Result<(), XmlXPath2Error> {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == b'[' {
            in_class = true;
            i = i.saturating_add(1);
            continue;
        }
        if b == b']' {
            in_class = false;
            i = i.saturating_add(1);
            continue;
        }
        if !in_class && b == b'{' {
            let start = i.saturating_add(1);
            let mut j = start;
            while let Some(&c) = bytes.get(j) {
                if c == b'}' {
                    break;
                }
                j = j.saturating_add(1);
            }
            if bytes.get(j) == Some(&b'}')
                && let Some(body) = pattern.get(start..j)
            {
                for part in body.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() && trimmed.bytes().all(|x| x.is_ascii_digit()) {
                        let val = trimmed.parse::<u64>().unwrap_or(u64::MAX);
                        if val > max_quant {
                            return Err(XmlXPath2Error::new(
                                XmlXPath2FailureKind::LimitExceeded,
                                "CXML_XP2_LIMIT_REGEX_QUANT",
                                "Regex quantifier exceeded max_regex_quantifier.",
                            ));
                        }
                    }
                }
            }
            i = j.saturating_add(1);
            continue;
        }
        i = i.saturating_add(1);
    }
    Ok(())
}
