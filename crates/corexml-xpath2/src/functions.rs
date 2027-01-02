//! Built-in W3C XPath 2.0 / 3.1 function library with bounded linear-time regex support.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use corexml_core::{XsdDateTime, is_xml_whitespace, parse_xsd_datetime, parse_xsi_nil};
use corexml_schema::validate_xsd_regex_bounds;
use corexml_xpath::{XmlXPathDocument, XmlXPathNodeKind, XmlXPathNodeRef, xpath_round};
use regex::{Regex, RegexBuilder};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::evaluator::EvalState;
use crate::xdm::{
    ParsedDate, ParsedTime, XdmAtomic, XdmItem, XdmSequence, atomic_eq, compare_atomic,
    datetime_to_utc_nanos, dt_to_xsd_duration, format_date_parts, format_decimal_f64,
    format_time_parts, parse_date_parts, parse_time_parts, time_to_utc_nanos,
    utc_nanos_to_datetime, xsd_duration_to_dt_nanos, xsd_duration_to_ym,
};

const XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
const FN_NS: &str = "http://www.w3.org/2005/xpath-functions";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const CODEPOINT_COLLATION: &str = "http://www.w3.org/2005/xpath-functions/collation/codepoint";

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
            if atomics.is_empty() {
                return if let Some(zero_arg) = args.get(1) {
                    Ok(zero_arg.clone())
                } else {
                    Ok(XdmSequence::int_val(0))
                };
            }
            if matches!(atomics.first(), Some(XdmAtomic::YearMonthDuration(_))) {
                let mut total = 0i64;
                for a in &atomics {
                    let XdmAtomic::YearMonthDuration(m) = a else {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::TypeError,
                            "FORG0006",
                            "Mixed types in sum() over yearMonthDuration.",
                        ));
                    };
                    total = total.checked_add(*m).ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOAR0002",
                            "Duration overflow in sum().",
                        )
                    })?;
                }
                return Ok(XdmSequence::atomic(XdmAtomic::YearMonthDuration(total)));
            }
            if matches!(atomics.first(), Some(XdmAtomic::DayTimeDuration(_))) {
                let mut total = 0i128;
                for a in &atomics {
                    let XdmAtomic::DayTimeDuration(ns) = a else {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::TypeError,
                            "FORG0006",
                            "Mixed types in sum() over dayTimeDuration.",
                        ));
                    };
                    total = total.checked_add(*ns).ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOAR0002",
                            "Duration overflow in sum().",
                        )
                    })?;
                }
                return Ok(XdmSequence::atomic(XdmAtomic::DayTimeDuration(total)));
            }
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
            use std::fmt::Write as _;
            let s = s_arg(0)?;
            let mut out = String::with_capacity(s.len());
            for &byte in s.as_bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    out.push(char::from(byte));
                } else {
                    let _ = write!(out, "%{byte:02X}");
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
            if args.len() == 1 {
                // XPath 3.1 1-argument tokenize($input): split on XML whitespace runs.
                let parts: Vec<XdmItem> = input
                    .split(|c: char| c.is_ascii() && is_xml_whitespace(c as u8))
                    .filter(|p| !p.is_empty())
                    .map(|p| XdmItem::Atomic(XdmAtomic::string(p)))
                    .collect();
                state.check_seq_len(parts.len())?;
                return Ok(XdmSequence(parts));
            }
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
        "unordered" => Ok(require_one_arg(local, &args)?.clone()),
        "error" => {
            let err_label = if let Some(first) = args.first() {
                let atomics = first.atomize(doc, b, max_s)?;
                match atomics.first() {
                    Some(XdmAtomic::QName { local_name, .. }) => local_name.clone(),
                    Some(other) => other.to_string_value(),
                    None => "FOER0000".to_owned(),
                }
            } else {
                "FOER0000".to_owned()
            };
            let msg = if args.len() >= 2 {
                format!("{err_label}: {}", s_arg(1)?)
            } else {
                format!("{err_label}: fn:error() raised dynamic error.")
            };
            Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::DynamicError,
                "FOER0000",
                msg,
            ))
        }
        "codepoint-equal" => {
            let a = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let c = args
                .get(1)
                .ok_or_else(|| arity_err(local))?
                .atomize(doc, b, max_s)?;
            let (Some(x), Some(y)) = (a.first(), c.first()) else {
                return Ok(XdmSequence::empty());
            };
            Ok(XdmSequence::bool_val(
                x.to_string_value() == y.to_string_value(),
            ))
        }
        "normalize-unicode" => {
            let s = s_arg(0)?;
            let form = if args.len() >= 2 {
                s_arg(1)?.trim().to_ascii_uppercase()
            } else {
                "NFC".to_owned()
            };
            match form.as_str() {
                "" | "NFC" | "NFD" => Ok(XdmSequence::string_val(&s)),
                _ => Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::DynamicError,
                    "FOCH0003",
                    format!("Unsupported Unicode normalization form '{form}'."),
                )),
            }
        }
        "iri-to-uri" => {
            use std::fmt::Write as _;
            let s = s_arg(0)?;
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if ch.is_ascii()
                    && !ch.is_ascii_control()
                    && !matches!(
                        ch,
                        ' ' | '<' | '>' | '"' | '{' | '}' | '|' | '\\' | '^' | '`'
                    )
                {
                    out.push(ch);
                } else {
                    let mut buf = [0u8; 4];
                    for &byte in ch.encode_utf8(&mut buf).as_bytes() {
                        let _ = write!(out, "%{byte:02X}");
                    }
                }
            }
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        "escape-html-uri" => {
            use std::fmt::Write as _;
            let s = s_arg(0)?;
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                let cp = ch as u32;
                if (0x20..=0x7E).contains(&cp) {
                    out.push(ch);
                } else {
                    let mut buf = [0u8; 4];
                    for &byte in ch.encode_utf8(&mut buf).as_bytes() {
                        let _ = write!(out, "%{byte:02X}");
                    }
                }
            }
            state.charge_str(out.len())?;
            Ok(XdmSequence::string_val(&out))
        }
        "resolve-uri" => {
            let rel = s_arg(0)?;
            if rel.contains("://") || rel.starts_with("urn:") {
                return Ok(XdmSequence::atomic(XdmAtomic::AnyUri(rel)));
            }
            let base = if args.len() >= 2 {
                s_arg(1)?
            } else {
                String::new()
            };
            if base.is_empty() {
                return Ok(XdmSequence::atomic(XdmAtomic::AnyUri(rel)));
            }
            let resolved = resolve_relative_uri(&base, &rel);
            Ok(XdmSequence::atomic(XdmAtomic::AnyUri(resolved)))
        }
        "default-collation" => Ok(XdmSequence::string_val(CODEPOINT_COLLATION)),
        "static-base-uri" => Ok(XdmSequence::empty()),
        "contains-token" => {
            let input = s_arg(0)?;
            let token = s_arg(1)?;
            let needle = token.trim();
            if needle.is_empty() {
                return Ok(XdmSequence::bool_val(false));
            }
            let found = input
                .split(|c: char| c.is_ascii() && is_xml_whitespace(c as u8))
                .any(|t| t == needle);
            Ok(XdmSequence::bool_val(found))
        }
        // --- QName, Namespace & Node functions ---
        "QName" => {
            let uri = s_arg(0)?;
            let qname = s_arg(1)?;
            let (prefix, local_name) = match qname.split_once(':') {
                Some((p, l)) => {
                    if uri.is_empty() {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOCA0002",
                            "Prefixed QName requires a non-empty namespace URI.",
                        ));
                    }
                    (p.to_owned(), l.to_owned())
                }
                None => (String::new(), qname),
            };
            Ok(XdmSequence::atomic(XdmAtomic::QName {
                namespace_uri: uri,
                local_name,
                prefix,
            }))
        }
        "resolve-QName" => {
            let q_atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let Some(q_first) = q_atomics.first() else {
                return Ok(XdmSequence::empty());
            };
            let elem = first_node_or(args.get(1), ctx_node)?;
            let raw = q_first.to_string_value();
            let trimmed = raw.trim();
            let Some(view) = doc.element_view(elem) else {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "XPTY0004",
                    "resolve-QName() second argument must be an element node.",
                ));
            };
            let bindings = view.in_scope_namespaces();
            let (prefix, local_name, ns) = match trimmed.split_once(':') {
                Some((p, l)) => {
                    let uri = if p == "xml" {
                        XML_NS
                    } else {
                        bindings
                            .iter()
                            .find(|(bp, _)| *bp == p)
                            .map(|(_, u)| *u)
                            .ok_or_else(|| {
                                XmlXPath2Error::new(
                                    XmlXPath2FailureKind::DynamicError,
                                    "FONS0004",
                                    format!("No namespace found for prefix '{p}'."),
                                )
                            })?
                    };
                    (p.to_owned(), l.to_owned(), uri.to_owned())
                }
                None => {
                    let uri = bindings
                        .iter()
                        .find(|(bp, _)| bp.is_empty())
                        .map_or("", |(_, u)| *u);
                    (String::new(), trimmed.to_owned(), uri.to_owned())
                }
            };
            Ok(XdmSequence::atomic(XdmAtomic::QName {
                namespace_uri: ns,
                local_name,
                prefix,
            }))
        }
        "prefix-from-QName" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let Some(first) = atomics.first() else {
                return Ok(XdmSequence::empty());
            };
            let XdmAtomic::QName { prefix, .. } = first else {
                return Err(qname_type_err(local));
            };
            if prefix.is_empty() {
                Ok(XdmSequence::empty())
            } else {
                Ok(XdmSequence::string_val(prefix))
            }
        }
        "local-name-from-QName" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let Some(first) = atomics.first() else {
                return Ok(XdmSequence::empty());
            };
            let XdmAtomic::QName { local_name, .. } = first else {
                return Err(qname_type_err(local));
            };
            Ok(XdmSequence::string_val(local_name))
        }
        "namespace-uri-from-QName" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let Some(first) = atomics.first() else {
                return Ok(XdmSequence::empty());
            };
            let XdmAtomic::QName { namespace_uri, .. } = first else {
                return Err(qname_type_err(local));
            };
            Ok(XdmSequence::atomic(XdmAtomic::AnyUri(
                namespace_uri.clone(),
            )))
        }
        "in-scope-prefixes" => {
            let target = first_node_or(args.first(), ctx_node)?;
            let Some(view) = doc.element_view(target) else {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "XPTY0004",
                    "in-scope-prefixes() requires an element node.",
                ));
            };
            let mut items = Vec::new();
            let mut has_xml = false;
            for (p, u) in view.in_scope_namespaces() {
                if u.is_empty() && p.is_empty() {
                    continue;
                }
                if p == "xml" {
                    has_xml = true;
                }
                items.push(XdmItem::Atomic(XdmAtomic::string(p)));
            }
            if !has_xml {
                items.push(XdmItem::Atomic(XdmAtomic::string("xml")));
            }
            Ok(XdmSequence(items))
        }
        "namespace-uri-for-prefix" => {
            let prefix = s_arg(0)?;
            let target = first_node_or(args.get(1), ctx_node)?;
            let Some(view) = doc.element_view(target) else {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::TypeError,
                    "XPTY0004",
                    "namespace-uri-for-prefix() second argument must be an element node.",
                ));
            };
            if prefix == "xml" {
                return Ok(XdmSequence::atomic(XdmAtomic::AnyUri(XML_NS.to_owned())));
            }
            for (p, u) in view.in_scope_namespaces() {
                if p == prefix {
                    return if u.is_empty() {
                        Ok(XdmSequence::empty())
                    } else {
                        Ok(XdmSequence::atomic(XdmAtomic::AnyUri(u.to_owned())))
                    };
                }
            }
            Ok(XdmSequence::empty())
        }
        "node-name" => {
            let target = first_node_or(args.first(), ctx_node)?;
            let ln = doc.local_name(target);
            if ln.is_empty() {
                return Ok(XdmSequence::empty());
            }
            Ok(XdmSequence::atomic(XdmAtomic::QName {
                namespace_uri: doc.namespace_uri(target).to_owned(),
                local_name: ln.to_owned(),
                prefix: doc.prefix(target).to_owned(),
            }))
        }
        "base-uri" => {
            let mut cur = Some(first_node_or(args.first(), ctx_node)?);
            let mut segments: Vec<String> = Vec::new();
            while let Some(n) = cur {
                if doc.node_kind(n) == XmlXPathNodeKind::Element
                    && let Some(b_val) = doc.element_attribute(n, XML_NS, "base")
                {
                    segments.push(b_val.to_owned());
                }
                cur = doc.parent(n);
            }
            if segments.is_empty() {
                return Ok(XdmSequence::empty());
            }
            segments.reverse();
            let mut acc = String::new();
            for seg in segments {
                if acc.is_empty() || seg.contains("://") {
                    acc = seg;
                } else {
                    acc = resolve_relative_uri(&acc, &seg);
                }
            }
            Ok(XdmSequence::atomic(XdmAtomic::AnyUri(acc)))
        }
        "nilled" => {
            let target = first_node_or(args.first(), ctx_node)?;
            if doc.node_kind(target) != XmlXPathNodeKind::Element {
                return Ok(XdmSequence::empty());
            }
            let is_nil = doc
                .element_attribute(target, XSI_NS, "nil")
                .is_some_and(|v| parse_xsi_nil(v).unwrap_or(false));
            Ok(XdmSequence::bool_val(is_nil))
        }
        // --- Temporal & Duration Extraction / Timezone Adjustment functions ---
        "year-from-dateTime"
        | "month-from-dateTime"
        | "day-from-dateTime"
        | "hours-from-dateTime"
        | "minutes-from-dateTime"
        | "seconds-from-dateTime"
        | "timezone-from-dateTime" => {
            let Some(dt) = extract_datetime_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            match local {
                "year-from-dateTime" => Ok(XdmSequence::int_val(i128::from(dt.year))),
                "month-from-dateTime" => Ok(XdmSequence::int_val(i128::from(dt.month))),
                "day-from-dateTime" => Ok(XdmSequence::int_val(i128::from(dt.day))),
                "hours-from-dateTime" => Ok(XdmSequence::int_val(i128::from(dt.hour))),
                "minutes-from-dateTime" => Ok(XdmSequence::int_val(i128::from(dt.minute))),
                "seconds-from-dateTime" => {
                    Ok(seconds_decimal(u64::from(dt.second), dt.nanoseconds, false))
                }
                "timezone-from-dateTime" => Ok(tz_minutes_to_seq(dt.offset_minutes)),
                _ => Ok(XdmSequence::empty()),
            }
        }
        "year-from-date" | "month-from-date" | "day-from-date" | "timezone-from-date" => {
            let Some(p) = extract_date_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            match local {
                "year-from-date" => Ok(XdmSequence::int_val(i128::from(p.year))),
                "month-from-date" => Ok(XdmSequence::int_val(i128::from(p.month))),
                "day-from-date" => Ok(XdmSequence::int_val(i128::from(p.day))),
                "timezone-from-date" => Ok(tz_minutes_to_seq(p.offset_minutes)),
                _ => Ok(XdmSequence::empty()),
            }
        }
        "hours-from-time" | "minutes-from-time" | "seconds-from-time" | "timezone-from-time" => {
            let Some(p) = extract_time_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            match local {
                "hours-from-time" => Ok(XdmSequence::int_val(i128::from(p.hour))),
                "minutes-from-time" => Ok(XdmSequence::int_val(i128::from(p.minute))),
                "seconds-from-time" => {
                    Ok(seconds_decimal(u64::from(p.second), p.nanoseconds, false))
                }
                "timezone-from-time" => Ok(tz_minutes_to_seq(p.offset_minutes)),
                _ => Ok(XdmSequence::empty()),
            }
        }
        "years-from-duration"
        | "months-from-duration"
        | "days-from-duration"
        | "hours-from-duration"
        | "minutes-from-duration"
        | "seconds-from-duration" => {
            let atomics = require_one_arg(local, &args)?.atomize(doc, b, max_s)?;
            let Some(first) = atomics.first() else {
                return Ok(XdmSequence::empty());
            };
            let (total_ym, total_dt_ns) = match first {
                XdmAtomic::Duration(d) => (xsd_duration_to_ym(d), xsd_duration_to_dt_nanos(d)),
                XdmAtomic::YearMonthDuration(m) => (*m, 0),
                XdmAtomic::DayTimeDuration(ns) => (0, *ns),
                _ => {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "XPTY0004",
                        format!("{local}() expects a duration argument."),
                    ));
                }
            };
            match local {
                "years-from-duration" => Ok(XdmSequence::int_val(i128::from(total_ym / 12))),
                "months-from-duration" => Ok(XdmSequence::int_val(i128::from(total_ym % 12))),
                _ => {
                    let dur = dt_to_xsd_duration(total_dt_ns);
                    let sign: i128 = if dur.negative { -1 } else { 1 };
                    match local {
                        "days-from-duration" => {
                            Ok(XdmSequence::int_val(sign * i128::from(dur.days)))
                        }
                        "hours-from-duration" => {
                            Ok(XdmSequence::int_val(sign * i128::from(dur.hours)))
                        }
                        "minutes-from-duration" => {
                            Ok(XdmSequence::int_val(sign * i128::from(dur.minutes)))
                        }
                        "seconds-from-duration" => {
                            Ok(seconds_decimal(dur.seconds, dur.nanoseconds, dur.negative))
                        }
                        _ => Ok(XdmSequence::empty()),
                    }
                }
            }
        }
        "adjust-dateTime-to-timezone" => {
            let Some(dt) = extract_datetime_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            let target_tz =
                extract_target_tz_arg(args.get(1), state.implicit_timezone_minutes, doc, b, max_s)?;
            let adjusted = match (dt.offset_minutes, target_tz) {
                (None, tz) => XsdDateTime {
                    offset_minutes: tz,
                    ..dt
                },
                (Some(_), None) => XsdDateTime {
                    offset_minutes: None,
                    ..dt
                },
                (Some(_), Some(tz)) => {
                    let utc = datetime_to_utc_nanos(&dt, state.implicit_timezone_minutes);
                    utc_nanos_to_datetime(utc, Some(tz))
                }
            };
            Ok(XdmSequence::atomic(XdmAtomic::DateTime(adjusted)))
        }
        "adjust-date-to-timezone" => {
            let Some(p) = extract_date_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            let target_tz =
                extract_target_tz_arg(args.get(1), state.implicit_timezone_minutes, doc, b, max_s)?;
            let adjusted = match (p.offset_minutes, target_tz) {
                (None, tz) => ParsedDate {
                    offset_minutes: tz,
                    ..p
                },
                (Some(_), None) => ParsedDate {
                    offset_minutes: None,
                    ..p
                },
                (Some(_), Some(tz)) => {
                    let dt = XsdDateTime {
                        year: p.year,
                        month: p.month,
                        day: p.day,
                        hour: 0,
                        minute: 0,
                        second: 0,
                        nanoseconds: 0,
                        offset_minutes: p.offset_minutes,
                    };
                    let utc = datetime_to_utc_nanos(&dt, state.implicit_timezone_minutes);
                    let shifted = utc_nanos_to_datetime(utc, Some(tz));
                    ParsedDate {
                        year: shifted.year,
                        month: shifted.month,
                        day: shifted.day,
                        offset_minutes: Some(tz),
                    }
                }
            };
            Ok(XdmSequence::atomic(XdmAtomic::Date(format_date_parts(
                adjusted,
            ))))
        }
        "adjust-time-to-timezone" => {
            let Some(p) = extract_time_arg(local, &args, doc, b, max_s)? else {
                return Ok(XdmSequence::empty());
            };
            let target_tz =
                extract_target_tz_arg(args.get(1), state.implicit_timezone_minutes, doc, b, max_s)?;
            let adjusted = match (p.offset_minutes, target_tz) {
                (None, tz) => ParsedTime {
                    offset_minutes: tz,
                    ..p
                },
                (Some(_), None) => ParsedTime {
                    offset_minutes: None,
                    ..p
                },
                (Some(_), Some(tz)) => {
                    let utc = time_to_utc_nanos(&p, state.implicit_timezone_minutes);
                    let local_ns = utc
                        .saturating_add(i128::from(tz) * 60 * 1_000_000_000)
                        .rem_euclid(86_400 * 1_000_000_000);
                    let total_secs = (local_ns / 1_000_000_000) as u32;
                    let nanos = (local_ns % 1_000_000_000) as u32;
                    ParsedTime {
                        hour: (total_secs / 3_600) as u8,
                        minute: ((total_secs % 3_600) / 60) as u8,
                        second: (total_secs % 60) as u8,
                        nanoseconds: nanos,
                        offset_minutes: Some(tz),
                    }
                }
            };
            Ok(XdmSequence::atomic(XdmAtomic::Time(format_time_parts(
                adjusted,
            ))))
        }
        "current-dateTime" => {
            let dt = current_datetime_from_state(state);
            Ok(XdmSequence::atomic(XdmAtomic::DateTime(dt)))
        }
        "current-date" => {
            let dt = current_datetime_from_state(state);
            Ok(XdmSequence::atomic(XdmAtomic::Date(format_date_parts(
                ParsedDate {
                    year: dt.year,
                    month: dt.month,
                    day: dt.day,
                    offset_minutes: dt.offset_minutes,
                },
            ))))
        }
        "current-time" => {
            let dt = current_datetime_from_state(state);
            Ok(XdmSequence::atomic(XdmAtomic::Time(format_time_parts(
                ParsedTime {
                    hour: dt.hour,
                    minute: dt.minute,
                    second: dt.second,
                    nanoseconds: dt.nanoseconds,
                    offset_minutes: dt.offset_minutes,
                },
            ))))
        }
        "implicit-timezone" => {
            let nanos = i128::from(state.implicit_timezone_minutes) * 60 * 1_000_000_000;
            Ok(XdmSequence::atomic(XdmAtomic::DayTimeDuration(nanos)))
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

/// Validates regex pattern length, nested quantifier multiplication bounds (via
/// `corexml-schema`), and compiles using linear-time `regex`.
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
    validate_xsd_regex_bounds(pattern, max_quantifier).map_err(|err| {
        if err.code == corexml_schema::XmlSchemaErrorCode::LimitExceeded {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_REGEX_QUANT",
                err.message,
            )
        } else {
            XmlXPath2Error::new(XmlXPath2FailureKind::InvalidRegex, "FORX0002", err.message)
        }
    })?;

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

    const MAX_REGEX_COMPILED_BYTES: usize = 2 * 1024 * 1024;
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .multi_line(multi_line)
        .dot_matches_new_line(dot_all)
        .ignore_whitespace(ignore_ws)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
        .build()
        .map_err(|_| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::InvalidRegex,
                "FORX0002",
                "Invalid regular expression in XPath 2.0 regex function.",
            )
        })
}

fn qname_type_err(name: &str) -> XmlXPath2Error {
    XmlXPath2Error::new(
        XmlXPath2FailureKind::TypeError,
        "XPTY0004",
        format!("{name}() requires an xs:QName argument."),
    )
}

fn extract_datetime_arg(
    name: &str,
    args: &[XdmSequence],
    doc: &XmlXPathDocument<'_>,
    budget: &corexml_xpath::XmlXPathExecutionBudget,
    max_s: usize,
) -> Result<Option<XsdDateTime>, XmlXPath2Error> {
    let atomics = require_one_arg(name, args)?.atomize(doc, budget, max_s)?;
    let Some(first) = atomics.first() else {
        return Ok(None);
    };
    match first {
        XdmAtomic::DateTime(dt) => Ok(Some(*dt)),
        XdmAtomic::UntypedAtomic(s) => {
            parse_xsd_datetime(s.as_str().trim())
                .map(Some)
                .map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        format!("{name}() received invalid xs:dateTime."),
                    )
                })
        }
        _ => Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            format!("{name}() expects an xs:dateTime argument."),
        )),
    }
}

fn extract_date_arg(
    name: &str,
    args: &[XdmSequence],
    doc: &XmlXPathDocument<'_>,
    budget: &corexml_xpath::XmlXPathExecutionBudget,
    max_s: usize,
) -> Result<Option<ParsedDate>, XmlXPath2Error> {
    let atomics = require_one_arg(name, args)?.atomize(doc, budget, max_s)?;
    let Some(first) = atomics.first() else {
        return Ok(None);
    };
    match first {
        XdmAtomic::Date(d) => parse_date_parts(d).map(Some).ok_or_else(|| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::DynamicError,
                "FORG0001",
                format!("{name}() received invalid xs:date."),
            )
        }),
        XdmAtomic::UntypedAtomic(s) => parse_date_parts(s.as_str()).map(Some).ok_or_else(|| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::DynamicError,
                "FORG0001",
                format!("{name}() received invalid xs:date."),
            )
        }),
        _ => Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            format!("{name}() expects an xs:date argument."),
        )),
    }
}

fn extract_time_arg(
    name: &str,
    args: &[XdmSequence],
    doc: &XmlXPathDocument<'_>,
    budget: &corexml_xpath::XmlXPathExecutionBudget,
    max_s: usize,
) -> Result<Option<ParsedTime>, XmlXPath2Error> {
    let atomics = require_one_arg(name, args)?.atomize(doc, budget, max_s)?;
    let Some(first) = atomics.first() else {
        return Ok(None);
    };
    match first {
        XdmAtomic::Time(t) => parse_time_parts(t).map(Some).ok_or_else(|| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::DynamicError,
                "FORG0001",
                format!("{name}() received invalid xs:time."),
            )
        }),
        XdmAtomic::UntypedAtomic(s) => parse_time_parts(s.as_str()).map(Some).ok_or_else(|| {
            XmlXPath2Error::new(
                XmlXPath2FailureKind::DynamicError,
                "FORG0001",
                format!("{name}() received invalid xs:time."),
            )
        }),
        _ => Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::TypeError,
            "XPTY0004",
            format!("{name}() expects an xs:time argument."),
        )),
    }
}

fn extract_target_tz_arg(
    arg: Option<&XdmSequence>,
    implicit_tz_minutes: i32,
    doc: &XmlXPathDocument<'_>,
    budget: &corexml_xpath::XmlXPathExecutionBudget,
    max_s: usize,
) -> Result<Option<i16>, XmlXPath2Error> {
    let Some(seq) = arg else {
        return Ok(Some(implicit_tz_minutes.clamp(-840, 840) as i16));
    };
    let atomics = seq.atomize(doc, budget, max_s)?;
    let Some(first) = atomics.first() else {
        return Ok(None);
    };
    let nanos = match first {
        XdmAtomic::DayTimeDuration(ns) => *ns,
        XdmAtomic::Duration(d) => xsd_duration_to_dt_nanos(d),
        _ => {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::TypeError,
                "XPTY0004",
                "Timezone argument must be xs:dayTimeDuration.",
            ));
        }
    };
    let minute_ns: i128 = 60 * 1_000_000_000;
    if nanos % minute_ns != 0 {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FODT0003",
            "Timezone duration must be an integral number of minutes.",
        ));
    }
    let mins = nanos / minute_ns;
    if !(-840..=840).contains(&mins) {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FODT0003",
            "Timezone offset out of range (-PT14H..=PT14H).",
        ));
    }
    Ok(Some(mins as i16))
}

fn tz_minutes_to_seq(offset_minutes: Option<i16>) -> XdmSequence {
    match offset_minutes {
        Some(m) => XdmSequence::atomic(XdmAtomic::DayTimeDuration(
            i128::from(m) * 60 * 1_000_000_000,
        )),
        None => XdmSequence::empty(),
    }
}

fn seconds_decimal(secs: u64, nanos: u32, negative: bool) -> XdmSequence {
    let mut val = (secs as f64) + (f64::from(nanos) / 1_000_000_000.0);
    if negative && val != 0.0 {
        val = -val;
    }
    XdmSequence::atomic(XdmAtomic::Decimal(format_decimal_f64(val)))
}

fn current_datetime_from_state(state: &EvalState<'_>) -> XsdDateTime {
    let unix_secs = state.evaluation_time_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    });
    let tz = state.implicit_timezone_minutes.clamp(-840, 840) as i16;
    utc_nanos_to_datetime(i128::from(unix_secs) * 1_000_000_000, Some(tz))
}

fn resolve_relative_uri(base: &str, rel: &str) -> String {
    if let Some(slash) = base.rfind('/') {
        let prefix = base.get(..=slash).unwrap_or("");
        format!("{prefix}{rel}")
    } else {
        rel.to_owned()
    }
}
