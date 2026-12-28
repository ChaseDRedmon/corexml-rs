//! Bounded, linear-time (ReDoS-free) W3C XSD 1.0 pattern regex compiler backed by `regex`.

use regex::{Regex, RegexBuilder};

use crate::error::{XmlSchemaError, XmlSchemaErrorCode};

const MAX_REGEX_COMPILED_BYTES: usize = 2 * 1024 * 1024;

/// Compiles an XSD 1.0 `xs:pattern` into an anchored linear-time [`Regex`].
///
/// Enforces `max_pattern_length` and `max_quantifier_bound` before compilation to prevent
/// memory/time blowups from giant `{n,m}` quantifiers.
pub fn compile_xsd_regex(
    xsd_pattern: &str,
    max_pattern_length: usize,
    max_quantifier_bound: u64,
) -> Result<Regex, XmlSchemaError> {
    if xsd_pattern.len() > max_pattern_length {
        return Err(XmlSchemaError::new(
            XmlSchemaErrorCode::LimitExceeded,
            "XSD pattern exceeds max_pattern_length.",
        ));
    }
    check_quantifier_bounds(xsd_pattern, max_quantifier_bound)?;
    let translated = translate_xsd_pattern(xsd_pattern);
    let anchored = format!("^(?:{translated})$");
    RegexBuilder::new(&anchored)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
        .build()
        .map_err(|_| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Invalid or overly complex XSD pattern regex.",
            )
        })
}

fn check_quantifier_bounds(pattern: &str, max_bound: u64) -> Result<(), XmlSchemaError> {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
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
            let mut end = start;
            while end < bytes.len() && bytes.get(end) != Some(&b'}') {
                end = end.saturating_add(1);
            }
            if end < bytes.len()
                && let Some(body) = pattern.get(start..end)
            {
                let mut parts = body.split(',');
                if let Some(first) = parts.next()
                    && !first.is_empty()
                    && first.bytes().all(|c| c.is_ascii_digit())
                {
                    let n = first.parse::<u64>().map_err(|_| {
                        XmlSchemaError::new(
                            XmlSchemaErrorCode::LimitExceeded,
                            "XSD pattern quantifier exceeds u64 range.",
                        )
                    })?;
                    if n > max_bound {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::LimitExceeded,
                            "XSD pattern quantifier exceeds max_quantifier_bound.",
                        ));
                    }
                    if let Some(second) = parts.next()
                        && !second.is_empty()
                        && second.bytes().all(|c| c.is_ascii_digit())
                    {
                        let m = second.parse::<u64>().map_err(|_| {
                            XmlSchemaError::new(
                                XmlSchemaErrorCode::LimitExceeded,
                                "XSD pattern quantifier exceeds u64 range.",
                            )
                        })?;
                        if m > max_bound {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::LimitExceeded,
                                "XSD pattern quantifier exceeds max_quantifier_bound.",
                            ));
                        }
                    }
                }
                i = end.saturating_add(1);
                continue;
            }
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

/// Translates XSD 1.0 regex syntax (`.`, `\s`, `\S`, `\i`, `\I`, `\c`, `\C`, `\p{Is...}`)
/// into Rust `regex` syntax.
#[must_use]
pub fn translate_xsd_pattern(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len().saturating_add(16));
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0usize;
    let mut in_class = false;

    while let Some(&ch) = chars.get(i) {
        if ch == '\\' {
            let Some(&next) = chars.get(i.saturating_add(1)) else {
                out.push('\\');
                break;
            };
            match next {
                's' => {
                    if in_class {
                        out.push_str(" \t\r\n");
                    } else {
                        out.push_str("[ \t\r\n]");
                    }
                }
                'S' => {
                    if in_class {
                        out.push_str(r"\S");
                    } else {
                        out.push_str("[^ \t\r\n]");
                    }
                }
                'i' => {
                    if in_class {
                        out.push_str(":_A-Za-z");
                    } else {
                        out.push_str("[:_A-Za-z]");
                    }
                }
                'I' => out.push_str("[^:_A-Za-z]"),
                'c' => {
                    if in_class {
                        out.push_str(r"\-.:_A-Za-z0-9");
                    } else {
                        out.push_str(r"[\-.:_A-Za-z0-9]");
                    }
                }
                'C' => out.push_str(r"[^\-.:_A-Za-z0-9]"),
                'd' => out.push_str("[0-9]"),
                'D' => out.push_str("[^0-9]"),
                'p' | 'P' => {
                    if chars.get(i.saturating_add(2)) == Some(&'{') {
                        let mut end = i.saturating_add(3);
                        while end < chars.len() && chars.get(end) != Some(&'}') {
                            end = end.saturating_add(1);
                        }
                        if end < chars.len() {
                            let name: String = chars
                                .get(i.saturating_add(3)..end)
                                .unwrap_or(&[])
                                .iter()
                                .collect();
                            if name == "IsBasicLatin" {
                                if next == 'p' {
                                    out.push_str(if in_class {
                                        r"\x00-\x7F"
                                    } else {
                                        r"[\x00-\x7F]"
                                    });
                                } else {
                                    out.push_str(r"[^\x00-\x7F]");
                                }
                            } else {
                                out.push('\\');
                                out.push(next);
                                out.push('{');
                                out.push_str(&name);
                                out.push('}');
                            }
                            i = end.saturating_add(1);
                            continue;
                        }
                    }
                    out.push('\\');
                    out.push(next);
                }
                _ => {
                    out.push('\\');
                    out.push(next);
                }
            }
            i = i.saturating_add(2);
            continue;
        }
        if ch == '[' {
            in_class = true;
            out.push('[');
        } else if ch == ']' {
            in_class = false;
            out.push(']');
        } else if ch == '.' && !in_class {
            out.push_str(r"[^\r\n]");
        } else {
            out.push(ch);
        }
        i = i.saturating_add(1);
    }
    out
}
