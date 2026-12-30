//! Strict identifier sanitizer and string-literal escaper for untrusted WSDL/XSD names
//! (`WsdlIdentifierSanitizer` port).
//!
//! Guarantees generated Rust modules, types, functions, fields, enum variants, and string
//! literals cannot collide or inject arbitrary Rust code even under adversarial WSDL input.

use std::collections::HashSet;

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "gen", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

const RESERVED_TYPE_PRELUDE: &[&str] = &[
    "Option",
    "Result",
    "String",
    "Vec",
    "Box",
    "Copy",
    "Clone",
    "Send",
    "Sync",
    "Drop",
    "Sized",
    "Default",
    "Debug",
    "Eq",
    "PartialEq",
    "Ord",
    "PartialOrd",
    "Hash",
    "Self",
];

/// Stateless namespace-style helper grouping Rust identifier sanitization and literal escaping
/// functions ported from `WsdlIdentifierSanitizer`.
#[derive(Debug, Clone, Copy)]
pub struct WsdlIdentifierSanitizer;

impl WsdlIdentifierSanitizer {
    /// Sanitizes an arbitrary WSDL/XSD name into a safe UpperCamelCase Rust type identifier.
    #[must_use]
    pub fn sanitize_type_name(raw: &str) -> String {
        sanitize_rust_type_name(raw)
    }

    /// Sanitizes an arbitrary WSDL/XSD name into a safe `snake_case` Rust function identifier.
    #[must_use]
    pub fn sanitize_fn_name(raw: &str) -> String {
        sanitize_rust_fn_name(raw)
    }

    /// Sanitizes an arbitrary WSDL/XSD name into a safe `snake_case` Rust field identifier.
    #[must_use]
    pub fn sanitize_field_name(raw: &str) -> String {
        sanitize_rust_field_name(raw)
    }

    /// Sanitizes an arbitrary WSDL namespace or URI into a safe `snake_case` Rust module name.
    #[must_use]
    pub fn sanitize_module_name(raw: &str, fallback: &str) -> String {
        sanitize_rust_module_name(raw, fallback)
    }

    /// Allocates a collision-free identifier within `used`, appending `_2`, `_3`, ... as needed.
    #[must_use]
    pub fn make_unique(candidate: &str, used: &mut HashSet<String>) -> String {
        make_unique_ident(candidate, used)
    }

    /// Escapes an arbitrary string into a safe double-quoted Rust string literal.
    #[must_use]
    pub fn escape_string_literal(value: &str) -> String {
        escape_rust_string_literal(value)
    }
}

/// Sanitizes an arbitrary WSDL name into a safe UpperCamelCase Rust type identifier.
#[must_use]
pub fn sanitize_rust_type_name(raw: &str) -> String {
    let mut out = String::new();
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap_next {
                out.push(ch.to_ascii_uppercase());
                cap_next = false;
            } else {
                out.push(ch);
            }
        } else {
            cap_next = true;
        }
    }
    if out.is_empty() {
        return "WsdlType".to_owned();
    }
    if out.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        out.insert(0, 'T');
    }
    if RUST_KEYWORDS.contains(&out.as_str()) || RESERVED_TYPE_PRELUDE.contains(&out.as_str()) {
        out.push_str("Type");
    }
    out
}

/// Sanitizes an arbitrary WSDL name into a safe `snake_case` Rust function identifier.
#[must_use]
pub fn sanitize_rust_fn_name(raw: &str) -> String {
    to_snake_ident(raw, "operation")
}

/// Sanitizes an arbitrary WSDL name into a safe `snake_case` Rust field identifier.
#[must_use]
pub fn sanitize_rust_field_name(raw: &str) -> String {
    to_snake_ident(raw, "field")
}

/// Sanitizes an arbitrary WSDL targetNamespace URI or module name into a safe `snake_case`
/// Rust module identifier.
#[must_use]
pub fn sanitize_rust_module_name(raw: &str, fallback: &str) -> String {
    let ident = to_snake_ident(raw, fallback);
    if ident.starts_with("r#") {
        let stripped = ident.trim_start_matches("r#");
        format!("{stripped}_mod")
    } else {
        ident
    }
}

/// Allocates a collision-free Rust identifier within `used`, preserving `r#` raw-ident prefixes
/// cleanly if a numeric suffix (`_2`, `_3`, ...) is appended.
#[must_use]
pub fn make_unique_ident(candidate: &str, used: &mut HashSet<String>) -> String {
    if used.insert(candidate.to_owned()) {
        return candidate.to_owned();
    }
    let base = candidate.strip_prefix("r#").unwrap_or(candidate);
    let mut suffix = 2usize;
    loop {
        let numbered = format!("{base}_{suffix}");
        if used.insert(numbered.clone()) {
            return numbered;
        }
        suffix = suffix.saturating_add(1);
    }
}

/// Escapes an arbitrary string into a safe double-quoted Rust string literal so untrusted WSDL
/// URIs, SOAPActions, or XML schema values can never break out of a string literal.
#[must_use]
pub fn escape_rust_string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(8));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
            }
        }
    }
    out.push('"');
    out
}

pub(crate) fn sanitize_doc_comment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn to_snake_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = true;
    let mut prev_lower = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !prev_sep {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
            prev_lower = false;
        }
    }
    while out.ends_with('_') {
        let _ = out.pop();
    }
    if out.is_empty() {
        return fallback.to_owned();
    }
    if out.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if RUST_KEYWORDS.contains(&out.as_str()) {
        if matches!(out.as_str(), "self" | "Self" | "super" | "crate") {
            out.push_str("_val");
        } else {
            return format!("r#{out}");
        }
    }
    out
}
