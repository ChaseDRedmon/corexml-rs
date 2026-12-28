//! Injection-safe, keyword-escaping Rust stub generator for parsed WSDL 1.1 and WSDL 2.0 graphs.

use std::fmt::Write as _;

use crate::models::{Wsdl11Document, Wsdl20Document, WsdlError, WsdlFailureKind};

/// Options controlling generated Rust stub code.
#[derive(Debug, Clone)]
pub struct WsdlCodegenOptions {
    /// Emit `#[allow(missing_docs)]` module header and doc comments.
    pub emit_doc_comments: bool,
    /// Optional module wrapper name (sanitized before emission).
    pub module_name: Option<String>,
}

impl Default for WsdlCodegenOptions {
    fn default() -> Self {
        Self {
            emit_doc_comments: true,
            module_name: None,
        }
    }
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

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
    if RUST_KEYWORDS.contains(&out.as_str()) {
        out.push_str("Type");
    }
    out
}

/// Sanitizes an arbitrary WSDL name into a safe snake_case Rust function identifier.
#[must_use]
pub fn sanitize_rust_fn_name(raw: &str) -> String {
    to_snake_ident(raw, "operation")
}

/// Sanitizes an arbitrary WSDL name into a safe snake_case Rust field identifier.
#[must_use]
pub fn sanitize_rust_field_name(raw: &str) -> String {
    to_snake_ident(raw, "field")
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
        if out == "self" || out == "Self" || out == "super" || out == "crate" {
            out.push_str("_val");
        } else {
            return format!("r#{out}");
        }
    }
    out
}

/// Generates safe Rust DTO structs, SOAP action constants, and client trait stubs for a WSDL 1.1
/// document.
pub fn generate_wsdl11_rust_stubs(
    doc: &Wsdl11Document,
    options: &WsdlCodegenOptions,
) -> Result<String, WsdlError> {
    let mut out = String::new();
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    if let Some(ref mod_name) = options.module_name {
        let safe = sanitize_rust_fn_name(mod_name);
        writeln!(out, "pub mod {safe} {{").map_err(fmt_err)?;
    }
    if options.emit_doc_comments {
        writeln!(
            out,
            "// Generated offline by corexml-wsdl for targetNamespace: {}",
            sanitize_comment(&doc.target_namespace)
        )
        .map_err(fmt_err)?;
    }

    for msg in &doc.messages {
        let ty = sanitize_rust_type_name(&msg.name);
        writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]").map_err(fmt_err)?;
        writeln!(out, "pub struct {ty} {{").map_err(fmt_err)?;
        for part in &msg.parts {
            let field = sanitize_rust_field_name(&part.name);
            writeln!(out, "    pub {field}: Vec<u8>,").map_err(fmt_err)?;
        }
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    for binding in &doc.bindings {
        for op in &binding.operations {
            if let Some(ref action) = op.soap_action {
                let const_name =
                    sanitize_rust_fn_name(&format!("{}_{}_action", binding.name, op.name))
                        .replace("r#", "")
                        .to_ascii_uppercase();
                writeln!(out, "pub const {const_name}: &str = {:?};", action).map_err(fmt_err)?;
            }
        }
    }

    for pt in &doc.port_types {
        let trait_name = format!("{}Client", sanitize_rust_type_name(&pt.name));
        writeln!(out, "pub trait {trait_name} {{").map_err(fmt_err)?;
        writeln!(out, "    type Error;").map_err(fmt_err)?;
        for op in &pt.operations {
            let fn_name = sanitize_rust_fn_name(&op.name);
            let req = op
                .input_message
                .as_ref()
                .map(|q| sanitize_rust_type_name(&q.local_name))
                .unwrap_or_else(|| "()".to_owned());
            let resp = op
                .output_message
                .as_ref()
                .map(|q| sanitize_rust_type_name(&q.local_name))
                .unwrap_or_else(|| "()".to_owned());
            writeln!(
                out,
                "    fn {fn_name}(&self, req: &{req}) -> Result<{resp}, Self::Error>;"
            )
            .map_err(fmt_err)?;
        }
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    if options.module_name.is_some() {
        writeln!(out, "}}").map_err(fmt_err)?;
    }
    Ok(out)
}

/// Generates safe Rust action constants and client trait stubs for a WSDL 2.0 document.
pub fn generate_wsdl20_rust_stubs(
    doc: &Wsdl20Document,
    options: &WsdlCodegenOptions,
) -> Result<String, WsdlError> {
    let mut out = String::new();
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    if let Some(ref mod_name) = options.module_name {
        let safe = sanitize_rust_fn_name(mod_name);
        writeln!(out, "pub mod {safe} {{").map_err(fmt_err)?;
    }
    if options.emit_doc_comments {
        writeln!(
            out,
            "// Generated offline by corexml-wsdl for targetNamespace: {}",
            sanitize_comment(&doc.target_namespace)
        )
        .map_err(fmt_err)?;
    }
    for iface in &doc.interfaces {
        let trait_name = format!("{}Client", sanitize_rust_type_name(&iface.name));
        writeln!(out, "pub trait {trait_name} {{").map_err(fmt_err)?;
        writeln!(out, "    type Error;").map_err(fmt_err)?;
        for op in &iface.operations {
            let fn_name = sanitize_rust_fn_name(&op.name);
            writeln!(
                out,
                "    fn {fn_name}(&self, req: &[u8]) -> Result<Vec<u8>, Self::Error>;"
            )
            .map_err(fmt_err)?;
        }
        writeln!(out, "}}").map_err(fmt_err)?;
    }
    if options.module_name.is_some() {
        writeln!(out, "}}").map_err(fmt_err)?;
    }
    Ok(out)
}

fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}
