//! `syn::visit::Visit` AST analyzer implementing CoreXml consumer security policy lints.

use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprAssign, ExprCall, ExprLit, ExprPath, FieldValue, ItemFn, ItemMod, Lit,
    Member, UseTree,
};

use crate::rules::{
    BANNED_LEGACY_URIS, LintDiagnostic, LintError, LintOptions, LintSeverity,
    SYNTHETIC_TEST_HELPERS,
};

/// Audits a single Rust source string for CoreXml security policy violations.
pub fn audit_source(
    file_path: &str,
    source: &str,
    options: LintOptions,
) -> Result<Vec<LintDiagnostic>, LintError> {
    let syntax = syn::parse_file(source).map_err(|e| LintError {
        path: file_path.to_owned(),
        message: format!("Failed to parse Rust source: {e}"),
    })?;
    let in_legacy_crate = file_path.contains("corexml-crypto-legacy");
    let mut visitor = AuditVisitor {
        file: file_path.to_owned(),
        options,
        in_legacy_crate,
        diagnostics: Vec::new(),
    };
    visitor.visit_file(&syntax);
    Ok(visitor.diagnostics)
}

/// Recursively audits all `.rs` files under `root` (skipping `target/` directories).
pub fn audit_directory(
    root: &Path,
    options: LintOptions,
) -> Result<Vec<LintDiagnostic>, LintError> {
    let mut out = Vec::new();
    walk_path(root, options, &mut out)?;
    Ok(out)
}

fn walk_path(
    path: &Path,
    options: LintOptions,
    out: &mut Vec<LintDiagnostic>,
) -> Result<(), LintError> {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let src = fs::read_to_string(path).map_err(|e| LintError {
                path: path.display().to_string(),
                message: format!("Failed to read file: {e}"),
            })?;
            let mut diags = audit_source(&path.display().to_string(), &src, options)?;
            out.append(&mut diags);
        }
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    if path.file_name().and_then(|n| n.to_str()) == Some("target") {
        return Ok(());
    }
    let entries = fs::read_dir(path).map_err(|e| LintError {
        path: path.display().to_string(),
        message: format!("Failed to list directory: {e}"),
    })?;
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        walk_path(&p, options, out)?;
    }
    Ok(())
}

struct AuditVisitor {
    file: String,
    options: LintOptions,
    in_legacy_crate: bool,
    diagnostics: Vec<LintDiagnostic>,
}

impl AuditVisitor {
    fn emit(
        &mut self,
        id: &'static str,
        severity: LintSeverity,
        span: proc_macro2::Span,
        message: impl Into<String>,
        help: &'static str,
    ) {
        let start = span.start();
        self.diagnostics.push(LintDiagnostic {
            id,
            severity,
            file: self.file.clone(),
            line: start.line,
            column: start.column.saturating_add(1),
            message: message.into(),
            help,
        });
    }

    fn check_field_or_assign(&mut self, name: &str, expr: &Expr, span: proc_macro2::Span) {
        match name {
            "allow_dtd" if is_bool_lit(expr, true) => {
                self.emit(
                    "CXML1004",
                    LintSeverity::Error,
                    span,
                    "Unsafe DTD opt-in: `allow_dtd` set to `true`.",
                    "Keep `allow_dtd: false` or isolate legacy DTD handling in `corexml-dtd-infoset`.",
                );
            }
            "zero_buffers_on_drop" if is_bool_lit(expr, false) => {
                self.emit(
                    "CXML1014",
                    LintSeverity::Warning,
                    span,
                    "Scrubbed buffer opt-out: `zero_buffers_on_drop` set to `false`.",
                    "Keep `zero_buffers_on_drop: true` to prevent cross-request PHI/token leakage.",
                );
            }
            "allow_external_relationships" | "allow_nested_archives" if is_bool_lit(expr, true) => {
                self.emit(
                    "CXML8001",
                    LintSeverity::Warning,
                    span,
                    format!("Unsafe ZIP/OPC opt-in: `{name}` set to `true`."),
                    "Keep external OPC relationships and nested archives disabled by default.",
                );
            }
            "allow_data_raster_images" if is_bool_lit(expr, true) => {
                self.emit(
                    "CXML8010",
                    LintSeverity::Warning,
                    span,
                    "Weakened SVG sanitizer: `allow_data_raster_images` set to `true`.",
                    "Restrict SVG URIs to local `#id` fragments unless raster data URIs are required.",
                );
            }
            "replay_cache" if is_none_expr(expr) => {
                self.emit(
                    "CXML5013",
                    LintSeverity::Warning,
                    span,
                    "Missing replay protection: `replay_cache` set to `None`.",
                    "Supply a shared bounded replay cache on SOAP and SAML 2.0 validators.",
                );
            }
            "minimum_rsa_key_size_bits" => {
                if let Some(bits) = extract_u64(expr)
                    && bits < 2048
                {
                    self.emit(
                        "CXML9002",
                        LintSeverity::Warning,
                        span,
                        format!("RSA key floor below 2048 bits ({bits})."),
                        "Use at least 3072 bits for strict classical compliance (2048 minimum).",
                    );
                }
            }
            "max_depth" => {
                if is_max_const(expr)
                    || extract_u64(expr).is_some_and(|v| v > self.options.max_depth_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        "Excessive `max_depth` quota configured.",
                        "Set a bounded depth quota (<= 256) to prevent stack exhaustion.",
                    );
                }
            }
            "max_document_bytes" | "max_body_bytes" => {
                if is_max_const(expr)
                    || extract_u64(expr).is_some_and(|v| v > self.options.max_bytes_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        format!("Excessive `{name}` quota configured."),
                        "Configure a finite document/body byte cap (<= 64 MiB).",
                    );
                }
            }
            "max_decompressed_bytes" => {
                if is_max_const(expr) {
                    self.emit(
                        "CXML4060",
                        LintSeverity::Warning,
                        span,
                        "Unbounded decompression quota (`MAX`) configured.",
                        "Set a finite `max_decompressed_bytes` limit on untrusted streams.",
                    );
                } else if extract_u64(expr).is_some_and(|v| v > self.options.max_decompressed_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        "Excessive `max_decompressed_bytes` quota configured.",
                        "Reduce `max_decompressed_bytes` to prevent decompression bomb DoS.",
                    );
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for AuditVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !self.options.include_tests && is_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !self.options.include_tests && (is_cfg_test(&node.attrs) || is_test_attr(&node.attrs)) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_field_value(&mut self, node: &'ast FieldValue) {
        if let Member::Named(ident) = &node.member {
            self.check_field_or_assign(&ident.to_string(), &node.expr, ident.span());
        }
        visit::visit_field_value(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if let Expr::Field(field) = node.left.as_ref()
            && let Member::Named(ident) = &field.member
        {
            self.check_field_or_assign(&ident.to_string(), &node.right, ident.span());
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ExprPath { path, .. }) = node.func.as_ref()
            && let Some(seg) = path.segments.last()
        {
            let name = seg.ident.to_string();
            if SYNTHETIC_TEST_HELPERS.contains(&name.as_str()) {
                self.emit(
                    "CXML8100",
                    LintSeverity::Error,
                    seg.ident.span(),
                    format!("Synthetic test helper `{name}` used outside test code."),
                    "Use a production RFC 3161 TSA or CRL/OCSP source outside `#[cfg(test)]`.",
                );
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_use_tree(&mut self, node: &'ast UseTree) {
        if !self.in_legacy_crate
            && let UseTree::Path(up) = node
            && up.ident == "corexml_crypto_legacy"
        {
            self.emit(
                "CXML9004",
                LintSeverity::Warning,
                up.ident.span(),
                "Dependency on quarantined `corexml_crypto_legacy` crate.",
                "Migrate to `corexml_crypto` classical-strong or post-quantum profiles.",
            );
        }
        visit::visit_use_tree(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if !self.in_legacy_crate
            && let Lit::Str(s) = &node.lit
        {
            let val = s.value();
            if BANNED_LEGACY_URIS.iter().any(|u| *u == val) {
                self.emit(
                    "CXML9009",
                    LintSeverity::Error,
                    s.span(),
                    "Banned legacy XML cryptographic or transform URI literal.",
                    "Remove SHA-1/CBC/RSA-1.5/XPath1/XSLT URIs or isolate inside `corexml-crypto-legacy`.",
                );
            }
        }
        visit::visit_expr_lit(self, node);
    }
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _ = a.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

fn is_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("test"))
}

fn is_bool_lit(expr: &Expr, target: bool) -> bool {
    matches!(expr, Expr::Lit(ExprLit { lit: Lit::Bool(b), .. }) if b.value == target)
}

fn is_none_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Path(ExprPath { path, .. }) if path.is_ident("None"))
}

fn is_max_const(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Path(ExprPath { path, .. })
            if path.segments.last().is_some_and(|s| s.ident == "MAX")
    )
}

fn extract_u64(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(i), ..
        }) => i.base10_parse::<u64>().ok(),
        Expr::Binary(bin) => {
            let l = extract_u64(&bin.left)?;
            let r = extract_u64(&bin.right)?;
            match bin.op {
                syn::BinOp::Mul(_) => l.checked_mul(r),
                syn::BinOp::Add(_) => l.checked_add(r),
                _ => None,
            }
        }
        _ => None,
    }
}
