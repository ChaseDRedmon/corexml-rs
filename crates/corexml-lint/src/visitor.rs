//! `syn::visit::Visit` AST analyzer implementing all 40 `corexml-lint` consumer security policy
//! rules with inline suppression (`// corexml-lint: allow(CXMLxxxx)`) and safe autofix spans.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprAssign, ExprCall, ExprLit, ExprMethodCall, ExprPath, ExprStruct,
    FieldValue, ImplItemFn, ItemFn, ItemImpl, ItemMod, Lit, Local, Member, Pat, UseTree,
};

use crate::rules::{
    BANNED_LEGACY_URIS, BANNED_SCHEMATRON_BINDINGS, DEPRECATED_LEGACY_CALLS,
    DEPRECATED_PROFILE_CALLS, LEGACY_CBC_CALLS, LEGACY_CBC_IDENTS, LintDiagnostic, LintError,
    LintFix, LintOptions, LintSeverity, PQ_UPGRADEABLE_CLASSICAL_CALLS, RSA_PKCS1_IDENTS,
    STAGE2_DEPRECATED_ALG_IDENTS, SYNTHETIC_TEST_HELPERS,
};

/// Audits a single Rust source string for CoreXml security policy violations.
pub fn audit_source(
    file_path: &str,
    source: &str,
    options: LintOptions,
) -> Result<Vec<LintDiagnostic>, LintError> {
    let syntax = syn::parse_file(source).map_err(|e| LintError {
        path: file_path.to_owned(),
        // corexml-lint: allow(CXML1016) -- local CLI parser diagnostic, never exposed on wire
        message: format!("Failed to parse Rust source: {e}"),
    })?;
    let line_starts = compute_line_starts(source);
    let lines: Vec<&str> = source.lines().collect();

    let mut visitor = AuditVisitor {
        file: file_path.to_owned(),
        source,
        line_starts,
        lines,
        options,
        in_legacy_crate: file_path.contains("corexml-crypto-legacy"),
        in_lint_rules: file_path.contains("corexml-lint/src/rules.rs")
            || file_path.contains("corexml-lint\\src\\rules.rs"),
        in_core_crate: file_path.contains("corexml-core/src/")
            || file_path.contains("corexml-core\\src\\"),
        in_crypto_crate: file_path.contains("corexml-crypto/src/")
            || file_path.contains("corexml-crypto\\src\\"),
        in_soap_crate: file_path.contains("corexml-soap/src/")
            || file_path.contains("corexml-soap\\src\\"),
        in_saml2_crate: file_path.contains("corexml-saml2/src/")
            || file_path.contains("corexml-saml2\\src\\"),
        in_epub_crate: file_path.contains("corexml-epub/src/")
            || file_path.contains("corexml-epub\\src\\"),
        in_dtd_or_pub_crate: file_path.contains("corexml-dtd-infoset/src/")
            || file_path.contains("corexml-dtd-infoset\\src\\")
            || file_path.contains("corexml-publishing/src/")
            || file_path.contains("corexml-publishing\\src\\"),
        in_localization_crate: file_path.contains("corexml-localization/src/")
            || file_path.contains("corexml-localization\\src\\"),
        in_crypto_provider_crate: is_internal_crypto_provider_file(file_path),
        in_default_impl: false,
        in_scrubbing_wrapper: false,
        has_outer_sig_guard: false,
        scrubbed_locals: HashSet::new(),
        crypto_result_locals: HashSet::new(),
        diagnostics: Vec::new(),
    };
    visitor.visit_file(&syntax);
    Ok(visitor.diagnostics)
}

/// Recursively audits all `.rs` files under `root` (skipping `target/`, and skipping `tests/`
/// and `corexml-fuzz/` unless `options.include_tests` is `true`).
pub fn audit_directory(
    root: &Path,
    options: LintOptions,
) -> Result<Vec<LintDiagnostic>, LintError> {
    let files = collect_rust_files(root, options)?;
    let mut out = Vec::new();
    for file in files {
        let src = fs::read_to_string(&file).map_err(|e| LintError {
            path: file.display().to_string(),
            // corexml-lint: allow(CXML1016) -- local CLI filesystem diagnostic, never exposed on wire
            message: format!("Failed to read file: {e}"),
        })?;
        let mut diags = audit_source(&file.display().to_string(), &src, options)?;
        out.append(&mut diags);
    }
    Ok(out)
}

pub(crate) fn collect_rust_files(
    root: &Path,
    options: LintOptions,
) -> Result<Vec<PathBuf>, LintError> {
    let mut out = Vec::new();
    walk_collect(root, options, &mut out)?;
    Ok(out)
}

fn walk_collect(
    path: &Path,
    options: LintOptions,
    out: &mut Vec<PathBuf>,
) -> Result<(), LintError> {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name == "target" {
            return Ok(());
        }
        if !options.include_tests
            && matches!(name, "tests" | "benches" | "examples" | "corexml-fuzz")
        {
            return Ok(());
        }
    }
    let entries = fs::read_dir(path).map_err(|e| LintError {
        path: path.display().to_string(),
        // corexml-lint: allow(CXML1016) -- local CLI filesystem diagnostic, never exposed on wire
        message: format!("Failed to list directory: {e}"),
    })?;
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        walk_collect(&p, options, out)?;
    }
    Ok(())
}

struct AuditVisitor<'src> {
    file: String,
    source: &'src str,
    line_starts: Vec<usize>,
    lines: Vec<&'src str>,
    options: LintOptions,
    in_legacy_crate: bool,
    in_lint_rules: bool,
    in_core_crate: bool,
    in_crypto_crate: bool,
    in_soap_crate: bool,
    in_saml2_crate: bool,
    in_epub_crate: bool,
    in_dtd_or_pub_crate: bool,
    in_localization_crate: bool,
    in_crypto_provider_crate: bool,
    in_default_impl: bool,
    in_scrubbing_wrapper: bool,
    has_outer_sig_guard: bool,
    scrubbed_locals: HashSet<String>,
    crypto_result_locals: HashSet<String>,
    diagnostics: Vec<LintDiagnostic>,
}

impl AuditVisitor<'_> {
    fn emit(
        &mut self,
        id: &'static str,
        severity: LintSeverity,
        span: proc_macro2::Span,
        message: impl Into<String>,
        help: &'static str,
        fix: Option<LintFix>,
    ) {
        if severity < self.options.min_severity {
            return;
        }
        let start = span.start();
        if is_suppressed(&self.lines, start.line, id) {
            return;
        }
        self.diagnostics.push(LintDiagnostic {
            id,
            severity,
            file: self.file.clone(),
            line: start.line,
            column: start.column.saturating_add(1),
            message: message.into(),
            help,
            fix,
        });
    }

    fn bool_fix(
        &self,
        expr: &Expr,
        replacement: &'static str,
        description: &'static str,
    ) -> Option<LintFix> {
        let (start_byte, end_byte) =
            span_to_byte_range(self.source, &self.line_starts, expr.span())?;
        Some(LintFix {
            start_byte,
            end_byte,
            replacement,
            description,
        })
    }

    fn check_field_or_assign(&mut self, name: &str, expr: &Expr, span: proc_macro2::Span) {
        // CXML1001: zero core resource quotas.
        if matches!(
            name,
            "max_depth"
                | "max_xml_depth"
                | "max_document_bytes"
                | "max_body_bytes"
                | "max_decompressed_bytes"
                | "max_element_depth"
                | "max_include_depth"
                | "max_included_documents"
                | "max_resource_bytes"
                | "max_total_input_bytes"
                | "max_output_bytes"
        ) && extract_u64(expr) == Some(0)
        {
            self.emit(
                "CXML1001",
                LintSeverity::Error,
                span,
                format!("Invalid zero XML quota: `{name}` set to `0`."),
                "Configure a positive, bounded resource quota.",
                None,
            );
            return;
        }

        // CXML6004: zero XML cryptographic resource limits.
        if matches!(
            name,
            "max_references"
                | "max_certificates_in_key_info"
                | "max_transforms_per_reference"
                | "max_candidate_verification_attempts"
        ) && extract_u64(expr) == Some(0)
        {
            self.emit(
                "CXML6004",
                LintSeverity::Error,
                span,
                format!("Invalid zero XML cryptographic limit: `{name}` set to `0`."),
                "Use positive bounded `XmlSecurityLimits` values.",
                None,
            );
            return;
        }

        match name {
            // --- Core ---
            "allow_dtd" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Restore fail-closed `allow_dtd: false`");
                self.emit(
                    "CXML1004",
                    LintSeverity::Error,
                    span,
                    "Unsafe DTD opt-in: `allow_dtd` set to `true`.",
                    "Keep `allow_dtd: false` or isolate legacy DTD handling in `corexml-dtd-infoset`.",
                    fix,
                );
            }
            "enable_dtd_infoset_for_unparsed_entities" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(
                    expr,
                    "false",
                    "Disable DTD infoset opt-in for unparsed entities",
                );
                self.emit(
                    "CXML1004",
                    LintSeverity::Error,
                    span,
                    "Unsafe DTD opt-in: `enable_dtd_infoset_for_unparsed_entities` set to `true`.",
                    "Only enable catalog-jailed DTD infoset processing when unparsed entities are strictly required.",
                    fix,
                );
            }
            "allow_uri_schemes" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(
                    expr,
                    "false",
                    "Restore SSRF guard `allow_uri_schemes: false`",
                );
                self.emit(
                    "CXML1004",
                    LintSeverity::Error,
                    span,
                    "Unsafe external URI-scheme opt-in: `allow_uri_schemes` set to `true`.",
                    "Keep `allow_uri_schemes: false` so XInclude blocks http/https/file SSRF schemes.",
                    fix,
                );
            }
            "allow_internal_subset" if is_bool_lit(expr, true) && !self.in_dtd_or_pub_crate => {
                let fix = self.bool_fix(expr, "false", "Disable internal DTD subset opt-in");
                self.emit(
                    "CXML1004",
                    LintSeverity::Error,
                    span,
                    "Unsafe internal DTD subset opt-in: `allow_internal_subset` set to `true`.",
                    "Keep DTD internal subsets disabled unless processing trusted catalog-jailed DTD profiles.",
                    fix,
                );
            }
            "zero_buffers_on_drop" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(
                    expr,
                    "true",
                    "Restore `zero_buffers_on_drop: true` to scrub sensitive buffers",
                );
                self.emit(
                    "CXML1014",
                    LintSeverity::Warning,
                    span,
                    "Scrubbed buffer opt-out: `zero_buffers_on_drop` set to `false`.",
                    "Keep `zero_buffers_on_drop: true` to prevent cross-request PHI/token leakage.",
                    fix,
                );
            }
            "validate_names"
            | "prevent_breakouts"
            | "reject_processing_instructions"
            | "reject_duplicate_elements"
            | "reject_duplicate_ids"
            | "strict_xsi_nil"
                if is_bool_lit(expr, false) =>
            {
                let fix = self.bool_fix(expr, "true", "Restore fail-closed strictness guard");
                self.emit(
                    "CXML1006",
                    LintSeverity::Warning,
                    span,
                    format!("Weakened XML strictness guard: `{name}` set to `false`."),
                    "Keep strict name, breakout, PI, duplicate-member, and `xsi:nil` guards enabled.",
                    fix,
                );
            }
            "allow_non_finite_floats" | "allow_non_finite" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Reject non-finite NaN/INF floats");
                self.emit(
                    "CXML1006",
                    LintSeverity::Warning,
                    span,
                    format!("Non-finite floating-point opt-in: `{name}` set to `true`."),
                    "Keep non-finite floats disabled for strict RFC 8259 / numeric interoperability.",
                    fix,
                );
            }
            "max_depth" | "max_xml_depth" => {
                if is_max_const(expr)
                    || extract_u64(expr).is_some_and(|v| v > self.options.max_depth_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        format!("Excessive `{name}` quota configured."),
                        "Set a bounded depth quota (<= 256) to prevent stack exhaustion.",
                        None,
                    );
                }
            }
            "max_document_bytes" | "max_body_bytes" | "max_output_bytes" => {
                if is_max_const(expr)
                    || extract_u64(expr).is_some_and(|v| v > self.options.max_bytes_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        format!("Excessive `{name}` quota configured."),
                        "Configure a finite document/body byte cap (<= 64 MiB).",
                        None,
                    );
                }
            }
            "max_elements" | "max_rows" | "max_xpath_steps" if is_max_const(expr) => {
                self.emit(
                    "CXML1013",
                    LintSeverity::Warning,
                    span,
                    format!("Unbounded `{name}` quota (`MAX`) configured."),
                    "Configure a finite element/row/step quota to prevent algorithmic DoS.",
                    None,
                );
            }

            // --- HTTP, JSON, Compression ---
            "allow_legacy_single_byte_charsets" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Disable legacy single-byte HTTP charsets");
                self.emit(
                    "CXML4001",
                    LintSeverity::Warning,
                    span,
                    "Legacy single-byte HTTP charset opt-in enabled.",
                    "Keep strict UTF-8/UTF-16 RFC 7303 charset handling enabled.",
                    fix,
                );
            }
            "reject_duplicate_json_keys" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `reject_duplicate_json_keys: true`");
                self.emit(
                    "CXML4041",
                    LintSeverity::Warning,
                    span,
                    "Duplicate JSON key rejection disabled (`reject_duplicate_json_keys: false`).",
                    "Reject duplicate JSON keys to avoid first-wins vs last-wins differentials.",
                    fix,
                );
            }
            "max_decompressed_bytes" => {
                if is_max_const(expr) {
                    self.emit(
                        "CXML4060",
                        LintSeverity::Warning,
                        span,
                        "Unbounded decompression quota (`MAX`) configured.",
                        "Set a finite `max_decompressed_bytes` limit on untrusted streams.",
                        None,
                    );
                } else if extract_u64(expr).is_some_and(|v| v > self.options.max_decompressed_warn)
                {
                    self.emit(
                        "CXML1013",
                        LintSeverity::Warning,
                        span,
                        "Excessive `max_decompressed_bytes` quota configured.",
                        "Reduce `max_decompressed_bytes` to prevent decompression bomb DoS.",
                        None,
                    );
                }
            }
            "max_zip_compression_ratio" if is_infinity_const(expr) => {
                self.emit(
                    "CXML4060",
                    LintSeverity::Warning,
                    span,
                    "Unbounded ZIP compression ratio (`INFINITY`) configured.",
                    "Configure a finite `max_zip_compression_ratio` to block zip bombs.",
                    None,
                );
            }
            "max_window_log2" => {
                if extract_u64(expr).is_some_and(|v| v > self.options.max_window_log2_warn) {
                    self.emit(
                        "CXML4065",
                        LintSeverity::Warning,
                        span,
                        "Excessive Zstandard `max_window_log2` configured (> 27).",
                        "Cap Zstandard `max_window_log2` at <= 27 (128 MiB) on untrusted streams.",
                        None,
                    );
                }
            }

            // --- SOAP & WS-Security ---
            "allow_rpc_encoded" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Disable legacy RPC/Encoded WSDL binding");
                self.emit(
                    "CXML5001",
                    LintSeverity::Warning,
                    span,
                    "Legacy SOAP RPC/Encoded binding enabled (`allow_rpc_encoded: true`).",
                    "Use Document/Literal SOAP bindings rather than legacy RPC/Encoded.",
                    fix,
                );
            }
            "allow_soap11" if is_bool_lit(expr, true) && !self.in_soap_crate => {
                let fix = self.bool_fix(expr, "false", "Restrict SOAP pipeline to SOAP 1.2");
                self.emit(
                    "CXML5012",
                    LintSeverity::Warning,
                    span,
                    "Legacy SOAP 1.1 opt-in enabled (`allow_soap11: true`).",
                    "Use strict SOAP 1.2 unless SOAP 1.1 + WS-I BSP 1.1 interop is explicitly required.",
                    fix,
                );
            }
            "max_clock_skew_seconds" => {
                if extract_u64(expr).is_some_and(|v| v > self.options.max_clock_skew_warn) {
                    self.emit(
                        "CXML5012",
                        LintSeverity::Warning,
                        span,
                        "Excessive `max_clock_skew_seconds` configured (> 900s).",
                        "Keep WS-Security/SAML clock skew bounded (recommended <= 300s).",
                        None,
                    );
                }
            }
            "replay_cache" if is_none_expr(expr) && !self.in_default_impl => {
                self.emit(
                    "CXML5013",
                    LintSeverity::Warning,
                    span,
                    "Missing replay protection: `replay_cache` set to `None`.",
                    "Supply a shared bounded replay cache on SOAP and SAML 2.0 validators.",
                    None,
                );
            }
            "require_signature" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `require_signature: true`");
                self.emit(
                    "CXML5014",
                    LintSeverity::Warning,
                    span,
                    "Weakened message authentication: `require_signature` set to `false`.",
                    "Require cryptographic signatures on untrusted SOAP/AS4 envelopes.",
                    fix,
                );
            }

            // --- Cryptography ---
            "allow_detached_reference" | "allow_detached_cipher_reference"
                if is_bool_lit(expr, true) && !self.in_crypto_crate && !self.in_epub_crate =>
            {
                let fix = self.bool_fix(expr, "false", "Disable detached XML crypto references");
                self.emit(
                    "CXML6003",
                    LintSeverity::Warning,
                    span,
                    format!("Detached cryptographic reference enabled: `{name}: true`."),
                    "Only enable detached references with an explicit offline resolver and digest allowlist.",
                    fix,
                );
            }
            "allow_whole_document_reference"
                if is_bool_lit(expr, true) && !self.in_crypto_crate =>
            {
                let fix = self.bool_fix(expr, "false", "Disable whole-document XMLDSig reference");
                self.emit(
                    "CXML6003",
                    LintSeverity::Warning,
                    span,
                    "Whole-document signature reference enabled (`allow_whole_document_reference: true`).",
                    "Prefer explicit ID-bound references with `VerifiedXmlSelection` against XSW.",
                    fix,
                );
            }
            "minimum_rsa_key_size_bits" => {
                if let Some(bits) = extract_u64(expr) {
                    if bits < 2048 && !self.in_legacy_crate {
                        self.emit(
                            "CXML9002",
                            LintSeverity::Warning,
                            span,
                            format!("RSA key floor below 2048 bits ({bits})."),
                            "Use at least 3072 bits for strict classical compliance (2048 minimum).",
                            None,
                        );
                    } else if bits < 3072 && !self.in_crypto_provider_crate {
                        self.emit(
                            "CXML9002",
                            LintSeverity::Warning,
                            span,
                            format!(
                                "RSA key floor ({bits} bits) is below the strict classical 3072-bit floor."
                            ),
                            "Use at least 3072 bits for strict classical compliance (NIST IR 8547 / CNSA 2.0).",
                            None,
                        );
                    }
                }
            }
            "allow_legacy_sha1_bit_rot_check" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Disable legacy SHA-1 bit-rot fallback");
                self.emit(
                    "CXML9003",
                    LintSeverity::Warning,
                    span,
                    "Deprecated SHA-1 digest opt-in: `allow_legacy_sha1_bit_rot_check: true`.",
                    "Require SHA-256 or stronger hashes for fixity and integrity checks.",
                    fix,
                );
            }

            // --- Schema, Schematron, XPath2, RELAX NG ---
            "validate_id_constraints" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `validate_id_constraints: true`");
                self.emit(
                    "CXML7008",
                    LintSeverity::Warning,
                    span,
                    "XSD identity-constraint validation disabled (`validate_id_constraints: false`).",
                    "Keep `xs:key`/`xs:keyref`/`xs:unique` validation enabled.",
                    fix,
                );
            }
            "enforce_upa" if is_some_false(expr) => {
                self.emit(
                    "CXML7008",
                    LintSeverity::Warning,
                    span,
                    "XSD Unique Particle Attribution enforcement disabled (`enforce_upa: Some(false)`).",
                    "Keep UPA enforcement enabled for deterministic XSD 1.0 content models.",
                    None,
                );
            }
            "validate_schematron" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `validate_schematron: true`");
                self.emit(
                    "CXML7014",
                    LintSeverity::Warning,
                    span,
                    "ISO Schematron validation disabled (`validate_schematron: false`).",
                    "Keep Schematron business-rule validation enabled.",
                    fix,
                );
            }
            "query_binding" => {
                if let Expr::Lit(ExprLit {
                    lit: Lit::Str(s), ..
                }) = expr
                {
                    let v = s.value();
                    if BANNED_SCHEMATRON_BINDINGS
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(&v))
                    {
                        self.emit(
                            "CXML7014",
                            LintSeverity::Warning,
                            span,
                            format!("Disallowed Schematron XSLT query binding `{v}` configured."),
                            "Use bounded native `xpath2` / `xpath` bindings; `xslt2`/`xslt3` fail closed.",
                            None,
                        );
                    }
                }
            }
            "max_active_derivative_states" | "max_ast_depth" | "max_assertions_evaluated"
                if is_max_const(expr) =>
            {
                self.emit(
                    "CXML7022",
                    LintSeverity::Warning,
                    span,
                    format!("Unbounded query/validation limit `{name}` (`MAX`) configured."),
                    "Use bounded step and derivative-state limits to prevent ReDoS/exponential DoS.",
                    None,
                );
            }

            // --- Containers, SVG, Linking, Path Containment ---
            "allow_external_relationships"
            | "allow_nested_archives"
            | "allow_interleaved_parts"
                if is_bool_lit(expr, true) =>
            {
                let fix = self.bool_fix(expr, "false", "Restore fail-closed ZIP/OPC option");
                self.emit(
                    "CXML8001",
                    LintSeverity::Warning,
                    span,
                    format!("Unsafe ZIP/OPC opt-in: `{name}` set to `true`."),
                    "Keep external OPC relationships, nested archives, and interleaved parts disabled by default.",
                    fix,
                );
            }
            "allow_data_raster_images" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(expr, "false", "Disallow `data:` raster images in SVG");
                self.emit(
                    "CXML8010",
                    LintSeverity::Warning,
                    span,
                    "Weakened SVG sanitizer: `allow_data_raster_images` set to `true`.",
                    "Restrict SVG URIs to local `#id` fragments unless raster data URIs are required.",
                    fix,
                );
            }
            "max_use_depth" | "max_use_expansions" if is_max_const(expr) => {
                self.emit(
                    "CXML8010",
                    LintSeverity::Warning,
                    span,
                    format!("Unbounded SVG `<use>` guard `{name}` (`MAX`) configured."),
                    "Keep finite `<use>` depth and expansion caps against SVG DAG amplification.",
                    None,
                );
            }
            "allow_external_network_links" if is_bool_lit(expr, true) => {
                let fix = self.bool_fix(
                    expr,
                    "false",
                    "Restore fail-closed `allow_external_network_links: false`",
                );
                self.emit(
                    "CXML8030",
                    LintSeverity::Warning,
                    span,
                    "Unsafe external network link opt-in (`allow_external_network_links: true`).",
                    "Keep external NetworkLink resolution disabled by default to prevent SSRF.",
                    fix,
                );
            }
            "allow_file_refs" if is_bool_lit(expr, true) && !self.in_localization_crate => {
                let fix = self.bool_fix(expr, "false", "Disable external file references");
                self.emit(
                    "CXML8202",
                    LintSeverity::Warning,
                    span,
                    "External file reference opt-in (`allow_file_refs: true`).",
                    "Keep file references disabled or confined within a validated build root.",
                    fix,
                );
            }
            "check_filesystem_symlinks" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `check_filesystem_symlinks: true`");
                self.emit(
                    "CXML8202",
                    LintSeverity::Warning,
                    span,
                    "Filesystem symlink containment check disabled (`check_filesystem_symlinks: false`).",
                    "Keep symlink traversal checks enabled to prevent path-confinement escapes.",
                    fix,
                );
            }

            // --- Regulated Messaging & Verticals ---
            "require_success_status" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore `require_success_status: true`");
                self.emit(
                    "CXML8102",
                    LintSeverity::Warning,
                    span,
                    "Weakened SAML 2.0 verification: `require_success_status` set to `false`.",
                    "Require OASIS SAML 2.0 Success status before trusting assertions.",
                    fix,
                );
            }
            "require_nrr_receipt" | "require_compression" if is_bool_lit(expr, false) => {
                let fix = self.bool_fix(expr, "true", "Restore strict AS4 PMode requirement");
                self.emit(
                    "CXML8103",
                    LintSeverity::Warning,
                    span,
                    format!("Weakened AS4 security posture: `{name}` set to `false`."),
                    "Keep AS4 NRR receipt and compression requirements enabled per eDelivery profile.",
                    fix,
                );
            }
            "require_msg_def_idr_match"
            | "validate_character_set"
            | "validate_code_lists"
            | "validate_datetime_timezone"
            | "validate_decimals"
                if is_bool_lit(expr, false) =>
            {
                let fix = self.bool_fix(expr, "true", "Restore ISO 20022 compliance check");
                self.emit(
                    "CXML8104",
                    LintSeverity::Warning,
                    span,
                    format!("ISO 20022 compliance check bypassed: `{name}` set to `false`."),
                    "Keep ISO 20022 MsgDefIdr, charset, code-list, timezone, and decimal checks enabled.",
                    fix,
                );
            }
            "validate_assembly_references"
            | "validate_content_documents"
            | "validate_accessibility_list196"
                if is_bool_lit(expr, false) =>
            {
                let fix = self.bool_fix(expr, "true", "Restore publishing compliance validation");
                self.emit(
                    "CXML8201",
                    LintSeverity::Warning,
                    span,
                    format!("Vertical compliance validation bypassed: `{name}` set to `false`."),
                    "Keep publishing reference, content-document, and accessibility validation enabled.",
                    fix,
                );
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for AuditVisitor<'_> {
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
        let prev_scrubbed = std::mem::take(&mut self.scrubbed_locals);
        let prev_crypto = std::mem::take(&mut self.crypto_result_locals);
        let prev_guard = self.has_outer_sig_guard;
        self.has_outer_sig_guard = block_calls_outer_sig_guard(&node.block);
        visit::visit_item_fn(self, node);
        self.scrubbed_locals = prev_scrubbed;
        self.crypto_result_locals = prev_crypto;
        self.has_outer_sig_guard = prev_guard;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if !self.options.include_tests && (is_cfg_test(&node.attrs) || is_test_attr(&node.attrs)) {
            return;
        }
        let prev_scrubbed = std::mem::take(&mut self.scrubbed_locals);
        let prev_crypto = std::mem::take(&mut self.crypto_result_locals);
        let prev_guard = self.has_outer_sig_guard;
        self.has_outer_sig_guard = block_calls_outer_sig_guard(&node.block);
        visit::visit_impl_item_fn(self, node);
        self.scrubbed_locals = prev_scrubbed;
        self.crypto_result_locals = prev_crypto;
        self.has_outer_sig_guard = prev_guard;
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(ident) = extract_local_ident(&node.pat) {
            if let Some(init) = &node.init {
                let expr = peel_expr(&init.expr);
                if is_crypto_result_expr(expr) {
                    self.crypto_result_locals.insert(ident.clone());
                } else if is_scrubbed_buf_expr(expr) || pat_has_scrubbed_type(&node.pat) {
                    self.scrubbed_locals.insert(ident);
                }
            } else if pat_has_scrubbed_type(&node.pat) {
                self.scrubbed_locals.insert(ident);
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let is_default = node
            .trait_
            .as_ref()
            .is_some_and(|(_, path, _)| path.segments.last().is_some_and(|s| s.ident == "Default"));
        let prev = self.in_default_impl;
        if is_default {
            self.in_default_impl = true;
        }
        visit::visit_item_impl(self, node);
        self.in_default_impl = prev;
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let struct_name = node
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();

        // Detect SOAP 1.1 with bsp11_compliance explicitly disabled in the same struct literal.
        if !self.in_soap_crate {
            let has_soap11 = node.fields.iter().any(|f| {
                matches!(&f.member, Member::Named(id) if id == "allow_soap11")
                    && is_bool_lit(&f.expr, true)
            });
            if has_soap11 {
                for f in &node.fields {
                    if let Member::Named(id) = &f.member
                        && id == "bsp11_compliance"
                        && is_bool_lit(&f.expr, false)
                    {
                        let fix = self.bool_fix(
                            &f.expr,
                            "true",
                            "Restore `bsp11_compliance: true` for SOAP 1.1",
                        );
                        self.emit(
                            "CXML5014",
                            LintSeverity::Warning,
                            id.span(),
                            "SOAP 1.1 enabled with `bsp11_compliance: false`.",
                            "Keep WS-I Basic Security Profile 1.1 compliance enabled when SOAP 1.1 is used.",
                            fix,
                        );
                    }
                }
            }
        }

        // Detect Stage-2 options structs using `..::default()` without explicit profile/replay_cache.
        let is_stage2_opts = matches!(
            struct_name.as_str(),
            "Saml2VerificationOptions"
                | "XuaSamlValidationOptions"
                | "WsSecuritySoapValidationOptions"
                | "SoapAttachmentValidationOptions"
        );
        let skip_rest_default = is_stage2_opts && node.rest.is_some();
        if is_stage2_opts && !self.in_soap_crate && !self.in_saml2_crate && !self.in_default_impl {
            let has_explicit_profile = node.fields.iter().any(|f| {
                matches!(
                    &f.member,
                    Member::Named(id)
                        if id == "signature_profile" || id == "profile" || id == "encryption_profile"
                )
            });
            if node.rest.is_some() && !has_explicit_profile {
                self.emit(
                    "CXML9001",
                    LintSeverity::Warning,
                    node.path.span(),
                    format!(
                        "`{struct_name}` relies on default security profile instead of an explicit profile."
                    ),
                    "Set `signature_profile` / `profile` explicitly (e.g., `strict_classical_v1()` or post-quantum).",
                    None,
                );
            }
            if struct_name == "Saml2VerificationOptions" {
                let has_replay = node
                    .fields
                    .iter()
                    .any(|f| matches!(&f.member, Member::Named(id) if id == "replay_cache"));
                if node.rest.is_some() && !has_replay {
                    self.emit(
                        "CXML8102",
                        LintSeverity::Info,
                        node.path.span(),
                        "`Saml2VerificationOptions` uses process-local `InMemorySaml2ReplayCache` by default.",
                        "Provide a shared distributed replay cache (`replay_cache: Some(...)`) in multi-node SAML 2.0 deployments.",
                        None,
                    );
                }
                for f in &node.fields {
                    if let Member::Named(id) = &f.member
                        && id == "replay_cache"
                        && is_none_expr(&f.expr)
                    {
                        self.emit(
                            "CXML8102",
                            LintSeverity::Warning,
                            id.span(),
                            "SAML 2.0 replay protection disabled (`replay_cache: None`).",
                            "Provide a bounded or distributed replay cache on SAML 2.0 validators.",
                            None,
                        );
                    }
                }
            }
        }

        for f in &node.fields {
            self.visit_field_value(f);
        }
        if !skip_rest_default && let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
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
        let mut enters_scrub_wrapper = false;
        if let Expr::Path(ExprPath { path, .. }) = node.func.as_ref()
            && let Some(seg) = path.segments.last()
        {
            let name = seg.ident.to_string();
            let prev_seg = path
                .segments
                .len()
                .checked_sub(2)
                .and_then(|idx| path.segments.get(idx))
                .map(|s| s.ident.to_string());

            if matches!(
                (prev_seg.as_deref(), name.as_str()),
                (Some("ScrubbedBuf"), "from_vec" | "from_vec_in" | "from")
                    | (Some("ScrubbedString"), "from_string" | "from")
                    | (Some("Zeroizing"), "new")
            ) {
                enters_scrub_wrapper = true;
            }

            const RAW_EXTERNAL_ERROR_VARIANTS: &[&str] = &[
                "Io",
                "Body",
                "Transport",
                "Http",
                "Network",
                "Tls",
                "File",
                "FileIo",
                "Fs",
                "Socket",
                "Stream",
                "System",
                "Os",
            ];
            if prev_seg.as_deref().is_some_and(|p| p.ends_with("Error"))
                && RAW_EXTERNAL_ERROR_VARIANTS.contains(&name.as_str())
            {
                for arg in &node.args {
                    if let Expr::MethodCall(mc) = arg
                        && mc.method == "to_string"
                        && mc.args.is_empty()
                        && let Expr::Path(ExprPath {
                            path: recv_path, ..
                        }) = mc.receiver.as_ref()
                        && let Some(ident) = recv_path.get_ident()
                        && RAW_ERROR_IDENT_NAMES.iter().any(|r| ident == r)
                    {
                        self.emit(
                            "CXML1016",
                            LintSeverity::Warning,
                            mc.span(),
                            "Raw error `.to_string()` passed into external/IO error constructor.",
                            "Emit a constant privacy-safe error message and diagnostic code instead of forwarding inner error text.",
                            None,
                        );
                    }
                }
            }

            if SYNTHETIC_TEST_HELPERS.contains(&name.as_str()) {
                self.emit(
                    "CXML8100",
                    LintSeverity::Error,
                    seg.ident.span(),
                    format!("Synthetic test helper `{name}` used outside test code."),
                    "Use a production RFC 3161 TSA or CRL/OCSP source outside `#[cfg(test)]`.",
                    None,
                );
            } else if !self.in_legacy_crate && DEPRECATED_LEGACY_CALLS.contains(&name.as_str()) {
                self.emit(
                    "CXML9007",
                    LintSeverity::Warning,
                    seg.ident.span(),
                    format!(
                        "Deprecated legacy cryptography API `{name}` scheduled for removal from `corexml-crypto-legacy`."
                    ),
                    "Migrate to `XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption()` or modern `corexml-crypto` AEAD.",
                    None,
                );
            } else if !self.in_legacy_crate
                && !self.has_outer_sig_guard
                && LEGACY_CBC_CALLS.contains(&name.as_str())
            {
                self.emit(
                    "CXML9006",
                    LintSeverity::Warning,
                    seg.ident.span(),
                    format!(
                        "Unauthenticated legacy AES-CBC API `{name}` called without an enclosing outer-signature guard."
                    ),
                    "Call `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(...)` in the enclosing scope or migrate to AES-256-GCM.",
                    None,
                );
            } else if !self.in_crypto_provider_crate
                && DEPRECATED_PROFILE_CALLS.contains(&name.as_str())
            {
                self.emit(
                    "CXML9001",
                    LintSeverity::Warning,
                    seg.ident.span(),
                    format!("Deprecated Stage-2 or legacy security profile constructor `{name}` called."),
                    "Prefer strict classical (`RSA >= 3072`, `P-384+`, `AES-256-GCM`) or post-quantum/transition profiles.",
                    None,
                );
            } else if self.options.enable_pq_hints
                && !self.in_crypto_provider_crate
                && PQ_UPGRADEABLE_CLASSICAL_CALLS.contains(&name.as_str())
            {
                self.emit(
                    "CXML9008",
                    LintSeverity::Info,
                    seg.ident.span(),
                    format!(
                        "Post-quantum or PQ/strict-classical transition preset available for `{name}`."
                    ),
                    "Consider adopting `transition_pq_strict_classical*` or `post_quantum*` / `cnsa20*` presets for NIST IR 8547 / CNSA 2.0 readiness.",
                    None,
                );
            } else if !self.in_soap_crate
                && !self.in_saml2_crate
                && !self.in_default_impl
                && name == "default"
                && let Some(ref ty) = prev_seg
                && matches!(
                    ty.as_str(),
                    "Saml2VerificationOptions"
                        | "XuaSamlValidationOptions"
                        | "WsSecuritySoapValidationOptions"
                        | "SoapAttachmentValidationOptions"
                )
            {
                self.emit(
                    "CXML9001",
                    LintSeverity::Warning,
                    seg.ident.span(),
                    format!(
                        "`{ty}::default()` relies on implicit Stage-2 security profile defaults."
                    ),
                    "Construct with an explicit `signature_profile` / `profile` (e.g., `strict_classical_v1()`).",
                    None,
                );
                if ty == "Saml2VerificationOptions" {
                    self.emit(
                        "CXML8102",
                        LintSeverity::Info,
                        seg.ident.span(),
                        "`Saml2VerificationOptions::default()` uses process-local `InMemorySaml2ReplayCache`.",
                        "Provide a shared distributed replay cache on multi-node SAML 2.0 validators.",
                        None,
                    );
                }
            }
        }
        let prev_wrap = self.in_scrubbing_wrapper;
        if enters_scrub_wrapper {
            self.in_scrubbing_wrapper = true;
        }
        visit::visit_expr_call(self, node);
        self.in_scrubbing_wrapper = prev_wrap;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method_name = node.method.to_string();
        if method_name == "without_replay_cache" {
            self.emit(
                "CXML5013",
                LintSeverity::Warning,
                node.method.span(),
                "Replay protection explicitly disabled via `.without_replay_cache()`.",
                "Retain the default bounded replay cache or supply a shared distributed replay cache in production.",
                None,
            );
        }
        if !self.in_core_crate && method_name == "write_raw_xml" {
            let is_const_lit = node.args.first().is_some_and(|arg| {
                matches!(
                    arg,
                    Expr::Lit(ExprLit {
                        lit: Lit::Str(_),
                        ..
                    })
                )
            });
            if !is_const_lit {
                self.emit(
                    "CXML8020",
                    LintSeverity::Warning,
                    node.method.span(),
                    "Dynamic non-literal input passed to `write_raw_xml` (XML injection risk).",
                    "Use typed breakout-safe writer APIs (`write_start_element`, `write_text`, `write_attribute`) for untrusted data.",
                    None,
                );
            }
        }
        if !self.in_scrubbing_wrapper
            && !self.in_core_crate
            && matches!(
                method_name.as_str(),
                "to_vec" | "to_owned" | "into_bytes" | "into_vec"
            )
        {
            if is_crypto_plaintext_receiver(&node.receiver, &self.crypto_result_locals) {
                self.emit(
                    "CXML6010",
                    LintSeverity::Warning,
                    node.method.span(),
                    "Materializing verified/decrypted XML plaintext into an unzeroed heap buffer.",
                    "Borrow directly or wrap copied bytes in `ScrubbedBuf::from_vec(...)` / `Zeroizing::new(...)`.",
                    None,
                );
            } else if is_scrubbed_buf_receiver(&node.receiver, &self.scrubbed_locals) {
                self.emit(
                    "CXML1015",
                    LintSeverity::Info,
                    node.method.span(),
                    "Materializing an unzeroed copy from a scrubbed XML buffer.",
                    "Borrow via `.as_slice()`/`.as_str()`, stream with `ScrubbedBody`, or wrap in `ScrubbedBuf`/`Zeroizing`.",
                    None,
                );
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if !self.in_legacy_crate
            && let Some(last) = node.path.segments.last()
        {
            let name = last.ident.to_string();
            let prev_seg = node
                .path
                .segments
                .len()
                .checked_sub(2)
                .and_then(|idx| node.path.segments.get(idx))
                .map(|s| s.ident.to_string());

            if name == "RsaSha1"
                || (name == "Sha1"
                    && node.path.segments.iter().any(|s| {
                        s.ident == "XmlDigestAlgorithm" || s.ident == "LegacyDigestAlgorithm"
                    }))
            {
                self.emit(
                    "CXML9003",
                    LintSeverity::Warning,
                    last.ident.span(),
                    format!("Deprecated SHA-1 cryptographic algorithm `{name}` referenced."),
                    "Use SHA-384 or SHA-512 with RSA-PSS, ECDSA P-384+, or ML-DSA.",
                    None,
                );
            } else if !self.in_crypto_provider_crate
                && prev_seg.as_deref() == Some("EcCurve")
                && name == "P256"
            {
                self.emit(
                    "CXML9002",
                    LintSeverity::Warning,
                    last.ident.span(),
                    "NIST P-256 (`EcCurve::P256`) is below the strict classical P-384 floor.",
                    "Migrate to `EcCurve::P384` or `EcCurve::P521` (or ML-DSA/ML-KEM).",
                    None,
                );
            } else if !self.in_crypto_provider_crate
                && STAGE2_DEPRECATED_ALG_IDENTS.contains(&name.as_str())
            {
                self.emit(
                    "CXML9003",
                    LintSeverity::Warning,
                    last.ident.span(),
                    format!("Deprecated Stage-2 classical algorithm `{name}` referenced."),
                    "Migrate to strict classical (`AES-256-GCM`, `P-384+`, `SHA-384/512`) or post-quantum algorithms.",
                    None,
                );
            } else if !self.in_crypto_provider_crate && RSA_PKCS1_IDENTS.contains(&name.as_str()) {
                self.emit(
                    "CXML9005",
                    LintSeverity::Info,
                    last.ident.span(),
                    format!(
                        "RSASSA-PKCS1-v1_5 (`{name}`) referenced; prefer RSA-PSS or ECDSA P-384+."
                    ),
                    "Prefer `RsaPssSha384`/`RsaPssSha512`, `EcdsaP384Sha384`, or `MlDsa65`/`MlDsa87`.",
                    None,
                );
            } else if !self.has_outer_sig_guard && LEGACY_CBC_IDENTS.contains(&name.as_str()) {
                self.emit(
                    "CXML9006",
                    LintSeverity::Warning,
                    last.ident.span(),
                    format!(
                        "Unauthenticated legacy CBC encryption type `{name}` referenced without outer-signature guard."
                    ),
                    "Call `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(...)` in the enclosing scope or migrate to AES-256-GCM.",
                    None,
                );
            }
        }
        visit::visit_expr_path(self, node);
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
                None,
            );
        }
        visit::visit_use_tree(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if !self.in_legacy_crate
            && !self.in_lint_rules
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
                    None,
                );
            }
        }
        visit::visit_expr_lit(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node.path.is_ident("format") && format_macro_interpolates_raw_error(&node.tokens) {
            self.emit(
                "CXML1016",
                LintSeverity::Warning,
                node.span(),
                "Raw error value interpolated into `format!` string.",
                "Emit a constant privacy-safe error message and diagnostic code instead of interpolating inner error text.",
                None,
            );
        }
        visit::visit_macro(self, node);
    }
}

const RAW_ERROR_IDENT_NAMES: &[&str] = &["e", "err", "error", "ex", "io_err", "inner"];

fn format_macro_interpolates_raw_error(tokens: &proc_macro2::TokenStream) -> bool {
    use syn::parse::Parser;
    use syn::punctuated::Punctuated;

    let parser = Punctuated::<Expr, syn::Token![,]>::parse_terminated;
    let Ok(args) = parser.parse2(tokens.clone()) else {
        return false;
    };
    let Some(first) = args.first() else {
        return false;
    };
    let Expr::Lit(ExprLit {
        lit: Lit::Str(fmt_lit),
        ..
    }) = first
    else {
        return false;
    };
    let fmt = fmt_lit.value();
    if format_string_names_raw_error(&fmt) {
        return true;
    }
    if fmt.contains("{}") || fmt.contains("{:?}") || fmt.contains("{:#?}") {
        for arg in args.iter().skip(1) {
            if let Expr::Path(ExprPath { path, .. }) = arg
                && let Some(ident) = path.get_ident()
                && RAW_ERROR_IDENT_NAMES.iter().any(|name| ident == name)
            {
                return true;
            }
        }
    }
    false
}

fn format_string_names_raw_error(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'{' {
            if bytes.get(i.saturating_add(1)) == Some(&b'{') {
                i = i.saturating_add(2);
                continue;
            }
            let start = i.saturating_add(1);
            let mut end = start;
            while end < bytes.len() && bytes.get(end) != Some(&b'}') {
                end = end.saturating_add(1);
            }
            if let Some(placeholder) = fmt.get(start..end) {
                let ident = placeholder.split(':').next().unwrap_or("");
                if RAW_ERROR_IDENT_NAMES.contains(&ident) {
                    return true;
                }
            }
            i = end.saturating_add(1);
        } else {
            i = i.saturating_add(1);
        }
    }
    false
}

fn compute_line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx.saturating_add(1));
        }
    }
    starts
}

fn is_internal_crypto_provider_file(path: &str) -> bool {
    const INTERNAL_PREFIXES: &[&str] = &[
        "corexml-crypto/src/",
        "corexml-crypto\\src\\",
        "corexml-crypto-legacy/src/",
        "corexml-crypto-legacy\\src\\",
        "corexml-saml2/src/",
        "corexml-saml2\\src\\",
        "corexml-as4/src/",
        "corexml-as4\\src\\",
        "corexml-soap/src/",
        "corexml-soap\\src\\",
        "corexml-xades/src/",
        "corexml-xades\\src\\",
        "corexml-iso20022/src/",
        "corexml-iso20022\\src\\",
        "corexml-epub/src/",
        "corexml-epub\\src\\",
        "corexml-imf/src/",
        "corexml-imf\\src\\",
    ];
    INTERNAL_PREFIXES.iter().any(|p| path.contains(p))
}

struct OuterSigGuardFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for OuterSigGuardFinder {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ExprPath { path, .. }) = node.func.as_ref()
            && path
                .segments
                .last()
                .is_some_and(|s| s.ident == "ensure_outer_signature_if_unauthenticated")
        {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.found {
            return;
        }
        if node.method == "ensure_outer_signature_if_unauthenticated" {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn block_calls_outer_sig_guard(block: &syn::Block) -> bool {
    let mut finder = OuterSigGuardFinder { found: false };
    finder.visit_block(block);
    finder.found
}

fn line_col_to_byte(source: &str, line_starts: &[usize], line: usize, col: usize) -> Option<usize> {
    if line == 0 {
        return None;
    }
    let start = *line_starts.get(line.saturating_sub(1))?;
    let tail = source.get(start..)?;
    let mut byte_off = 0usize;
    for (chars_seen, ch) in tail.chars().enumerate() {
        if chars_seen == col {
            return Some(start.saturating_add(byte_off));
        }
        byte_off = byte_off.saturating_add(ch.len_utf8());
    }
    if tail.chars().count() == col {
        Some(start.saturating_add(byte_off))
    } else {
        None
    }
}

fn span_to_byte_range(
    source: &str,
    line_starts: &[usize],
    span: proc_macro2::Span,
) -> Option<(usize, usize)> {
    let s = span.start();
    let e = span.end();
    let start_byte = line_col_to_byte(source, line_starts, s.line, s.column)?;
    let end_byte = line_col_to_byte(source, line_starts, e.line, e.column)?;
    (start_byte <= end_byte && end_byte <= source.len()).then_some((start_byte, end_byte))
}

fn is_suppressed(lines: &[&str], line_1_indexed: usize, rule_id: &str) -> bool {
    if line_1_indexed == 0 {
        return false;
    }
    let cur_idx = line_1_indexed.saturating_sub(1);
    if lines
        .get(cur_idx)
        .is_some_and(|l| line_allows_rule(l, rule_id))
    {
        return true;
    }
    if cur_idx > 0
        && lines
            .get(cur_idx.saturating_sub(1))
            .is_some_and(|l| line_allows_rule(l, rule_id))
    {
        return true;
    }
    false
}

fn line_allows_rule(line: &str, rule_id: &str) -> bool {
    let Some(pos) = line.find("corexml-lint:") else {
        return false;
    };
    let rest = line.get(pos..).unwrap_or("");
    let Some(allow_pos) = rest.find("allow(") else {
        return false;
    };
    let after = rest.get(allow_pos.saturating_add(6)..).unwrap_or("");
    let Some(close) = after.find(')') else {
        return false;
    };
    let list = after.get(..close).unwrap_or("");
    list.split(',').any(|tok| tok.trim() == rule_id)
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

fn is_some_false(expr: &Expr) -> bool {
    if let Expr::Call(call) = expr
        && let Expr::Path(ExprPath { path, .. }) = call.func.as_ref()
        && path.segments.last().is_some_and(|s| s.ident == "Some")
        && call.args.len() == 1
        && let Some(arg) = call.args.first()
    {
        return is_bool_lit(arg, false);
    }
    false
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

fn is_infinity_const(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Path(ExprPath { path, .. })
            if path.segments.last().is_some_and(|s| s.ident == "INFINITY")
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

fn extract_local_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => extract_local_ident(&pt.pat),
        _ => None,
    }
}

fn pat_has_scrubbed_type(pat: &Pat) -> bool {
    let Pat::Type(pt) = pat else {
        return false;
    };
    if let syn::Type::Path(tp) = pt.ty.as_ref()
        && let Some(seg) = tp.path.segments.last()
    {
        return matches!(
            seg.ident.to_string().as_str(),
            "ScrubbedBuf" | "ScrubbedString" | "PooledScrubbedBuf"
        );
    }
    false
}

fn peel_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Try(e) => expr = &e.expr,
            Expr::Await(e) => expr = &e.base,
            Expr::Reference(e) => expr = &e.expr,
            Expr::Group(e) => expr = &e.expr,
            Expr::Paren(e) => expr = &e.expr,
            _ => return expr,
        }
    }
}

fn is_crypto_result_expr(expr: &Expr) -> bool {
    match peel_expr(expr) {
        Expr::Call(call) => {
            if let Expr::Path(ExprPath { path, .. }) = call.func.as_ref()
                && let Some(seg) = path.segments.last()
            {
                return matches!(
                    seg.ident.to_string().as_str(),
                    "verify_xml_signature"
                        | "verify_document_signature"
                        | "verify_xml_signature_with_resources"
                        | "decrypt_xml_document"
                        | "decrypt_xml_element"
                        | "decrypt_detached_binary"
                        | "decrypt_and_verify_assertion"
                );
            }
            false
        }
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "primary_target_xml_utf8"
                | "decrypted_xml_utf8"
                | "verified_xml_utf8"
                | "reconstructed_document_xml_utf8"
        ),
        _ => false,
    }
}

fn is_scrubbed_buf_expr(expr: &Expr) -> bool {
    match peel_expr(expr) {
        Expr::Call(call) => {
            if let Expr::Path(ExprPath { path, .. }) = call.func.as_ref() {
                let last = path.segments.last().map(|s| s.ident.to_string());
                let prev = path
                    .segments
                    .len()
                    .checked_sub(2)
                    .and_then(|idx| path.segments.get(idx))
                    .map(|s| s.ident.to_string());
                if matches!(
                    prev.as_deref(),
                    Some("ScrubbedBuf" | "ScrubbedString" | "ScrubbedBufPool")
                ) {
                    return true;
                }
                return matches!(
                    last.as_deref(),
                    Some(
                        "to_xml_bytes"
                            | "serde_to_xml_bytes"
                            | "encode_http_xml_bytes"
                            | "read_http_xml_body"
                            | "canonicalize_utf8"
                            | "canonicalize_element"
                    )
                );
            }
            false
        }
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "to_utf8_xml" | "checkout" | "take_owned"
        ),
        _ => false,
    }
}

fn is_crypto_plaintext_receiver(expr: &Expr, crypto_locals: &HashSet<String>) -> bool {
    match peel_expr(expr) {
        Expr::Path(ExprPath { path, .. }) => path
            .get_ident()
            .is_some_and(|id| crypto_locals.contains(&id.to_string())),
        Expr::Field(f) => {
            if let Member::Named(id) = &f.member
                && matches!(
                    id.to_string().as_str(),
                    "verified_target_xml_utf8"
                        | "decrypted_xml_utf8"
                        | "decrypted_bytes"
                        | "plaintext"
                )
            {
                return true;
            }
            is_crypto_plaintext_receiver(&f.base, crypto_locals)
        }
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "primary_target_xml_utf8"
                    | "decrypted_xml_utf8"
                    | "verified_xml_utf8"
                    | "reconstructed_document_xml_utf8"
            ) {
                return true;
            }
            if matches!(m.as_str(), "as_slice" | "as_bytes" | "as_str" | "unwrap") {
                return is_crypto_plaintext_receiver(&mc.receiver, crypto_locals);
            }
            false
        }
        _ => false,
    }
}

fn is_scrubbed_buf_receiver(expr: &Expr, scrubbed_locals: &HashSet<String>) -> bool {
    match peel_expr(expr) {
        Expr::Path(ExprPath { path, .. }) => path
            .get_ident()
            .is_some_and(|id| scrubbed_locals.contains(&id.to_string())),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(m.as_str(), "as_slice" | "as_bytes" | "as_str") {
                return is_scrubbed_buf_receiver(&mc.receiver, scrubbed_locals);
            }
            false
        }
        _ => false,
    }
}
