//! ISO Schematron compiler and bounded SVRL validator.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use corexml_core::Utf8XmlReaderOptions;
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeKind,
    XmlXPathNodeRef, XmlXPathOptions,
};

use crate::binding::{
    SchematronCompiledExpression, SchematronQueryBinding, SchematronQueryScope, XPath1QueryBinding,
};
use crate::error::{SchematronError, SchematronFailureKind};
use crate::options::{SchematronCompilationOptions, SchematronValidationOptions};
use crate::report::{
    SCHEMATRON_NS_URI, SchematronFinding, SchematronFindingKind, SchematronReport,
    SchematronSeverity,
};

/// Compiled, immutable, thread-safe ISO Schematron schema.
#[derive(Debug)]
pub struct SchematronSchema {
    title: Option<String>,
    default_phase: Option<String>,
    query_binding: Arc<dyn SchematronQueryBinding>,
    schema_lets: Vec<CompiledLet>,
    phases: HashMap<String, CompiledPhase>,
    patterns: Vec<CompiledPattern>,
    diagnostics: HashMap<String, Vec<MessagePart>>,
    xpath_options: XmlXPathOptions,
}

#[derive(Debug)]
struct CompiledLet {
    name: String,
    expr: Arc<dyn SchematronCompiledExpression>,
}

#[derive(Debug)]
struct CompiledPhase {
    lets: Vec<CompiledLet>,
    active_pattern_ids: Vec<String>,
}

#[derive(Debug)]
struct CompiledPattern {
    id: Option<String>,
    lets: Vec<CompiledLet>,
    rules: Vec<CompiledRule>,
}

#[derive(Debug)]
struct CompiledRule {
    id: Option<String>,
    context_raw: String,
    context_expr: Arc<dyn SchematronCompiledExpression>,
    lets: Vec<CompiledLet>,
    assertions: Vec<CompiledAssertion>,
}

#[derive(Debug)]
struct CompiledAssertion {
    kind: SchematronFindingKind,
    id: Option<String>,
    role: Option<String>,
    flag: Option<String>,
    test_raw: String,
    test_expr: Arc<dyn SchematronCompiledExpression>,
    diagnostic_ids: Vec<String>,
    message_parts: Vec<MessagePart>,
}

#[derive(Debug)]
enum MessagePart {
    Text(String),
    ValueOf(Arc<dyn SchematronCompiledExpression>),
    Name {
        path_expr: Option<Arc<dyn SchematronCompiledExpression>>,
    },
}

#[derive(Debug, Clone)]
struct RawRule {
    id: Option<String>,
    context: Option<String>,
    extends: Vec<String>,
    lets: Vec<(String, String)>,
    assertions: Vec<RawAssertion>,
}

#[derive(Debug, Clone)]
struct RawAssertion {
    kind: SchematronFindingKind,
    id: Option<String>,
    role: Option<String>,
    flag: Option<String>,
    test: String,
    diagnostic_ids: Vec<String>,
    message_parts: Vec<RawMsgPart>,
}

#[derive(Debug, Clone)]
enum RawMsgPart {
    Text(String),
    ValueOf(String),
    Name(Option<String>),
}

#[derive(Debug, Clone)]
struct RawPattern {
    id: Option<String>,
    is_a: Option<String>,
    params: HashMap<String, String>,
    lets: Vec<(String, String)>,
    rules: Vec<RawRule>,
}

impl SchematronSchema {
    /// Compiles an ISO Schematron schema from UTF-8 XML bytes.
    ///
    /// Rejects DTDs, `xslt`/`xslt2`/`xslt3` bindings, unresolved `<include>` references,
    /// cycles in includes or abstract rules, and enforces all compilation quotas.
    pub fn compile(
        utf8_sch: &[u8],
        options: &SchematronCompilationOptions<'_>,
    ) -> Result<Self, SchematronError> {
        let mut active_includes = HashSet::new();
        let mut raw_schema = RawSchema::default();
        load_schema_doc(utf8_sch, options, 0, &mut active_includes, &mut raw_schema)?;

        // Resolve query binding (fail closed for XSLT and unregistered non-XPath1 bindings).
        let qb_raw = raw_schema.query_binding.as_deref().unwrap_or("");
        let qb_lower = qb_raw.trim().to_ascii_lowercase();
        if matches!(qb_lower.as_str(), "xslt" | "xslt2" | "xslt3") {
            return Err(SchematronError::new(
                SchematronFailureKind::UnsupportedQueryBinding,
                "CXML_SCH_UNSUPPORTED_QUERY_BINDING",
                "XSLT-based ISO Schematron query bindings (xslt/xslt2/xslt3) are disabled for security.",
            ));
        }

        let binding: Arc<dyn SchematronQueryBinding> = match &options.query_binding {
            Some(custom) if custom.supports_query_binding(qb_raw) => Arc::clone(custom),
            _ => {
                let xpath1 = XPath1QueryBinding::new();
                if xpath1.supports_query_binding(qb_raw) {
                    Arc::new(xpath1)
                } else {
                    return Err(SchematronError::new(
                        SchematronFailureKind::UnsupportedQueryBinding,
                        "CXML_SCH_UNSUPPORTED_QUERY_BINDING",
                        "Unsupported ISO Schematron queryBinding; supply a matching SchematronQueryBinding.",
                    ));
                }
            }
        };

        options.xpath_options.validate().map_err(|err| {
            SchematronError::new(
                SchematronFailureKind::InvalidSchema,
                "CXML_SCH_INVALID_OPTIONS",
                err.message,
            )
        })?;

        let mut total_vars = 0usize;
        let mut charge_var = || -> Result<(), SchematronError> {
            total_vars = total_vars.saturating_add(1);
            if total_vars > options.max_variables {
                return Err(SchematronError::new(
                    SchematronFailureKind::LimitExceeded,
                    "CXML_SCH_LIMIT_VARS",
                    "Schema exceeded max_variables.",
                ));
            }
            Ok(())
        };

        // Compile schema-level <let> declarations.
        let mut schema_lets = Vec::with_capacity(raw_schema.lets.len());
        for (name, val) in &raw_schema.lets {
            charge_var()?;
            let expr =
                binding.compile(val, &raw_schema.ns, &options.xpath_options, "schema/let")?;
            schema_lets.push(CompiledLet {
                name: name.clone(),
                expr,
            });
        }

        // Compile diagnostics.
        let mut diagnostics = HashMap::new();
        for (id, parts) in &raw_schema.diagnostics {
            let compiled = compile_msg_parts(
                parts,
                &binding,
                &raw_schema.ns,
                &options.xpath_options,
                None,
                options.max_param_expansion_len,
            )?;
            diagnostics.insert(id.clone(), compiled);
        }

        // Compile patterns (expanding abstract `is-a` patterns & abstract `extends` rules).
        let mut patterns = Vec::new();
        let mut pattern_ids = HashSet::new();
        for raw_pat in &raw_schema.patterns {
            if patterns.len() >= options.max_patterns {
                return Err(SchematronError::new(
                    SchematronFailureKind::LimitExceeded,
                    "CXML_SCH_LIMIT_PATTERNS",
                    "Schema exceeded max_patterns.",
                ));
            }
            let (source_pat, params) = if let Some(ref base_id) = raw_pat.is_a {
                let Some(abs) = raw_schema.abstract_patterns.get(base_id) else {
                    return Err(SchematronError::new(
                        SchematronFailureKind::UnknownPattern,
                        "CXML_SCH_UNKNOWN_ABSTRACT_PATTERN",
                        "Concrete pattern references an unknown abstract pattern.",
                    ));
                };
                (abs, Some(&raw_pat.params))
            } else {
                (raw_pat, None)
            };

            if source_pat.rules.len() > options.max_rules_per_pattern {
                return Err(SchematronError::new(
                    SchematronFailureKind::LimitExceeded,
                    "CXML_SCH_LIMIT_RULES",
                    "Pattern exceeded max_rules_per_pattern.",
                ));
            }

            let mut pat_lets = Vec::new();
            for (name, val) in &source_pat.lets {
                charge_var()?;
                let expanded = substitute_params(val, params, options.max_param_expansion_len)?;
                let expr = binding.compile(
                    &expanded,
                    &raw_schema.ns,
                    &options.xpath_options,
                    "pattern/let",
                )?;
                pat_lets.push(CompiledLet {
                    name: name.clone(),
                    expr,
                });
            }

            let mut compiled_rules = Vec::new();
            for raw_rule in &source_pat.rules {
                let Some(ref raw_ctx) = raw_rule.context else {
                    return Err(SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_CONTEXT",
                        "Concrete Schematron <rule> requires @context.",
                    ));
                };
                let ctx_expanded =
                    substitute_params(raw_ctx, params, options.max_param_expansion_len)?;
                let context_expr = binding.compile_context_pattern(
                    &ctx_expanded,
                    &raw_schema.ns,
                    &options.xpath_options,
                )?;

                let mut flat_lets = Vec::new();
                let mut flat_assertions = Vec::new();
                let mut visiting = HashSet::new();
                flatten_rule(
                    raw_rule,
                    &raw_schema.abstract_rules,
                    0,
                    options.max_abstract_depth,
                    &mut visiting,
                    &mut flat_lets,
                    &mut flat_assertions,
                )?;

                if flat_assertions.len() > options.max_assertions_per_rule {
                    return Err(SchematronError::new(
                        SchematronFailureKind::LimitExceeded,
                        "CXML_SCH_LIMIT_ASSERTIONS",
                        "Rule exceeded max_assertions_per_rule.",
                    ));
                }

                let mut compiled_lets = Vec::with_capacity(flat_lets.len());
                for (name, val) in flat_lets {
                    charge_var()?;
                    let expanded =
                        substitute_params(&val, params, options.max_param_expansion_len)?;
                    let expr = binding.compile(
                        &expanded,
                        &raw_schema.ns,
                        &options.xpath_options,
                        "rule/let",
                    )?;
                    compiled_lets.push(CompiledLet { name, expr });
                }

                let mut compiled_assertions = Vec::with_capacity(flat_assertions.len());
                for ra in flat_assertions {
                    let test_expanded =
                        substitute_params(&ra.test, params, options.max_param_expansion_len)?;
                    let test_expr = binding.compile(
                        &test_expanded,
                        &raw_schema.ns,
                        &options.xpath_options,
                        "assert/@test",
                    )?;
                    let message_parts = compile_msg_parts(
                        &ra.message_parts,
                        &binding,
                        &raw_schema.ns,
                        &options.xpath_options,
                        params,
                        options.max_param_expansion_len,
                    )?;
                    compiled_assertions.push(CompiledAssertion {
                        kind: ra.kind,
                        id: ra.id,
                        role: ra.role,
                        flag: ra.flag,
                        test_raw: test_expanded,
                        test_expr,
                        diagnostic_ids: ra.diagnostic_ids,
                        message_parts,
                    });
                }

                compiled_rules.push(CompiledRule {
                    id: raw_rule.id.clone(),
                    context_raw: ctx_expanded,
                    context_expr,
                    lets: compiled_lets,
                    assertions: compiled_assertions,
                });
            }

            if let Some(ref pid) = raw_pat.id {
                pattern_ids.insert(pid.clone());
            }
            patterns.push(CompiledPattern {
                id: raw_pat.id.clone(),
                lets: pat_lets,
                rules: compiled_rules,
            });
        }

        // Compile phases and verify referenced active pattern IDs exist.
        let mut phases = HashMap::new();
        for (pid, (raw_lets, active_ids)) in &raw_schema.phases {
            let mut compiled_lets = Vec::with_capacity(raw_lets.len());
            for (name, val) in raw_lets {
                charge_var()?;
                let expr =
                    binding.compile(val, &raw_schema.ns, &options.xpath_options, "phase/let")?;
                compiled_lets.push(CompiledLet {
                    name: name.clone(),
                    expr,
                });
            }
            for act in active_ids {
                if !pattern_ids.contains(act) {
                    return Err(SchematronError::new(
                        SchematronFailureKind::UnknownPattern,
                        "CXML_SCH_UNKNOWN_PATTERN",
                        "Phase <active> references an unknown pattern ID.",
                    ));
                }
            }
            phases.insert(
                pid.clone(),
                CompiledPhase {
                    lets: compiled_lets,
                    active_pattern_ids: active_ids.clone(),
                },
            );
        }

        Ok(Self {
            title: raw_schema.title,
            default_phase: raw_schema.default_phase,
            query_binding: binding,
            schema_lets,
            phases,
            patterns,
            diagnostics,
            xpath_options: options.xpath_options,
        })
    }

    /// Convenience wrapper compiling a schema from a UTF-8 string slice.
    pub fn compile_str(
        sch_xml: &str,
        options: &SchematronCompilationOptions<'_>,
    ) -> Result<Self, SchematronError> {
        Self::compile(sch_xml.as_bytes(), options)
    }

    /// Validates UTF-8 XML bytes against this compiled schema.
    pub fn validate_bytes(
        &self,
        utf8_xml: &[u8],
        options: &SchematronValidationOptions,
    ) -> Result<SchematronReport, SchematronError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(SchematronError::new(
                SchematronFailureKind::LimitExceeded,
                "CXML_SCH_LIMIT_DOC_BYTES",
                "Instance document exceeds max_document_bytes.",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_document_bytes: options.max_document_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: options.max_document_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(|err| {
            SchematronError::new(
                SchematronFailureKind::SyntaxError,
                "CXML_SCH_INSTANCE_PARSE",
                err.message,
            )
        })?;
        self.validate_document(&doc, options)
    }

    /// Validates a UTF-8 XML string slice against this compiled schema.
    pub fn validate_str(
        &self,
        xml: &str,
        options: &SchematronValidationOptions,
    ) -> Result<SchematronReport, SchematronError> {
        self.validate_bytes(xml.as_bytes(), options)
    }

    /// Validates a pre-parsed [`XmlDocument`] against this compiled schema.
    pub fn validate_document(
        &self,
        doc: &XmlDocument,
        options: &SchematronValidationOptions,
    ) -> Result<SchematronReport, SchematronError> {
        let requested_phase = options.phase.as_deref().unwrap_or("#DEFAULT");
        let resolved_phase = if requested_phase == "#DEFAULT" {
            self.default_phase.as_deref().unwrap_or("#ALL")
        } else {
            requested_phase
        };

        let active_phase = if resolved_phase == "#ALL" {
            None
        } else {
            let Some(p) = self.phases.get(resolved_phase) else {
                return Err(SchematronError::new(
                    SchematronFailureKind::UnknownPhase,
                    "CXML_SCH_UNKNOWN_PHASE",
                    "Requested ISO Schematron phase does not exist.",
                ));
            };
            Some(p)
        };

        let xpath_doc = XmlXPathDocument::from_document(doc);
        let root_node = XmlXPathNodeRef::Node(0);
        let budget = Arc::new(XmlXPathExecutionBudget::new(
            options.max_xpath_steps,
            self.xpath_options.max_total_string_chars,
        ));
        let mut root_scope = self
            .query_binding
            .create_root_scope(options, Arc::clone(&budget));

        for let_decl in &self.schema_lets {
            let val =
                let_decl
                    .expr
                    .evaluate_variable(&xpath_doc, root_node, root_scope.as_ref())?;
            root_scope.set_variable("", &let_decl.name, val);
        }
        if let Some(phase) = active_phase {
            for let_decl in &phase.lets {
                let val =
                    let_decl
                        .expr
                        .evaluate_variable(&xpath_doc, root_node, root_scope.as_ref())?;
                root_scope.set_variable("", &let_decl.name, val);
            }
        }

        let mut findings = Vec::new();
        let mut rules_evaluated = 0u64;
        let mut assertions_evaluated = 0u64;
        let mut truncated = false;

        'patterns: for pattern in &self.patterns {
            if let Some(phase) = active_phase {
                let active = pattern
                    .id
                    .as_ref()
                    .is_some_and(|id| phase.active_pattern_ids.contains(id));
                if !active {
                    continue;
                }
            }

            let mut pat_scope = root_scope.create_child_scope(None);
            for let_decl in &pattern.lets {
                match let_decl
                    .expr
                    .evaluate_variable(&xpath_doc, root_node, pat_scope.as_ref())
                {
                    Ok(val) => pat_scope.set_variable("", &let_decl.name, val),
                    Err(e) if e.kind == SchematronFailureKind::LimitExceeded => {
                        truncated = true;
                        break 'patterns;
                    }
                    Err(e) => return Err(e),
                }
            }

            // ISO Schematron: within a pattern, only the first matching rule fires per node.
            let mut fired_nodes: HashSet<XmlXPathNodeRef> = HashSet::new();
            for rule in &pattern.rules {
                let matched_nodes = match rule.context_expr.evaluate_node_set(
                    &xpath_doc,
                    root_node,
                    pat_scope.as_ref(),
                ) {
                    Ok(ns) => ns,
                    Err(e) if e.kind == SchematronFailureKind::LimitExceeded => {
                        truncated = true;
                        break 'patterns;
                    }
                    Err(e) => return Err(e),
                };

                for node in matched_nodes {
                    if !fired_nodes.insert(node) {
                        continue;
                    }
                    rules_evaluated = rules_evaluated.saturating_add(1);
                    if rules_evaluated > options.max_rules_evaluated {
                        truncated = true;
                        break 'patterns;
                    }

                    let mut rule_scope = pat_scope.create_child_scope(Some(node));
                    for let_decl in &rule.lets {
                        match let_decl
                            .expr
                            .evaluate_variable(&xpath_doc, node, rule_scope.as_ref())
                        {
                            Ok(val) => rule_scope.set_variable("", &let_decl.name, val),
                            Err(e) if e.kind == SchematronFailureKind::LimitExceeded => {
                                truncated = true;
                                break 'patterns;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    for assertion in &rule.assertions {
                        assertions_evaluated = assertions_evaluated.saturating_add(1);
                        if assertions_evaluated > options.max_assertions_evaluated {
                            truncated = true;
                            break 'patterns;
                        }

                        let ok = match assertion.test_expr.evaluate_boolean(
                            &xpath_doc,
                            node,
                            rule_scope.as_ref(),
                        ) {
                            Ok(b) => b,
                            Err(e) if e.kind == SchematronFailureKind::LimitExceeded => {
                                truncated = true;
                                break 'patterns;
                            }
                            Err(e) => return Err(e),
                        };

                        let triggered = match assertion.kind {
                            SchematronFindingKind::FailedAssert => !ok,
                            SchematronFindingKind::SuccessfulReport => ok,
                        };
                        if !triggered {
                            continue;
                        }
                        if findings.len() >= options.max_findings {
                            truncated = true;
                            break 'patterns;
                        }

                        let msg = match render_message(
                            &assertion.message_parts,
                            &assertion.diagnostic_ids,
                            &self.diagnostics,
                            &xpath_doc,
                            node,
                            rule_scope.as_ref(),
                            options.max_message_chars,
                        ) {
                            Ok(m) => m,
                            Err(e) if e.kind == SchematronFailureKind::LimitExceeded => {
                                truncated = true;
                                break 'patterns;
                            }
                            Err(e) => return Err(e),
                        };

                        let severity = SchematronSeverity::from_role_or_flag(
                            assertion.kind,
                            assertion.role.as_deref(),
                            assertion.flag.as_deref(),
                        );
                        let byte_offset = xpath_doc
                            .element_view(node)
                            .map(|el| el.raw_utf8_start_offset());

                        findings.push(SchematronFinding {
                            kind: assertion.kind,
                            severity,
                            phase: resolved_phase.to_owned(),
                            pattern_id: pattern.id.clone(),
                            rule_id: rule.id.clone(),
                            rule_context: rule.context_raw.clone(),
                            assertion_id: assertion.id.clone(),
                            role: assertion.role.clone(),
                            flag: assertion.flag.clone(),
                            test: assertion.test_raw.clone(),
                            location: format_svrl_location(&xpath_doc, node),
                            message: msg,
                            diagnostic_ids: assertion.diagnostic_ids.clone(),
                            byte_offset,
                        });
                    }
                }
            }
        }

        Ok(SchematronReport::new(
            resolved_phase.to_owned(),
            self.title.clone(),
            findings,
            rules_evaluated,
            assertions_evaluated,
            budget.steps_evaluated(),
            truncated,
        ))
    }
}

type RawPhase = (Vec<(String, String)>, Vec<String>);

#[derive(Debug, Default)]
struct RawSchema {
    title: Option<String>,
    default_phase: Option<String>,
    query_binding: Option<String>,
    ns: XmlNamespaceContext,
    lets: Vec<(String, String)>,
    phases: HashMap<String, RawPhase>,
    patterns: Vec<RawPattern>,
    abstract_patterns: HashMap<String, RawPattern>,
    abstract_rules: HashMap<String, RawRule>,
    diagnostics: HashMap<String, Vec<RawMsgPart>>,
}

fn load_schema_doc(
    utf8_sch: &[u8],
    options: &SchematronCompilationOptions<'_>,
    depth: usize,
    active_includes: &mut HashSet<String>,
    out: &mut RawSchema,
) -> Result<(), SchematronError> {
    if depth > options.max_include_depth {
        return Err(SchematronError::new(
            SchematronFailureKind::LimitExceeded,
            "CXML_SCH_LIMIT_INCLUDE_DEPTH",
            "Schematron <include> nesting exceeded max_include_depth.",
        ));
    }
    if utf8_sch.len() > options.max_schema_bytes {
        return Err(SchematronError::new(
            SchematronFailureKind::LimitExceeded,
            "CXML_SCH_LIMIT_SCHEMA_BYTES",
            "Schematron schema exceeded max_schema_bytes.",
        ));
    }
    let doc_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_document_bytes: options.max_schema_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: options.max_schema_bytes,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(utf8_sch, doc_opts).map_err(|err| {
        SchematronError::new(
            SchematronFailureKind::SyntaxError,
            "CXML_SCH_SCHEMA_PARSE",
            err.message,
        )
    })?;
    let root = doc.root();
    if depth == 0 {
        if root.namespace_uri() != SCHEMATRON_NS_URI || root.local_name() != "schema" {
            return Err(SchematronError::new(
                SchematronFailureKind::InvalidSchema,
                "CXML_SCH_INVALID_ROOT",
                "Expected ISO Schematron <schema> root element.",
            ));
        }
        out.query_binding = root.attribute("queryBinding", "").map(str::to_owned);
        out.default_phase = root.attribute("defaultPhase", "").map(str::to_owned);
    }

    collect_children(root, options, depth, active_includes, out)
}

fn collect_children(
    container: XmlElementView<'_>,
    options: &SchematronCompilationOptions<'_>,
    depth: usize,
    active_includes: &mut HashSet<String>,
    out: &mut RawSchema,
) -> Result<(), SchematronError> {
    for child in container.child_elements() {
        if child.namespace_uri() != SCHEMATRON_NS_URI {
            continue;
        }
        match child.local_name() {
            "title" if out.title.is_none() => {
                out.title = Some(child.inner_text().trim().to_owned());
            }
            "ns" => {
                let prefix = child.attribute("prefix", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<ns> requires @prefix.",
                    )
                })?;
                let uri = child.attribute("uri", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<ns> requires @uri.",
                    )
                })?;
                out.ns.add_namespace(prefix, uri).map_err(|err| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_INVALID_NS",
                        err.message,
                    )
                })?;
            }
            "let" => {
                out.lets.push(parse_let(child)?);
            }
            "include" => {
                let href = child.attribute("href", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<include> requires @href.",
                    )
                })?;
                if !active_includes.insert(href.to_owned()) {
                    return Err(SchematronError::new(
                        SchematronFailureKind::CycleDetected,
                        "CXML_SCH_INCLUDE_CYCLE",
                        "Cycle detected in Schematron <include> graph.",
                    ));
                }
                let resolver = options.include_resolver.ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::UnresolvedInclude,
                        "CXML_SCH_UNRESOLVED_INCLUDE",
                        "Schematron <include> encountered without an offline include resolver.",
                    )
                })?;
                let included = resolver.resolve_include(href).ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::UnresolvedInclude,
                        "CXML_SCH_UNRESOLVED_INCLUDE",
                        "Failed to resolve Schematron <include> offline.",
                    )
                })?;
                let res = load_schema_doc(
                    included.as_slice(),
                    options,
                    depth.saturating_add(1),
                    active_includes,
                    out,
                );
                active_includes.remove(href);
                res?;
            }
            "phase" => {
                let id = child.attribute("id", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<phase> requires @id.",
                    )
                })?;
                let mut lets = Vec::new();
                let mut active = Vec::new();
                for sub in child.child_elements() {
                    if sub.namespace_uri() != SCHEMATRON_NS_URI {
                        continue;
                    }
                    match sub.local_name() {
                        "let" => lets.push(parse_let(sub)?),
                        "active" => {
                            let pat = sub.attribute("pattern", "").ok_or_else(|| {
                                SchematronError::new(
                                    SchematronFailureKind::InvalidSchema,
                                    "CXML_SCH_MISSING_ATTR",
                                    "<active> requires @pattern.",
                                )
                            })?;
                            active.push(pat.to_owned());
                        }
                        _ => {}
                    }
                }
                out.phases.insert(id.to_owned(), (lets, active));
            }
            "pattern" => {
                let pat = parse_pattern(child, out)?;
                let is_abs = child.attribute("abstract", "") == Some("true");
                if is_abs {
                    let id = pat.id.clone().ok_or_else(|| {
                        SchematronError::new(
                            SchematronFailureKind::InvalidSchema,
                            "CXML_SCH_MISSING_ATTR",
                            "Abstract <pattern> requires @id.",
                        )
                    })?;
                    out.abstract_patterns.insert(id, pat);
                } else {
                    out.patterns.push(pat);
                }
            }
            "diagnostics" => {
                for diag in child.child_elements() {
                    if diag.namespace_uri() == SCHEMATRON_NS_URI
                        && diag.local_name() == "diagnostic"
                        && let Some(id) = diag.attribute("id", "")
                    {
                        out.diagnostics
                            .insert(id.to_owned(), parse_message_parts(diag));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_let(elem: XmlElementView<'_>) -> Result<(String, String), SchematronError> {
    let name = elem.attribute("name", "").ok_or_else(|| {
        SchematronError::new(
            SchematronFailureKind::InvalidSchema,
            "CXML_SCH_MISSING_ATTR",
            "<let> requires @name.",
        )
    })?;
    let val = elem.attribute("value", "").ok_or_else(|| {
        SchematronError::new(
            SchematronFailureKind::InvalidSchema,
            "CXML_SCH_MISSING_ATTR",
            "<let> requires @value.",
        )
    })?;
    Ok((name.to_owned(), val.to_owned()))
}

fn parse_pattern(
    elem: XmlElementView<'_>,
    out: &mut RawSchema,
) -> Result<RawPattern, SchematronError> {
    let id = elem.attribute("id", "").map(str::to_owned);
    let is_a = elem.attribute("is-a", "").map(str::to_owned);
    let mut params = HashMap::new();
    let mut lets = Vec::new();
    let mut rules = Vec::new();

    for sub in elem.child_elements() {
        if sub.namespace_uri() != SCHEMATRON_NS_URI {
            continue;
        }
        match sub.local_name() {
            "param" => {
                let name = sub.attribute("name", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<param> requires @name.",
                    )
                })?;
                let value = sub.attribute("value", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<param> requires @value.",
                    )
                })?;
                params.insert(name.to_owned(), value.to_owned());
            }
            "let" => lets.push(parse_let(sub)?),
            "rule" => {
                let rule = parse_rule(sub)?;
                if sub.attribute("abstract", "") == Some("true") {
                    let rid = rule.id.clone().ok_or_else(|| {
                        SchematronError::new(
                            SchematronFailureKind::InvalidSchema,
                            "CXML_SCH_MISSING_ATTR",
                            "Abstract <rule> requires @id.",
                        )
                    })?;
                    out.abstract_rules.insert(rid, rule);
                } else {
                    rules.push(rule);
                }
            }
            _ => {}
        }
    }

    Ok(RawPattern {
        id,
        is_a,
        params,
        lets,
        rules,
    })
}

fn parse_rule(elem: XmlElementView<'_>) -> Result<RawRule, SchematronError> {
    let id = elem.attribute("id", "").map(str::to_owned);
    let context = elem.attribute("context", "").map(str::to_owned);
    let mut extends = Vec::new();
    let mut lets = Vec::new();
    let mut assertions = Vec::new();

    for sub in elem.child_elements() {
        if sub.namespace_uri() != SCHEMATRON_NS_URI {
            continue;
        }
        match sub.local_name() {
            "extends" => {
                let target = sub.attribute("rule", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<extends> requires @rule.",
                    )
                })?;
                extends.push(target.to_owned());
            }
            "let" => lets.push(parse_let(sub)?),
            "assert" | "report" => {
                let kind = if sub.local_name() == "assert" {
                    SchematronFindingKind::FailedAssert
                } else {
                    SchematronFindingKind::SuccessfulReport
                };
                let test = sub.attribute("test", "").ok_or_else(|| {
                    SchematronError::new(
                        SchematronFailureKind::InvalidSchema,
                        "CXML_SCH_MISSING_ATTR",
                        "<assert>/<report> requires @test.",
                    )
                })?;
                let diag_ids = sub
                    .attribute("diagnostics", "")
                    .map(|d| {
                        d.split([' ', '\t', '\r', '\n'])
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                assertions.push(RawAssertion {
                    kind,
                    id: sub.attribute("id", "").map(str::to_owned),
                    role: sub.attribute("role", "").map(str::to_owned),
                    flag: sub.attribute("flag", "").map(str::to_owned),
                    test: test.to_owned(),
                    diagnostic_ids: diag_ids,
                    message_parts: parse_message_parts(sub),
                });
            }
            _ => {}
        }
    }

    Ok(RawRule {
        id,
        context,
        extends,
        lets,
        assertions,
    })
}

fn parse_message_parts(elem: XmlElementView<'_>) -> Vec<RawMsgPart> {
    let mut parts = Vec::new();
    for child in elem.child_nodes() {
        match child.kind() {
            corexml_dom::XmlDomNodeKind::Text | corexml_dom::XmlDomNodeKind::CData => {
                let text = child.text();
                if !text.is_empty() {
                    parts.push(RawMsgPart::Text(text.to_owned()));
                }
            }
            corexml_dom::XmlDomNodeKind::Element => {
                if let Some(el) = child.as_element()
                    && el.namespace_uri() == SCHEMATRON_NS_URI
                {
                    match el.local_name() {
                        "value-of" => {
                            if let Some(sel) = el.attribute("select", "") {
                                parts.push(RawMsgPart::ValueOf(sel.to_owned()));
                            }
                        }
                        "name" => {
                            parts.push(RawMsgPart::Name(
                                el.attribute("path", "").map(str::to_owned),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    parts
}

fn flatten_rule(
    rule: &RawRule,
    abstract_rules: &HashMap<String, RawRule>,
    depth: usize,
    max_depth: usize,
    visiting: &mut HashSet<String>,
    out_lets: &mut Vec<(String, String)>,
    out_assertions: &mut Vec<RawAssertion>,
) -> Result<(), SchematronError> {
    if depth > max_depth {
        return Err(SchematronError::new(
            SchematronFailureKind::LimitExceeded,
            "CXML_SCH_LIMIT_ABSTRACT_DEPTH",
            "Abstract rule <extends> nesting exceeded max_abstract_depth.",
        ));
    }
    for target in &rule.extends {
        if !visiting.insert(target.clone()) {
            return Err(SchematronError::new(
                SchematronFailureKind::CycleDetected,
                "CXML_SCH_ABSTRACT_CYCLE",
                "Cycle detected in abstract Schematron <extends> graph.",
            ));
        }
        let abs = abstract_rules.get(target).ok_or_else(|| {
            SchematronError::new(
                SchematronFailureKind::UnknownAbstractRule,
                "CXML_SCH_UNKNOWN_ABSTRACT_RULE",
                "Rule <extends> references an unknown abstract rule ID.",
            )
        })?;
        flatten_rule(
            abs,
            abstract_rules,
            depth.saturating_add(1),
            max_depth,
            visiting,
            out_lets,
            out_assertions,
        )?;
        visiting.remove(target);
    }
    out_lets.extend(rule.lets.iter().cloned());
    out_assertions.extend(rule.assertions.iter().cloned());
    Ok(())
}

fn substitute_params(
    input: &str,
    params: Option<&HashMap<String, String>>,
    max_len: usize,
) -> Result<String, SchematronError> {
    let Some(map) = params else {
        return Ok(input.to_owned());
    };
    if map.is_empty() || !input.contains('$') {
        return Ok(input.to_owned());
    }
    let mut out = String::with_capacity(input.len());
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0usize;
    while let Some(&(_, ch)) = chars.get(i) {
        if ch == '$' {
            let mut j = i.saturating_add(1);
            let name_start = chars.get(j).map(|&(b, _)| b).unwrap_or(input.len());
            let mut name_end = name_start;
            while let Some(&(b, c)) = chars.get(j) {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    name_end = b.saturating_add(c.len_utf8());
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            let name = input.get(name_start..name_end).unwrap_or("");
            if let Some(val) = map.get(name) {
                if out.len().saturating_add(val.len()) > max_len {
                    return Err(SchematronError::new(
                        SchematronFailureKind::LimitExceeded,
                        "CXML_SCH_LIMIT_PARAM_EXPANSION",
                        "Abstract pattern parameter substitution exceeded max_param_expansion_len.",
                    ));
                }
                out.push_str(val);
                i = j;
                continue;
            }
        }
        if out.len().saturating_add(ch.len_utf8()) > max_len {
            return Err(SchematronError::new(
                SchematronFailureKind::LimitExceeded,
                "CXML_SCH_LIMIT_PARAM_EXPANSION",
                "Abstract pattern parameter substitution exceeded max_param_expansion_len.",
            ));
        }
        out.push(ch);
        i = i.saturating_add(1);
    }
    Ok(out)
}

fn compile_msg_parts(
    raw: &[RawMsgPart],
    binding: &Arc<dyn SchematronQueryBinding>,
    ns: &XmlNamespaceContext,
    xpath_opts: &XmlXPathOptions,
    params: Option<&HashMap<String, String>>,
    max_param_len: usize,
) -> Result<Vec<MessagePart>, SchematronError> {
    let mut out = Vec::with_capacity(raw.len());
    for part in raw {
        match part {
            RawMsgPart::Text(t) => out.push(MessagePart::Text(t.clone())),
            RawMsgPart::ValueOf(sel) => {
                let expanded = substitute_params(sel, params, max_param_len)?;
                let expr = binding.compile(&expanded, ns, xpath_opts, "value-of/@select")?;
                out.push(MessagePart::ValueOf(expr));
            }
            RawMsgPart::Name(path) => {
                let path_expr = match path {
                    Some(p) => {
                        let expanded = substitute_params(p, params, max_param_len)?;
                        Some(binding.compile(&expanded, ns, xpath_opts, "name/@path")?)
                    }
                    None => None,
                };
                out.push(MessagePart::Name { path_expr });
            }
        }
    }
    Ok(out)
}

fn render_message(
    parts: &[MessagePart],
    diag_ids: &[String],
    diagnostics: &HashMap<String, Vec<MessagePart>>,
    doc: &XmlXPathDocument<'_>,
    node: XmlXPathNodeRef,
    scope: &dyn SchematronQueryScope,
    max_chars: usize,
) -> Result<String, SchematronError> {
    let mut out = String::new();
    append_parts(parts, doc, node, scope, max_chars, &mut out)?;
    for did in diag_ids {
        if let Some(dparts) = diagnostics.get(did) {
            if !out.is_empty() && out.len() < max_chars {
                out.push(' ');
            }
            append_parts(dparts, doc, node, scope, max_chars, &mut out)?;
        }
    }
    Ok(out.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn append_parts(
    parts: &[MessagePart],
    doc: &XmlXPathDocument<'_>,
    node: XmlXPathNodeRef,
    scope: &dyn SchematronQueryScope,
    max_chars: usize,
    out: &mut String,
) -> Result<(), SchematronError> {
    for part in parts {
        if out.len() >= max_chars {
            break;
        }
        let piece = match part {
            MessagePart::Text(t) => t.clone(),
            MessagePart::ValueOf(expr) => expr.evaluate_string(doc, node, scope)?,
            MessagePart::Name { path_expr: None } => doc.qname(node),
            MessagePart::Name {
                path_expr: Some(expr),
            } => {
                let nodes = expr.evaluate_node_set(doc, node, scope)?;
                nodes.first().map(|&n| doc.qname(n)).unwrap_or_default()
            }
        };
        let remaining = max_chars.saturating_sub(out.len());
        if piece.len() <= remaining {
            out.push_str(&piece);
        } else {
            let mut end = remaining;
            while end > 0 && !piece.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            if let Some(slice) = piece.get(..end) {
                out.push_str(slice);
            }
        }
    }
    Ok(())
}

fn format_svrl_location(doc: &XmlXPathDocument<'_>, node: XmlXPathNodeRef) -> String {
    let mut segments = Vec::new();
    let mut cur = Some(node);
    while let Some(n) = cur {
        match doc.node_kind(n) {
            XmlXPathNodeKind::Root => break,
            XmlXPathNodeKind::Attribute => {
                segments.push(format!("@{}", doc.qname(n)));
                cur = doc.parent(n);
            }
            XmlXPathNodeKind::Element => {
                let local = doc.local_name(n);
                let mut pos = 1usize;
                let mut sib = doc.prev_sibling(n);
                while let Some(s) = sib {
                    if doc.node_kind(s) == XmlXPathNodeKind::Element && doc.local_name(s) == local {
                        pos = pos.saturating_add(1);
                    }
                    sib = doc.prev_sibling(s);
                }
                if doc.namespace_uri(n).is_empty() {
                    segments.push(format!("{local}[{pos}]"));
                } else {
                    segments.push(format!("*:{local}[{pos}]"));
                }
                cur = doc.parent(n);
            }
            _ => {
                cur = doc.parent(n);
            }
        }
    }
    if segments.is_empty() {
        return "/".to_owned();
    }
    segments.reverse();
    format!("/{}", segments.join("/"))
}
