//! RELAX NG compiler, include/externalRef resolution, ISO/IEC 19757-2 §7 restriction checks,
//! and optional ambiguity detection.

use std::collections::{HashMap, HashSet};

use corexml_core::Utf8XmlReader;

use crate::ast::{AstGrammar, AstPattern, CombineMethod, DefineEntry, NameClass, StartEntry};
use crate::compact_parser::parse_rnc_compact;
use crate::datatypes::{CompiledDatatype, validate_value_datatype};
use crate::derivative::validate_with_reader;
use crate::error::{
    RelaxNgDiagnostic, RelaxNgError, RelaxNgErrorCode, RelaxNgSeverity, RelaxNgValidationResult,
};
use crate::options::{
    RelaxNgCompilationOptions, RelaxNgSyntax, RelaxNgValidationOptions, resolve_simple_relative,
};
use crate::xml_parser::parse_rng_xml;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PatId(pub(crate) u32);

#[derive(Debug, Clone)]
pub(crate) enum CompiledNode {
    Empty,
    NotAllowed,
    Text,
    Element {
        name: NameClass,
        content: PatId,
    },
    Attribute {
        name: NameClass,
        content: PatId,
        default_value: Option<String>,
    },
    Group(PatId, PatId),
    Interleave(PatId, PatId),
    Choice(PatId, PatId),
    OneOrMore(PatId),
    List(PatId),
    Data {
        dtype: Box<CompiledDatatype>,
        except: Option<PatId>,
    },
    Value {
        library_uri: String,
        type_name: String,
        value: String,
    },
    Ref(u32),
    After(PatId, PatId),
}

/// Immutable, thread-safe compiled ISO/IEC 19757-2 RELAX NG schema.
#[derive(Debug, Clone)]
pub struct RelaxNgSchema {
    pub(crate) nodes: Vec<CompiledNode>,
    pub(crate) defs: Vec<PatId>,
    pub(crate) start: PatId,
    compile_diagnostics: Vec<RelaxNgDiagnostic>,
}

impl RelaxNgSchema {
    /// Compiles a RELAX NG schema from a UTF-8 string slice using `syntax`.
    pub fn compile_str(
        schema: &str,
        syntax: RelaxNgSyntax,
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_bytes(schema.as_bytes(), syntax, options)
    }

    /// Compiles a RELAX NG schema from UTF-8 bytes using `syntax`.
    pub fn compile_bytes(
        utf8_schema: &[u8],
        syntax: RelaxNgSyntax,
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        let effective = detect_syntax(utf8_schema, syntax);
        let ast = parse_schema_bytes(utf8_schema, effective, options.base_uri.as_deref(), options)?;
        let mut compiler = Compiler::new(options);
        if let Some(ref base) = options.base_uri {
            compiler.include_stack.push(base.clone());
        }
        compiler.doc_count = 1;
        let start = compiler.compile_pattern(&ast, None, 0, 0)?;
        compiler.check_all_restrictions(start)?;
        if options.detect_ambiguity {
            compiler.check_ambiguity(start);
        }
        Ok(Self {
            nodes: compiler.nodes,
            defs: compiler.defs,
            start,
            compile_diagnostics: compiler.diagnostics,
        })
    }

    /// Convenience helper compiling RELAX NG XML syntax (`.rng`).
    pub fn compile_xml_str(
        schema_xml: &str,
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_str(schema_xml, RelaxNgSyntax::Xml, options)
    }

    /// Convenience helper compiling RELAX NG XML syntax bytes (`.rng`).
    pub fn compile_xml_bytes(
        utf8_schema_xml: &[u8],
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_bytes(utf8_schema_xml, RelaxNgSyntax::Xml, options)
    }

    /// Convenience helper compiling RELAX NG Compact syntax (`.rnc`).
    pub fn compile_compact_str(
        schema_compact: &str,
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_str(schema_compact, RelaxNgSyntax::Compact, options)
    }

    /// Convenience helper compiling RELAX NG Compact syntax bytes (`.rnc`).
    pub fn compile_compact_bytes(
        utf8_schema_compact: &[u8],
        options: &RelaxNgCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_bytes(utf8_schema_compact, RelaxNgSyntax::Compact, options)
    }

    /// Returns compile-time warnings (for example, ambiguity diagnostics).
    #[must_use]
    pub fn compile_diagnostics(&self) -> &[RelaxNgDiagnostic] {
        &self.compile_diagnostics
    }

    /// Validates a UTF-8 XML instance string slice.
    #[must_use]
    pub fn validate_str(
        &self,
        xml: &str,
        options: &RelaxNgValidationOptions,
    ) -> RelaxNgValidationResult {
        self.validate_bytes(xml.as_bytes(), options)
    }

    /// Validates UTF-8 XML instance bytes using streaming Brzozowski derivatives.
    #[must_use]
    pub fn validate_bytes(
        &self,
        utf8_xml: &[u8],
        options: &RelaxNgValidationOptions,
    ) -> RelaxNgValidationResult {
        if utf8_xml.len() > options.max_document_bytes {
            return RelaxNgValidationResult {
                is_valid: false,
                diagnostics: vec![RelaxNgDiagnostic {
                    severity: RelaxNgSeverity::Error,
                    error_code: RelaxNgErrorCode::LimitExceeded,
                    message: "XML document exceeds max_document_bytes.".to_owned(),
                    line: 0,
                    column: 0,
                    byte_offset: 0,
                    path: "/".to_owned(),
                    rule: "max_document_bytes".to_owned(),
                }],
                truncated: false,
                defaulted_attributes: Vec::new(),
            };
        }
        let mut reader_opts = options.reader_options;
        reader_opts.allow_dtd = false;
        reader_opts.max_document_bytes = options.max_document_bytes;
        reader_opts.max_depth = options.max_depth;
        let mut reader = match Utf8XmlReader::new(utf8_xml, reader_opts) {
            Ok(r) => r,
            Err(err) => {
                let code = if matches!(
                    err.kind,
                    corexml_core::XmlProcessingFailureKind::MaxSizeExceeded
                        | corexml_core::XmlProcessingFailureKind::MaxDepthExceeded
                ) {
                    RelaxNgErrorCode::LimitExceeded
                } else {
                    RelaxNgErrorCode::XmlSyntaxError
                };
                return RelaxNgValidationResult {
                    is_valid: false,
                    diagnostics: vec![RelaxNgDiagnostic {
                        severity: RelaxNgSeverity::Error,
                        error_code: code,
                        message: err.message.to_owned(),
                        line: err.line,
                        column: err.column,
                        byte_offset: 0,
                        path: "/".to_owned(),
                        rule: "xml-syntax".to_owned(),
                    }],
                    truncated: false,
                    defaulted_attributes: Vec::new(),
                };
            }
        };
        self.validate_reader(&mut reader, options)
    }

    /// Validates an already-constructed streaming [`Utf8XmlReader`].
    #[must_use]
    pub fn validate_reader(
        &self,
        reader: &mut Utf8XmlReader<'_>,
        options: &RelaxNgValidationOptions,
    ) -> RelaxNgValidationResult {
        validate_with_reader(self, reader, options)
    }
}

fn detect_syntax(bytes: &[u8], hint: RelaxNgSyntax) -> RelaxNgSyntax {
    if hint != RelaxNgSyntax::Auto {
        return hint;
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    for &b in stripped {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        return if b == b'<' {
            RelaxNgSyntax::Xml
        } else {
            RelaxNgSyntax::Compact
        };
    }
    RelaxNgSyntax::Xml
}

fn parse_schema_bytes(
    bytes: &[u8],
    syntax: RelaxNgSyntax,
    base_uri: Option<&str>,
    options: &RelaxNgCompilationOptions,
) -> Result<AstPattern, RelaxNgError> {
    if bytes.len() > options.max_schema_bytes {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "RELAX NG schema document exceeds max_schema_bytes.",
        ));
    }
    match syntax {
        RelaxNgSyntax::Xml | RelaxNgSyntax::Auto => parse_rng_xml(
            bytes,
            base_uri,
            options.max_schema_bytes,
            options.max_recursion_depth,
        ),
        RelaxNgSyntax::Compact => {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                RelaxNgError::new(
                    RelaxNgErrorCode::CompactSyntaxError,
                    "RELAX NG Compact schema must be valid UTF-8.",
                )
            })?;
            parse_rnc_compact(
                text,
                base_uri,
                options.max_schema_bytes,
                options.max_recursion_depth,
            )
        }
    }
}

struct GrammarScope {
    defs: HashMap<String, u32>,
    parent: Option<usize>,
}

struct Compiler<'a> {
    options: &'a RelaxNgCompilationOptions,
    nodes: Vec<CompiledNode>,
    defs: Vec<PatId>,
    scopes: Vec<GrammarScope>,
    include_stack: Vec<String>,
    doc_count: usize,
    steps: usize,
    diagnostics: Vec<RelaxNgDiagnostic>,
}

impl<'a> Compiler<'a> {
    fn new(options: &'a RelaxNgCompilationOptions) -> Self {
        let mut compiler = Self {
            options,
            nodes: Vec::new(),
            defs: Vec::new(),
            scopes: Vec::new(),
            include_stack: Vec::new(),
            doc_count: 0,
            steps: 0,
            diagnostics: Vec::new(),
        };
        let _ = compiler.alloc(CompiledNode::Empty);
        let _ = compiler.alloc(CompiledNode::NotAllowed);
        let _ = compiler.alloc(CompiledNode::Text);
        compiler
    }

    fn tick(&mut self) -> Result<(), RelaxNgError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.options.max_pattern_expansion_steps {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG compilation exceeded max_pattern_expansion_steps.",
            ));
        }
        Ok(())
    }

    fn alloc(&mut self, node: CompiledNode) -> Result<PatId, RelaxNgError> {
        if self.nodes.len() >= self.options.max_patterns {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG schema exceeded max_patterns.",
            ));
        }
        let id = PatId(self.nodes.len() as u32);
        self.nodes.push(node);
        Ok(id)
    }

    fn resolve_external_bytes(
        &mut self,
        href: &str,
        base_uri: Option<&str>,
        include_depth: usize,
    ) -> Result<(String, Vec<u8>), RelaxNgError> {
        if include_depth > self.options.max_include_depth {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG include/externalRef depth exceeded max_include_depth.",
            ));
        }
        if self.doc_count >= self.options.max_include_documents {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG schema exceeded max_include_documents.",
            ));
        }
        let resolved_uri = resolve_simple_relative(base_uri, href);
        if self.include_stack.contains(&resolved_uri)
            || self.include_stack.contains(&href.to_owned())
        {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::CyclicReference,
                format!("Cyclic RELAX NG include/externalRef detected for '{href}'."),
            ));
        }
        let Some(resolver) = self.options.resource_resolver.as_ref() else {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::UnresolvedResource,
                format!(
                    "Cannot resolve RELAX NG resource '{href}': no resource resolver configured."
                ),
            ));
        };
        let Some(buf) = resolver.resolve_resource(href, base_uri)? else {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::UnresolvedResource,
                format!("RELAX NG resource '{href}' could not be found."),
            ));
        };
        if buf.len() > self.options.max_schema_bytes {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "Resolved RELAX NG schema resource exceeds max_schema_bytes.",
            ));
        }
        self.doc_count = self.doc_count.saturating_add(1);
        Ok((resolved_uri, buf.as_slice().to_vec()))
    }

    fn resolve_grammar_includes(
        &mut self,
        grammar: &AstGrammar,
        include_depth: usize,
        depth: usize,
    ) -> Result<(Vec<StartEntry>, Vec<DefineEntry>), RelaxNgError> {
        let mut starts = grammar.starts.clone();
        let mut defines = grammar.defines.clone();

        for inc in &grammar.includes {
            let (uri, bytes) = self.resolve_external_bytes(
                &inc.href,
                inc.base_uri.as_deref().or(self.options.base_uri.as_deref()),
                include_depth.saturating_add(1),
            )?;
            let syn = if inc.href.to_ascii_lowercase().ends_with(".rnc") {
                RelaxNgSyntax::Compact
            } else {
                detect_syntax(&bytes, RelaxNgSyntax::Auto)
            };
            self.include_stack.push(uri.clone());
            let parsed = parse_schema_bytes(&bytes, syn, Some(&uri), self.options);
            let sub_res = match parsed {
                Ok(AstPattern::Grammar(sub_g)) => self.resolve_grammar_includes(
                    &sub_g,
                    include_depth.saturating_add(1),
                    depth.saturating_add(1),
                ),
                Ok(_) => Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    format!(
                        "Included RELAX NG schema '{}' must have a grammar root.",
                        inc.href
                    ),
                )),
                Err(e) => Err(e),
            };
            let _ = self.include_stack.pop();
            let (mut inc_starts, mut inc_defs) = sub_res?;

            if !inc.starts.is_empty() {
                inc_starts = inc.starts.clone();
            }
            if !inc.defines.is_empty() {
                let overridden: HashSet<&str> =
                    inc.defines.iter().map(|d| d.name.as_str()).collect();
                inc_defs.retain(|d| !overridden.contains(d.name.as_str()));
                inc_defs.extend(inc.defines.clone());
            }
            // Apply inherited namespace to included patterns if non-empty.
            if !inc.ns.is_empty() {
                for s in &mut inc_starts {
                    apply_default_ns(&mut s.pattern, &inc.ns);
                }
                for d in &mut inc_defs {
                    apply_default_ns(&mut d.pattern, &inc.ns);
                }
            }
            starts.extend(inc_starts);
            defines.extend(inc_defs);
        }

        Ok((starts, defines))
    }

    fn compile_pattern(
        &mut self,
        pat: &AstPattern,
        scope: Option<usize>,
        depth: usize,
        include_depth: usize,
    ) -> Result<PatId, RelaxNgError> {
        self.tick()?;
        if depth > self.options.max_recursion_depth {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG compilation exceeded max_recursion_depth.",
            ));
        }

        match pat {
            AstPattern::Empty => Ok(PatId(0)),
            AstPattern::NotAllowed => Ok(PatId(1)),
            AstPattern::Text => Ok(PatId(2)),
            AstPattern::Element { name, content } => {
                validate_name_class(name, false, false)?;
                let c =
                    self.compile_pattern(content, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Element {
                    name: name.clone(),
                    content: c,
                })
            }
            AstPattern::Attribute {
                name,
                content,
                default_value,
            } => {
                validate_name_class(name, false, false)?;
                let c =
                    self.compile_pattern(content, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Attribute {
                    name: name.clone(),
                    content: c,
                    default_value: default_value.clone(),
                })
            }
            AstPattern::Group(a, b) => {
                let la = self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                let lb = self.compile_pattern(b, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Group(la, lb))
            }
            AstPattern::Interleave(a, b) => {
                let la = self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                let lb = self.compile_pattern(b, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Interleave(la, lb))
            }
            AstPattern::Choice(a, b) => {
                let la = self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                let lb = self.compile_pattern(b, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Choice(la, lb))
            }
            AstPattern::OneOrMore(a) => {
                let inner =
                    self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::OneOrMore(inner))
            }
            AstPattern::ZeroOrMore(a) => {
                let inner =
                    self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                let plus = self.alloc(CompiledNode::OneOrMore(inner))?;
                self.alloc(CompiledNode::Choice(plus, PatId(0)))
            }
            AstPattern::Optional(a) => {
                let inner =
                    self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Choice(inner, PatId(0)))
            }
            AstPattern::Mixed(a) => {
                let inner =
                    self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::Interleave(inner, PatId(2)))
            }
            AstPattern::List(a) => {
                let inner =
                    self.compile_pattern(a, scope, depth.saturating_add(1), include_depth)?;
                self.alloc(CompiledNode::List(inner))
            }
            AstPattern::Data { spec, except } => {
                let dtype = CompiledDatatype::compile(spec, self.options.max_regex_pattern_length)?;
                let ex = match except {
                    Some(e) => Some(self.compile_pattern(
                        e,
                        scope,
                        depth.saturating_add(1),
                        include_depth,
                    )?),
                    None => None,
                };
                self.alloc(CompiledNode::Data {
                    dtype: Box::new(dtype),
                    except: ex,
                })
            }
            AstPattern::Value {
                library_uri,
                type_name,
                value,
            } => {
                validate_value_datatype(library_uri, type_name)?;
                self.alloc(CompiledNode::Value {
                    library_uri: library_uri.clone(),
                    type_name: type_name.clone(),
                    value: value.clone(),
                })
            }
            AstPattern::Ref(name) => {
                let Some(scope_id) = scope else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        format!("Undefined <ref name=\"{name}\"> outside <grammar>."),
                    ));
                };
                let def_idx = self
                    .scopes
                    .get(scope_id)
                    .and_then(|s| s.defs.get(name).copied())
                    .ok_or_else(|| {
                        RelaxNgError::new(
                            RelaxNgErrorCode::SchemaCompileError,
                            format!("Reference to undefined pattern '{name}'."),
                        )
                    })?;
                self.alloc(CompiledNode::Ref(def_idx))
            }
            AstPattern::ParentRef(name) => {
                let Some(parent_id) =
                    scope.and_then(|sid| self.scopes.get(sid).and_then(|s| s.parent))
                else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        format!("Undefined <parentRef name=\"{name}\"> without parent <grammar>."),
                    ));
                };
                let def_idx = self
                    .scopes
                    .get(parent_id)
                    .and_then(|s| s.defs.get(name).copied())
                    .ok_or_else(|| {
                        RelaxNgError::new(
                            RelaxNgErrorCode::SchemaCompileError,
                            format!("Parent reference to undefined pattern '{name}'."),
                        )
                    })?;
                self.alloc(CompiledNode::Ref(def_idx))
            }
            AstPattern::ExternalRef { href, ns, base_uri } => {
                let (uri, bytes) = self.resolve_external_bytes(
                    href,
                    base_uri.as_deref().or(self.options.base_uri.as_deref()),
                    include_depth.saturating_add(1),
                )?;
                let syn = if href.to_ascii_lowercase().ends_with(".rnc") {
                    RelaxNgSyntax::Compact
                } else {
                    detect_syntax(&bytes, RelaxNgSyntax::Auto)
                };
                self.include_stack.push(uri.clone());
                let mut parsed = parse_schema_bytes(&bytes, syn, Some(&uri), self.options);
                if let Ok(ref mut p) = parsed
                    && !ns.is_empty()
                {
                    apply_default_ns(p, ns);
                }
                let res = match parsed {
                    Ok(p) => self.compile_pattern(
                        &p,
                        scope,
                        depth.saturating_add(1),
                        include_depth.saturating_add(1),
                    ),
                    Err(e) => Err(e),
                };
                let _ = self.include_stack.pop();
                res
            }
            AstPattern::Grammar(grammar) => {
                let (starts, defines) =
                    self.resolve_grammar_includes(grammar, include_depth, depth)?;
                if starts.is_empty() {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        "RELAX NG <grammar> must contain a <start> pattern.",
                    ));
                }
                let mut combined_defs: HashMap<String, (Option<CombineMethod>, Vec<AstPattern>)> =
                    HashMap::new();
                for d in defines {
                    let entry = combined_defs
                        .entry(d.name)
                        .or_insert_with(|| (None, Vec::new()));
                    match (entry.0, d.combine) {
                        (None, Some(c)) => entry.0 = Some(c),
                        (Some(existing), Some(c)) if existing != c => {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                "Conflicting combine methods on <define>.",
                            ));
                        }
                        _ => {}
                    }
                    entry.1.push(d.pattern);
                }

                let mut scope_map = HashMap::new();
                let mut ordered_defs: Vec<(u32, Option<CombineMethod>, Vec<AstPattern>)> =
                    Vec::with_capacity(combined_defs.len());
                let mut names: Vec<String> = combined_defs.keys().cloned().collect();
                names.sort();
                for name in names {
                    if let Some((combine, pats)) = combined_defs.remove(&name) {
                        if pats.len() > 1 && combine.is_none() {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                format!("Duplicate <define name=\"{name}\"> requires @combine."),
                            ));
                        }
                        let def_idx = self.defs.len() as u32;
                        self.defs.push(PatId(1));
                        scope_map.insert(name, def_idx);
                        ordered_defs.push((def_idx, combine, pats));
                    }
                }

                let new_scope_id = self.scopes.len();
                self.scopes.push(GrammarScope {
                    defs: scope_map,
                    parent: scope,
                });

                for (def_idx, combine, pats) in ordered_defs {
                    let compiled = self.compile_combined(
                        &pats,
                        combine,
                        Some(new_scope_id),
                        depth.saturating_add(1),
                        include_depth,
                    )?;
                    if let Some(slot) = self.defs.get_mut(def_idx as usize) {
                        *slot = compiled;
                    }
                }

                let mut start_combine: Option<CombineMethod> = None;
                let mut start_pats = Vec::with_capacity(starts.len());
                for s in starts {
                    match (start_combine, s.combine) {
                        (None, Some(c)) => start_combine = Some(c),
                        (Some(existing), Some(c)) if existing != c => {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                "Conflicting combine methods on <start>.",
                            ));
                        }
                        _ => {}
                    }
                    start_pats.push(s.pattern);
                }
                if start_pats.len() > 1 && start_combine.is_none() {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        "Multiple <start> patterns require @combine.",
                    ));
                }
                self.compile_combined(
                    &start_pats,
                    start_combine,
                    Some(new_scope_id),
                    depth.saturating_add(1),
                    include_depth,
                )
            }
        }
    }

    fn compile_combined(
        &mut self,
        pats: &[AstPattern],
        combine: Option<CombineMethod>,
        scope: Option<usize>,
        depth: usize,
        include_depth: usize,
    ) -> Result<PatId, RelaxNgError> {
        let mut iter = pats.iter();
        let Some(first) = iter.next() else {
            return Ok(PatId(1));
        };
        let mut acc = self.compile_pattern(first, scope, depth, include_depth)?;
        for next in iter {
            let rhs = self.compile_pattern(next, scope, depth, include_depth)?;
            acc = match combine.unwrap_or(CombineMethod::Choice) {
                CombineMethod::Choice => self.alloc(CompiledNode::Choice(acc, rhs))?,
                CombineMethod::Interleave => self.alloc(CompiledNode::Interleave(acc, rhs))?,
            };
        }
        Ok(acc)
    }

    fn check_all_restrictions(&mut self, start: PatId) -> Result<(), RelaxNgError> {
        // 1. Check unguarded recursive cycles (ISO/IEC 19757-2 §7.1).
        for def_idx in 0..self.defs.len() {
            let mut active = HashSet::new();
            active.insert(def_idx as u32);
            if let Some(&body) = self.defs.get(def_idx) {
                self.check_unguarded_cycle(body, &mut active, 0)?;
            }
        }

        // 2. Check prohibited contexts (§7.3) starting from root pattern.
        let mut visited_elements = HashSet::new();
        self.check_context(start, CtxFlags::default(), &mut visited_elements, 0)?;
        Ok(())
    }

    fn check_unguarded_cycle(
        &mut self,
        pat: PatId,
        active: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<(), RelaxNgError> {
        self.tick()?;
        if depth > self.options.max_recursion_depth.saturating_mul(2) {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "Exceeded recursion limit while checking §7.1 cycles.",
            ));
        }
        let Some(node) = self.nodes.get(pat.0 as usize).cloned() else {
            return Ok(());
        };
        match node {
            CompiledNode::Element { .. }
            | CompiledNode::Empty
            | CompiledNode::NotAllowed
            | CompiledNode::Text
            | CompiledNode::Value { .. } => Ok(()),
            CompiledNode::Attribute { content, .. }
            | CompiledNode::OneOrMore(content)
            | CompiledNode::List(content) => {
                self.check_unguarded_cycle(content, active, depth.saturating_add(1))
            }
            CompiledNode::Data {
                except: Some(ex), ..
            } => self.check_unguarded_cycle(ex, active, depth.saturating_add(1)),
            CompiledNode::Data { except: None, .. } => Ok(()),
            CompiledNode::Group(a, b)
            | CompiledNode::Interleave(a, b)
            | CompiledNode::Choice(a, b)
            | CompiledNode::After(a, b) => {
                self.check_unguarded_cycle(a, active, depth.saturating_add(1))?;
                self.check_unguarded_cycle(b, active, depth.saturating_add(1))
            }
            CompiledNode::Ref(def_idx) => {
                if !active.insert(def_idx) {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::CyclicReference,
                        "Direct unguarded recursive pattern reference (not enclosed by <element>).",
                    ));
                }
                if let Some(&body) = self.defs.get(def_idx as usize) {
                    self.check_unguarded_cycle(body, active, depth.saturating_add(1))?;
                }
                active.remove(&def_idx);
                Ok(())
            }
        }
    }

    fn check_context(
        &mut self,
        pat: PatId,
        flags: CtxFlags,
        visited_elems: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<(), RelaxNgError> {
        self.tick()?;
        if depth > self.options.max_recursion_depth.saturating_mul(4) {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "Exceeded recursion limit during §7.3 restriction checks.",
            ));
        }
        let Some(node) = self.nodes.get(pat.0 as usize).cloned() else {
            return Ok(());
        };
        match node {
            CompiledNode::Empty | CompiledNode::NotAllowed | CompiledNode::Value { .. } => Ok(()),
            CompiledNode::Text => {
                if flags.in_list || flags.in_data_except {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "<text> is prohibited inside <list> or <data>/<except> (ISO/IEC 19757-2 §7.3).",
                    ));
                }
                Ok(())
            }
            CompiledNode::Element { content, .. } => {
                if flags.in_attribute || flags.in_list || flags.in_data_except {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "<element> is prohibited inside <attribute>, <list>, or <data>/<except> (§7.3).",
                    ));
                }
                if visited_elems.insert(pat.0) {
                    self.check_context(
                        content,
                        CtxFlags::default(),
                        visited_elems,
                        depth.saturating_add(1),
                    )?;
                }
                Ok(())
            }
            CompiledNode::Attribute { name, content, .. } => {
                if flags.in_attribute || flags.in_list || flags.in_data_except {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "<attribute> is prohibited inside <attribute>, <list>, or <data>/<except> (§7.3).",
                    ));
                }
                if flags.in_one_or_more && !name.is_infinite() {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "Finite-name <attribute> is prohibited inside <oneOrMore> (§7.3).",
                    ));
                }
                let next = CtxFlags {
                    in_attribute: true,
                    ..flags
                };
                self.check_context(content, next, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::List(inner) => {
                if flags.in_list || flags.in_data_except {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "<list> is prohibited inside <list> or <data>/<except> (§7.3).",
                    ));
                }
                let next = CtxFlags {
                    in_list: true,
                    ..flags
                };
                self.check_context(inner, next, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::Data {
                except: Some(ex), ..
            } => {
                let next = CtxFlags {
                    in_data_except: true,
                    ..flags
                };
                self.check_context(ex, next, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::Data { except: None, .. } => Ok(()),
            CompiledNode::OneOrMore(inner) => {
                let next = CtxFlags {
                    in_one_or_more: true,
                    ..flags
                };
                self.check_context(inner, next, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::Group(a, b) | CompiledNode::Interleave(a, b) => {
                if matches!(node, CompiledNode::Interleave(..)) && flags.in_list {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::InvalidGrammarRestriction,
                        "<interleave> is prohibited inside <list> (§7.3).",
                    ));
                }
                let mut left_attrs = Vec::new();
                let mut right_attrs = Vec::new();
                self.collect_attr_names(a, &mut left_attrs, &mut HashSet::new());
                self.collect_attr_names(b, &mut right_attrs, &mut HashSet::new());
                for la in &left_attrs {
                    for ra in &right_attrs {
                        if la.intersects(ra) {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::InvalidGrammarRestriction,
                                format!(
                                    "Duplicate/overlapping attribute name classes '{}' and '{}' in group/interleave (§7.3).",
                                    la.describe(),
                                    ra.describe()
                                ),
                            ));
                        }
                    }
                }
                self.check_context(a, flags, visited_elems, depth.saturating_add(1))?;
                self.check_context(b, flags, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::Choice(a, b) | CompiledNode::After(a, b) => {
                self.check_context(a, flags, visited_elems, depth.saturating_add(1))?;
                self.check_context(b, flags, visited_elems, depth.saturating_add(1))
            }
            CompiledNode::Ref(def_idx) => {
                if let Some(&body) = self.defs.get(def_idx as usize) {
                    self.check_context(body, flags, visited_elems, depth.saturating_add(1))?;
                }
                Ok(())
            }
        }
    }

    fn collect_attr_names(&self, pat: PatId, out: &mut Vec<NameClass>, seen: &mut HashSet<u32>) {
        if !seen.insert(pat.0) {
            return;
        }
        let Some(node) = self.nodes.get(pat.0 as usize) else {
            return;
        };
        match node {
            CompiledNode::Attribute { name, .. } => out.push(name.clone()),
            CompiledNode::Group(a, b)
            | CompiledNode::Interleave(a, b)
            | CompiledNode::Choice(a, b) => {
                self.collect_attr_names(*a, out, seen);
                self.collect_attr_names(*b, out, seen);
            }
            CompiledNode::OneOrMore(inner) => self.collect_attr_names(*inner, out, seen),
            CompiledNode::Ref(def_idx) => {
                if let Some(&body) = self.defs.get(*def_idx as usize) {
                    self.collect_attr_names(body, out, seen);
                }
            }
            _ => {}
        }
    }

    fn collect_first_elements(
        &self,
        pat: PatId,
        out: &mut Vec<NameClass>,
        seen: &mut HashSet<u32>,
    ) {
        if !seen.insert(pat.0) {
            return;
        }
        let Some(node) = self.nodes.get(pat.0 as usize) else {
            return;
        };
        match node {
            CompiledNode::Element { name, .. } => out.push(name.clone()),
            CompiledNode::Group(a, b) => {
                self.collect_first_elements(*a, out, seen);
                if self.is_nullable_compile(*a, &mut HashSet::new()) {
                    self.collect_first_elements(*b, out, seen);
                }
            }
            CompiledNode::Interleave(a, b) | CompiledNode::Choice(a, b) => {
                self.collect_first_elements(*a, out, seen);
                self.collect_first_elements(*b, out, seen);
            }
            CompiledNode::OneOrMore(inner) => self.collect_first_elements(*inner, out, seen),
            CompiledNode::Ref(def_idx) => {
                if let Some(&body) = self.defs.get(*def_idx as usize) {
                    self.collect_first_elements(body, out, seen);
                }
            }
            _ => {}
        }
    }

    fn is_nullable_compile(&self, pat: PatId, seen: &mut HashSet<u32>) -> bool {
        if !seen.insert(pat.0) {
            return false;
        }
        let res = match self.nodes.get(pat.0 as usize) {
            Some(CompiledNode::Empty | CompiledNode::Text) => true,
            Some(CompiledNode::Group(a, b) | CompiledNode::Interleave(a, b)) => {
                self.is_nullable_compile(*a, seen) && self.is_nullable_compile(*b, seen)
            }
            Some(CompiledNode::Choice(a, b)) => {
                self.is_nullable_compile(*a, seen) || self.is_nullable_compile(*b, seen)
            }
            Some(CompiledNode::OneOrMore(a)) => self.is_nullable_compile(*a, seen),
            Some(CompiledNode::Ref(def_idx)) => self
                .defs
                .get(*def_idx as usize)
                .is_some_and(|&body| self.is_nullable_compile(body, seen)),
            _ => false,
        };
        seen.remove(&pat.0);
        res
    }

    fn check_ambiguity(&mut self, start: PatId) {
        let _ = start;
        let snapshot = self.nodes.clone();
        for (idx, node) in snapshot.iter().enumerate() {
            if let CompiledNode::Choice(a, b) = node {
                let mut left = Vec::new();
                let mut right = Vec::new();
                self.collect_first_elements(*a, &mut left, &mut HashSet::new());
                self.collect_first_elements(*b, &mut right, &mut HashSet::new());
                'outer: for ln in &left {
                    for rn in &right {
                        if ln.intersects(rn) {
                            self.diagnostics.push(RelaxNgDiagnostic {
                                severity: RelaxNgSeverity::Warning,
                                error_code: RelaxNgErrorCode::AmbiguousGrammar,
                                message: format!(
                                    "Ambiguous choice branches share overlapping element name classes '{}' and '{}'.",
                                    ln.describe(),
                                    rn.describe()
                                ),
                                line: 0,
                                column: 0,
                                byte_offset: 0,
                                path: format!("#pattern-{idx}"),
                                rule: "ambiguity".to_owned(),
                            });
                            break 'outer;
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct CtxFlags {
    in_attribute: bool,
    in_list: bool,
    in_data_except: bool,
    in_one_or_more: bool,
}

fn apply_default_ns(pat: &mut AstPattern, ns: &str) {
    match pat {
        AstPattern::Element { name, content } => {
            fill_empty_ns(name, ns);
            apply_default_ns(content, ns);
        }
        AstPattern::Attribute { content, .. }
        | AstPattern::OneOrMore(content)
        | AstPattern::ZeroOrMore(content)
        | AstPattern::Optional(content)
        | AstPattern::Mixed(content)
        | AstPattern::List(content) => apply_default_ns(content, ns),
        AstPattern::Group(a, b) | AstPattern::Interleave(a, b) | AstPattern::Choice(a, b) => {
            apply_default_ns(a, ns);
            apply_default_ns(b, ns);
        }
        AstPattern::Data {
            except: Some(ex), ..
        } => apply_default_ns(ex, ns),
        AstPattern::Grammar(g) => {
            for s in &mut g.starts {
                apply_default_ns(&mut s.pattern, ns);
            }
            for d in &mut g.defines {
                apply_default_ns(&mut d.pattern, ns);
            }
        }
        _ => {}
    }
}

/// Enforces ISO/IEC 19757-2 §7.3 restrictions on `<anyName>` / `<nsName>` inside `<except>`.
fn validate_name_class(
    nc: &NameClass,
    in_any_except: bool,
    in_ns_except: bool,
) -> Result<(), RelaxNgError> {
    match nc {
        NameClass::AnyName { except } => {
            if in_any_except || in_ns_except {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    "RELAX NG §7.3 prohibits <anyName> inside <except>.",
                ));
            }
            if let Some(ex) = except {
                validate_name_class(ex, true, in_ns_except)?;
            }
            Ok(())
        }
        NameClass::NsName { except, .. } => {
            if in_ns_except {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    "RELAX NG §7.3 prohibits <nsName> inside <nsName>/<except>.",
                ));
            }
            if let Some(ex) = except {
                validate_name_class(ex, in_any_except, true)?;
            }
            Ok(())
        }
        NameClass::Choice(a, b) => {
            validate_name_class(a, in_any_except, in_ns_except)?;
            validate_name_class(b, in_any_except, in_ns_except)
        }
        NameClass::Name { .. } => Ok(()),
    }
}

fn fill_empty_ns(nc: &mut NameClass, ns: &str) {
    match nc {
        NameClass::Name { ns: existing, .. } if existing.is_empty() => {
            *existing = ns.to_owned();
        }
        NameClass::Choice(a, b) => {
            fill_empty_ns(a, ns);
            fill_empty_ns(b, ns);
        }
        _ => {}
    }
}
