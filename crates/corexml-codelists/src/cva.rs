//! OASIS Context/Value Association (`CVA`) 1.0 compiler and validator over `corexml-xpath` (1.0)
//! and `corexml-xpath2` (2.0) with zero XSLT dependency.

use std::collections::{HashMap, HashSet};
use std::fmt;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathNodeKind, XmlXPathNodeRef, XmlXPathOptions,
};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};

use crate::error::{CodeListsError, CodeListsFailureKind};
use crate::models::CodeListTable;

/// The OASIS CVA 1.0 XML namespace URI.
pub const CVA_NAMESPACE: &str =
    "http://docs.oasis-open.org/codelist/ns/ContextValueAssociation/1.0/";

/// Selects the XPath engine used to compile and evaluate OASIS CVA 1.0 contexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CvaXPathVersion {
    /// Honors the CVA document's `queryBinding` attribute, defaulting to XPath 1.0.
    #[default]
    Auto,
    /// Forces XPath 1.0 evaluation via [`XmlXPathExpression`].
    XPath10,
    /// Forces XPath 2.0 evaluation via [`XmlXPath2Expression`].
    XPath20,
}

/// Include resolver callback invoked for CVA `<Include uri="..."/>` elements.
pub type CvaIncludeResolver<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

/// Compilation options for [`CvaCompiler`].
#[derive(Default)]
pub struct CvaOptions<'a> {
    /// Maximum permitted UTF-8 byte size for a CVA document (default 8 MiB).
    pub max_bytes: usize,
    /// Maximum XML nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum number of `<ValueList>` declarations (default 1,024).
    pub max_value_lists: usize,
    /// Maximum number of `<Context>` rules (default 4,096).
    pub max_contexts: usize,
    /// Maximum permitted `<Include>` nesting depth (default 8).
    pub max_include_depth: usize,
    /// XPath version policy (default [`CvaXPathVersion::Auto`]).
    pub xpath_version: CvaXPathVersion,
    /// Optional XPath 1.0 compilation/execution options.
    pub xpath1_options: Option<XmlXPathOptions>,
    /// Optional XPath 2.0 compilation/execution options.
    pub xpath2_options: Option<XmlXPath2Options>,
    /// Optional handler for resolving `<Include uri="..."/>` (fail-closed when `None`).
    pub include_resolver: Option<CvaIncludeResolver<'a>>,
    /// Whether to trim leading/trailing XML whitespace on evaluated code values (default `true`).
    pub trim_code_values: bool,
}

impl fmt::Debug for CvaOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CvaOptions")
            .field("max_bytes", &self.max_bytes)
            .field("max_depth", &self.max_depth)
            .field("max_value_lists", &self.max_value_lists)
            .field("max_contexts", &self.max_contexts)
            .field("max_include_depth", &self.max_include_depth)
            .field("xpath_version", &self.xpath_version)
            .field("has_include_resolver", &self.include_resolver.is_some())
            .field("trim_code_values", &self.trim_code_values)
            .finish()
    }
}

impl CvaOptions<'_> {
    /// Returns standard bounded default options.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_depth: 64,
            max_value_lists: 1_024,
            max_contexts: 4_096,
            max_include_depth: 8,
            xpath_version: CvaXPathVersion::Auto,
            xpath1_options: None,
            xpath2_options: None,
            include_resolver: None,
            trim_code_values: true,
        }
    }

    fn normalized(&self) -> Result<NormalizedCvaOptions, CodeListsError> {
        let max_bytes = if self.max_bytes == 0 {
            8 * 1024 * 1024
        } else {
            self.max_bytes
        };
        let max_depth = if self.max_depth == 0 {
            64
        } else {
            self.max_depth
        };
        let max_value_lists = if self.max_value_lists == 0 {
            1_024
        } else {
            self.max_value_lists
        };
        let max_contexts = if self.max_contexts == 0 {
            4_096
        } else {
            self.max_contexts
        };
        let max_include_depth = if self.max_include_depth == 0 {
            8
        } else {
            self.max_include_depth
        };
        if max_bytes == 0
            || max_depth == 0
            || max_value_lists == 0
            || max_contexts == 0
            || max_include_depth == 0
        {
            return Err(CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                "CvaOptions limits must all be positive.",
            ));
        }
        Ok(NormalizedCvaOptions {
            max_bytes,
            max_depth,
            max_value_lists,
            max_contexts,
            max_include_depth,
            xpath_version: self.xpath_version,
            xpath1_options: self.xpath1_options,
            xpath2_options: self.xpath2_options,
            trim_code_values: self.trim_code_values,
        })
    }
}

#[derive(Debug, Clone)]
struct NormalizedCvaOptions {
    max_bytes: usize,
    max_depth: usize,
    max_value_lists: usize,
    max_contexts: usize,
    max_include_depth: usize,
    xpath_version: CvaXPathVersion,
    xpath1_options: Option<XmlXPathOptions>,
    xpath2_options: Option<XmlXPath2Options>,
    trim_code_values: bool,
}

/// Runtime validation options for [`CvaValidator`].
#[derive(Debug, Clone)]
pub struct CvaValidationOptions {
    /// Maximum number of violations recorded before truncating (default 1,000).
    pub max_diagnostics: usize,
    /// Optional XPath 1.0 execution options override.
    pub xpath1_options: Option<XmlXPathOptions>,
    /// Optional XPath 2.0 execution options override.
    pub xpath2_options: Option<XmlXPath2Options>,
}

impl Default for CvaValidationOptions {
    fn default() -> Self {
        Self {
            max_diagnostics: 1_000,
            xpath1_options: None,
            xpath2_options: None,
        }
    }
}

/// Compiled CVA `<ValueList>` bound to an immutable [`CodeListTable`].
#[derive(Debug, Clone)]
pub struct CvaValueList {
    /// Value-list identifier (`xml:id` or `id`).
    pub id: String,
    /// Declared URI reference for the genericode table.
    pub uri: String,
    /// Optional key column identifier; `None` uses the table primary key.
    pub key_column_id: Option<String>,
    /// Bound immutable code-list table.
    pub table: CodeListTable,
}

/// Single CVA `<Context>` association rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvaContext {
    /// XPath item expression identifying nodes to validate.
    pub item: String,
    /// Optional XPath scope expression bounding where `item` applies.
    pub scope: Option<String>,
    /// Referenced [`CvaValueList::id`] identifiers (valid when matched in any listed table).
    pub value_list_ids: Vec<String>,
    /// Optional CVA `address` expression.
    pub address: Option<String>,
    /// Optional severity or mark label.
    pub mark: Option<String>,
    /// Optional custom violation message.
    pub message: Option<String>,
}

/// Single code-list violation discovered by [`CvaValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvaViolation {
    /// CVA context item expression.
    pub context_item: String,
    /// Optional CVA context scope expression.
    pub scope: Option<String>,
    /// Referenced value-list identifiers.
    pub value_list_ids: Vec<String>,
    /// Invalid code value encountered in the XML instance.
    pub code_value: String,
    /// Matched node QName.
    pub node_name: String,
    /// Deterministic XPath-like path to the failing node.
    pub node_path: String,
    /// Human-readable failure message.
    pub message: String,
    /// Optional CVA mark label.
    pub mark: Option<String>,
    /// Document-order index of the failing node.
    pub document_order: u32,
}

/// Aggregated result returned by [`CvaValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvaValidationResult {
    /// `true` when zero violations occurred and evaluation was not truncated.
    pub is_valid: bool,
    /// Collected violations.
    pub violations: Vec<CvaViolation>,
    /// Total matched XML nodes checked against value lists.
    pub nodes_checked: usize,
    /// Whether evaluation stopped early because `max_diagnostics` was reached.
    pub truncated: bool,
}

#[derive(Debug)]
struct CompiledContext {
    context: CvaContext,
    value_lists: Vec<CvaValueList>,
    scope_xpath1: Option<XmlXPathExpression>,
    item_xpath1: Option<XmlXPathExpression>,
    scope_xpath2: Option<XmlXPath2Expression>,
    item_xpath2: Option<XmlXPath2Expression>,
}

/// Immutable compiled OASIS CVA 1.0 document ready for repeated validation via [`CvaValidator`].
#[derive(Debug)]
pub struct CvaCompiledDocument {
    title: Option<String>,
    xpath_version: CvaXPathVersion,
    trim_code_values: bool,
    value_lists: HashMap<String, CvaValueList>,
    contexts: Vec<CvaContext>,
    compiled_contexts: Vec<CompiledContext>,
    options: NormalizedCvaOptions,
}

impl CvaCompiledDocument {
    /// Returns the optional document title.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Returns the resolved XPath version used by compiled context expressions.
    #[must_use]
    pub const fn xpath_version(&self) -> CvaXPathVersion {
        self.xpath_version
    }

    /// Returns whether evaluated code values are trimmed before lookup.
    #[must_use]
    pub const fn trim_code_values(&self) -> bool {
        self.trim_code_values
    }

    /// Returns bound value lists keyed by identifier.
    #[must_use]
    pub const fn value_lists(&self) -> &HashMap<String, CvaValueList> {
        &self.value_lists
    }

    /// Returns compiled context association rules.
    #[must_use]
    pub fn contexts(&self) -> &[CvaContext] {
        &self.contexts
    }
}

/// Compiles OASIS CVA 1.0 documents with XPath 1.0 or XPath 2.0 bindings and zero XSLT dependency.
#[derive(Debug, Clone, Copy, Default)]
pub struct CvaCompiler;

impl CvaCompiler {
    /// Compiles a UTF-8 CVA 1.0 document using a map of preloaded [`CodeListTable`] instances.
    pub fn compile_with_map(
        utf8_cva: &[u8],
        code_lists: &HashMap<String, CodeListTable>,
        options: &CvaOptions<'_>,
    ) -> Result<CvaCompiledDocument, CodeListsError> {
        Self::compile(utf8_cva, |uri| code_lists.get(uri).cloned(), options)
    }

    /// Compiles a UTF-8 CVA 1.0 document using a caller-supplied code-list resolver.
    pub fn compile<F>(
        utf8_cva: &[u8],
        code_list_resolver: F,
        options: &CvaOptions<'_>,
    ) -> Result<CvaCompiledDocument, CodeListsError>
    where
        F: Fn(&str) -> Option<CodeListTable>,
    {
        let opts = options.normalized()?;
        let effective_version = if opts.xpath_version == CvaXPathVersion::Auto {
            CvaXPathVersion::XPath10
        } else {
            opts.xpath_version
        };
        let mut state = BuildState {
            opts: &opts,
            include_resolver: options.include_resolver,
            code_list_resolver: &code_list_resolver,
            title: None,
            effective_xpath_version: effective_version,
            value_lists: HashMap::new(),
            raw_contexts: Vec::new(),
            active_includes: HashSet::new(),
        };

        parse_cva_document(utf8_cva, &mut state, None, 0)?;

        let resolved_version = state.effective_xpath_version;
        let mut compiled_contexts = Vec::with_capacity(state.raw_contexts.len());
        let mut contexts = Vec::with_capacity(state.raw_contexts.len());
        for raw in state.raw_contexts {
            let mut bound = Vec::with_capacity(raw.value_list_ids.len());
            for vl_id in &raw.value_list_ids {
                let vl = state.value_lists.get(vl_id).ok_or_else(|| {
                    CodeListsError::new(
                        CodeListsFailureKind::CompilationError,
                        format!("CVA context references undeclared ValueList '{vl_id}'."),
                    )
                })?;
                bound.push(vl.clone());
            }

            let effective_item = normalize_item_expression(&raw.item, raw.scope.is_some());
            let effective_scope = raw.scope.as_deref().map(normalize_scope_expression);

            let (mut s1, mut i1, mut s2, mut i2) = (None, None, None, None);
            if resolved_version == CvaXPathVersion::XPath20 {
                if let Some(sc) = &effective_scope {
                    s2 = Some(
                        XmlXPath2Expression::compile(
                            sc,
                            Some(&raw.namespaces),
                            opts.xpath2_options.as_ref(),
                        )
                        .map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("Invalid XPath 2.0 scope expression in CVA: {e}"),
                            )
                        })?,
                    );
                }
                i2 = Some(
                    XmlXPath2Expression::compile(
                        &effective_item,
                        Some(&raw.namespaces),
                        opts.xpath2_options.as_ref(),
                    )
                    .map_err(|e| {
                        CodeListsError::new(
                            CodeListsFailureKind::CompilationError,
                            format!("Invalid XPath 2.0 item expression in CVA: {e}"),
                        )
                    })?,
                );
            } else {
                if let Some(sc) = &effective_scope {
                    s1 = Some(
                        XmlXPathExpression::compile(
                            sc,
                            Some(&raw.namespaces),
                            opts.xpath1_options.as_ref(),
                        )
                        .map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("Invalid XPath 1.0 scope expression in CVA: {e}"),
                            )
                        })?,
                    );
                }
                i1 = Some(
                    XmlXPathExpression::compile(
                        &effective_item,
                        Some(&raw.namespaces),
                        opts.xpath1_options.as_ref(),
                    )
                    .map_err(|e| {
                        CodeListsError::new(
                            CodeListsFailureKind::CompilationError,
                            format!("Invalid XPath 1.0 item expression in CVA: {e}"),
                        )
                    })?,
                );
            }

            let ctx_model = CvaContext {
                item: raw.item,
                scope: raw.scope,
                value_list_ids: raw.value_list_ids,
                address: raw.address,
                mark: raw.mark,
                message: raw.message,
            };
            contexts.push(ctx_model.clone());
            compiled_contexts.push(CompiledContext {
                context: ctx_model,
                value_lists: bound,
                scope_xpath1: s1,
                item_xpath1: i1,
                scope_xpath2: s2,
                item_xpath2: i2,
            });
        }

        Ok(CvaCompiledDocument {
            title: state.title,
            xpath_version: resolved_version,
            trim_code_values: opts.trim_code_values,
            value_lists: state.value_lists,
            contexts,
            compiled_contexts,
            options: opts,
        })
    }
}

/// Validates XML business documents against a compiled [`CvaCompiledDocument`].
#[derive(Debug)]
pub struct CvaValidator<'a> {
    compiled: &'a CvaCompiledDocument,
}

impl<'a> CvaValidator<'a> {
    /// Creates a new validator backed by `compiled`.
    #[must_use]
    pub const fn new(compiled: &'a CvaCompiledDocument) -> Self {
        Self { compiled }
    }

    /// Returns the compiled CVA document used by this validator.
    #[must_use]
    pub const fn compiled_document(&self) -> &'a CvaCompiledDocument {
        self.compiled
    }

    /// Validates UTF-8 XML bytes against the compiled CVA rules.
    pub fn validate_utf8(
        &self,
        utf8_xml: &[u8],
        options: &CvaValidationOptions,
    ) -> Result<CvaValidationResult, CodeListsError> {
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(|e| {
            let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
                CodeListsFailureKind::DtdProhibited
            } else {
                CodeListsFailureKind::SyntaxError
            };
            CodeListsError::new(
                kind,
                format!("Invalid XML instance for CVA validation: {e}"),
            )
        })?;
        self.validate_document(&doc, options)
    }

    /// Validates a parsed [`XmlDocument`] against the compiled CVA rules.
    pub fn validate_document(
        &self,
        document: &XmlDocument,
        options: &CvaValidationOptions,
    ) -> Result<CvaValidationResult, CodeListsError> {
        if options.max_diagnostics == 0 {
            return Err(CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                "max_diagnostics must be positive.",
            ));
        }
        let xp_doc = XmlXPathDocument::from_document(document);
        let mut xp1_ctx = XmlXPathContext::new();
        xp1_ctx.options = options
            .xpath1_options
            .or(self.compiled.options.xpath1_options)
            .unwrap_or_default();
        let mut xp2_ctx = XmlXPath2Context::new();
        xp2_ctx.options = options
            .xpath2_options
            .or(self.compiled.options.xpath2_options)
            .unwrap_or_default();
        let budget = XmlXPathExecutionBudget::new(
            xp1_ctx.options.max_evaluation_steps,
            xp1_ctx.options.max_total_string_chars,
        );
        let max_str_len = xp1_ctx.options.max_string_length;

        let mut violations = Vec::new();
        let mut nodes_checked = 0usize;
        let mut truncated = false;
        let root_node = xp_doc.root_node();

        for entry in &self.compiled.compiled_contexts {
            if truncated {
                break;
            }
            if self.compiled.xpath_version == CvaXPathVersion::XPath20 {
                let Some(item_expr) = &entry.item_xpath2 else {
                    continue;
                };
                if let Some(scope_expr) = &entry.scope_xpath2 {
                    let scopes = scope_expr
                        .evaluate(&xp_doc, root_node, &xp2_ctx)
                        .and_then(|s| s.as_nodes())
                        .map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("XPath 2.0 scope evaluation failed: {e}"),
                            )
                        })?;
                    for scope_node in scopes {
                        if truncated {
                            break;
                        }
                        let nodes = item_expr
                            .evaluate(&xp_doc, scope_node, &xp2_ctx)
                            .and_then(|s| s.as_nodes())
                            .map_err(|e| {
                                CodeListsError::new(
                                    CodeListsFailureKind::CompilationError,
                                    format!("XPath 2.0 item evaluation failed: {e}"),
                                )
                            })?;
                        check_nodes(
                            &xp_doc,
                            &nodes,
                            entry,
                            self.compiled.trim_code_values,
                            &budget,
                            max_str_len,
                            options.max_diagnostics,
                            &mut violations,
                            &mut nodes_checked,
                            &mut truncated,
                        )?;
                    }
                } else {
                    let nodes = item_expr
                        .evaluate(&xp_doc, root_node, &xp2_ctx)
                        .and_then(|s| s.as_nodes())
                        .map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("XPath 2.0 item evaluation failed: {e}"),
                            )
                        })?;
                    check_nodes(
                        &xp_doc,
                        &nodes,
                        entry,
                        self.compiled.trim_code_values,
                        &budget,
                        max_str_len,
                        options.max_diagnostics,
                        &mut violations,
                        &mut nodes_checked,
                        &mut truncated,
                    )?;
                }
            } else {
                let Some(item_expr) = &entry.item_xpath1 else {
                    continue;
                };
                if let Some(scope_expr) = &entry.scope_xpath1 {
                    let scope_val =
                        scope_expr
                            .evaluate(&xp_doc, root_node, &xp1_ctx)
                            .map_err(|e| {
                                CodeListsError::new(
                                    CodeListsFailureKind::CompilationError,
                                    format!("XPath 1.0 scope evaluation failed: {e}"),
                                )
                            })?;
                    let scopes = scope_val.as_node_set().map_err(|e| {
                        CodeListsError::new(
                            CodeListsFailureKind::CompilationError,
                            format!("CVA scope must evaluate to a node-set: {e}"),
                        )
                    })?;
                    for &scope_node in scopes {
                        if truncated {
                            break;
                        }
                        let val =
                            item_expr
                                .evaluate(&xp_doc, scope_node, &xp1_ctx)
                                .map_err(|e| {
                                    CodeListsError::new(
                                        CodeListsFailureKind::CompilationError,
                                        format!("XPath 1.0 item evaluation failed: {e}"),
                                    )
                                })?;
                        let nodes = val.as_node_set().map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("CVA item must evaluate to a node-set: {e}"),
                            )
                        })?;
                        check_nodes(
                            &xp_doc,
                            nodes,
                            entry,
                            self.compiled.trim_code_values,
                            &budget,
                            max_str_len,
                            options.max_diagnostics,
                            &mut violations,
                            &mut nodes_checked,
                            &mut truncated,
                        )?;
                    }
                } else {
                    let val = item_expr
                        .evaluate(&xp_doc, root_node, &xp1_ctx)
                        .map_err(|e| {
                            CodeListsError::new(
                                CodeListsFailureKind::CompilationError,
                                format!("XPath 1.0 item evaluation failed: {e}"),
                            )
                        })?;
                    let nodes = val.as_node_set().map_err(|e| {
                        CodeListsError::new(
                            CodeListsFailureKind::CompilationError,
                            format!("CVA item must evaluate to a node-set: {e}"),
                        )
                    })?;
                    check_nodes(
                        &xp_doc,
                        nodes,
                        entry,
                        self.compiled.trim_code_values,
                        &budget,
                        max_str_len,
                        options.max_diagnostics,
                        &mut violations,
                        &mut nodes_checked,
                        &mut truncated,
                    )?;
                }
            }
        }

        let is_valid = violations.is_empty() && !truncated;
        Ok(CvaValidationResult {
            is_valid,
            violations,
            nodes_checked,
            truncated,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn check_nodes(
    xp_doc: &XmlXPathDocument<'_>,
    nodes: &[XmlXPathNodeRef],
    entry: &CompiledContext,
    trim_code_values: bool,
    budget: &XmlXPathExecutionBudget,
    max_str_len: usize,
    max_diagnostics: usize,
    violations: &mut Vec<CvaViolation>,
    nodes_checked: &mut usize,
    truncated: &mut bool,
) -> Result<(), CodeListsError> {
    for &node in nodes {
        *nodes_checked = nodes_checked.saturating_add(1);
        let raw = xp_doc
            .string_value(node, budget, max_str_len)
            .map_err(|e| {
                CodeListsError::new(
                    CodeListsFailureKind::LimitExceeded,
                    format!("Failed to read node string value: {e}"),
                )
            })?;
        let code = if trim_code_values {
            raw.as_str().trim()
        } else {
            raw.as_str()
        };
        if matches_any_value_list(&entry.value_lists, code) {
            continue;
        }
        if violations.len() >= max_diagnostics {
            *truncated = true;
            return Ok(());
        }
        let message = entry.context.message.clone().unwrap_or_else(|| {
            format!(
                "Value '{code}' at '{}' is not valid in value list(s) [{}].",
                entry.context.item,
                entry.context.value_list_ids.join(", ")
            )
        });
        violations.push(CvaViolation {
            context_item: entry.context.item.clone(),
            scope: entry.context.scope.clone(),
            value_list_ids: entry.context.value_list_ids.clone(),
            code_value: code.to_owned(),
            node_name: xp_doc.qname(node),
            node_path: build_node_path(xp_doc, node),
            message,
            mark: entry.context.mark.clone(),
            document_order: node.document_order(),
        });
    }
    Ok(())
}

fn matches_any_value_list(value_lists: &[CvaValueList], code: &str) -> bool {
    for vl in value_lists {
        match &vl.key_column_id {
            None => {
                if vl.table.contains_code(code) {
                    return true;
                }
            }
            Some(col_id) => {
                if vl.table.contains_code_in_column(col_id, code) {
                    return true;
                }
            }
        }
    }
    false
}

fn build_node_path(xp_doc: &XmlXPathDocument<'_>, node: XmlXPathNodeRef) -> String {
    let mut segments = Vec::new();
    let mut cur = Some(node);
    while let Some(n) = cur {
        match xp_doc.node_kind(n) {
            XmlXPathNodeKind::Root => break,
            XmlXPathNodeKind::Attribute => segments.push(format!("@{}", xp_doc.qname(n))),
            XmlXPathNodeKind::Element => segments.push(xp_doc.qname(n)),
            _ => {}
        }
        cur = xp_doc.parent(n);
    }
    if segments.is_empty() {
        return "/".to_owned();
    }
    segments.reverse();
    format!("/{}", segments.join("/"))
}

struct RawContext {
    item: String,
    scope: Option<String>,
    value_list_ids: Vec<String>,
    address: Option<String>,
    mark: Option<String>,
    message: Option<String>,
    namespaces: XmlNamespaceContext,
}

struct BuildState<'a> {
    opts: &'a NormalizedCvaOptions,
    include_resolver: Option<CvaIncludeResolver<'a>>,
    code_list_resolver: &'a dyn Fn(&str) -> Option<CodeListTable>,
    title: Option<String>,
    effective_xpath_version: CvaXPathVersion,
    value_lists: HashMap<String, CvaValueList>,
    raw_contexts: Vec<RawContext>,
    active_includes: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CvaSection {
    Root,
    Title,
    Include,
    ValueLists,
    ValueList,
    Contexts,
    Context,
    Message,
    Skipped,
}

fn parse_cva_document(
    utf8_cva: &[u8],
    state: &mut BuildState<'_>,
    include_uri: Option<&str>,
    include_depth: usize,
) -> Result<(), CodeListsError> {
    if utf8_cva.is_empty() {
        return Err(CodeListsError::new(
            CodeListsFailureKind::SyntaxError,
            "CVA document is empty.",
        ));
    }
    if utf8_cva.len() > state.opts.max_bytes {
        return Err(CodeListsError::new(
            CodeListsFailureKind::LimitExceeded,
            format!("CVA document exceeds max_bytes ({}).", state.opts.max_bytes),
        ));
    }

    let reader_opts = Utf8XmlReaderOptions {
        max_depth: state.opts.max_depth,
        max_document_bytes: state.opts.max_bytes,
        max_attributes_per_element: 64,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(utf8_cva, reader_opts).map_err(map_cva_reader_error)?;

    let mut stack = Vec::new();
    let mut ns_scopes: Vec<Vec<(String, String)>> = Vec::new();
    let mut skip_depth = 0usize;
    let mut seen_root = false;
    let mut text_buf = String::new();
    let mut pending_include: Option<String> = None;
    let mut pending_context: Option<RawContext> = None;

    while let Some(event) = reader.read_event().map_err(map_cva_reader_error)? {
        match event {
            XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                let scope_entries: Vec<(String, String)> = namespaces
                    .iter()
                    .filter_map(|d| {
                        d.prefix
                            .as_ref()
                            .map(|p| (p.clone(), d.uri.as_str().to_owned()))
                    })
                    .collect();
                ns_scopes.push(scope_entries);

                if skip_depth > 0 {
                    skip_depth = skip_depth.saturating_add(1);
                    continue;
                }

                let ns = namespace_uri.as_deref().unwrap_or("");
                if !seen_root {
                    seen_root = true;
                    if local_name != "ContextValueAssociation" || ns != CVA_NAMESPACE {
                        return Err(CodeListsError::new(
                            CodeListsFailureKind::InvalidDocument,
                            "Root element must be <ContextValueAssociation> in the OASIS CVA 1.0 namespace.",
                        ));
                    }
                    if let Some(qb) = unprefixed_attr(&attributes, "queryBinding") {
                        apply_query_binding(qb, state)?;
                    }
                    stack.push(CvaSection::Root);
                    continue;
                }

                if !(ns == CVA_NAMESPACE || ns.is_empty()) {
                    skip_depth = 1;
                    stack.push(CvaSection::Skipped);
                    continue;
                }

                let Some(&parent) = stack.last() else {
                    skip_depth = 1;
                    stack.push(CvaSection::Skipped);
                    continue;
                };

                match (parent, local_name.as_str()) {
                    (CvaSection::Root, "Title") => {
                        text_buf = String::new();
                        stack.push(CvaSection::Title);
                    }
                    (CvaSection::Root, "Include") => {
                        let uri = unprefixed_attr(&attributes, "uri")
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                            .ok_or_else(|| {
                                CodeListsError::new(
                                    CodeListsFailureKind::InvalidDocument,
                                    "CVA <Include> element is missing required 'uri' attribute.",
                                )
                            })?;
                        pending_include = Some(uri.to_owned());
                        stack.push(CvaSection::Include);
                    }
                    (CvaSection::Root, "ValueLists") => {
                        stack.push(CvaSection::ValueLists);
                    }
                    (CvaSection::ValueLists, "ValueList") => {
                        handle_value_list(&attributes, state)?;
                        stack.push(CvaSection::ValueList);
                    }
                    (CvaSection::Root, "Contexts") => {
                        stack.push(CvaSection::Contexts);
                    }
                    (CvaSection::Contexts, "Context") => {
                        if state.raw_contexts.len() >= state.opts.max_contexts {
                            return Err(CodeListsError::new(
                                CodeListsFailureKind::LimitExceeded,
                                "CVA <Context> count exceeds max_contexts.",
                            ));
                        }
                        let item = unprefixed_attr(&attributes, "item").map(str::to_owned);
                        let address = unprefixed_attr(&attributes, "address").map(str::to_owned);
                        let effective_item = item
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| address.as_deref().filter(|s| !s.trim().is_empty()))
                            .ok_or_else(|| {
                                CodeListsError::new(
                                    CodeListsFailureKind::InvalidDocument,
                                    "CVA <Context> is missing required 'item' or 'address' attribute.",
                                )
                            })?
                            .to_owned();
                        let values_attr = unprefixed_attr(&attributes, "values")
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| {
                                CodeListsError::new(
                                    CodeListsFailureKind::InvalidDocument,
                                    "CVA <Context> is missing required 'values' attribute.",
                                )
                            })?;
                        let value_list_ids: Vec<String> =
                            values_attr.split_whitespace().map(str::to_owned).collect();
                        if value_list_ids.is_empty() {
                            return Err(CodeListsError::new(
                                CodeListsFailureKind::InvalidDocument,
                                "CVA <Context> specifies no value-list identifiers.",
                            ));
                        }
                        let mut ns_ctx = XmlNamespaceContext::new();
                        for scope in &ns_scopes {
                            for (prefix, uri) in scope {
                                let _ = ns_ctx.add_namespace(prefix, uri);
                            }
                        }
                        pending_context = Some(RawContext {
                            item: effective_item,
                            scope: unprefixed_attr(&attributes, "scope").map(str::to_owned),
                            value_list_ids,
                            address,
                            mark: unprefixed_attr(&attributes, "mark").map(str::to_owned),
                            message: None,
                            namespaces: ns_ctx,
                        });
                        stack.push(CvaSection::Context);
                    }
                    (CvaSection::Context, "Message") => {
                        text_buf = String::new();
                        stack.push(CvaSection::Message);
                    }
                    _ => {
                        skip_depth = 1;
                        stack.push(CvaSection::Skipped);
                    }
                }
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                if skip_depth == 0
                    && matches!(stack.last(), Some(CvaSection::Title | CvaSection::Message))
                {
                    text_buf.push_str(t.as_str());
                }
            }
            XmlEvent::EndElement { .. } => {
                let _ = ns_scopes.pop();
                if skip_depth > 0 {
                    skip_depth = skip_depth.saturating_sub(1);
                    if skip_depth == 0 {
                        let _ = stack.pop();
                    }
                    continue;
                }
                let Some(section) = stack.pop() else {
                    continue;
                };
                match section {
                    CvaSection::Title => {
                        if state.title.is_none() {
                            state.title = Some(std::mem::take(&mut text_buf));
                        }
                    }
                    CvaSection::Include => {
                        if let Some(uri) = pending_include.take() {
                            resolve_include(&uri, include_uri, include_depth, state)?;
                        }
                    }
                    CvaSection::Message => {
                        let msg = std::mem::take(&mut text_buf);
                        if let Some(ctx) = &mut pending_context {
                            ctx.message = Some(msg);
                        }
                    }
                    CvaSection::Context => {
                        if let Some(ctx) = pending_context.take() {
                            state.raw_contexts.push(ctx);
                        }
                    }
                    _ => {}
                }
            }
            XmlEvent::XmlDeclaration(_)
            | XmlEvent::Comment(_)
            | XmlEvent::ProcessingInstruction { .. } => {}
        }
    }

    if !seen_root {
        return Err(CodeListsError::new(
            CodeListsFailureKind::SyntaxError,
            "CVA document does not contain a root <ContextValueAssociation> element.",
        ));
    }
    Ok(())
}

fn resolve_include(
    uri: &str,
    current_uri: Option<&str>,
    include_depth: usize,
    state: &mut BuildState<'_>,
) -> Result<(), CodeListsError> {
    if include_depth >= state.opts.max_include_depth {
        return Err(CodeListsError::new(
            CodeListsFailureKind::LimitExceeded,
            "CVA <Include> exceeded max_include_depth.",
        ));
    }
    let resolver = state.include_resolver.ok_or_else(|| {
        CodeListsError::new(
            CodeListsFailureKind::CompilationError,
            format!("CVA <Include uri=\"{uri}\"/> cannot be resolved without an include_resolver."),
        )
    })?;
    if current_uri == Some(uri) || !state.active_includes.insert(uri.to_owned()) {
        return Err(CodeListsError::new(
            CodeListsFailureKind::CompilationError,
            format!("Cyclic CVA <Include uri=\"{uri}\"/> detected."),
        ));
    }
    let included = resolver(uri).ok_or_else(|| {
        state.active_includes.remove(uri);
        CodeListsError::new(
            CodeListsFailureKind::CompilationError,
            format!("CVA <Include uri=\"{uri}\"/> could not be resolved."),
        )
    })?;
    let res = parse_cva_document(&included, state, Some(uri), include_depth.saturating_add(1));
    state.active_includes.remove(uri);
    res
}

fn handle_value_list(
    attrs: &[XmlAttribute],
    state: &mut BuildState<'_>,
) -> Result<(), CodeListsError> {
    if state.value_lists.len() >= state.opts.max_value_lists {
        return Err(CodeListsError::new(
            CodeListsFailureKind::LimitExceeded,
            "CVA <ValueList> count exceeds max_value_lists.",
        ));
    }
    let xml_id = attrs
        .iter()
        .find(|a| a.namespace_uri.as_deref() == Some(XML_NS_URI) && a.local_name == "id")
        .map(|a| a.value.as_str());
    let plain_id = unprefixed_attr(attrs, "id");
    let id = xml_id
        .filter(|s| !s.is_empty())
        .or_else(|| plain_id.filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                "CVA <ValueList> is missing required 'xml:id' attribute.",
            )
        })?;
    let uri = unprefixed_attr(attrs, "uri")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                format!("CVA <ValueList xml:id=\"{id}\"> is missing required 'uri' attribute."),
            )
        })?;
    let key = unprefixed_attr(attrs, "key").map(str::to_owned);

    if state.value_lists.contains_key(id) {
        return Err(CodeListsError::new(
            CodeListsFailureKind::CompilationError,
            format!("Duplicate CVA <ValueList xml:id=\"{id}\"> declaration."),
        ));
    }
    let table = (state.code_list_resolver)(uri).ok_or_else(|| {
        CodeListsError::new(
            CodeListsFailureKind::CompilationError,
            format!("Could not resolve genericode table for ValueList '{id}'."),
        )
    })?;
    if let Some(k) = &key {
        let is_indexed =
            table.primary_key_column_id() == k || table.key_column_ids().iter().any(|c| c == k);
        if !is_indexed {
            return Err(CodeListsError::new(
                CodeListsFailureKind::CompilationError,
                format!(
                    "ValueList '{id}' specifies key column '{k}' which is not an indexed <Key> column."
                ),
            ));
        }
    }
    state.value_lists.insert(
        id.to_owned(),
        CvaValueList {
            id: id.to_owned(),
            uri: uri.to_owned(),
            key_column_id: key,
            table,
        },
    );
    Ok(())
}

fn apply_query_binding(raw: &str, state: &mut BuildState<'_>) -> Result<(), CodeListsError> {
    let norm = raw.trim();
    if norm.is_empty() {
        return Ok(());
    }
    let lower = norm.to_ascii_lowercase();
    if lower.starts_with("xslt") {
        return Err(CodeListsError::new(
            CodeListsFailureKind::UnsupportedFeature,
            format!("CVA queryBinding '{norm}' is not supported (zero-XSLT mode)."),
        ));
    }
    if state.opts.xpath_version != CvaXPathVersion::Auto {
        return Ok(());
    }
    match lower.as_str() {
        "xpath2" | "xpath2.0" | "xpath20" => {
            state.effective_xpath_version = CvaXPathVersion::XPath20;
            Ok(())
        }
        "xpath" | "xpath1" | "xpath1.0" | "xpath10" => {
            state.effective_xpath_version = CvaXPathVersion::XPath10;
            Ok(())
        }
        _ => Err(CodeListsError::new(
            CodeListsFailureKind::UnsupportedFeature,
            format!("Unsupported CVA queryBinding '{norm}'."),
        )),
    }
}

fn normalize_scope_expression(scope: &str) -> String {
    let trimmed = scope.trim();
    if trimmed.starts_with('/') || trimmed.starts_with('.') {
        trimmed.to_owned()
    } else {
        format!("//{trimmed}")
    }
}

fn normalize_item_expression(item: &str, has_scope: bool) -> String {
    let trimmed = item.trim();
    if trimmed.contains('|') {
        let branches = split_top_level_union(trimmed);
        if branches.len() > 1 {
            let mapped: Vec<String> = branches
                .into_iter()
                .map(|b| normalize_single_item_branch(b, has_scope))
                .collect();
            return mapped.join(" | ");
        }
    }
    normalize_single_item_branch(trimmed, has_scope)
}

fn normalize_single_item_branch(branch: &str, has_scope: bool) -> String {
    let trimmed = branch.trim();
    if trimmed.starts_with('/') || trimmed.starts_with('.') {
        return trimmed.to_owned();
    }
    if !has_scope {
        return format!("//{trimmed}");
    }
    if trimmed.starts_with('@') {
        trimmed.to_owned()
    } else {
        format!(".//{trimmed}")
    }
}

fn split_top_level_union(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<char> = None;

    for (idx, ch) in expr.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' => bracket_depth = bracket_depth.saturating_add(1),
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '|' if bracket_depth == 0 && paren_depth == 0 => {
                if let Some(slice) = expr.get(start..idx) {
                    parts.push(slice);
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if let Some(tail) = expr.get(start..) {
        parts.push(tail);
    }
    parts
}

fn unprefixed_attr<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str())
}

fn map_cva_reader_error(err: corexml_core::XmlProcessingError) -> CodeListsError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => CodeListsFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            CodeListsFailureKind::LimitExceeded
        }
        _ => CodeListsFailureKind::SyntaxError,
    };
    CodeListsError::new(kind, err.to_string())
}
