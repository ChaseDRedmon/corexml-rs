//! Pluggable ISO Schematron query-binding contract and built-in XPath 1.0 implementation.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathError, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathFunctionResolver, XmlXPathNodeRef, XmlXPathOptions, XmlXPathValue,
    XmlXPathVariableResolver,
};

use crate::error::{SchematronError, SchematronFailureKind};
use crate::options::SchematronValidationOptions;

/// Variable value stored inside a [`SchematronQueryScope`].
#[derive(Clone)]
pub enum SchematronVariableValue {
    /// Typed XPath 1.0 value.
    XPath1(XmlXPathValue),
    /// Opaque engine-specific value (used by `corexml-xpath2` / `xpath3` bindings).
    Opaque(Arc<dyn Any + Send + Sync>),
}

impl fmt::Debug for SchematronVariableValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XPath1(v) => f.debug_tuple("XPath1").field(v).finish(),
            Self::Opaque(_) => f.debug_tuple("Opaque").field(&"...").finish(),
        }
    }
}

/// Hierarchical variable and `current()` scope passed to compiled Schematron expressions.
pub trait SchematronQueryScope {
    /// Returns the explicit `current()` node override for this scope, if any.
    fn current_node(&self) -> Option<XmlXPathNodeRef>;
    /// Returns the shared execution step budget.
    fn budget(&self) -> &Arc<XmlXPathExecutionBudget>;
    /// Creates a nested child scope inheriting variables and budget.
    fn create_child_scope(
        &self,
        current_node: Option<XmlXPathNodeRef>,
    ) -> Box<dyn SchematronQueryScope>;
    /// Binds a variable in this scope.
    fn set_variable(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        value: SchematronVariableValue,
    );
    /// Looks up a variable in this scope or an ancestor scope.
    fn get_variable(
        &self,
        namespace_uri: &str,
        local_name: &str,
    ) -> Option<&SchematronVariableValue>;
}

/// Compiled expression produced by a [`SchematronQueryBinding`].
pub trait SchematronCompiledExpression: Send + Sync + fmt::Debug {
    /// Evaluates the expression and returns matching nodes in document order.
    fn evaluate_node_set(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<Vec<XmlXPathNodeRef>, SchematronError>;

    /// Evaluates the expression and returns its effective boolean value.
    fn evaluate_boolean(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<bool, SchematronError>;

    /// Evaluates the expression and returns its string representation.
    fn evaluate_string(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<String, SchematronError>;

    /// Evaluates a `<let>` variable initializer expression.
    fn evaluate_variable(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<SchematronVariableValue, SchematronError>;
}

/// Extensibility trait allowing alternative query engines (such as `xpath2` or `xpath3`)
/// to plug cleanly into `corexml-schematron` without coupling crate dependencies.
pub trait SchematronQueryBinding: Send + Sync + fmt::Debug {
    /// Returns `true` if this binding handles the given `@queryBinding` token.
    fn supports_query_binding(&self, query_binding: &str) -> bool;

    /// Compiles a Schematron expression (`@test`, `@select`, `@path`, `<let @value>`).
    fn compile(
        &self,
        expression: &str,
        namespaces: &XmlNamespaceContext,
        options: &XmlXPathOptions,
        site: &str,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError>;

    /// Compiles a `rule/@context` match pattern evaluated relative to the document root.
    fn compile_context_pattern(
        &self,
        context_pattern: &str,
        namespaces: &XmlNamespaceContext,
        options: &XmlXPathOptions,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError>;

    /// Creates the root evaluation scope for one validation run.
    fn create_root_scope(
        &self,
        options: &SchematronValidationOptions,
        budget: Arc<XmlXPathExecutionBudget>,
    ) -> Box<dyn SchematronQueryScope>;
}

/// Built-in ISO Schematron XPath 1.0 query binding powered by `corexml-xpath`.
#[derive(Debug, Default)]
pub struct XPath1QueryBinding;

impl XPath1QueryBinding {
    /// Creates a new XPath 1.0 query binding.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl SchematronQueryBinding for XPath1QueryBinding {
    fn supports_query_binding(&self, query_binding: &str) -> bool {
        let lower = query_binding.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "" | "xpath" | "xpath1")
    }

    fn compile(
        &self,
        expression: &str,
        namespaces: &XmlNamespaceContext,
        options: &XmlXPathOptions,
        site: &str,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError> {
        let expr = XmlXPathExpression::compile(expression, Some(namespaces), Some(options))
            .map_err(|err| {
                SchematronError::new(
                    SchematronFailureKind::ExpressionCompileError,
                    "CXML_SCH_XPATH_COMPILE",
                    format!("Failed to compile XPath at {site}: {}", err.message),
                )
            })?;
        Ok(Arc::new(XPath1CompiledExpr {
            expr,
            options: *options,
        }))
    }

    fn compile_context_pattern(
        &self,
        context_pattern: &str,
        namespaces: &XmlNamespaceContext,
        options: &XmlXPathOptions,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError> {
        let normalized = normalize_context_pattern(context_pattern)?;
        self.compile(&normalized, namespaces, options, "rule/@context")
    }

    fn create_root_scope(
        &self,
        options: &SchematronValidationOptions,
        budget: Arc<XmlXPathExecutionBudget>,
    ) -> Box<dyn SchematronQueryScope> {
        Box::new(XPath1Scope {
            current_node: None,
            budget,
            variables: HashMap::new(),
            options: options.xpath_options,
        })
    }
}

#[derive(Debug)]
struct XPath1Scope {
    current_node: Option<XmlXPathNodeRef>,
    budget: Arc<XmlXPathExecutionBudget>,
    variables: HashMap<(String, String), SchematronVariableValue>,
    options: XmlXPathOptions,
}

impl SchematronQueryScope for XPath1Scope {
    fn current_node(&self) -> Option<XmlXPathNodeRef> {
        self.current_node
    }

    fn budget(&self) -> &Arc<XmlXPathExecutionBudget> {
        &self.budget
    }

    fn create_child_scope(
        &self,
        current_node: Option<XmlXPathNodeRef>,
    ) -> Box<dyn SchematronQueryScope> {
        Box::new(Self {
            current_node: current_node.or(self.current_node),
            budget: Arc::clone(&self.budget),
            variables: self.variables.clone(),
            options: self.options,
        })
    }

    fn set_variable(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        value: SchematronVariableValue,
    ) {
        self.variables
            .insert((namespace_uri.to_owned(), local_name.to_owned()), value);
    }

    fn get_variable(
        &self,
        namespace_uri: &str,
        local_name: &str,
    ) -> Option<&SchematronVariableValue> {
        self.variables
            .get(&(namespace_uri.to_owned(), local_name.to_owned()))
    }
}

struct ScopeVarResolver<'a> {
    scope: &'a dyn SchematronQueryScope,
}

impl XmlXPathVariableResolver for ScopeVarResolver<'_> {
    fn resolve_variable(&self, namespace_uri: &str, local_name: &str) -> Option<XmlXPathValue> {
        match self.scope.get_variable(namespace_uri, local_name)? {
            SchematronVariableValue::XPath1(v) => Some(v.clone()),
            SchematronVariableValue::Opaque(_) => None,
        }
    }
}

struct CurrentFnResolver {
    current: XmlXPathNodeRef,
}

impl XmlXPathFunctionResolver for CurrentFnResolver {
    fn invoke_function(
        &self,
        namespace_uri: &str,
        local_name: &str,
        args: &[XmlXPathValue],
        _context_node: XmlXPathNodeRef,
    ) -> Result<Option<XmlXPathValue>, XmlXPathError> {
        if namespace_uri.is_empty() && local_name == "current" {
            if !args.is_empty() {
                return Err(XmlXPathError::new(
                    corexml_xpath::XmlXPathFailureKind::InvalidExpression,
                    "CXML_SCH_CURRENT_ARITY",
                    "current() accepts zero arguments.",
                ));
            }
            return Ok(Some(XmlXPathValue::from_node(self.current)));
        }
        Ok(None)
    }
}

#[derive(Debug)]
struct XPath1CompiledExpr {
    expr: XmlXPathExpression,
    options: XmlXPathOptions,
}

impl XPath1CompiledExpr {
    fn eval_value(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<XmlXPathValue, SchematronError> {
        let var_res = ScopeVarResolver { scope };
        let cur_node = scope.current_node().unwrap_or(context_node);
        let fn_res = CurrentFnResolver { current: cur_node };
        let ctx = XmlXPathContext {
            options: self.options,
            budget: Some(Arc::clone(scope.budget())),
            variables: HashMap::new(),
            variable_resolver: Some(&var_res),
            function_resolver: Some(&fn_res),
            current_node: Some(cur_node),
        };
        self.expr
            .evaluate(doc, context_node, &ctx)
            .map_err(map_xpath_err)
    }
}

impl SchematronCompiledExpression for XPath1CompiledExpr {
    fn evaluate_node_set(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<Vec<XmlXPathNodeRef>, SchematronError> {
        let val = self.eval_value(doc, context_node, scope)?;
        let slice = val.as_node_set().map_err(map_xpath_err)?;
        Ok(slice.to_vec())
    }

    fn evaluate_boolean(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<bool, SchematronError> {
        let val = self.eval_value(doc, context_node, scope)?;
        Ok(val.as_boolean())
    }

    fn evaluate_string(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<String, SchematronError> {
        let val = self.eval_value(doc, context_node, scope)?;
        val.as_string(doc, scope.budget(), self.options.max_string_length)
            .map(|s| s.as_str().to_owned())
            .map_err(map_xpath_err)
    }

    fn evaluate_variable(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<SchematronVariableValue, SchematronError> {
        let val = self.eval_value(doc, context_node, scope)?;
        Ok(SchematronVariableValue::XPath1(val))
    }
}

fn map_xpath_err(err: XmlXPathError) -> SchematronError {
    let kind = if err.kind == corexml_xpath::XmlXPathFailureKind::LimitExceeded {
        SchematronFailureKind::LimitExceeded
    } else {
        SchematronFailureKind::ExpressionEvaluationError
    };
    SchematronError::new(kind, "CXML_SCH_XPATH_EVAL", err.message)
}

/// Converts a Schematron `rule/@context` match pattern (including top-level `|` unions)
/// into a root-evaluated XPath expression.
pub fn normalize_context_pattern(pattern: &str) -> Result<String, SchematronError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(SchematronError::new(
            SchematronFailureKind::InvalidSchema,
            "CXML_SCH_EMPTY_CONTEXT",
            "Schematron rule/@context must not be empty.",
        ));
    }
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut quote: Option<char> = None;

    for (idx, ch) in trimmed.char_indices() {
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
                if let Some(seg) = trimmed.get(start..idx) {
                    parts.push(normalize_single_context(seg)?);
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if let Some(tail) = trimmed.get(start..) {
        parts.push(normalize_single_context(tail)?);
    }
    Ok(parts.join(" | "))
}

fn normalize_single_context(seg: &str) -> Result<String, SchematronError> {
    let s = seg.trim();
    if s.is_empty() {
        return Err(SchematronError::new(
            SchematronFailureKind::InvalidSchema,
            "CXML_SCH_EMPTY_CONTEXT",
            "Empty branch in Schematron rule/@context union.",
        ));
    }
    if s.starts_with('/') {
        Ok(s.to_owned())
    } else {
        Ok(format!("//{s}"))
    }
}
