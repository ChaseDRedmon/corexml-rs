//! ISO Schematron `xpath2` / `xpath3` query binding powered by [`XmlXPath2Expression`].

use std::collections::HashMap;
use std::sync::Arc;

use corexml_schematron::{
    SchematronCompiledExpression, SchematronError, SchematronFailureKind, SchematronQueryBinding,
    SchematronQueryScope, SchematronValidationOptions, SchematronVariableValue,
    normalize_context_pattern,
};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeRef,
    XmlXPathOptions,
};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::evaluator::XmlXPath2Expression;
use crate::options::{XmlXPath2Context, XmlXPath2DocumentResolver, XmlXPath2Options};
use crate::xdm::{XdmAtomic, XdmSequence};

/// Plug-in [`SchematronQueryBinding`] supporting `xpath2`, `xpath2.0`, `xpath3`, `xpath3.0`,
/// and `xpath3.1` (case-insensitive). Always declines `xslt`, `xslt2`, and `xslt3`.
pub struct XPath2SchematronQueryBinding {
    options: XmlXPath2Options,
    document_resolver: Option<Arc<dyn XmlXPath2DocumentResolver>>,
}

impl std::fmt::Debug for XPath2SchematronQueryBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XPath2SchematronQueryBinding")
            .field("options", &self.options)
            .field("has_document_resolver", &self.document_resolver.is_some())
            .finish()
    }
}

impl Default for XPath2SchematronQueryBinding {
    fn default() -> Self {
        Self::new(XmlXPath2Options::default(), None)
    }
}

impl XPath2SchematronQueryBinding {
    /// Creates a new XPath 2.0 / 3.1 Schematron query binding.
    #[must_use]
    pub fn new(
        options: XmlXPath2Options,
        document_resolver: Option<Arc<dyn XmlXPath2DocumentResolver>>,
    ) -> Self {
        Self {
            options,
            document_resolver,
        }
    }
}

impl SchematronQueryBinding for XPath2SchematronQueryBinding {
    fn supports_query_binding(&self, query_binding: &str) -> bool {
        let lower = query_binding.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "xpath2" | "xpath2.0" | "xpath3" | "xpath3.0" | "xpath3.1"
        )
    }

    fn compile(
        &self,
        expression: &str,
        namespaces: &XmlNamespaceContext,
        options: &XmlXPathOptions,
        site: &str,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError> {
        let merged = merge_options(self.options, options);
        let expr = XmlXPath2Expression::compile(expression, Some(namespaces), Some(&merged))
            .map_err(|err| {
                SchematronError::new(
                    SchematronFailureKind::ExpressionCompileError,
                    "CXML_SCH_XP2_COMPILE",
                    format!("Failed to compile XPath 2.0/3.1 at {site}: {}", err.message),
                )
            })?;
        Ok(Arc::new(CompiledXPath2Expr {
            expr,
            options: merged,
            document_resolver: self.document_resolver.clone(),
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
        _options: &SchematronValidationOptions,
        budget: Arc<XmlXPathExecutionBudget>,
    ) -> Box<dyn SchematronQueryScope> {
        Box::new(XPath2Scope {
            current_node: None,
            budget,
            vars: HashMap::new(),
        })
    }
}

fn merge_options(base: XmlXPath2Options, xpath: &XmlXPathOptions) -> XmlXPath2Options {
    XmlXPath2Options {
        max_expression_length: base.max_expression_length.min(xpath.max_expression_length),
        max_ast_depth: base.max_ast_depth.min(xpath.max_ast_depth),
        max_evaluation_depth: base.max_evaluation_depth.min(xpath.max_evaluation_depth),
        max_sequence_length: base.max_sequence_length.min(xpath.max_result_nodes),
        max_string_length: base.max_string_length.min(xpath.max_string_length),
        max_total_string_chars: base
            .max_total_string_chars
            .min(xpath.max_total_string_chars),
        ..base
    }
}

#[derive(Debug)]
struct XPath2Scope {
    current_node: Option<XmlXPathNodeRef>,
    budget: Arc<XmlXPathExecutionBudget>,
    vars: HashMap<(String, String), SchematronVariableValue>,
}

impl SchematronQueryScope for XPath2Scope {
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
            vars: self.vars.clone(),
        })
    }

    fn set_variable(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        value: SchematronVariableValue,
    ) {
        self.vars
            .insert((namespace_uri.to_owned(), local_name.to_owned()), value);
    }

    fn get_variable(
        &self,
        namespace_uri: &str,
        local_name: &str,
    ) -> Option<&SchematronVariableValue> {
        self.vars
            .get(&(namespace_uri.to_owned(), local_name.to_owned()))
    }
}

struct CompiledXPath2Expr {
    expr: XmlXPath2Expression,
    options: XmlXPath2Options,
    document_resolver: Option<Arc<dyn XmlXPath2DocumentResolver>>,
}

impl std::fmt::Debug for CompiledXPath2Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledXPath2Expr")
            .field("expr", &self.expr.expression())
            .finish()
    }
}

impl CompiledXPath2Expr {
    fn eval(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<XdmSequence, SchematronError> {
        let mut vars = HashMap::new();
        // Copy scope variables referenced by this expression (via the AST isn't exposed;
        // extract lazily? Actually SchematronQueryScope doesn't enumerate keys, so
        // copy variables by inspecting `$name` tokens in the expression source!).
        for var_name in extract_dollar_var_names(self.expr.expression()) {
            if let Some(val) = scope.get_variable("", &var_name) {
                let seq = match val {
                    SchematronVariableValue::Opaque(arc) => arc
                        .downcast_ref::<XdmSequence>()
                        .cloned()
                        .unwrap_or_else(XdmSequence::empty),
                    SchematronVariableValue::XPath1(v) => match v {
                        corexml_xpath::XmlXPathValue::Boolean(b) => XdmSequence::bool_val(*b),
                        corexml_xpath::XmlXPathValue::Number(n) => {
                            XdmSequence::atomic(XdmAtomic::Double(*n))
                        }
                        corexml_xpath::XmlXPathValue::String(s) => {
                            XdmSequence::string_val(s.as_str())
                        }
                        corexml_xpath::XmlXPathValue::NodeSet(nodes) => {
                            XdmSequence::nodes(nodes.clone())
                        }
                    },
                };
                vars.insert((String::new(), var_name), seq);
            }
        }
        let ctx = XmlXPath2Context {
            options: self.options,
            budget: Some(Arc::clone(scope.budget())),
            variables: vars,
            document_resolver: self.document_resolver.as_deref(),
            current_node: scope.current_node().or(Some(context_node)),
            evaluation_time_unix: None,
            implicit_timezone_minutes: 0,
        };
        self.expr
            .evaluate(doc, context_node, &ctx)
            .map_err(map_xp2_err)
    }
}

impl SchematronCompiledExpression for CompiledXPath2Expr {
    fn evaluate_node_set(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<Vec<XmlXPathNodeRef>, SchematronError> {
        self.eval(doc, context_node, scope)?
            .as_nodes()
            .map_err(map_xp2_err)
    }

    fn evaluate_boolean(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<bool, SchematronError> {
        self.eval(doc, context_node, scope)?
            .effective_boolean_value()
            .map_err(map_xp2_err)
    }

    fn evaluate_string(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<String, SchematronError> {
        self.eval(doc, context_node, scope)?
            .to_string_value(doc, scope.budget().as_ref(), self.options.max_string_length)
            .map_err(map_xp2_err)
    }

    fn evaluate_variable(
        &self,
        doc: &XmlXPathDocument<'_>,
        context_node: XmlXPathNodeRef,
        scope: &dyn SchematronQueryScope,
    ) -> Result<SchematronVariableValue, SchematronError> {
        let seq = self.eval(doc, context_node, scope)?;
        Ok(SchematronVariableValue::Opaque(Arc::new(seq)))
    }
}

fn map_xp2_err(err: XmlXPath2Error) -> SchematronError {
    let kind = if err.kind == XmlXPath2FailureKind::LimitExceeded {
        SchematronFailureKind::LimitExceeded
    } else {
        SchematronFailureKind::ExpressionEvaluationError
    };
    SchematronError::new(kind, "CXML_SCH_XP2_EVAL", err.message)
}

fn extract_dollar_var_names(expr: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'$' {
            let start = i.saturating_add(1);
            let mut j = start;
            while let Some(&c) = bytes.get(j) {
                if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.') {
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            if j > start
                && let Some(name) = expr.get(start..j)
            {
                out.push(name.to_owned());
            }
            i = j;
            continue;
        }
        i = i.saturating_add(1);
    }
    out
}
