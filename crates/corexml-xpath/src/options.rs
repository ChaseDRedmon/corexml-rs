//! Bounded options, namespace context, shared execution budget, and resolver traits for XPath 1.0.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use corexml_core::is_ncname_5e;
use corexml_dom::{XML_NS_URI, XMLNS_NS_URI, XmlElementView};

use crate::document::XmlXPathNodeRef;
use crate::error::{XmlXPathError, XmlXPathFailureKind};
use crate::value::XmlXPathValue;

/// Bounded resource quotas controlling XPath 1.0 compilation and evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlXPathOptions {
    /// Maximum permitted XPath expression length in UTF-8 bytes (default `8_192`).
    pub max_expression_length: usize,
    /// Maximum permitted expression AST nesting depth (default `64`, max `1_024`).
    pub max_ast_depth: usize,
    /// Maximum permitted recursive evaluation depth (default `64`, max `1_024`).
    pub max_evaluation_depth: usize,
    /// Maximum permitted evaluation steps per evaluation or shared budget (default `100_000`).
    pub max_evaluation_steps: u64,
    /// Maximum permitted number of nodes in any intermediate or final node-set (default `65_536`).
    pub max_result_nodes: usize,
    /// Maximum permitted length of any single materialized string in bytes (default `1_048_576`).
    pub max_string_length: usize,
    /// Maximum permitted cumulative string bytes materialized across an evaluation (default `16 MiB`).
    pub max_total_string_chars: u64,
}

impl Default for XmlXPathOptions {
    fn default() -> Self {
        Self {
            max_expression_length: 8_192,
            max_ast_depth: 64,
            max_evaluation_depth: 64,
            max_evaluation_steps: 100_000,
            max_result_nodes: 65_536,
            max_string_length: 1_048_576,
            max_total_string_chars: 16 * 1024 * 1024,
        }
    }
}

impl XmlXPathOptions {
    /// Validates that every quota is positive and within safe architectural bounds.
    pub fn validate(&self) -> Result<(), XmlXPathError> {
        if self.max_expression_length == 0 {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_OPTION",
                "max_expression_length must be greater than zero.",
            ));
        }
        if self.max_ast_depth == 0 || self.max_ast_depth > 1_024 {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_OPTION",
                "max_ast_depth must be between 1 and 1024.",
            ));
        }
        if self.max_evaluation_depth == 0 || self.max_evaluation_depth > 1_024 {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_OPTION",
                "max_evaluation_depth must be between 1 and 1024.",
            ));
        }
        if self.max_evaluation_steps == 0
            || self.max_result_nodes == 0
            || self.max_string_length == 0
            || self.max_total_string_chars == 0
        {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_OPTION",
                "XPath execution quotas must be greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Prefix-to-namespace URI mapping used to resolve QNames during XPath 1.0 compilation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlNamespaceContext {
    bindings: HashMap<String, String>,
}

impl XmlNamespaceContext {
    /// Creates an empty mutable namespace context (implicit `xml` prefix is always bound).
    #[must_use]
    pub fn new() -> Self {
        Self {
            bindings: HashMap::new(),
        }
    }

    /// Creates an empty namespace context (alias for [`Self::new`]).
    #[must_use]
    pub fn empty() -> Self {
        Self::new()
    }

    /// Registers or replaces a namespace prefix binding, enforcing XML Namespaces rules.
    pub fn add_namespace(
        &mut self,
        prefix: &str,
        namespace_uri: &str,
    ) -> Result<&mut Self, XmlXPathError> {
        if prefix.trim().is_empty() || namespace_uri.trim().is_empty() {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_NS_BINDING",
                "Namespace prefix and URI must be non-empty.",
            ));
        }
        if prefix == "xmlns" {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_RESERVED_PREFIX",
                "The 'xmlns' prefix is reserved and cannot be bound.",
            ));
        }
        if namespace_uri == XMLNS_NS_URI {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_RESERVED_NS_URI",
                "The XMLNS namespace URI cannot be bound to a prefix.",
            ));
        }
        if prefix == "xml" {
            if namespace_uri != XML_NS_URI {
                return Err(XmlXPathError::new(
                    XmlXPathFailureKind::InvalidExpression,
                    "CXML_XPATH_RESERVED_PREFIX",
                    "The 'xml' prefix may only be bound to the XML namespace URI.",
                ));
            }
            return Ok(self);
        }
        if namespace_uri == XML_NS_URI {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_RESERVED_NS_URI",
                "Only the 'xml' prefix may be bound to the XML namespace URI.",
            ));
        }
        if !is_ncname_5e(prefix) {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_PREFIX",
                "Namespace prefix is not a valid XML NCName.",
            ));
        }
        self.bindings
            .insert(prefix.to_owned(), namespace_uri.to_owned());
        Ok(self)
    }

    /// Looks up a namespace prefix (including the implicit `xml` prefix).
    #[must_use]
    pub fn lookup_namespace(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NS_URI);
        }
        self.bindings.get(prefix).map(String::as_str)
    }

    /// Returns the registered explicit prefix bindings (excluding implicit `xml`).
    #[must_use]
    pub fn bindings(&self) -> &HashMap<String, String> {
        &self.bindings
    }

    /// Builds a namespace context from all active prefixed in-scope namespaces on `elem`.
    ///
    /// Default namespaces (`""`) and the implicit `xml` binding are skipped.
    #[must_use]
    pub fn from_element_in_scope(elem: XmlElementView<'_>) -> Self {
        let mut ctx = Self::new();
        for (prefix, uri) in elem.in_scope_namespaces() {
            if !prefix.is_empty() && prefix != "xml" && !uri.is_empty() {
                let _ = ctx.add_namespace(prefix, uri);
            }
        }
        ctx
    }
}

/// Shared atomic execution budget enforcing aggregate step and string-allocation limits.
#[derive(Debug)]
pub struct XmlXPathExecutionBudget {
    max_steps: u64,
    max_total_string_chars: u64,
    steps_evaluated: AtomicU64,
    string_chars_allocated: AtomicU64,
}

impl XmlXPathExecutionBudget {
    /// Creates a new execution budget with explicit step and cumulative string byte limits.
    #[must_use]
    pub fn new(max_steps: u64, max_total_string_chars: u64) -> Self {
        Self {
            max_steps,
            max_total_string_chars,
            steps_evaluated: AtomicU64::new(0),
            string_chars_allocated: AtomicU64::new(0),
        }
    }

    /// Returns the maximum permitted aggregate steps.
    #[must_use]
    pub const fn max_steps(&self) -> u64 {
        self.max_steps
    }

    /// Returns the total steps charged so far.
    #[must_use]
    pub fn steps_evaluated(&self) -> u64 {
        self.steps_evaluated.load(Ordering::Relaxed)
    }

    /// Returns the total string bytes charged so far.
    #[must_use]
    pub fn string_chars_allocated(&self) -> u64 {
        self.string_chars_allocated.load(Ordering::Relaxed)
    }

    /// Charges `steps` against this budget, failing closed if `max_steps` is exceeded.
    pub fn charge_steps(&self, steps: u64) -> Result<(), XmlXPathError> {
        if steps == 0 {
            return Ok(());
        }
        let prev = self.steps_evaluated.fetch_add(steps, Ordering::Relaxed);
        let total = prev.saturating_add(steps);
        if total > self.max_steps {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_STEPS",
                "XPath evaluation exceeded the maximum step budget.",
            ));
        }
        Ok(())
    }

    /// Charges `bytes` of materialized string data against this budget.
    pub fn charge_string_chars(&self, bytes: u64) -> Result<(), XmlXPathError> {
        if bytes == 0 {
            return Ok(());
        }
        let prev = self
            .string_chars_allocated
            .fetch_add(bytes, Ordering::Relaxed);
        let total = prev.saturating_add(bytes);
        if total > self.max_total_string_chars {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_TOTAL_CHARS",
                "XPath evaluation exceeded the cumulative string budget.",
            ));
        }
        Ok(())
    }
}

/// Resolves XPath variable references (`$name` or `$prefix:name`) during evaluation.
pub trait XmlXPathVariableResolver {
    /// Attempts to resolve a variable by expanded `(namespace_uri, local_name)`.
    fn resolve_variable(&self, namespace_uri: &str, local_name: &str) -> Option<XmlXPathValue>;
}

/// Resolves custom extension functions (such as XMLDSig `here()`) during XPath evaluation.
pub trait XmlXPathFunctionResolver {
    /// Attempts to invoke a custom extension function by expanded `(namespace_uri, local_name)`.
    ///
    /// Return `Ok(None)` when the function name is not handled by this resolver.
    fn invoke_function(
        &self,
        namespace_uri: &str,
        local_name: &str,
        args: &[XmlXPathValue],
        context_node: XmlXPathNodeRef,
    ) -> Result<Option<XmlXPathValue>, XmlXPathError>;
}

/// Runtime context passed to XPath 1.0 evaluation calls.
pub struct XmlXPathContext<'a> {
    /// Execution quotas (also used to initialize a per-call budget when `budget` is `None`).
    pub options: XmlXPathOptions,
    /// Optional shared budget across multiple evaluations (e.g. XPath Filter 2.0 clauses).
    pub budget: Option<Arc<XmlXPathExecutionBudget>>,
    /// Inline variable bindings keyed by `(namespace_uri, local_name)`.
    pub variables: HashMap<(String, String), XmlXPathValue>,
    /// Optional fallback variable resolver.
    pub variable_resolver: Option<&'a dyn XmlXPathVariableResolver>,
    /// Optional custom extension function resolver.
    pub function_resolver: Option<&'a dyn XmlXPathFunctionResolver>,
    /// Optional `current()` context node override.
    pub current_node: Option<XmlXPathNodeRef>,
}

impl fmt::Debug for XmlXPathContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlXPathContext")
            .field("options", &self.options)
            .field("has_budget", &self.budget.is_some())
            .field("variables_count", &self.variables.len())
            .field("has_variable_resolver", &self.variable_resolver.is_some())
            .field("has_function_resolver", &self.function_resolver.is_some())
            .field("current_node", &self.current_node)
            .finish()
    }
}

impl Default for XmlXPathContext<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> XmlXPathContext<'a> {
    /// Creates a default empty evaluation context.
    #[must_use]
    pub fn new() -> Self {
        Self {
            options: XmlXPathOptions::default(),
            budget: None,
            variables: HashMap::new(),
            variable_resolver: None,
            function_resolver: None,
            current_node: None,
        }
    }

    /// Sets a variable binding under `("", local_name)`.
    pub fn set_variable(&mut self, local_name: &str, value: XmlXPathValue) -> &mut Self {
        self.variables
            .insert((String::new(), local_name.to_owned()), value);
        self
    }

    /// Sets a namespace-qualified variable binding under `(namespace_uri, local_name)`.
    pub fn set_variable_ns(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        value: XmlXPathValue,
    ) -> &mut Self {
        self.variables
            .insert((namespace_uri.to_owned(), local_name.to_owned()), value);
        self
    }
}
