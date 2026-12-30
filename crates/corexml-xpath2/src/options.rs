//! Bounded options, offline document resolver, and runtime context for XPath 2.0 / 3.1.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use corexml_dom::XmlDocument;
use corexml_xpath::{XmlXPathExecutionBudget, XmlXPathNodeRef};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::xdm::XdmSequence;

/// Bounded resource quotas and feature switches controlling XPath 2.0 / 3.1 execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlXPath2Options {
    /// Maximum expression length in UTF-8 bytes (`16_384`).
    pub max_expression_length: usize,
    /// Maximum AST nesting depth (`64`, max `1_024`).
    pub max_ast_depth: usize,
    /// Maximum recursive evaluation depth (`64`, max `1_024`).
    pub max_evaluation_depth: usize,
    /// Maximum evaluation steps per evaluation or shared budget (`200_000`).
    pub max_evaluation_steps: u64,
    /// Maximum item count in any sequence (`65_536`).
    pub max_sequence_length: usize,
    /// Maximum length of any single materialized string (`1_048_576`).
    pub max_string_length: usize,
    /// Maximum cumulative materialized string bytes (`16 MiB`).
    pub max_total_string_chars: u64,
    /// Maximum regex pattern length in `matches`/`replace`/`tokenize` (`1_024`).
    pub max_regex_pattern_length: usize,
    /// Maximum finite regex quantifier bound (`1_000`).
    pub max_regex_quantifier: u64,
    /// Enable safe XPath 3.0/3.1 subset (`let`, `||`, `!`, `=>`; default `true`).
    pub enable_xpath3_subset: bool,
}

impl Default for XmlXPath2Options {
    fn default() -> Self {
        Self {
            max_expression_length: 16_384,
            max_ast_depth: 64,
            max_evaluation_depth: 64,
            max_evaluation_steps: 200_000,
            max_sequence_length: 65_536,
            max_string_length: 1_048_576,
            max_total_string_chars: 16 * 1024 * 1024,
            max_regex_pattern_length: 1_024,
            max_regex_quantifier: 1_000,
            enable_xpath3_subset: true,
        }
    }
}

impl XmlXPath2Options {
    /// Validates that every configured quota is positive and within safe limits.
    pub fn validate(&self) -> Result<(), XmlXPath2Error> {
        if self.max_expression_length == 0
            || self.max_ast_depth == 0
            || self.max_ast_depth > 1_024
            || self.max_evaluation_depth == 0
            || self.max_evaluation_depth > 1_024
            || self.max_evaluation_steps == 0
            || self.max_sequence_length == 0
            || self.max_string_length == 0
            || self.max_total_string_chars == 0
            || self.max_regex_pattern_length == 0
            || self.max_regex_quantifier == 0
        {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::InvalidExpression,
                "CXML_XP2_INVALID_OPTIONS",
                "XPath 2.0/3.1 execution quotas must be greater than zero (depth <= 1024).",
            ));
        }
        Ok(())
    }
}

/// Caller-supplied offline resolver for `doc()`, `doc-available()`, and `document()`.
///
/// Zero filesystem or network I/O is performed unless explicitly supplied.
pub trait XmlXPath2DocumentResolver: Send + Sync {
    /// Resolves `uri` to a parsed [`XmlDocument`], or returns `None` if absent.
    fn resolve_document(&self, uri: &str) -> Option<Arc<XmlDocument>>;
}

/// In-memory map-backed offline [`XmlXPath2DocumentResolver`].
#[derive(Debug, Default)]
pub struct InMemoryDocumentResolver {
    docs: HashMap<String, Arc<XmlDocument>>,
}

impl InMemoryDocumentResolver {
    /// Creates an empty in-memory document resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a parsed document under `uri`.
    pub fn add(&mut self, uri: &str, doc: Arc<XmlDocument>) -> &mut Self {
        self.docs.insert(uri.to_owned(), doc);
        self
    }
}

impl XmlXPath2DocumentResolver for InMemoryDocumentResolver {
    fn resolve_document(&self, uri: &str) -> Option<Arc<XmlDocument>> {
        self.docs.get(uri).map(Arc::clone)
    }
}

/// Runtime evaluation context for XPath 2.0 / 3.1 expressions.
pub struct XmlXPath2Context<'a> {
    /// Execution quotas and feature switches.
    pub options: XmlXPath2Options,
    /// Optional shared step/string budget across expressions.
    pub budget: Option<Arc<XmlXPathExecutionBudget>>,
    /// Variable bindings keyed by `(namespace_uri, local_name)`.
    pub variables: HashMap<(String, String), XdmSequence>,
    /// Optional offline resolver for `doc()`, `doc-available()`, and `document()`.
    pub document_resolver: Option<&'a dyn XmlXPath2DocumentResolver>,
    /// Optional explicit `current()` node override.
    pub current_node: Option<XmlXPathNodeRef>,
    /// Optional deterministic UTC Unix timestamp (seconds) for `current-dateTime()`,
    /// `current-date()`, and `current-time()`. Defaults to current wall-clock UTC when `None`.
    pub evaluation_time_unix: Option<i64>,
    /// Implicit timezone offset in minutes from UTC (`-840..=840`, default `0` = UTC).
    pub implicit_timezone_minutes: i32,
}

impl fmt::Debug for XmlXPath2Context<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlXPath2Context")
            .field("options", &self.options)
            .field("has_budget", &self.budget.is_some())
            .field("variables_count", &self.variables.len())
            .field("has_document_resolver", &self.document_resolver.is_some())
            .field("current_node", &self.current_node)
            .field("evaluation_time_unix", &self.evaluation_time_unix)
            .field("implicit_timezone_minutes", &self.implicit_timezone_minutes)
            .finish()
    }
}

impl Default for XmlXPath2Context<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlXPath2Context<'_> {
    /// Creates an empty default evaluation context.
    #[must_use]
    pub fn new() -> Self {
        Self {
            options: XmlXPath2Options::default(),
            budget: None,
            variables: HashMap::new(),
            document_resolver: None,
            current_node: None,
            evaluation_time_unix: None,
            implicit_timezone_minutes: 0,
        }
    }

    /// Binds a variable in the empty namespace.
    pub fn set_variable(&mut self, local_name: &str, value: XdmSequence) -> &mut Self {
        self.variables
            .insert((String::new(), local_name.to_owned()), value);
        self
    }

    /// Binds a namespace-qualified variable.
    pub fn set_variable_ns(
        &mut self,
        namespace_uri: &str,
        local_name: &str,
        value: XdmSequence,
    ) -> &mut Self {
        self.variables
            .insert((namespace_uri.to_owned(), local_name.to_owned()), value);
        self
    }
}
