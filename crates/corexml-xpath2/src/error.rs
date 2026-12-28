//! Error types for bounded W3C XPath 2.0 / 3.1 compilation and evaluation.

use thiserror::Error;

/// Failure classification for XPath 2.0 / 3.1 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlXPath2FailureKind {
    /// Invalid expression or option configuration.
    InvalidExpression,
    /// Lexing or parsing syntax error.
    SyntaxError,
    /// Unbound namespace prefix in a QName or node test.
    UnknownNamespacePrefix,
    /// Reference to an unbound `$variable`.
    UnknownVariable,
    /// Call to an unknown function or wrong arity.
    UnknownFunction,
    /// Static or dynamic XDM type mismatch.
    TypeError,
    /// Runtime error (e.g. invalid cast, division by zero, unavailable `doc()`).
    DynamicError,
    /// Invalid or unsupported regular expression in `matches`/`replace`/`tokenize`.
    InvalidRegex,
    /// Configured length, depth, step, sequence, string, or regex quantifier quota exceeded.
    LimitExceeded,
    /// XPath 3.0/3.1 construct encountered while `enable_xpath3_subset` is `false`.
    UnsupportedFeature,
}

/// Privacy-safe error returned by `corexml-xpath2`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{failure_code}] {message}")]
pub struct XmlXPath2Error {
    /// Failure classification.
    pub kind: XmlXPath2FailureKind,
    /// Stable machine-readable error code.
    pub failure_code: &'static str,
    /// Static or bounded diagnostic message.
    pub message: String,
}

impl XmlXPath2Error {
    /// Creates a new [`XmlXPath2Error`].
    #[must_use]
    pub fn new(
        kind: XmlXPath2FailureKind,
        failure_code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            failure_code,
            message: message.into(),
        }
    }
}
