//! Privacy-safe error types for bounded W3C XPath 1.0 compilation and evaluation.

use thiserror::Error;

/// Classification of XPath 1.0 compilation and evaluation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlXPathFailureKind {
    /// Expression syntax is invalid or rejected.
    InvalidExpression,
    /// A QName prefix could not be resolved in the supplied namespace context.
    UnknownNamespacePrefix,
    /// A variable reference could not be resolved.
    UnknownVariable,
    /// A function call named an unknown or unregistered function.
    UnknownFunction,
    /// A function call received an invalid number of arguments.
    InvalidArgumentCount,
    /// An operand or return value could not be converted to the required XPath type.
    InvalidType,
    /// A configured compilation or evaluation resource budget was exceeded.
    LimitExceeded,
}

/// Privacy-safe error returned by `corexml-xpath` operations.
///
/// Messages are constant static diagnostics and never echo raw XML or PHI fragments.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}", self.format_display())]
pub struct XmlXPathError {
    /// Failure classification.
    pub kind: XmlXPathFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Optional 0-based byte offset inside the XPath expression where compilation failed.
    pub position: Option<usize>,
    /// Constant privacy-safe diagnostic summary.
    pub message: &'static str,
}

impl XmlXPathError {
    /// Creates an [`XmlXPathError`] without a source offset.
    #[must_use]
    pub const fn new(kind: XmlXPathFailureKind, code: &'static str, message: &'static str) -> Self {
        Self {
            kind,
            code,
            position: None,
            message,
        }
    }

    /// Creates an [`XmlXPathError`] at a 0-based byte offset inside the XPath expression.
    #[must_use]
    pub const fn at(
        kind: XmlXPathFailureKind,
        code: &'static str,
        position: usize,
        message: &'static str,
    ) -> Self {
        Self {
            kind,
            code,
            position: Some(position),
            message,
        }
    }

    fn format_display(&self) -> String {
        match self.position {
            Some(pos) => format!("[{}] {} (position {pos})", self.code, self.message),
            None => format!("[{}] {}", self.code, self.message),
        }
    }
}
