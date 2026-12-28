//! Zero-`unsafe`, bounded W3C XPath 1.0 compiler and evaluator over `corexml-dom`.

#![forbid(unsafe_code)]

mod ast;
pub mod document;
pub mod error;
pub mod evaluator;
mod lexer;
pub mod options;
mod parser;
pub mod value;

pub use document::{XmlXPathDocument, XmlXPathNodeKind, XmlXPathNodeRef};
pub use error::{XmlXPathError, XmlXPathFailureKind};
pub use evaluator::XmlXPathExpression;
pub use options::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathExecutionBudget, XmlXPathFunctionResolver,
    XmlXPathOptions, XmlXPathVariableResolver,
};
pub use value::{XmlXPathValue, number_to_xpath_string, xpath_round, xpath_string_to_number};
