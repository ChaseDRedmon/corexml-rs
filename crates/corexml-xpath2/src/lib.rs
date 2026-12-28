//! Bounded, zero-`unsafe` W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron binding.

#![forbid(unsafe_code)]

mod ast;
pub mod error;
pub mod evaluator;
mod functions;
mod lexer;
pub mod options;
mod parser;
pub mod schematron_binding;
pub mod xdm;

pub use error::{XmlXPath2Error, XmlXPath2FailureKind};
pub use evaluator::XmlXPath2Expression;
pub use options::{
    InMemoryDocumentResolver, XmlXPath2Context, XmlXPath2DocumentResolver, XmlXPath2Options,
};
pub use schematron_binding::XPath2SchematronQueryBinding;
pub use xdm::{XdmAtomic, XdmItem, XdmSequence, atomic_eq, compare_atomic};
