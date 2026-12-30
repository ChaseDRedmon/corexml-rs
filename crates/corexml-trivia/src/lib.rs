//! Lossless, trivia-preserving, zero-`unsafe` UTF-8 XML syntax tree and minimal-diff
//! span patcher ported from `CoreXml.Trivia`.

#![forbid(unsafe_code)]

pub mod codec;
pub mod document;
pub mod error;
pub mod nodes;
pub mod options;
pub mod patcher;
mod scanner;

pub use document::{TextSpan, XmlTriviaAttr, XmlTriviaDocument, XmlTriviaElement};
pub use error::{TriviaError, TriviaFailureKind};
pub use nodes::{XmlTriviaAttrDetail, XmlTriviaDeclaration, XmlTriviaNode, XmlTriviaNodeKind};
pub use options::XmlTriviaOptions;
pub use patcher::XmlSpanPatcher;
