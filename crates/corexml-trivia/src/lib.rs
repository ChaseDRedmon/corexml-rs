//! Lossless, trivia-preserving, zero-`unsafe` UTF-8 XML document model and minimal-diff
//! span patcher ported from `CoreXml.Trivia`.

#![forbid(unsafe_code)]

pub mod document;
pub mod error;
pub mod options;
pub mod patcher;

pub use document::{TextSpan, XmlTriviaAttr, XmlTriviaDocument, XmlTriviaElement};
pub use error::{TriviaError, TriviaFailureKind};
pub use options::XmlTriviaOptions;
pub use patcher::XmlSpanPatcher;
