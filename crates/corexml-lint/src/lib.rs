//! Consumer security policy AST linter (`cargo-corexml-audit`) mirroring `CoreXml.Analyzers`
//! rules (`CXML1004`, `CXML1013`, `CXML1014`, `CXML4060`, `CXML5013`, `CXML8001`, `CXML8010`,
//! `CXML8100`, `CXML9002`, `CXML9004`, and `CXML9009`).

#![forbid(unsafe_code)]

pub mod rules;
pub mod visitor;

pub use rules::{LintDiagnostic, LintError, LintOptions, LintSeverity};
pub use visitor::{audit_directory, audit_source};
