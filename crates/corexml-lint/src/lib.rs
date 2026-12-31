//! Consumer security policy AST linter (`cargo-corexml-audit`) mirroring `CoreXml.Analyzers`
//! across 39 Rust-applicable rules (`CXML1001`–`CXML9009`), safe `--fix` autofixes, and
//! SARIF 2.1.0 reporting.

#![forbid(unsafe_code)]

pub mod fix;
pub mod rules;
pub mod sarif;
pub mod visitor;

pub use fix::{apply_fixes_to_source, audit_and_fix_directory};
pub use rules::{
    LintDiagnostic, LintError, LintFix, LintOptions, LintSeverity, RULE_CATALOG, RuleInfo,
};
pub use sarif::format_sarif;
pub use visitor::{audit_directory, audit_source};
