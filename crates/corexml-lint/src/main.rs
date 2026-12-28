//! `cargo-corexml-audit` CLI scanning Rust crates for unsafe CoreXml consumer opt-outs.

use std::path::PathBuf;
use std::process::ExitCode;

use corexml_lint::{LintOptions, LintSeverity, audit_directory};

fn main() -> ExitCode {
    let mut options = LintOptions::default();
    let mut deny_warnings = false;
    let mut targets = Vec::new();

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "corexml-audit" => {}
            "--include-tests" => options.include_tests = true,
            "--deny-warnings" => deny_warnings = true,
            "--help" | "-h" => {
                println!(
                    "Usage: cargo-corexml-audit [--include-tests] [--deny-warnings] [PATH...]"
                );
                return ExitCode::SUCCESS;
            }
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    if targets.is_empty() {
        targets.push(PathBuf::from("."));
    }

    let mut has_error = false;
    for target in targets {
        match audit_directory(&target, options) {
            Ok(diags) => {
                for d in diags {
                    let sev = match d.severity {
                        LintSeverity::Error => "error",
                        LintSeverity::Warning => "warning",
                        LintSeverity::Info => "info",
                    };
                    println!(
                        "{}:{}:{}: {sev}[{}]: {} ({})",
                        d.file, d.line, d.column, d.id, d.message, d.help
                    );
                    if d.severity == LintSeverity::Error
                        || (deny_warnings && d.severity == LintSeverity::Warning)
                    {
                        has_error = true;
                    }
                }
            }
            Err(err) => {
                eprintln!("{err}");
                has_error = true;
            }
        }
    }
    if has_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
