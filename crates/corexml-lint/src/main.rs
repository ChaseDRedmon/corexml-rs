//! `cargo-corexml-audit` CLI scanning Rust crates for unsafe CoreXml consumer opt-outs,
//! supporting `--fix`, `--format text|sarif`, and `--min-severity info|warning|error`.

use std::path::PathBuf;
use std::process::ExitCode;

use corexml_lint::{
    LintOptions, LintSeverity, audit_and_fix_directory, audit_directory, format_sarif,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Sarif,
}

fn main() -> ExitCode {
    let mut options = LintOptions::default();
    let mut deny_warnings = false;
    let mut apply_fixes = false;
    let mut format = OutputFormat::Text;
    let mut targets = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "corexml-audit" => {}
            "--include-tests" => options.include_tests = true,
            "--enable-pq-hints" => options.enable_pq_hints = true,
            "--deny-warnings" => deny_warnings = true,
            "--fix" => apply_fixes = true,
            "--format" => match args.next().as_deref() {
                Some("text") => format = OutputFormat::Text,
                Some("sarif") => format = OutputFormat::Sarif,
                other => {
                    eprintln!("Unsupported --format value: {other:?} (expected 'text' or 'sarif')");
                    return ExitCode::FAILURE;
                }
            },
            "--min-severity" => match args.next().as_deref() {
                Some("info") => options.min_severity = LintSeverity::Info,
                Some("warning") => options.min_severity = LintSeverity::Warning,
                Some("error") => options.min_severity = LintSeverity::Error,
                other => {
                    eprintln!(
                        "Unsupported --min-severity value: {other:?} (expected 'info', 'warning', or 'error')"
                    );
                    return ExitCode::FAILURE;
                }
            },
            "--help" | "-h" => {
                println!(
                    "Usage: cargo-corexml-audit [--include-tests] [--enable-pq-hints] [--deny-warnings] [--fix] [--format text|sarif] [--min-severity info|warning|error] [PATH...]"
                );
                return ExitCode::SUCCESS;
            }
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    if targets.is_empty() {
        targets.push(PathBuf::from("."));
    }

    let mut all_diags = Vec::new();
    let mut total_fixed = 0usize;
    let mut has_error = false;

    for target in targets {
        let res = if apply_fixes {
            audit_and_fix_directory(&target, options)
        } else {
            audit_directory(&target, options).map(|d| (d, 0))
        };
        match res {
            Ok((diags, fixed)) => {
                total_fixed = total_fixed.saturating_add(fixed);
                all_diags.extend(diags);
            }
            Err(err) => {
                eprintln!("{err}");
                has_error = true;
            }
        }
    }

    for d in &all_diags {
        if d.severity == LintSeverity::Error
            || (deny_warnings && d.severity == LintSeverity::Warning)
        {
            has_error = true;
        }
    }

    match format {
        OutputFormat::Text => {
            if apply_fixes && total_fixed > 0 {
                eprintln!("Applied {total_fixed} safe security autofix(es).");
            }
            for d in &all_diags {
                let sev = match d.severity {
                    LintSeverity::Error => "error",
                    LintSeverity::Warning => "warning",
                    LintSeverity::Info => "info",
                };
                println!(
                    "{}:{}:{}: {sev}[{}]: {} ({})",
                    d.file, d.line, d.column, d.id, d.message, d.help
                );
            }
        }
        OutputFormat::Sarif => {
            print!("{}", format_sarif(&all_diags));
        }
    }

    if has_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
