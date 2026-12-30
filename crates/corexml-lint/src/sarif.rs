//! Zero-dependency SARIF 2.1.0 JSON formatter for GitHub Code Scanning and CI pipelines.

use std::fmt::Write as _;

use crate::rules::{LintDiagnostic, LintSeverity, RULE_CATALOG};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Formats `diagnostics` as a valid SARIF 2.1.0 JSON document.
#[must_use]
pub fn format_sarif(diagnostics: &[LintDiagnostic]) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("{\n  \"$schema\": ");
    push_json_str(&mut out, SARIF_SCHEMA);
    out.push_str(",\n  \"version\": \"2.1.0\",\n  \"runs\": [\n    {\n      \"tool\": {\n        \"driver\": {\n          \"name\": \"cargo-corexml-audit\",\n          \"version\": ");
    push_json_str(&mut out, env!("CARGO_PKG_VERSION"));
    out.push_str(",\n          \"informationUri\": \"https://github.com/ChaseDRedmon/corexml-rs\",\n          \"rules\": [");

    for (idx, rule) in RULE_CATALOG.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n            {\n              \"id\": ");
        push_json_str(&mut out, rule.id);
        out.push_str(",\n              \"shortDescription\": { \"text\": ");
        push_json_str(&mut out, rule.summary);
        out.push_str(" },\n              \"defaultConfiguration\": { \"level\": ");
        push_json_str(&mut out, sarif_level(rule.default_severity));
        out.push_str(" },\n              \"properties\": { \"category\": ");
        push_json_str(&mut out, rule.category);
        out.push_str(" }\n            }");
    }

    out.push_str("\n          ]\n        }\n      },\n      \"results\": [");

    for (idx, d) in diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let full_msg = format!("{} ({})", d.message, d.help);
        out.push_str("\n        {\n          \"ruleId\": ");
        push_json_str(&mut out, d.id);
        out.push_str(",\n          \"level\": ");
        push_json_str(&mut out, sarif_level(d.severity));
        out.push_str(",\n          \"message\": { \"text\": ");
        push_json_str(&mut out, &full_msg);
        out.push_str(" },\n          \"locations\": [\n            {\n              \"physicalLocation\": {\n                \"artifactLocation\": { \"uri\": ");
        push_json_str(&mut out, &d.file);
        out.push_str(" },\n                \"region\": { \"startLine\": ");
        let _ = write!(out, "{}", d.line.max(1));
        out.push_str(", \"startColumn\": ");
        let _ = write!(out, "{}", d.column.max(1));
        out.push_str(" }\n              }\n            }\n          ]\n        }");
    }

    out.push_str("\n      ]\n    }\n  ]\n}\n");
    out
}

const fn sarif_level(severity: LintSeverity) -> &'static str {
    match severity {
        LintSeverity::Error => "error",
        LintSeverity::Warning => "warning",
        LintSeverity::Info => "note",
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
