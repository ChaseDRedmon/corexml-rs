//! Safe, non-overlapping byte-range autofixer (`--fix`) mirroring `CoreXml.CodeFixes`.

use std::fs;
use std::path::Path;

use crate::rules::{LintDiagnostic, LintError, LintFix, LintOptions};
use crate::visitor::{audit_source, collect_rust_files};

/// Applies all safe, non-overlapping [`LintFix`] edits from `diagnostics` to `source`.
///
/// Returns `(updated_source, applied_fix_count)`. Out-of-bounds, non-UTF-8-boundary, or
/// overlapping edits are skipped cleanly without panicking.
#[must_use]
pub fn apply_fixes_to_source(source: &str, diagnostics: &[LintDiagnostic]) -> (String, usize) {
    let mut fixes: Vec<&LintFix> = diagnostics
        .iter()
        .filter_map(|d| d.fix.as_ref())
        .filter(|f| {
            f.start_byte <= f.end_byte
                && f.end_byte <= source.len()
                && source.is_char_boundary(f.start_byte)
                && source.is_char_boundary(f.end_byte)
        })
        .collect();

    if fixes.is_empty() {
        return (source.to_owned(), 0);
    }

    fixes.sort_by_key(|f| (f.start_byte, f.end_byte));

    // Keep strictly non-overlapping fixes.
    let mut accepted: Vec<&LintFix> = Vec::with_capacity(fixes.len());
    let mut last_end = 0usize;
    for fix in fixes {
        if fix.start_byte >= last_end {
            last_end = fix.end_byte;
            accepted.push(fix);
        }
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for fix in &accepted {
        if let Some(prefix) = source.get(cursor..fix.start_byte) {
            out.push_str(prefix);
        }
        out.push_str(fix.replacement);
        cursor = fix.end_byte;
    }
    if let Some(tail) = source.get(cursor..) {
        out.push_str(tail);
    }

    (out, accepted.len())
}

/// Audits all `.rs` files under `root`, writes back any safe mechanical fixes, and returns
/// `(remaining_diagnostics, total_applied_fixes)`.
pub fn audit_and_fix_directory(
    root: &Path,
    options: LintOptions,
) -> Result<(Vec<LintDiagnostic>, usize), LintError> {
    let files = collect_rust_files(root, options)?;
    let mut remaining = Vec::new();
    let mut total_applied = 0usize;

    for file in files {
        let path_str = file.display().to_string();
        let src = fs::read_to_string(&file).map_err(|e| LintError {
            path: path_str.clone(),
            // corexml-lint: allow(CXML1016) -- local CLI filesystem diagnostic, never exposed on wire
            message: format!("Failed to read file: {e}"),
        })?;
        let diags = audit_source(&path_str, &src, options)?;
        let (updated, applied) = apply_fixes_to_source(&src, &diags);
        if applied > 0 {
            fs::write(&file, &updated).map_err(|e| LintError {
                path: path_str.clone(),
                // corexml-lint: allow(CXML1016) -- local CLI filesystem diagnostic, never exposed on wire
                message: format!("Failed to write fixed file: {e}"),
            })?;
            total_applied = total_applied.saturating_add(applied);
            let mut after = audit_source(&path_str, &updated, options)?;
            remaining.append(&mut after);
        } else {
            remaining.extend(diags);
        }
    }

    Ok((remaining, total_applied))
}
