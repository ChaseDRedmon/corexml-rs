//! Canonical IMP root directory confinement and intermediate/leaf symlink rejection.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::models::ImfError;

/// Resolves `relative_path` strictly beneath `imp_root`, rejecting empty paths, control
/// characters, URI schemes, backslashes, absolute/drive paths, `..`, prefix-confusion escapes,
/// and symlinks on every intermediate directory and leaf file.
pub fn resolve_asset_path(imp_root: &Path, relative_path: &str) -> Result<PathBuf, ImfError> {
    if relative_path.is_empty() || relative_path.trim().is_empty() {
        return Err(ImfError::new(
            "IMF_PATH_EMPTY",
            "IMP relative asset path cannot be empty.",
        ));
    }
    if relative_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ImfError::new(
            "IMF_PATH_CONTROL_CHAR",
            "IMP asset path contains prohibited control characters.",
        ));
    }
    if relative_path.contains('\\') {
        return Err(ImfError::new(
            "IMF_PATH_BACKSLASH",
            "Backslashes are prohibited in IMP asset paths.",
        ));
    }
    if relative_path.starts_with('/') || has_uri_scheme_or_drive(relative_path) {
        return Err(ImfError::new(
            "IMF_PATH_ABSOLUTE_OR_SCHEME",
            "Absolute paths, drive prefixes, and URI schemes are prohibited in IMP asset paths.",
        ));
    }

    let canonical_root = fs::canonicalize(imp_root).map_err(|_| {
        ImfError::new(
            "IMF_ROOT_UNAVAILABLE",
            "Failed to canonicalize IMP root directory.",
        )
    })?;

    let mut current = canonical_root.clone();
    let mut saw_segment = false;
    for part in relative_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(ImfError::new(
                "IMF_PATH_TRAVERSAL",
                "Parent directory traversal ('..') is prohibited in IMP asset paths.",
            ));
        }
        let sub = Path::new(part);
        let is_normal = sub.components().all(|c| matches!(c, Component::Normal(_)));
        if !is_normal {
            return Err(ImfError::new(
                "IMF_PATH_INVALID_SEGMENT",
                "Invalid path segment in IMP asset path.",
            ));
        }
        current.push(sub);
        saw_segment = true;

        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ImfError::new(
                        "IMF_PATH_SYMLINK_REJECTED",
                        "Symlinks are prohibited along IMP asset paths.",
                    ));
                }
            }
            Err(_) => {
                // Non-existent target is allowed at confinement stage (callers report missing file).
            }
        }
    }

    if !saw_segment {
        return Err(ImfError::new(
            "IMF_PATH_EMPTY",
            "IMP relative asset path resolved to root directory.",
        ));
    }

    if !current.starts_with(&canonical_root) {
        return Err(ImfError::new(
            "IMF_PATH_ESCAPE",
            "Resolved IMP asset path escaped canonical root directory.",
        ));
    }

    if current.exists() {
        let resolved_target = fs::canonicalize(&current).map_err(|_| {
            ImfError::new(
                "IMF_PATH_CANONICALIZE_FAILED",
                "Failed to canonicalize resolved IMP asset path.",
            )
        })?;
        if !resolved_target.starts_with(&canonical_root) {
            return Err(ImfError::new(
                "IMF_PATH_ESCAPE",
                "Canonicalized IMP asset path escaped root directory.",
            ));
        }
        return Ok(resolved_target);
    }

    Ok(current)
}

fn has_uri_scheme_or_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return true;
    }
    if let Some((prefix, _)) = path.split_once(':')
        && !prefix.is_empty()
        && !prefix.contains('/')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return true;
    }
    false
}
