//! Repository-root and symlink containment helper for `.resx` `ResXFileRef` entries.

use std::fs;
use std::path::{Component, Path};

/// Validates a relative `ResXFileRef` path lexically and optionally against `repository_root`.
pub(crate) fn try_validate_file_ref_path(
    raw_path: &str,
    repository_root: Option<&Path>,
    check_filesystem_symlinks: bool,
) -> Result<String, String> {
    if raw_path.trim().is_empty() {
        return Err("ResXFileRef path cannot be empty.".to_owned());
    }
    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("ResXFileRef path contains prohibited control characters.".to_owned());
    }
    if raw_path.starts_with("\\\\") || raw_path.starts_with("//") {
        return Err("UNC path is prohibited in ResXFileRef.".to_owned());
    }
    let bytes = raw_path.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err("Drive prefix is prohibited in ResXFileRef.".to_owned());
    }
    if let Some((prefix, _)) = raw_path.split_once(':')
        && !prefix.is_empty()
        && !prefix.contains('/')
        && !prefix.contains('\\')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err("URI scheme is prohibited in ResXFileRef.".to_owned());
    }
    if raw_path.starts_with('/') || raw_path.starts_with('\\') {
        return Err("Absolute path is prohibited in ResXFileRef.".to_owned());
    }
    let replaced = raw_path.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Parent directory traversal '..' is prohibited in ResXFileRef.".to_owned());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err("ResXFileRef path resolved empty.".to_owned());
    }
    let normalized = parts.join("/");
    if let Some(root) = repository_root {
        let canon_root = fs::canonicalize(root)
            .map_err(|_| "Failed to canonicalize ResXFileRef repository root.".to_owned())?;
        let mut current = canon_root.clone();
        for seg in &parts {
            let sub = Path::new(seg);
            if !sub.components().all(|c| matches!(c, Component::Normal(_))) {
                return Err("Invalid segment in ResXFileRef path.".to_owned());
            }
            current.push(sub);
            if check_filesystem_symlinks
                && let Ok(meta) = fs::symlink_metadata(&current)
                && meta.file_type().is_symlink()
            {
                return Err("Symlink detected along ResXFileRef path.".to_owned());
            }
        }
        if !current.starts_with(&canon_root) {
            return Err("ResXFileRef path escapes repository root.".to_owned());
        }
        if current.exists()
            && let Ok(canon) = fs::canonicalize(&current)
            && !canon.starts_with(&canon_root)
        {
            return Err("Canonicalized ResXFileRef path escapes repository root.".to_owned());
        }
    }
    Ok(normalized)
}
