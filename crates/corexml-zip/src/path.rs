//! Strict ZIP entry path confinement, nested-archive checks, and ASCII collision keys.

use crate::error::{ZipError, ZipFailureKind};
use crate::limits::XmlZipPackageLimits;

const NESTED_ARCHIVE_EXTS: &[&str] = &[
    ".zip", ".jar", ".war", ".ear", ".docx", ".xlsx", ".pptx", ".epub", ".odt", ".ods", ".odp",
    ".kmz", ".asics", ".asice", ".scs", ".sce", ".7z", ".gz", ".tar", ".tgz",
];

/// Validates a ZIP entry path against traversal, absolute paths, Windows drive letters,
/// backslashes, control characters, empty segments, and nested archive extensions.
pub fn validate_zip_entry_path(path: &str, limits: &XmlZipPackageLimits) -> Result<bool, ZipError> {
    limits.validate()?;
    if path.is_empty() || path.len() > limits.max_path_length {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_PATH_LEN",
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_ABS_PATH",
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_BAD_PATH_CHAR",
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_DRIVE_PATH",
        ));
    }
    let is_dir = path.ends_with('/');
    if is_dir && !limits.allow_directory_entries {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_DIR_DISALLOWED",
        ));
    }
    let check_path = if is_dir {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    };
    if check_path.is_empty() {
        return Err(ZipError::new(
            ZipFailureKind::InvalidPath,
            "CXML_ZIP_EMPTY_PATH",
        ));
    }
    for seg in check_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ZipError::new(
                ZipFailureKind::InvalidPath,
                "CXML_ZIP_PATH_TRAVERSAL",
            ));
        }
    }
    if !is_dir && !limits.allow_nested_archives {
        let lower = path.to_ascii_lowercase();
        if NESTED_ARCHIVE_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            return Err(ZipError::new(
                ZipFailureKind::NestedArchiveProhibited,
                "CXML_ZIP_NESTED_ARCHIVE",
            ));
        }
    }
    Ok(is_dir)
}

/// Returns the ASCII-lowercased collision key used to reject case-colliding entries.
#[must_use]
pub fn zip_collision_key(path: &str) -> String {
    path.trim_end_matches('/').to_ascii_lowercase()
}
