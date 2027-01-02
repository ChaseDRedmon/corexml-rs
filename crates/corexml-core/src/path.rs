//! Reusable fail-closed relative path policy validation and anti-TOCTOU bounded I/O readers.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{XmlProcessingError, XmlProcessingFailureKind};

/// Parameterized policy governing relative package/archive/directory path validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelativePathPolicy {
    /// Maximum byte length of the path (default `4096`).
    pub max_len: usize,
    /// Maximum slash-delimited segment count (default `64`).
    pub max_segments: usize,
    /// Whether `\` separators are permitted (default `false`).
    pub allow_backslashes: bool,
    /// Whether `.` segments are permitted (default `false`).
    pub allow_dot_segment: bool,
    /// Reject any `:` character (blocks Windows drive letters and URI schemes; default `true`).
    pub reject_colon: bool,
    /// Reject ASCII control characters (`0x00..=0x1F`, `0x7F`; default `true`).
    pub reject_control_chars: bool,
    /// Reject leading `/` or `\` separators (default `true`).
    pub reject_leading_slash: bool,
    /// Reject Windows drive prefixes such as `C:` even when `reject_colon` is `false` (default `true`).
    pub reject_windows_drive: bool,
}

impl Default for RelativePathPolicy {
    fn default() -> Self {
        Self {
            max_len: 4096,
            max_segments: 64,
            allow_backslashes: false,
            allow_dot_segment: false,
            reject_colon: true,
            reject_control_chars: true,
            reject_leading_slash: true,
            reject_windows_drive: true,
        }
    }
}

/// Classification of a [`validate_relative_path`] rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelativePathViolation {
    /// Path is empty.
    Empty,
    /// Path exceeds `policy.max_len`.
    TooLong,
    /// Path contains an ASCII control character (`<= 0x1F` or `0x7F`).
    ControlCharacter,
    /// Path contains a backslash (`\`) while `allow_backslashes` is `false`.
    Backslash,
    /// Path begins with `/` or `\`.
    AbsoluteOrLeadingSlash,
    /// Path contains a Windows drive qualifier or `:` character.
    WindowsDriveOrColon,
    /// Path contains a `..` parent traversal segment.
    ParentTraversal,
    /// Path contains a `.` segment while `allow_dot_segment` is `false`.
    DotSegment,
    /// Path contains an empty segment (e.g., `a//b` or trailing `/`).
    EmptySegment,
    /// Path exceeds `policy.max_segments`.
    TooDeep,
}

/// Validates a relative path string strictly against `policy`.
///
/// Always rejects empty paths, parent traversal (`..`), and empty segments (`//` or trailing `/`).
pub fn validate_relative_path(
    path: &str,
    policy: &RelativePathPolicy,
) -> Result<(), RelativePathViolation> {
    if path.is_empty() {
        return Err(RelativePathViolation::Empty);
    }
    if path.len() > policy.max_len {
        return Err(RelativePathViolation::TooLong);
    }
    if policy.reject_control_chars && path.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(RelativePathViolation::ControlCharacter);
    }
    if policy.reject_leading_slash && (path.starts_with('/') || path.starts_with('\\')) {
        return Err(RelativePathViolation::AbsoluteOrLeadingSlash);
    }
    if !policy.allow_backslashes && path.contains('\\') {
        return Err(RelativePathViolation::Backslash);
    }
    if policy.reject_windows_drive {
        let bytes = path.as_bytes();
        if bytes.len() >= 2
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
        {
            return Err(RelativePathViolation::WindowsDriveOrColon);
        }
    }
    if policy.reject_colon && path.contains(':') {
        return Err(RelativePathViolation::WindowsDriveOrColon);
    }

    let mut count = 0usize;
    let sep = if policy.allow_backslashes {
        &['/', '\\'][..]
    } else {
        &['/'][..]
    };
    for seg in path.split(sep) {
        if seg.is_empty() {
            return Err(RelativePathViolation::EmptySegment);
        }
        if seg == ".." {
            return Err(RelativePathViolation::ParentTraversal);
        }
        if seg == "." && !policy.allow_dot_segment {
            return Err(RelativePathViolation::DotSegment);
        }
        count = count.saturating_add(1);
        if count > policy.max_segments {
            return Err(RelativePathViolation::TooDeep);
        }
    }
    Ok(())
}

/// Reads up to `max_bytes` from `reader` using `Read::take(max_bytes + 1)` to prevent
/// TOCTOU size-growth races and unbounded heap allocation.
///
/// Returns [`XmlProcessingFailureKind::MaxSizeExceeded`] if the stream yields more than
/// `max_bytes`, or a privacy-safe [`XmlProcessingFailureKind::Unspecified`] on I/O failure
/// without echoing raw OS error text or file paths.
pub fn read_bounded_reader<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, XmlProcessingError> {
    let take_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    reader.take(take_limit).read_to_end(&mut out).map_err(|_| {
        XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            "Failed to read bounded input stream.",
        )
    })?;
    if out.len() > max_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }
    Ok(out)
}

/// Opens `path` and reads at most `max_bytes` via [`read_bounded_reader`], protecting against
/// TOCTOU file growth after metadata inspection and never echoing raw OS paths or error text.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, XmlProcessingError> {
    let file = File::open(path).map_err(|_| {
        XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            "Failed to open bounded file.",
        )
    })?;
    read_bounded_reader(file, max_bytes)
}
