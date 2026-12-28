//! Fail-closed repository-root path containment for build-system file references.

use std::fs;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Categorizes why a build-system path failed [`BuildPathContainmentPolicy`] validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuildPathViolationKind {
    /// Path satisfied all containment rules.
    None,
    /// Path was empty or whitespace-only.
    EmptyPath,
    /// Path contained a NUL or ASCII control character.
    ControlCharacter,
    /// Path contained a URI scheme prefix (`file:`, `https:`, etc.).
    UriScheme,
    /// Path was absolute or rooted.
    AbsoluteOrRootedPath,
    /// Path used UNC or device-namespace syntax (`\\server\share` or `//server/share`).
    UncPath,
    /// Path used Windows drive-relative syntax (e.g. `C:foo`).
    DriveRelativePath,
    /// Path contained a parent-directory traversal segment (`..`).
    ParentTraversal,
    /// Resolved path escaped the configured repository root.
    EscapesRoot,
    /// A symlink or reparse point was encountered along the path.
    SymlinkDetected,
    /// Path contained an unresolved MSBuild `$(...)` or Maven `${...}` expression.
    UnresolvedPropertyExpression,
}

/// Result of evaluating a path against [`BuildPathContainmentPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPathValidationResult {
    /// `true` iff the path satisfied all containment checks.
    pub is_allowed: bool,
    /// Violation category (`None` when allowed).
    pub violation_kind: BuildPathViolationKind,
    /// Normalized slash-separated relative path when valid.
    pub normalized_relative_path: Option<String>,
    /// Canonical full path beneath the repository root when evaluated against a root.
    pub resolved_full_path: Option<PathBuf>,
    /// Diagnostic explanation when rejected.
    pub diagnostic: Option<String>,
}

impl BuildPathValidationResult {
    fn ok(normalized: String, resolved: Option<PathBuf>) -> Self {
        Self {
            is_allowed: true,
            violation_kind: BuildPathViolationKind::None,
            normalized_relative_path: Some(normalized),
            resolved_full_path: resolved,
            diagnostic: None,
        }
    }

    fn fail(kind: BuildPathViolationKind, diagnostic: impl Into<String>) -> Self {
        Self {
            is_allowed: false,
            violation_kind: kind,
            normalized_relative_path: None,
            resolved_full_path: None,
            diagnostic: Some(diagnostic.into()),
        }
    }
}

/// Error returned when a build-system path violates [`BuildPathContainmentPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{violation_kind:?}] {message}")]
pub struct BuildPathContainmentError {
    /// Specific containment violation category.
    pub violation_kind: BuildPathViolationKind,
    /// Offending path string.
    pub attempted_path: String,
    /// Human-readable message.
    pub message: String,
}

impl BuildPathContainmentError {
    /// Constructs a new [`BuildPathContainmentError`].
    #[must_use]
    pub fn new(
        violation_kind: BuildPathViolationKind,
        attempted_path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            violation_kind,
            attempted_path: attempted_path.into(),
            message: message.into(),
        }
    }
}

/// Enforces fail-closed repository-root path containment for MSBuild, `.slnx`, NuSpec, and Maven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPathContainmentPolicy {
    repository_root: PathBuf,
    check_filesystem_symlinks: bool,
}

impl BuildPathContainmentPolicy {
    /// Initializes a containment policy rooted at `repository_root`.
    pub fn new(
        repository_root: &Path,
        check_filesystem_symlinks: bool,
    ) -> Result<Self, BuildPathContainmentError> {
        let raw = repository_root.to_string_lossy();
        if raw.trim().is_empty() {
            return Err(BuildPathContainmentError::new(
                BuildPathViolationKind::EmptyPath,
                raw.as_ref(),
                "Repository root path cannot be empty.",
            ));
        }
        let canonical = fs::canonicalize(repository_root).unwrap_or_else(|_| {
            if repository_root.is_absolute() {
                repository_root.to_path_buf()
            } else {
                std::env::current_dir().map_or_else(
                    |_| repository_root.to_path_buf(),
                    |cwd| cwd.join(repository_root),
                )
            }
        });
        Ok(Self {
            repository_root: canonical,
            check_filesystem_symlinks,
        })
    }

    /// Canonicalized repository root path.
    #[must_use]
    pub fn repository_root(&self) -> &Path {
        &self.repository_root
    }

    /// Whether filesystem symlinks are rejected along target paths.
    #[must_use]
    pub const fn check_filesystem_symlinks(&self) -> bool {
        self.check_filesystem_symlinks
    }

    /// Validates a path lexically without touching the filesystem.
    #[must_use]
    pub fn validate_lexical(path: &str) -> BuildPathValidationResult {
        if path.trim().is_empty() {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::EmptyPath,
                "Path cannot be empty or whitespace.",
            );
        }
        if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::ControlCharacter,
                "Path contains a NUL or ASCII control character.",
            );
        }
        if path.contains("$(") || path.contains("${") {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::UnresolvedPropertyExpression,
                "Unresolved property expression in path is prohibited.",
            );
        }
        if path.starts_with("\\\\") || path.starts_with("//") {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::UncPath,
                "UNC or device path is prohibited.",
            );
        }
        let bytes = path.as_bytes();
        if bytes.len() >= 2
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
        {
            if matches!(bytes.get(2), Some(b'\\' | b'/')) {
                return BuildPathValidationResult::fail(
                    BuildPathViolationKind::AbsoluteOrRootedPath,
                    "Absolute drive path is prohibited.",
                );
            }
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::DriveRelativePath,
                "Drive-relative path is prohibited.",
            );
        }
        if let Some((prefix, _)) = path.split_once(':')
            && !prefix.is_empty()
            && !prefix.contains('/')
            && !prefix.contains('\\')
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::UriScheme,
                "URI scheme in path is prohibited.",
            );
        }
        if path.starts_with('/') || path.starts_with('\\') {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::AbsoluteOrRootedPath,
                "Rooted or absolute path is prohibited.",
            );
        }

        let lower = path.to_ascii_lowercase();
        if lower.contains("%2e%2e") || lower.contains("%2f") || lower.contains("%5c") {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::ParentTraversal,
                "Percent-encoded traversal or separator sequence is prohibited.",
            );
        }

        let replaced = path.replace('\\', "/");
        let mut normalized_parts = Vec::new();
        for seg in replaced.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return BuildPathValidationResult::fail(
                    BuildPathViolationKind::ParentTraversal,
                    "Parent directory traversal '..' is prohibited.",
                );
            }
            normalized_parts.push(seg);
        }
        if normalized_parts.is_empty() {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::EmptyPath,
                "Path does not reference a contained entry.",
            );
        }
        BuildPathValidationResult::ok(normalized_parts.join("/"), None)
    }

    /// Evaluates `path` (optionally relative to `base_relative_directory`) against this root.
    #[must_use]
    pub fn evaluate(
        &self,
        path: &str,
        base_relative_directory: Option<&str>,
    ) -> BuildPathValidationResult {
        let lex = Self::validate_lexical(path);
        if !lex.is_allowed {
            return lex;
        }
        let Some(rel) = lex.normalized_relative_path else {
            return lex;
        };
        let combined = match base_relative_directory {
            Some(base) if !base.is_empty() => {
                let b_lex = Self::validate_lexical(base);
                if !b_lex.is_allowed {
                    return b_lex;
                }
                match b_lex.normalized_relative_path {
                    Some(b_rel) => format!("{b_rel}/{rel}"),
                    None => rel,
                }
            }
            _ => rel,
        };
        self.evaluate_combined(&combined)
    }

    /// Evaluates a NuSpec-style glob pattern (`*`, `?`, `**`), validating lexical safety across
    /// the whole pattern and symlink/root containment across its static prefix.
    #[must_use]
    pub fn evaluate_glob_pattern(
        &self,
        pattern: &str,
        base_relative_directory: Option<&str>,
    ) -> BuildPathValidationResult {
        let lex = Self::validate_lexical(pattern);
        if !lex.is_allowed {
            return lex;
        }
        let Some(rel) = lex.normalized_relative_path else {
            return lex;
        };
        let combined = match base_relative_directory {
            Some(base) if !base.is_empty() => {
                let b_lex = Self::validate_lexical(base);
                if !b_lex.is_allowed {
                    return b_lex;
                }
                match b_lex.normalized_relative_path {
                    Some(b_rel) => format!("{b_rel}/{rel}"),
                    None => rel,
                }
            }
            _ => rel,
        };
        let mut prefix = Vec::new();
        for seg in combined.split('/') {
            if seg.contains('*') || seg.contains('?') {
                break;
            }
            prefix.push(seg);
        }
        if prefix.is_empty() {
            return BuildPathValidationResult::ok(combined, Some(self.repository_root.clone()));
        }
        let static_res = self.evaluate_combined(&prefix.join("/"));
        if !static_res.is_allowed {
            return static_res;
        }
        BuildPathValidationResult::ok(combined, static_res.resolved_full_path)
    }

    /// Resolves `path` and returns the canonical contained path or a [`BuildPathContainmentError`].
    pub fn resolve_and_ensure_contained(
        &self,
        path: &str,
        base_relative_directory: Option<&str>,
    ) -> Result<PathBuf, BuildPathContainmentError> {
        let res = self.evaluate(path, base_relative_directory);
        if res.is_allowed
            && let Some(full) = res.resolved_full_path
        {
            return Ok(full);
        }
        Err(BuildPathContainmentError::new(
            res.violation_kind,
            path,
            res.diagnostic
                .unwrap_or_else(|| "Path violated repository containment.".to_owned()),
        ))
    }

    fn evaluate_combined(&self, combined_rel: &str) -> BuildPathValidationResult {
        let mut current = self.repository_root.clone();
        for seg in combined_rel.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            let sub = Path::new(seg);
            if !sub.components().all(|c| matches!(c, Component::Normal(_))) {
                return BuildPathValidationResult::fail(
                    BuildPathViolationKind::ParentTraversal,
                    "Invalid segment in relative path.",
                );
            }
            current.push(sub);
            if self.check_filesystem_symlinks
                && let Ok(meta) = fs::symlink_metadata(&current)
                && meta.file_type().is_symlink()
            {
                return BuildPathValidationResult::fail(
                    BuildPathViolationKind::SymlinkDetected,
                    "Symlink detected along build reference path.",
                );
            }
        }
        if !current.starts_with(&self.repository_root) {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::EscapesRoot,
                "Resolved path escapes repository root.",
            );
        }
        if current.exists()
            && let Ok(canon) = fs::canonicalize(&current)
            && !canon.starts_with(&self.repository_root)
        {
            return BuildPathValidationResult::fail(
                BuildPathViolationKind::EscapesRoot,
                "Canonicalized path escapes repository root.",
            );
        }
        BuildPathValidationResult::ok(combined_rel.to_owned(), Some(current))
    }
}
