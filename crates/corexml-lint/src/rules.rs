//! Diagnostic types, severities, and rule metadata for `corexml-lint`.

use thiserror::Error;

/// Severity level for a security policy diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LintSeverity {
    /// Informational governance note.
    Info,
    /// Weakened security posture or excessive quota.
    Warning,
    /// Fail-closed policy violation (DTD opt-in, synthetic test helper in prod, banned URI).
    Error,
}

/// Single diagnostic reported by [`crate::audit_source`] or [`crate::audit_directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintDiagnostic {
    /// Rule identifier (e.g. `"CXML1004"`).
    pub id: &'static str,
    /// Severity level.
    pub severity: LintSeverity,
    /// Source file path.
    pub file: String,
    /// 1-indexed line number.
    pub line: usize,
    /// 1-indexed column number.
    pub column: usize,
    /// Concise diagnostic message.
    pub message: String,
    /// Short remediation hint.
    pub help: &'static str,
}

/// Configuration controlling `corexml-lint` scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LintOptions {
    /// Scan `#[cfg(test)]` modules/items (default `false`).
    pub include_tests: bool,
    /// Warn when `max_depth` exceeds this bound (default `256`).
    pub max_depth_warn: u64,
    /// Warn when `max_document_bytes` or `max_body_bytes` exceeds this bound (default 64 MiB).
    pub max_bytes_warn: u64,
    /// Warn when `max_decompressed_bytes` exceeds this bound (default 256 MiB).
    pub max_decompressed_warn: u64,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            include_tests: false,
            max_depth_warn: 256,
            max_bytes_warn: 64 * 1024 * 1024,
            max_decompressed_warn: 256 * 1024 * 1024,
        }
    }
}

/// Error returned when reading or parsing a Rust source file fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("Lint error ({path}): {message}")]
pub struct LintError {
    /// File or directory path involved.
    pub path: String,
    /// Error summary.
    pub message: String,
}

pub(crate) const BANNED_LEGACY_URIS: &[&str] = &[
    "http://www.w3.org/2000/09/xmldsig#sha1",
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
    "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
    "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
    "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
    "http://www.w3.org/TR/1999/REC-xpath-19991116",
    "http://www.w3.org/TR/1999/REC-xslt-19991116",
    "http://www.w3.org/1999/XSL/Transform",
];

pub(crate) const SYNTHETIC_TEST_HELPERS: &[&str] = &[
    "create_synthetic_timestamp_token",
    "create_synthetic_crl_der",
    "create_synthetic_ocsp_response_der",
];
