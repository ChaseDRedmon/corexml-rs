//! Diagnostic types, severities, autofixes, and rule metadata for `corexml-lint`.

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

/// Safe, machine-applicable byte-range edit replacing an unsafe opt-out with its fail-closed
/// default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFix {
    /// Inclusive UTF-8 byte start offset in the source file.
    pub start_byte: usize,
    /// Exclusive UTF-8 byte end offset in the source file.
    pub end_byte: usize,
    /// Replacement source text.
    pub replacement: &'static str,
    /// Human-readable description of the remediation.
    pub description: &'static str,
}

/// Static catalog entry describing a `corexml-lint` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleInfo {
    /// Rule identifier (e.g. `"CXML1004"`).
    pub id: &'static str,
    /// Default severity level.
    pub default_severity: LintSeverity,
    /// High-level diagnostic category.
    pub category: &'static str,
    /// Concise rule summary.
    pub summary: &'static str,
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
    /// Optional safe, machine-applicable autofix.
    pub fix: Option<LintFix>,
}

/// Configuration controlling `corexml-lint` scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LintOptions {
    /// Scan `#[cfg(test)]` modules/items and `corexml-fuzz` (default `false`).
    pub include_tests: bool,
    /// Warn when `max_depth` or `max_xml_depth` exceeds this bound (default `256`).
    pub max_depth_warn: u64,
    /// Warn when `max_document_bytes`, `max_body_bytes`, or `max_output_bytes` exceeds this bound
    /// (default 64 MiB).
    pub max_bytes_warn: u64,
    /// Warn when `max_decompressed_bytes` exceeds this bound (default 256 MiB).
    pub max_decompressed_warn: u64,
    /// Minimum severity reported in diagnostics (default [`LintSeverity::Info`]).
    pub min_severity: LintSeverity,
    /// Warn when `max_clock_skew_seconds` exceeds this bound (default `900`).
    pub max_clock_skew_warn: u64,
    /// Warn when Zstd `max_window_log2` exceeds this bound (default `27`, 128 MiB).
    pub max_window_log2_warn: u64,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            include_tests: false,
            max_depth_warn: 256,
            max_bytes_warn: 64 * 1024 * 1024,
            max_decompressed_warn: 256 * 1024 * 1024,
            min_severity: LintSeverity::Info,
            max_clock_skew_warn: 900,
            max_window_log2_warn: 27,
        }
    }
}

/// Error returned when reading, writing, or parsing a Rust source file fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("Lint error ({path}): {message}")]
pub struct LintError {
    /// File or directory path involved.
    pub path: String,
    /// Error summary.
    pub message: String,
}

/// Complete static catalog of all 36 security policy rules implemented in `corexml-lint`.
pub const RULE_CATALOG: &[RuleInfo] = &[
    RuleInfo {
        id: "CXML1001",
        default_severity: LintSeverity::Error,
        category: "Core",
        summary: "Invalid zero XML resource quota configured.",
    },
    RuleInfo {
        id: "CXML1004",
        default_severity: LintSeverity::Error,
        category: "Core",
        summary: "Unsafe DTD, internal-subset, or external URI-scheme opt-in.",
    },
    RuleInfo {
        id: "CXML1006",
        default_severity: LintSeverity::Warning,
        category: "Core",
        summary: "Weakened XML parser/writer/serializer strictness guard.",
    },
    RuleInfo {
        id: "CXML1013",
        default_severity: LintSeverity::Warning,
        category: "Core",
        summary: "Excessive or unbounded XML depth, size, or step quota.",
    },
    RuleInfo {
        id: "CXML1014",
        default_severity: LintSeverity::Warning,
        category: "MemorySafety",
        summary: "Disabled zero-on-drop buffer scrubbing (`zero_buffers_on_drop: false`).",
    },
    RuleInfo {
        id: "CXML1015",
        default_severity: LintSeverity::Info,
        category: "MemorySafety",
        summary: "Materializing an unzeroed copy from a scrubbed XML buffer (`ScrubbedBuf`/`ScrubbedString`).",
    },
    RuleInfo {
        id: "CXML4001",
        default_severity: LintSeverity::Warning,
        category: "Http",
        summary: "Legacy single-byte HTTP charset fallback enabled.",
    },
    RuleInfo {
        id: "CXML4041",
        default_severity: LintSeverity::Warning,
        category: "Json",
        summary: "Duplicate JSON key rejection disabled on XML/JSON bridge.",
    },
    RuleInfo {
        id: "CXML4060",
        default_severity: LintSeverity::Warning,
        category: "Compression",
        summary: "Unbounded decompression byte or ratio cap configured.",
    },
    RuleInfo {
        id: "CXML4065",
        default_severity: LintSeverity::Warning,
        category: "Compression",
        summary: "Excessive Zstandard window size (`max_window_log2`) configured.",
    },
    RuleInfo {
        id: "CXML5001",
        default_severity: LintSeverity::Warning,
        category: "Soap",
        summary: "Legacy WSDL SOAP RPC/Encoded binding enabled.",
    },
    RuleInfo {
        id: "CXML5012",
        default_severity: LintSeverity::Warning,
        category: "SoapSecurity",
        summary: "Weakened SOAP protocol version (SOAP 1.1) or excessive clock skew.",
    },
    RuleInfo {
        id: "CXML5013",
        default_severity: LintSeverity::Warning,
        category: "SoapSecurity",
        summary: "Missing shared replay cache (`replay_cache: None`).",
    },
    RuleInfo {
        id: "CXML5014",
        default_severity: LintSeverity::Warning,
        category: "SoapSecurity",
        summary: "Weakened SOAP/AS4 signature or BSP 1.1 compliance policy.",
    },
    RuleInfo {
        id: "CXML6003",
        default_severity: LintSeverity::Warning,
        category: "Cryptography",
        summary: "Weakened XMLDSig/XMLEnc reference selector or detached reference opt-in.",
    },
    RuleInfo {
        id: "CXML6004",
        default_severity: LintSeverity::Error,
        category: "Cryptography",
        summary: "Invalid zero XML cryptographic resource limit configured.",
    },
    RuleInfo {
        id: "CXML6010",
        default_severity: LintSeverity::Warning,
        category: "Cryptography",
        summary: "Materializing verified/decrypted XML plaintext into an unzeroed buffer.",
    },
    RuleInfo {
        id: "CXML7008",
        default_severity: LintSeverity::Warning,
        category: "Schema",
        summary: "Weakened XSD identity-constraint or UPA validation.",
    },
    RuleInfo {
        id: "CXML7014",
        default_severity: LintSeverity::Warning,
        category: "Schematron",
        summary: "Disabled Schematron validation or disallowed xslt2/xslt3 query binding.",
    },
    RuleInfo {
        id: "CXML7022",
        default_severity: LintSeverity::Warning,
        category: "QueryValidation",
        summary: "Unbounded XPath, Schematron, or RELAX NG state/step limit.",
    },
    RuleInfo {
        id: "CXML8001",
        default_severity: LintSeverity::Warning,
        category: "Packaging",
        summary: "Unsafe ZIP/OPC external relationship, nested archive, or interleaved-part opt-in.",
    },
    RuleInfo {
        id: "CXML8010",
        default_severity: LintSeverity::Warning,
        category: "Svg",
        summary: "Weakened SVG sanitizer URI or `<use>` expansion guard.",
    },
    RuleInfo {
        id: "CXML8020",
        default_severity: LintSeverity::Warning,
        category: "Trivia",
        summary: "Dynamic non-literal input passed to `write_raw_xml` (injection risk).",
    },
    RuleInfo {
        id: "CXML8030",
        default_severity: LintSeverity::Warning,
        category: "Linking",
        summary: "Unsafe external network link opt-in (SSRF risk).",
    },
    RuleInfo {
        id: "CXML8100",
        default_severity: LintSeverity::Error,
        category: "Trust",
        summary: "Synthetic test timestamp/CRL/OCSP helper used outside test code.",
    },
    RuleInfo {
        id: "CXML8102",
        default_severity: LintSeverity::Warning,
        category: "Saml2",
        summary: "Weakened SAML 2.0 response status enforcement or missing SAML 2.0 replay cache.",
    },
    RuleInfo {
        id: "CXML8103",
        default_severity: LintSeverity::Warning,
        category: "As4",
        summary: "Disabled AS4 NRR receipt or compression requirement.",
    },
    RuleInfo {
        id: "CXML8104",
        default_severity: LintSeverity::Warning,
        category: "Iso20022",
        summary: "Disabled ISO 20022 message-definition, charset, code-list, or decimal check.",
    },
    RuleInfo {
        id: "CXML8201",
        default_severity: LintSeverity::Warning,
        category: "Verticals",
        summary: "Disabled publishing/EPUB compliance or reference verification check.",
    },
    RuleInfo {
        id: "CXML8202",
        default_severity: LintSeverity::Warning,
        category: "PathContainment",
        summary: "Disabled filesystem symlink check or enabled external file references.",
    },
    RuleInfo {
        id: "CXML9001",
        default_severity: LintSeverity::Warning,
        category: "CryptoGovernance",
        summary: "Deprecated/legacy profile constructor or omitted explicit Stage-2 XML security profile.",
    },
    RuleInfo {
        id: "CXML9002",
        default_severity: LintSeverity::Warning,
        category: "CryptoGovernance",
        summary: "Classical RSA key floor below 2048 bits.",
    },
    RuleInfo {
        id: "CXML9003",
        default_severity: LintSeverity::Warning,
        category: "CryptoGovernance",
        summary: "Deprecated SHA-1 cryptographic digest or signature algorithm referenced.",
    },
    RuleInfo {
        id: "CXML9004",
        default_severity: LintSeverity::Warning,
        category: "CryptoGovernance",
        summary: "Dependency on quarantined `corexml_crypto_legacy` crate.",
    },
    RuleInfo {
        id: "CXML9006",
        default_severity: LintSeverity::Warning,
        category: "CryptoGovernance",
        summary: "Unauthenticated legacy CBC encryption algorithm referenced.",
    },
    RuleInfo {
        id: "CXML9009",
        default_severity: LintSeverity::Error,
        category: "CryptoGovernance",
        summary: "Banned legacy XML cryptographic or transform URI literal.",
    },
];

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

pub(crate) const DEPRECATED_PROFILE_CALLS: &[&str] = &[
    "soap11_bsp11_signed_v1",
    "legacy_sha1_enveloped",
    "legacy_cbc_v1",
];

pub(crate) const LEGACY_CBC_IDENTS: &[&str] = &[
    "LegacyCbcAlgorithm",
    "Aes128Cbc",
    "Aes256Cbc",
    "TripleDesCbc",
];

pub(crate) const BANNED_SCHEMATRON_BINDINGS: &[&str] = &["xslt2", "xslt3"];
