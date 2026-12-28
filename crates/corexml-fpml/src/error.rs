//! FpML 5.x constants, version tags, bounded limits, guards, and error types.

use thiserror::Error;

/// FpML 5 confirmation view namespace URI.
pub const FPML_CONFIRMATION_NS: &str = "http://www.fpml.org/FpML-5/confirmation";

/// FpML 5 recordkeeping view namespace URI.
pub const FPML_RECORDKEEPING_NS: &str = "http://www.fpml.org/FpML-5/recordkeeping";

/// FpML 5 reporting view namespace URI.
pub const FPML_REPORTING_NS: &str = "http://www.fpml.org/FpML-5/reporting";

/// FpML 5 transparency view namespace URI.
pub const FPML_TRANSPARENCY_NS: &str = "http://www.fpml.org/FpML-5/transparency";

/// FpML 5 pretrade view namespace URI.
pub const FPML_PRETRADE_NS: &str = "http://www.fpml.org/FpML-5/pretrade";

/// FpML 5 legal view namespace URI.
pub const FPML_LEGAL_NS: &str = "http://www.fpml.org/FpML-5/legal";

/// FpML 5 master view namespace URI.
pub const FPML_MASTER_NS: &str = "http://www.fpml.org/FpML-5/master";

/// W3C XML namespace URI.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// FpML 5.x specification version declared on an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FpmlVersion {
    /// Unknown or unsupported FpML version.
    Unknown,
    /// FpML 5.13 (`fpmlVersion="5-13"`).
    V513,
    /// FpML 5.14 (`fpmlVersion="5-14"`).
    V514,
}

impl FpmlVersion {
    /// Parses a raw `fpmlVersion` attribute string.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw {
            Some("5-13") => Self::V513,
            Some("5-14") => Self::V514,
            _ => Self::Unknown,
        }
    }
}

/// Categorizes failures raised by [`FpmlError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FpmlFailureKind {
    /// Unspecified FpML error.
    None,
    /// Malformed or invalid FpML message envelope.
    InvalidEnvelope,
    /// DTD or entity declaration rejected fail-closed.
    DtdProhibited,
    /// Duplicate `id` attribute or duplicate header/policy element.
    DuplicateId,
    /// Internal `href` fragment did not resolve to any indexed `id`.
    UnresolvedReference,
    /// External or non-fragment `href` prohibited (zero SSRF / network I/O).
    ExternalReferenceProhibited,
    /// Cycle detected while traversing internal `id`/`href` references.
    ReferenceCycle,
    /// Internal reference graph exceeded configured traversal depth.
    ReferenceDepthExceeded,
    /// Diamond-DAG reference expansion exceeded configured expansion limit.
    DiamondDagLimitExceeded,
    /// Invalid lexical decimal value on monetary or rate element.
    InvalidDecimal,
    /// Configured resource quota exceeded.
    LimitExceeded,
    /// FpML validation rule pack or XSD schema failed.
    ValidationFailed,
}

/// Error returned when FpML envelope parsing, reference resolution, or validation fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("[{code}] {message}")]
pub struct FpmlError {
    /// Failure category.
    pub kind: FpmlFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Non-sensitive message.
    pub message: String,
}

impl FpmlError {
    /// Constructs a new [`FpmlError`].
    #[must_use]
    pub fn new(kind: FpmlFailureKind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }
}

/// Bounded resource quotas for FpML envelope parsing and reference graph traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpmlLimits {
    /// Maximum UTF-8 document byte length. Defaults to `64 MiB`.
    pub max_document_bytes: usize,
    /// Maximum XML nesting depth. Defaults to `64`.
    pub max_depth: usize,
    /// Maximum trades permitted in a single envelope. Defaults to `100_000`.
    pub max_trades: usize,
    /// Maximum parties permitted in a single envelope. Defaults to `50_000`.
    pub max_parties: usize,
    /// Maximum `id`/`href` entries permitted in a reference graph. Defaults to `200_000`.
    pub max_references: usize,
    /// Maximum traversal depth in the `id`/`href` reference graph. Defaults to `16`.
    pub max_reference_depth: usize,
    /// Maximum expanded non-leaf edge traversals permitted across diamond DAGs. Defaults to `10_000`.
    pub max_expanded_references: usize,
}

impl Default for FpmlLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_trades: 100_000,
            max_parties: 50_000,
            max_references: 200_000,
            max_reference_depth: 16,
            max_expanded_references: 10_000,
        }
    }
}

impl FpmlLimits {
    /// Validates that all configured limits are strictly positive.
    pub fn validate(&self) -> Result<(), FpmlError> {
        if self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_trades == 0
            || self.max_parties == 0
            || self.max_references == 0
            || self.max_reference_depth == 0
            || self.max_expanded_references == 0
        {
            return Err(FpmlError::new(
                FpmlFailureKind::LimitExceeded,
                "CXML_FPML_INVALID_LIMITS",
                "All FpML resource limits must be strictly positive.",
            ));
        }
        Ok(())
    }
}

/// Returns `true` when `ns` belongs to the FpML 5.x namespace family.
#[must_use]
pub fn is_fpml_namespace(ns: &str) -> bool {
    ns.starts_with("http://www.fpml.org/FpML-5/")
}

/// Validates a lexical decimal string without binary floating-point rounding.
#[must_use]
pub fn is_valid_lexical_decimal(lexical: &str) -> bool {
    let s = lexical.trim();
    if s.is_empty() {
        return false;
    }
    let body = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    if body.is_empty() {
        return false;
    }

    let (mantissa, exp_opt) = if let Some(pos) = body.find(['e', 'E']) {
        let m = body.get(..pos).unwrap_or("");
        let e = body.get(pos.saturating_add(1)..).unwrap_or("");
        (m, Some(e))
    } else {
        (body, None)
    };

    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in mantissa.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return false;
        }
    }
    if !saw_digit {
        return false;
    }

    if let Some(exp) = exp_opt {
        let digits = exp
            .strip_prefix('+')
            .or_else(|| exp.strip_prefix('-'))
            .unwrap_or(exp);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Returns `true` only for safe internal `#id` fragment references (zero SSRF).
#[must_use]
pub fn is_safe_fragment_href(href: &str) -> bool {
    let Some(frag) = href.strip_prefix('#') else {
        return false;
    };
    if frag.is_empty() {
        return false;
    }
    !frag
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\x7F' || matches!(c, '/' | '\\' | ':'))
}
