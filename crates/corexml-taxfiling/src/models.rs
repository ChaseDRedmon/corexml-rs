//! Normative tax-filing namespaces, exact decimal math (`TaxDecimal`), bounded options,
//! diagnostics, and validation result models.

use std::cmp::Ordering;
use std::fmt;

/// OECD CRS v3.0 namespace URI.
pub const CRS_V3_NS: &str = "urn:oecd:ties:crs:v3";
/// Legacy OECD CRS v2.0 namespace URI (explicitly rejected).
pub const CRS_V2_NS: &str = "urn:oecd:ties:crs:v2";
/// Legacy OECD CRS v1.0 namespace URI (explicitly rejected).
pub const CRS_V1_NS: &str = "urn:oecd:ties:crs:v1";
/// IRS FATCA v2.0 / v2.0.1 namespace URI.
pub const FATCA_V2_NS: &str = "urn:oecd:ties:fatca:v2";
/// OECD CbC v2.0 namespace URI.
pub const CBC_V2_NS: &str = "urn:oecd:ties:cbc:v2";
/// Legacy OECD CbC v1.0 namespace URI (explicitly rejected).
pub const CBC_V1_NS: &str = "urn:oecd:ties:cbc:v1";
/// OECD SAF-T v2.00 namespace URI.
pub const SAFT_V2_NS: &str = "urn:OECD:StandardAuditFile-Tax:2.00";
/// IRS MeF e-file namespace URI.
pub const IRS_MEF_NS: &str = "http://www.irs.gov/efile";

/// Supported streaming tax-filing XML formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaxFilingFormat {
    /// OECD Common Reporting Standard v3.0.
    Crs30,
    /// IRS FATCA XML Schema v2.0.1.
    Fatca201,
    /// OECD Country-by-Country Reporting v2.0.
    Cbc20,
    /// OECD Standard Audit File for Tax v2.00.
    Saft20,
    /// IRS Modernized e-File (MeF) manifest and ZIP package.
    IrsMef,
}

/// Severity level for a tax-filing validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaxDiagnosticSeverity {
    /// Blocking validation failure.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational diagnostic.
    Information,
}

/// Structured diagnostic emitted by a streaming tax-filing validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaxFilingDiagnostic {
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Severity.
    pub severity: TaxDiagnosticSeverity,
    /// Element nesting depth where the diagnostic occurred.
    pub depth: usize,
    /// Logical element path.
    pub path: String,
    /// Non-sensitive diagnostic description.
    pub message: String,
}

impl TaxFilingDiagnostic {
    /// Constructs a new [`TaxFilingDiagnostic`].
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        severity: TaxDiagnosticSeverity,
        depth: usize,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            depth,
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Exact scaled base-10 decimal (`mantissa * 10^(-scale)`) with zero IEEE-754 rounding.
#[derive(Debug, Clone, Copy)]
pub struct TaxDecimal {
    /// Signed base-10 mantissa.
    pub mantissa: i128,
    /// Non-negative scale (`0..=28`).
    pub scale: u32,
}

impl TaxDecimal {
    /// Zero constant.
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    /// Parses a strict lexical decimal (optional `+`/`-`, ASCII digits, optional `.` followed by
    /// at least one digit, up to 28 significant digits and scale `0..=28`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (neg, body) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if body.is_empty() {
            return None;
        }
        let mut mantissa = 0i128;
        let mut scale = 0u32;
        let mut seen_dot = false;
        let mut saw_digit = false;
        let mut frac_digits = 0u32;
        let mut saw_nonzero = false;
        let mut sig_digits = 0u32;
        for b in body.bytes() {
            if b.is_ascii_digit() {
                saw_digit = true;
                if b != b'0' {
                    saw_nonzero = true;
                }
                if saw_nonzero {
                    sig_digits = sig_digits.saturating_add(1);
                    if sig_digits > 28 {
                        return None;
                    }
                }
                mantissa = mantissa
                    .checked_mul(10)?
                    .checked_add(i128::from(b.saturating_sub(b'0')))?;
                if seen_dot {
                    frac_digits = frac_digits.saturating_add(1);
                    scale = scale.checked_add(1)?;
                }
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
            } else {
                return None;
            }
        }
        if !saw_digit || (seen_dot && frac_digits == 0) || scale > 28 {
            return None;
        }
        if neg {
            mantissa = mantissa.checked_neg()?;
        }
        Some(Self { mantissa, scale })
    }

    /// Returns `true` when this decimal is strictly negative.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.mantissa < 0
    }

    /// Checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let target = self.scale.max(other.scale);
        let a = self.align(target)?;
        let b = other.align(target)?;
        Some(Self {
            mantissa: a.checked_add(b)?,
            scale: target,
        })
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        let target = self.scale.max(other.scale);
        let a = self.align(target)?;
        let b = other.align(target)?;
        Some(Self {
            mantissa: a.checked_sub(b)?,
            scale: target,
        })
    }

    /// Normalizes trailing fractional zeros.
    #[must_use]
    pub fn normalize(mut self) -> Self {
        if self.mantissa == 0 {
            return Self::ZERO;
        }
        while self.scale > 0 && self.mantissa % 10 == 0 {
            self.mantissa /= 10;
            self.scale = self.scale.saturating_sub(1);
        }
        self
    }

    fn align(self, target: u32) -> Option<i128> {
        let delta = target.saturating_sub(self.scale);
        let factor = 10i128.checked_pow(delta)?;
        self.mantissa.checked_mul(factor)
    }
}

impl PartialEq for TaxDecimal {
    fn eq(&self, other: &Self) -> bool {
        let a = self.normalize();
        let b = other.normalize();
        a.mantissa == b.mantissa && a.scale == b.scale
    }
}

impl Eq for TaxDecimal {}

impl PartialOrd for TaxDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TaxDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let target = self.scale.max(other.scale);
        match (self.align(target), other.align(target)) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => self.mantissa.signum().cmp(&other.mantissa.signum()),
        }
    }
}

impl fmt::Display for TaxDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mantissa == 0 {
            return f.write_str("0");
        }
        let neg = self.mantissa < 0;
        let digits = self.mantissa.unsigned_abs().to_string();
        if neg {
            f.write_str("-")?;
        }
        let scale = self.scale as usize;
        if scale == 0 {
            return f.write_str(&digits);
        }
        if digits.len() <= scale {
            f.write_str("0.")?;
            for _ in 0..scale.saturating_sub(digits.len()) {
                f.write_str("0")?;
            }
            f.write_str(&digits)
        } else {
            let split = digits.len().saturating_sub(scale);
            write!(
                f,
                "{}.{}",
                digits.get(..split).unwrap_or("0"),
                digits.get(split..).unwrap_or("")
            )
        }
    }
}

/// Quotas and safety options for streaming tax-filing validators.
#[derive(Debug, Clone, PartialEq)]
pub struct TaxFilingValidationOptions {
    /// Maximum UTF-8 document size in bytes (`64 MiB`).
    pub max_document_bytes: usize,
    /// Maximum element nesting depth (`1..=1024`, default `64`).
    pub max_depth: usize,
    /// Maximum attributes permitted per start tag (`128`).
    pub max_attributes: usize,
    /// Maximum UTF-8 XML name length in bytes (`4_096`).
    pub max_name_length: usize,
    /// Maximum accumulated leaf text length in bytes (`65_536`).
    pub max_text_bytes: usize,
    /// Maximum retained diagnostic entries before truncation (`256`).
    pub max_diagnostics: usize,
    /// Maximum entries in an IRS MeF ZIP submission (`256`).
    pub max_zip_entries: usize,
    /// Maximum uncompressed bytes per IRS MeF ZIP entry (`64 MiB`).
    pub max_zip_entry_bytes: u64,
    /// Maximum aggregate uncompressed bytes across an IRS MeF ZIP submission (`256 MiB`).
    pub max_zip_total_bytes: u64,
    /// Maximum decompression ratio for IRS MeF ZIP entries (`100.0`).
    pub max_zip_compression_ratio: f64,
}

impl Default for TaxFilingValidationOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_attributes: 128,
            max_name_length: 4_096,
            max_text_bytes: 65_536,
            max_diagnostics: 256,
            max_zip_entries: 256,
            max_zip_entry_bytes: 64 * 1024 * 1024,
            max_zip_total_bytes: 256 * 1024 * 1024,
            max_zip_compression_ratio: 100.0,
        }
    }
}

impl TaxFilingValidationOptions {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_depth > 1_024
            || self.max_attributes == 0
            || self.max_name_length == 0
            || self.max_text_bytes == 0
            || self.max_diagnostics == 0
            || self.max_zip_entries == 0
            || self.max_zip_entry_bytes == 0
            || self.max_zip_total_bytes == 0
            || !self.max_zip_compression_ratio.is_finite()
            || self.max_zip_compression_ratio <= 0.0
        {
            return Err("Invalid tax-filing validation quotas.");
        }
        Ok(())
    }
}

/// Result produced by a streaming tax-filing validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaxFilingValidationResult {
    /// Tax-filing format.
    pub format: TaxFilingFormat,
    /// Observed schema/file version attribute or element, if any.
    pub schema_version: Option<String>,
    /// `true` when zero `Error`-severity diagnostics occurred and not truncated.
    pub is_valid: bool,
    /// Collected diagnostics.
    pub diagnostics: Vec<TaxFilingDiagnostic>,
    /// Total UTF-8 bytes processed.
    pub bytes_processed: usize,
    /// Total XML elements scanned.
    pub elements_processed: u64,
    /// Count of primary records observed.
    pub record_count: u64,
    /// Maximum nesting depth observed.
    pub max_depth_observed: usize,
    /// Whether diagnostics exceeded `max_diagnostics`.
    pub truncated: bool,
    /// Accumulated exact decimal control total (CRS/FATCA).
    pub control_total: Option<TaxDecimal>,
    /// Accumulated exact debit total (SAF-T 2.0).
    pub debit_total: Option<TaxDecimal>,
    /// Accumulated exact credit total (SAF-T 2.0).
    pub credit_total: Option<TaxDecimal>,
    /// Observed IRS MeF submission identifier.
    pub submission_id: Option<String>,
    /// Number of entries inspected inside an IRS MeF ZIP submission.
    pub zip_entry_count: usize,
}

impl TaxFilingValidationResult {
    /// Builds a result computing `is_valid` from diagnostics and truncation state.
    #[must_use]
    pub fn build(
        format: TaxFilingFormat,
        diagnostics: Vec<TaxFilingDiagnostic>,
        truncated: bool,
    ) -> Self {
        let is_valid = !truncated
            && !diagnostics
                .iter()
                .any(|d| d.severity == TaxDiagnosticSeverity::Error);
        Self {
            format,
            schema_version: None,
            is_valid,
            diagnostics,
            bytes_processed: 0,
            elements_processed: 0,
            record_count: 0,
            max_depth_observed: 0,
            truncated,
            control_total: None,
            debit_total: None,
            credit_total: None,
            submission_id: None,
            zip_entry_count: 0,
        }
    }
}
