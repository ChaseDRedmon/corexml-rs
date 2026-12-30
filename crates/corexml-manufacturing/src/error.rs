//! Privacy-safe error types and strict 28-digit scaled base-10 decimal arithmetic.

use std::fmt;

use thiserror::Error;

/// Failure categories emitted by `corexml-manufacturing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManufacturingFailureKind {
    /// Malformed XML or unexpected root element.
    InvalidXml,
    /// Prohibited DTD declaration or entity expansion.
    DtdProhibited,
    /// Configured byte, depth, entity, or spill quota exceeded.
    LimitExceeded,
    /// Duplicate required element or entity identifier.
    DuplicateElement,
    /// Missing required element or attribute.
    MissingRequiredContent,
    /// Decimal exceeded 28 significant digits or scale 28 (fails closed without rounding).
    NumericPrecisionExceeded,
    /// Cycle detected during STEP-XML `id`/`ref` graph traversal.
    CyclicReferenceDetected,
    /// Diamond-DAG visit/amplification bound exceeded during graph traversal.
    GraphAmplificationLimitExceeded,
    /// Invalid `.stpxz` ZIP archive container.
    InvalidPackage,
    /// Prohibited archive path traversal or symlink.
    PathTraversalBlocked,
    /// Unsupported specification revision.
    UnsupportedVersion,
    /// Invalid scalar field value.
    InvalidValue,
    /// Temporary spill-file I/O error.
    SpillIoFailure,
}

/// Privacy-safe error returned by `corexml-manufacturing` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct ManufacturingError {
    /// Machine-readable failure category.
    pub kind: ManufacturingFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Non-sensitive diagnostic description.
    pub message: String,
}

impl ManufacturingError {
    /// Constructs a new [`ManufacturingError`].
    #[must_use]
    pub fn new(
        kind: ManufacturingFailureKind,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }
}

/// Exact scaled base-10 decimal (`mantissa * 10^(-scale)`) capped at 28 significant digits and
/// scale 28 with zero IEEE-754 floating-point rounding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfgDecimal {
    /// Signed base-10 mantissa.
    pub mantissa: i128,
    /// Non-negative base-10 scale (`0..=28`).
    pub scale: u32,
}

impl MfgDecimal {
    /// Exact zero constant.
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    /// Parses a strict decimal string, failing closed with [`ManufacturingFailureKind::NumericPrecisionExceeded`]
    /// if significant digits or fractional scale exceeds 28.
    pub fn parse_strict(raw: &str) -> Result<Self, ManufacturingError> {
        let s = raw.trim();
        if s.is_empty() {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_DEC_EMPTY",
                "Decimal value must not be empty.",
            ));
        }
        let (neg, body) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if body.is_empty() || body.ends_with('.') {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_DEC_SYNTAX",
                "Invalid decimal syntax.",
            ));
        }
        let mut mantissa = 0i128;
        let mut scale = 0u32;
        let mut seen_dot = false;
        let mut saw_digit = false;
        let mut sig_digits = 0usize;
        let mut saw_nonzero = false;

        for b in body.bytes() {
            if b == b'.' {
                if seen_dot {
                    return Err(ManufacturingError::new(
                        ManufacturingFailureKind::InvalidValue,
                        "MFG_DEC_DOT",
                        "Decimal contains multiple decimal points.",
                    ));
                }
                seen_dot = true;
                continue;
            }
            if !b.is_ascii_digit() {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::InvalidValue,
                    "MFG_DEC_SYNTAX",
                    "Decimal contains invalid non-digit characters.",
                ));
            }
            saw_digit = true;
            let d = (b - b'0') as i128;
            if d != 0 || saw_nonzero {
                saw_nonzero = true;
                sig_digits = sig_digits.saturating_add(1);
                if sig_digits > 28 {
                    return Err(ManufacturingError::new(
                        ManufacturingFailureKind::NumericPrecisionExceeded,
                        "MFG_DEC_PRECISION",
                        "Decimal exceeds 28 significant digits; refusing silent rounding.",
                    ));
                }
            }
            if seen_dot {
                scale = scale.saturating_add(1);
                if scale > 28 {
                    return Err(ManufacturingError::new(
                        ManufacturingFailureKind::NumericPrecisionExceeded,
                        "MFG_DEC_SCALE",
                        "Decimal exceeds scale 28; refusing silent rounding.",
                    ));
                }
            }
            mantissa = mantissa
                .checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or_else(|| {
                    ManufacturingError::new(
                        ManufacturingFailureKind::NumericPrecisionExceeded,
                        "MFG_DEC_OVERFLOW",
                        "Decimal overflowed exact representation.",
                    )
                })?;
        }
        if !saw_digit {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_DEC_SYNTAX",
                "Decimal must contain at least one digit.",
            ));
        }
        if neg {
            mantissa = mantissa.checked_neg().ok_or_else(|| {
                ManufacturingError::new(
                    ManufacturingFailureKind::NumericPrecisionExceeded,
                    "MFG_DEC_OVERFLOW",
                    "Decimal overflowed exact representation.",
                )
            })?;
        }
        Ok(Self { mantissa, scale })
    }

    /// Returns `true` when this decimal is strictly negative.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.mantissa < 0
    }

    /// Exact checked addition aligning scales without rounding.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let target_scale = self.scale.max(other.scale);
        let a = scale_up(self.mantissa, target_scale.saturating_sub(self.scale))?;
        let b = scale_up(other.mantissa, target_scale.saturating_sub(other.scale))?;
        Some(Self {
            mantissa: a.checked_add(b)?,
            scale: target_scale,
        })
    }

    /// Exact checked subtraction aligning scales without rounding.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        let target_scale = self.scale.max(other.scale);
        let a = scale_up(self.mantissa, target_scale.saturating_sub(self.scale))?;
        let b = scale_up(other.mantissa, target_scale.saturating_sub(other.scale))?;
        Some(Self {
            mantissa: a.checked_sub(b)?,
            scale: target_scale,
        })
    }

    /// Exact scale-aligned ordering comparison without rounding.
    #[must_use]
    pub fn cmp_exact(self, other: Self) -> Option<std::cmp::Ordering> {
        let a = self.normalized();
        let b = other.normalized();
        let target_scale = a.scale.max(b.scale);
        let am = scale_up(a.mantissa, target_scale.saturating_sub(a.scale))?;
        let bm = scale_up(b.mantissa, target_scale.saturating_sub(b.scale))?;
        Some(am.cmp(&bm))
    }

    fn normalized(mut self) -> Self {
        if self.mantissa == 0 {
            return Self::ZERO;
        }
        while self.scale > 0 && self.mantissa % 10 == 0 {
            self.mantissa /= 10;
            self.scale = self.scale.saturating_sub(1);
        }
        self
    }
}

fn scale_up(val: i128, by: u32) -> Option<i128> {
    let mut out = val;
    for _ in 0..by {
        out = out.checked_mul(10)?;
    }
    Some(out)
}

impl fmt::Display for MfgDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.scale == 0 {
            return write!(f, "{}", self.mantissa);
        }
        let neg = self.mantissa < 0;
        let abs = self.mantissa.unsigned_abs();
        let digits = abs.to_string();
        let scale = self.scale as usize;
        if neg {
            write!(f, "-")?;
        }
        if digits.len() <= scale {
            write!(f, "0.")?;
            for _ in 0..(scale - digits.len()) {
                write!(f, "0")?;
            }
            write!(f, "{digits}")
        } else {
            let split = digits.len() - scale;
            write!(
                f,
                "{}.{}",
                digits.get(..split).unwrap_or(""),
                digits.get(split..).unwrap_or("")
            )
        }
    }
}
