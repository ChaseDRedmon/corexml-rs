//! Exact scaled base-10 decimal arithmetic (`mantissa * 10^(-scale)`) with banker's rounding
//! (round half to even) — zero IEEE-754 float/double usage.

use std::cmp::Ordering;
use std::fmt;

/// Exact scaled base-10 decimal value (`mantissa * 10^(-scale)`).
#[derive(Debug, Clone, Copy)]
pub struct EInvoicingDecimal {
    /// Signed base-10 mantissa.
    pub mantissa: i128,
    /// Decimal scale (`0..=28`).
    pub scale: u32,
}

impl EInvoicingDecimal {
    /// Zero constant.
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    /// Parses a strict lexical decimal (optional `+`/`-`, ASCII digits, optional `.`).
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
        for b in body.bytes() {
            if b.is_ascii_digit() {
                saw_digit = true;
                mantissa = mantissa
                    .checked_mul(10)?
                    .checked_add(i128::from(b.saturating_sub(b'0')))?;
                if seen_dot {
                    scale = scale.checked_add(1)?;
                }
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
            } else {
                return None;
            }
        }
        if !saw_digit || scale > 28 {
            return None;
        }
        if neg {
            mantissa = mantissa.checked_neg()?;
        }
        Some(Self { mantissa, scale })
    }

    /// Exact checked addition.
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

    /// Exact checked subtraction.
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

    /// Exact `|self - other|`.
    #[must_use]
    pub fn abs_diff(self, other: Self) -> Option<Self> {
        let diff = self.checked_sub(other)?;
        Some(Self {
            mantissa: diff.mantissa.checked_abs()?,
            scale: diff.scale,
        })
    }

    /// Rounds this decimal to 2 fractional digits using IEEE round-half-to-even (banker's rounding).
    #[must_use]
    pub fn round_half_to_even_2(self) -> Option<Self> {
        if self.scale <= 2 {
            let factor = 10i128.checked_pow(2u32.saturating_sub(self.scale))?;
            return Some(Self {
                mantissa: self.mantissa.checked_mul(factor)?,
                scale: 2,
            });
        }
        let drop = self.scale.saturating_sub(2);
        let div = 10i128.checked_pow(drop)?;
        let neg = self.mantissa < 0;
        let abs_m = self.mantissa.unsigned_abs();
        let udiv = div.unsigned_abs();
        let q = abs_m / udiv;
        let r = abs_m % udiv;
        let half = udiv / 2;
        let bump = r > half || (r == half && !q.is_multiple_of(2));
        let rounded_u = if bump { q.checked_add(1)? } else { q };
        let mut rounded_i = i128::try_from(rounded_u).ok()?;
        if neg {
            rounded_i = rounded_i.checked_neg()?;
        }
        Some(Self {
            mantissa: rounded_i,
            scale: 2,
        })
    }

    /// Multiplies `self * other` and rounds half-to-even to 2 fractional digits.
    #[must_use]
    pub fn mul_round_half_to_even_2(self, other: Self) -> Option<Self> {
        let prod = Self {
            mantissa: self.mantissa.checked_mul(other.mantissa)?,
            scale: self.scale.checked_add(other.scale)?,
        };
        prod.round_half_to_even_2()
    }

    /// Computes `taxable * percent / 100` rounded half-to-even to 2 fractional digits.
    #[must_use]
    pub fn compute_vat_round_half_to_even_2(taxable: Self, percent: Self) -> Option<Self> {
        let prod = Self {
            mantissa: taxable.mantissa.checked_mul(percent.mantissa)?,
            scale: taxable.scale.checked_add(percent.scale)?.checked_add(2)?,
        };
        prod.round_half_to_even_2()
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

    fn align(self, target_scale: u32) -> Option<i128> {
        let delta = target_scale.saturating_sub(self.scale);
        let factor = 10i128.checked_pow(delta)?;
        self.mantissa.checked_mul(factor)
    }
}

impl PartialEq for EInvoicingDecimal {
    fn eq(&self, other: &Self) -> bool {
        let a = self.normalize();
        let b = other.normalize();
        a.mantissa == b.mantissa && a.scale == b.scale
    }
}

impl Eq for EInvoicingDecimal {}

impl PartialOrd for EInvoicingDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EInvoicingDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let target = self.scale.max(other.scale);
        match (self.align(target), other.align(target)) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => self.mantissa.signum().cmp(&other.mantissa.signum()),
        }
    }
}

impl fmt::Display for EInvoicingDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mantissa == 0 {
            if self.scale == 0 {
                return f.write_str("0");
            }
            write!(f, "0.")?;
            for _ in 0..self.scale {
                f.write_str("0")?;
            }
            return Ok(());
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

/// Validates a strict ISO-8601 calendar date (`YYYY-MM-DD`).
#[must_use]
pub fn is_valid_iso_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let parse_n = |start: usize, len: usize| -> Option<u32> {
        let slice = b.get(start..start.saturating_add(len))?;
        let mut acc = 0u32;
        for &c in slice {
            if !c.is_ascii_digit() {
                return None;
            }
            acc = acc
                .checked_mul(10)?
                .checked_add(u32::from(c.saturating_sub(b'0')))?;
        }
        Some(acc)
    };
    let (Some(y), Some(m), Some(d)) = (parse_n(0, 4), parse_n(5, 2), parse_n(8, 2)) else {
        return false;
    };
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
        return false;
    }
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_d).contains(&d)
}

/// Validates a 3-letter uppercase ASCII ISO 4217 currency code.
#[must_use]
pub fn is_valid_currency_code(text: &str) -> bool {
    text.len() == 3 && text.bytes().all(|b| b.is_ascii_uppercase())
}
