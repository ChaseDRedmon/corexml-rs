//! Exact rational `i128` ISO 8601 duration preserving sub-100ns precision.

use std::cmp::Ordering;
use std::fmt;

use corexml_core::ScrubbedString;

use crate::error::DashError;

/// Exact rational duration in seconds backed by `i128` numerator and strictly positive reduced
/// denominator (avoids floating-point and 100ns tick rounding).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DashDuration {
    seconds_numerator: i128,
    seconds_denominator: i128,
}

impl Default for DashDuration {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for DashDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DashDuration({}/{}s)",
            self.seconds_numerator, self.seconds_denominator
        )
    }
}

impl fmt::Display for DashDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_iso8601_string(28))
    }
}

impl DashDuration {
    /// Zero duration (`PT0S`).
    pub const ZERO: Self = Self {
        seconds_numerator: 0,
        seconds_denominator: 1,
    };

    /// Reduced numerator in seconds.
    #[must_use]
    pub const fn seconds_numerator(self) -> i128 {
        self.seconds_numerator
    }

    /// Strictly positive reduced denominator in seconds.
    #[must_use]
    pub const fn seconds_denominator(self) -> i128 {
        self.seconds_denominator
    }

    /// Returns `true` when strictly negative.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.seconds_numerator < 0
    }

    /// Returns `true` when equal to zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.seconds_numerator == 0
    }

    /// Constructs a normalized exact rational duration in seconds.
    pub fn from_rational(mut numerator: i128, mut denominator: i128) -> Result<Self, DashError> {
        if denominator == 0 {
            return Err(DashError::new(
                "DASH_DURATION_DIV_ZERO",
                "Duration denominator cannot be zero.",
            ));
        }
        if numerator == 0 {
            return Ok(Self::ZERO);
        }
        if denominator < 0 {
            numerator = numerator.checked_neg().ok_or_else(overflow_err)?;
            denominator = denominator.checked_neg().ok_or_else(overflow_err)?;
        }
        let g = gcd_u128(numerator.unsigned_abs(), denominator.unsigned_abs());
        let g_i = i128::try_from(g).map_err(|_| overflow_err())?;
        Ok(Self {
            seconds_numerator: numerator.checked_div(g_i).ok_or_else(overflow_err)?,
            seconds_denominator: denominator.checked_div(g_i).ok_or_else(overflow_err)?,
        })
    }

    /// Constructs an exact duration from integer seconds.
    #[must_use]
    pub const fn from_seconds(seconds: i64) -> Self {
        Self {
            seconds_numerator: seconds as i128,
            seconds_denominator: 1,
        }
    }

    /// Constructs an exact duration from nanoseconds.
    pub fn from_nanoseconds(nanoseconds: i128) -> Result<Self, DashError> {
        Self::from_rational(nanoseconds, 1_000_000_000)
    }

    /// Constructs an exact duration from picoseconds.
    pub fn from_picoseconds(picoseconds: i128) -> Result<Self, DashError> {
        Self::from_rational(picoseconds, 1_000_000_000_000)
    }

    /// Converts to exact nanoseconds if integral and within `i128` bounds.
    pub fn try_to_exact_nanoseconds(self) -> Result<Option<i128>, DashError> {
        let scaled = self
            .seconds_numerator
            .checked_mul(1_000_000_000)
            .ok_or_else(overflow_err)?;
        let q = scaled
            .checked_div(self.seconds_denominator)
            .ok_or_else(overflow_err)?;
        let r = scaled
            .checked_rem(self.seconds_denominator)
            .ok_or_else(overflow_err)?;
        Ok((r == 0).then_some(q))
    }

    /// Parses an ISO 8601 duration (`-?P([0-9]+D)?(T([0-9]+H)?([0-9]+M)?([0-9]+(\.[0-9]+)?S)?)?`).
    pub fn parse(value: &str) -> Result<Self, DashError> {
        let invalid =
            || DashError::new("DASH_INVALID_DURATION", "Invalid ISO 8601 duration syntax.");
        let s = value.trim();
        let (neg, rest) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let rest = rest.strip_prefix('P').ok_or_else(invalid)?;
        if rest.is_empty() {
            return Err(invalid());
        }
        let (date_part, time_part) = match rest.split_once('T') {
            Some((d, t)) => {
                if t.is_empty() {
                    return Err(invalid());
                }
                (d, Some(t))
            }
            None => (rest, None),
        };

        let mut total_num = 0i128;
        let mut total_den = 1i128;
        let mut saw_component = false;

        if !date_part.is_empty() {
            let mut digits = ScrubbedString::new();
            for ch in date_part.chars() {
                if ch.is_ascii_digit() {
                    digits.push(ch);
                } else if ch == 'D' {
                    if digits.is_empty() {
                        return Err(invalid());
                    }
                    let days = parse_u128_i128(digits.as_str())?;
                    digits.scrub_clear();
                    let secs = days.checked_mul(86_400).ok_or_else(overflow_err)?;
                    total_num = total_num.checked_add(secs).ok_or_else(overflow_err)?;
                    saw_component = true;
                } else {
                    return Err(invalid());
                }
            }
            if !digits.is_empty() {
                return Err(invalid());
            }
        }

        if let Some(tp) = time_part {
            let mut digits = ScrubbedString::new();
            for ch in tp.chars() {
                if ch.is_ascii_digit() || ch == '.' {
                    digits.push(ch);
                } else {
                    if digits.is_empty() {
                        return Err(invalid());
                    }
                    match ch {
                        'H' => {
                            if digits.as_str().contains('.') {
                                return Err(invalid());
                            }
                            let h = parse_u128_i128(digits.as_str())?;
                            let secs = h.checked_mul(3_600).ok_or_else(overflow_err)?;
                            let add = secs.checked_mul(total_den).ok_or_else(overflow_err)?;
                            total_num = total_num.checked_add(add).ok_or_else(overflow_err)?;
                        }
                        'M' => {
                            if digits.as_str().contains('.') {
                                return Err(invalid());
                            }
                            let m = parse_u128_i128(digits.as_str())?;
                            let secs = m.checked_mul(60).ok_or_else(overflow_err)?;
                            let add = secs.checked_mul(total_den).ok_or_else(overflow_err)?;
                            total_num = total_num.checked_add(add).ok_or_else(overflow_err)?;
                        }
                        'S' => {
                            let (s_num, s_den) = parse_exact_decimal(digits.as_str())?;
                            let g = gcd_u128(total_den.unsigned_abs(), s_den.unsigned_abs());
                            let g_i = i128::try_from(g).map_err(|_| overflow_err())?;
                            let l = total_num
                                .checked_mul(s_den.checked_div(g_i).ok_or_else(overflow_err)?)
                                .ok_or_else(overflow_err)?;
                            let r = s_num
                                .checked_mul(total_den.checked_div(g_i).ok_or_else(overflow_err)?)
                                .ok_or_else(overflow_err)?;
                            total_num = l.checked_add(r).ok_or_else(overflow_err)?;
                            total_den = total_den
                                .checked_div(g_i)
                                .and_then(|v| v.checked_mul(s_den))
                                .ok_or_else(overflow_err)?;
                        }
                        _ => return Err(invalid()),
                    }
                    digits.scrub_clear();
                    saw_component = true;
                }
            }
            if !digits.is_empty() {
                return Err(invalid());
            }
        }

        if !saw_component {
            return Err(invalid());
        }
        if neg {
            total_num = total_num.checked_neg().ok_or_else(overflow_err)?;
        }
        Self::from_rational(total_num, total_den)
    }

    /// Formats as an exact ISO 8601 duration string (`PT...S`) up to `max_fraction_digits` (`<= 28`).
    #[must_use]
    pub fn to_iso8601_string(self, max_fraction_digits: usize) -> String {
        if self.seconds_numerator == 0 {
            return "PT0S".to_owned();
        }
        let digits = max_fraction_digits.min(28);
        let mut out = String::with_capacity(32);
        if self.seconds_numerator < 0 {
            out.push('-');
        }
        out.push_str("PT");
        let num = self.seconds_numerator.unsigned_abs();
        let den = self.seconds_denominator.unsigned_abs().max(1);
        let whole_secs = num / den;
        let mut rem = num % den;
        let hours = whole_secs / 3_600;
        let rem_secs = whole_secs % 3_600;
        let mins = rem_secs / 60;
        let secs = rem_secs % 60;
        if hours > 0 {
            out.push_str(&hours.to_string());
            out.push('H');
        }
        if mins > 0 {
            out.push_str(&mins.to_string());
            out.push('M');
        }
        if secs > 0 || rem > 0 || (hours == 0 && mins == 0) {
            out.push_str(&secs.to_string());
            if rem > 0 && digits > 0 {
                out.push('.');
                let start = out.len();
                for _ in 0..digits {
                    if rem == 0 {
                        break;
                    }
                    let Some(scaled) = rem.checked_mul(10) else {
                        break;
                    };
                    let d = scaled / den;
                    rem = scaled % den;
                    out.push(char::from(
                        b'0'.saturating_add(u8::try_from(d).unwrap_or(0)),
                    ));
                }
                while out.len() > start && out.ends_with('0') {
                    let _ = out.pop();
                }
                if out.len() == start {
                    let _ = out.pop();
                }
            }
            out.push('S');
        }
        out
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Self) -> Result<Self, DashError> {
        let g = gcd_u128(
            self.seconds_denominator.unsigned_abs(),
            rhs.seconds_denominator.unsigned_abs(),
        );
        let g_i = i128::try_from(g).map_err(|_| overflow_err())?;
        let rd_g = rhs
            .seconds_denominator
            .checked_div(g_i)
            .ok_or_else(overflow_err)?;
        let ld_g = self
            .seconds_denominator
            .checked_div(g_i)
            .ok_or_else(overflow_err)?;
        let num = self
            .seconds_numerator
            .checked_mul(rd_g)
            .and_then(|l| l.checked_add(rhs.seconds_numerator.checked_mul(ld_g)?))
            .ok_or_else(overflow_err)?;
        let den = ld_g
            .checked_mul(rhs.seconds_denominator)
            .ok_or_else(overflow_err)?;
        Self::from_rational(num, den)
    }

    /// Checked subtraction.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, DashError> {
        let neg = rhs
            .seconds_numerator
            .checked_neg()
            .ok_or_else(overflow_err)?;
        self.checked_add(Self {
            seconds_numerator: neg,
            seconds_denominator: rhs.seconds_denominator,
        })
    }

    /// Checked multiplication by an integer scalar.
    pub fn checked_mul(self, rhs: i64) -> Result<Self, DashError> {
        let num = self
            .seconds_numerator
            .checked_mul(i128::from(rhs))
            .ok_or_else(overflow_err)?;
        Self::from_rational(num, self.seconds_denominator)
    }

    /// Checked division by a non-zero integer scalar.
    pub fn checked_div(self, rhs: i64) -> Result<Self, DashError> {
        if rhs == 0 {
            return Err(DashError::new(
                "DASH_DURATION_DIV_ZERO",
                "Cannot divide duration by zero.",
            ));
        }
        let den = self
            .seconds_denominator
            .checked_mul(i128::from(rhs))
            .ok_or_else(overflow_err)?;
        Self::from_rational(self.seconds_numerator, den)
    }
}

impl Ord for DashDuration {
    fn cmp(&self, other: &Self) -> Ordering {
        let sl = self.seconds_numerator.cmp(&0);
        let sr = other.seconds_numerator.cmp(&0);
        if sl != sr {
            return sl.cmp(&sr);
        }
        if sl == Ordering::Equal {
            return Ordering::Equal;
        }
        let mag = compare_positive_rationals(
            self.seconds_numerator.unsigned_abs(),
            self.seconds_denominator.unsigned_abs().max(1),
            other.seconds_numerator.unsigned_abs(),
            other.seconds_denominator.unsigned_abs().max(1),
        );
        if sl == Ordering::Greater {
            mag
        } else {
            mag.reverse()
        }
    }
}

impl PartialOrd for DashDuration {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn overflow_err() -> DashError {
    DashError::new(
        "DASH_DURATION_OVERFLOW",
        "Exact rational duration overflowed i128 bounds.",
    )
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn compare_positive_rationals(mut a: u128, mut b: u128, mut c: u128, mut d: u128) -> Ordering {
    loop {
        let q1 = a / b;
        let q2 = c / d;
        if q1 != q2 {
            return q1.cmp(&q2);
        }
        let r1 = a % b;
        let r2 = c % d;
        if r1 == 0 && r2 == 0 {
            return Ordering::Equal;
        }
        if r1 == 0 {
            return Ordering::Less;
        }
        if r2 == 0 {
            return Ordering::Greater;
        }
        let (na, nb, nc, nd) = (d, r2, b, r1);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
}

fn parse_u128_i128(s: &str) -> Result<i128, DashError> {
    let mut val = 0i128;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(DashError::new(
                "DASH_INVALID_DURATION",
                "Invalid digit in ISO 8601 duration.",
            ));
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(b - b'0')))
            .ok_or_else(overflow_err)?;
    }
    Ok(val)
}

fn parse_exact_decimal(s: &str) -> Result<(i128, i128), DashError> {
    let mut num = 0i128;
    let mut den = 1i128;
    let mut saw_int = false;
    let mut saw_frac = false;
    let mut saw_dot = false;
    for b in s.bytes() {
        if b == b'.' {
            if saw_dot || !saw_int {
                return Err(DashError::new(
                    "DASH_INVALID_DURATION",
                    "Invalid decimal point in ISO 8601 seconds.",
                ));
            }
            saw_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(DashError::new(
                "DASH_INVALID_DURATION",
                "Invalid digit in ISO 8601 seconds.",
            ));
        }
        if saw_dot {
            saw_frac = true;
            den = den.checked_mul(10).ok_or_else(overflow_err)?;
        } else {
            saw_int = true;
        }
        num = num
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(b - b'0')))
            .ok_or_else(overflow_err)?;
    }
    if !saw_int || (saw_dot && !saw_frac) {
        return Err(DashError::new(
            "DASH_INVALID_DURATION",
            "Incomplete seconds value in ISO 8601 duration.",
        ));
    }
    Ok((num, den))
}
