//! Strict ISO 20022 `xs:dateTime` parser requiring an explicit timezone designator and
//! normalizing cleanly to UTC.

use std::fmt;

use crate::error::{Iso20022ErrorCode, Iso20022ValidationDiagnostic};

/// UTC-normalized ISO 20022 timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Iso20022DateTimeUtc {
    /// Gregorian year (`1..=9999`).
    pub year: u16,
    /// Month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Hour (`0..=23`).
    pub hour: u8,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Second (`0..=59`).
    pub second: u8,
    /// Nanoseconds (`0..=999_999_999`).
    pub nanos: u32,
}

impl fmt::Display for Iso20022DateTimeUtc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )?;
        if self.nanos > 0 {
            let mut frac = format!("{:09}", self.nanos);
            while frac.ends_with('0') {
                let _ = frac.pop();
            }
            write!(f, ".{frac}")?;
        }
        write!(f, "Z")
    }
}

/// Validates an ISO 20022 `xs:dateTime` string requiring an explicit timezone (`Z` or `+/-HH:MM`)
/// and normalizes it to UTC.
pub fn parse_iso20022_datetime_utc(
    value: &str,
    max_fraction_digits: usize,
) -> Result<Iso20022DateTimeUtc, Iso20022ValidationDiagnostic> {
    let bytes = value.as_bytes();
    if bytes.len() < 19 {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "Timestamp is shorter than minimum ISO 20022 xs:dateTime length.",
        ));
    }

    let year = parse_fixed_digits(bytes, 0, 4)?;
    expect_byte(bytes, 4, b'-')?;
    let month = parse_fixed_digits(bytes, 5, 2)?;
    expect_byte(bytes, 7, b'-')?;
    let day = parse_fixed_digits(bytes, 8, 2)?;
    expect_byte(bytes, 10, b'T')?;
    let hour = parse_fixed_digits(bytes, 11, 2)?;
    expect_byte(bytes, 13, b':')?;
    let minute = parse_fixed_digits(bytes, 14, 2)?;
    expect_byte(bytes, 16, b':')?;
    let second = parse_fixed_digits(bytes, 17, 2)?;

    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
    {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "Timestamp date component is out of calendar bounds.",
        ));
    }

    if hour > 23 || minute > 59 || second > 59 {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "Timestamp time component is out of bounds.",
        ));
    }

    let mut rest = bytes.get(19..).unwrap_or(&[]);
    let mut nanos = 0u32;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac_len = after_dot
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if frac_len == 0 {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                "Timestamp fractional second separator '.' must be followed by digits.",
            ));
        }
        if frac_len > max_fraction_digits {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                format!(
                    "Timestamp has {frac_len} fractional second digits, exceeding limit {max_fraction_digits}."
                ),
            ));
        }
        let frac_bytes = after_dot.get(..frac_len).unwrap_or(&[]);
        let mut scale = 100_000_000u32;
        for (i, &b) in frac_bytes.iter().enumerate() {
            let d = u32::from(b.saturating_sub(b'0'));
            if i < 9 {
                nanos = nanos.saturating_add(d.saturating_mul(scale));
                scale /= 10;
            } else if d != 0 {
                return Err(Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::DateTimeFormatViolation,
                    "Timestamp contains non-zero sub-nanosecond fractional digits.",
                ));
            }
        }
        rest = after_dot.get(frac_len..).unwrap_or(&[]);
    }

    let Some((&tz, tz_rest)) = rest.split_first() else {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::TimezoneRequired,
            "Naive timestamps lacking an explicit timezone ('Z' or '+/-HH:MM') are prohibited.",
        ));
    };

    let offset_minutes: i64 = if tz == b'Z' {
        if !tz_rest.is_empty() {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                "Unexpected trailing characters after UTC 'Z' timezone designator.",
            ));
        }
        0
    } else if tz == b'+' || tz == b'-' {
        if tz_rest.len() != 5 || tz_rest.get(2) != Some(&b':') {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                "Timezone offset must match strict '+/-HH:MM' format.",
            ));
        }
        let off_h = parse_fixed_digits(tz_rest, 0, 2)?;
        let off_m = parse_fixed_digits(tz_rest, 3, 2)?;
        if off_h > 14 || off_m > 59 || (off_h == 14 && off_m != 0) {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                "Timezone offset is out of valid ISO 8601 bounds (+/-14:00).",
            ));
        }
        let total = i64::from(off_h)
            .saturating_mul(60)
            .saturating_add(i64::from(off_m));
        if tz == b'-' { -total } else { total }
    } else {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::TimezoneRequired,
            "Timestamp timezone must be uppercase 'Z' or '+/-HH:MM'.",
        ));
    };

    let days = days_from_civil(i64::from(year), month, day);
    let local_secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour).saturating_mul(3_600))
        .saturating_add(i64::from(minute).saturating_mul(60))
        .saturating_add(i64::from(second));
    let utc_secs = local_secs.saturating_sub(offset_minutes.saturating_mul(60));
    let utc_days = utc_secs.div_euclid(86_400);
    let secs_of_day = utc_secs.rem_euclid(86_400);

    let (uy, um, ud) = civil_from_days(utc_days);
    if !(1..=9999).contains(&uy) {
        return Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "UTC-normalized timestamp exceeds valid year bounds (0001..=9999).",
        ));
    }

    Ok(Iso20022DateTimeUtc {
        year: u16::try_from(uy).unwrap_or(1),
        month: u8::try_from(um).unwrap_or(1),
        day: u8::try_from(ud).unwrap_or(1),
        hour: u8::try_from(secs_of_day / 3_600).unwrap_or(0),
        minute: u8::try_from((secs_of_day % 3_600) / 60).unwrap_or(0),
        second: u8::try_from(secs_of_day % 60).unwrap_or(0),
        nanos,
    })
}

fn expect_byte(bytes: &[u8], idx: usize, expected: u8) -> Result<(), Iso20022ValidationDiagnostic> {
    if bytes.get(idx) == Some(&expected) {
        Ok(())
    } else {
        Err(Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "Timestamp does not match strict YYYY-MM-DDThh:mm:ss syntax.",
        ))
    }
}

fn parse_fixed_digits(
    bytes: &[u8],
    start: usize,
    len: usize,
) -> Result<u32, Iso20022ValidationDiagnostic> {
    let slice = bytes.get(start..start.saturating_add(len)).ok_or_else(|| {
        Iso20022ValidationDiagnostic::new(
            Iso20022ErrorCode::DateTimeFormatViolation,
            "Timestamp does not match strict YYYY-MM-DDThh:mm:ss syntax.",
        )
    })?;
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::DateTimeFormatViolation,
                "Timestamp does not match strict YYYY-MM-DDThh:mm:ss syntax.",
            ));
        }
        acc = acc
            .saturating_mul(10)
            .saturating_add(u32::from(b.saturating_sub(b'0')));
    }
    Ok(acc)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil/days algorithms (epoch 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m_adj = if m > 2 {
        u64::from(m.saturating_sub(3))
    } else {
        u64::from(m.saturating_add(9))
    };
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(i64::try_from(doe).unwrap_or(0))
        .saturating_sub(719_468)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe)
        .unwrap_or(0)
        .saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}
