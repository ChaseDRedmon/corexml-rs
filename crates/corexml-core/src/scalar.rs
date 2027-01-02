//! Strict XML Schema scalar codecs (`xs:boolean`, `xsi:nil`, `xs:dateTime`, `xs:duration`,
//! and canonical `xs:base64Binary`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::buffer::ScrubbedBuf;
use crate::chars::is_xml_whitespace;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};

/// Parses an XML Schema `xs:boolean` lexical value (`"true"`, `"false"`, `"1"`, `"0"`).
pub fn parse_xsd_bool(value: &str) -> Result<bool, XmlProcessingError> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid xs:boolean lexical value.",
        )),
    }
}

/// Parses an XML Schema `xsi:nil` attribute value (`DIV-08`).
///
/// Permits only `"true"`, `"false"`, `"1"`, and `"0"` (with optional surrounding XML whitespace).
pub fn parse_xsi_nil(value: &str) -> Result<bool, XmlProcessingError> {
    let trimmed = trim_xml_whitespace(value);
    parse_xsd_bool(trimmed)
}

/// Parsed XML Schema `xs:dateTime` value with exact `24:00:00(.0+)?` midnight rollover resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XsdDateTime {
    /// Year in `1..=9999` (proleptic Gregorian; year `0000` rejected per XSD 1.0).
    pub year: u16,
    /// Month in `1..=12`.
    pub month: u8,
    /// Day in `1..=31` (leap-year validated).
    pub day: u8,
    /// Hour in `0..=23`.
    pub hour: u8,
    /// Minute in `0..=59`.
    pub minute: u8,
    /// Second in `0..=59`.
    pub second: u8,
    /// Fractional seconds scaled to nanoseconds (`0..=999_999_999`).
    pub nanoseconds: u32,
    /// Optional timezone offset in minutes (`-840..=840`, i.e. `±14:00`).
    pub offset_minutes: Option<i16>,
}

/// Parses a strict XML Schema `xs:dateTime` value (`0001..=9999`, uppercase `'T'`/`'Z'`,
/// `±14:00` timezone cap, exact `24:00:00(.0+)?` rollover, rejects trailing `'.'`).
pub fn parse_xsd_datetime(value: &str) -> Result<XsdDateTime, XmlProcessingError> {
    let bad = || {
        XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid xs:dateTime lexical value.",
        )
    };
    let s = value.as_bytes();
    if s.len() < 19 {
        return Err(bad());
    }
    let year = parse_fixed_digits(s.get(0..4).ok_or_else(bad)?)?;
    if s.get(4) != Some(&b'-') {
        return Err(bad());
    }
    let month = parse_fixed_digits(s.get(5..7).ok_or_else(bad)?)?;
    if s.get(7) != Some(&b'-') {
        return Err(bad());
    }
    let day = parse_fixed_digits(s.get(8..10).ok_or_else(bad)?)?;
    // Strictly require uppercase 'T'.
    if s.get(10) != Some(&b'T') {
        return Err(bad());
    }
    let hour = parse_fixed_digits(s.get(11..13).ok_or_else(bad)?)?;
    if s.get(13) != Some(&b':') {
        return Err(bad());
    }
    let minute = parse_fixed_digits(s.get(14..16).ok_or_else(bad)?)?;
    if s.get(16) != Some(&b':') {
        return Err(bad());
    }
    let second = parse_fixed_digits(s.get(17..19).ok_or_else(bad)?)?;

    let year_u16 = u16::try_from(year).map_err(|_| bad())?;
    let month_u8 = u8::try_from(month).map_err(|_| bad())?;
    let day_u8 = u8::try_from(day).map_err(|_| bad())?;
    let hour_u8 = u8::try_from(hour).map_err(|_| bad())?;
    let minute_u8 = u8::try_from(minute).map_err(|_| bad())?;
    let second_u8 = u8::try_from(second).map_err(|_| bad())?;

    if !(1..=9999).contains(&year_u16) || !(1..=12).contains(&month_u8) {
        return Err(bad());
    }
    let max_day =
        u8::try_from(days_in_month(i64::from(year_u16), u32::from(month_u8))).unwrap_or(0);
    if !(1..=max_day).contains(&day_u8) {
        return Err(bad());
    }

    let mut pos = 19usize;
    let mut nanoseconds = 0u32;
    if s.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100_000_000u32;
        while let Some(&b) = s.get(pos) {
            if b.is_ascii_digit() {
                if scale > 0 {
                    let digit = u32::from(b - b'0');
                    nanoseconds = nanoseconds.saturating_add(digit.saturating_mul(scale));
                    scale /= 10;
                }
                pos += 1;
            } else {
                break;
            }
        }
        // Reject trailing dot with zero fractional digits.
        if pos == frac_start {
            return Err(bad());
        }
    }

    let mut final_year = year_u16;
    let mut final_month = month_u8;
    let mut final_day = day_u8;
    let mut final_hour = hour_u8;

    if hour_u8 == 24 {
        if minute_u8 != 0 || second_u8 != 0 || nanoseconds != 0 {
            return Err(bad());
        }
        final_hour = 0;
        final_day = final_day.saturating_add(1);
        if final_day > max_day {
            final_day = 1;
            final_month = final_month.saturating_add(1);
            if final_month > 12 {
                final_month = 1;
                final_year = final_year.checked_add(1).ok_or_else(bad)?;
                if final_year > 9999 {
                    return Err(bad());
                }
            }
        }
    } else if hour_u8 > 23 || minute_u8 > 59 || second_u8 > 59 {
        return Err(bad());
    }

    let offset_minutes = match s.get(pos..) {
        Some(&[]) | None => None,
        Some(&[b'Z']) => Some(0),
        Some(tz) => {
            if tz.len() != 6 {
                return Err(bad());
            }
            let sign = match tz.first() {
                Some(&b'+') => 1i16,
                Some(&b'-') => -1i16,
                _ => return Err(bad()),
            };
            let tz_h = i16::try_from(parse_fixed_digits(tz.get(1..3).ok_or_else(bad)?)?)
                .map_err(|_| bad())?;
            if tz.get(3) != Some(&b':') {
                return Err(bad());
            }
            let tz_m = i16::try_from(parse_fixed_digits(tz.get(4..6).ok_or_else(bad)?)?)
                .map_err(|_| bad())?;
            if tz_m > 59 || tz_h > 14 || (tz_h == 14 && tz_m != 0) {
                return Err(bad());
            }
            Some(sign.saturating_mul(tz_h.saturating_mul(60).saturating_add(tz_m)))
        }
    };

    Ok(XsdDateTime {
        year: final_year,
        month: final_month,
        day: final_day,
        hour: final_hour,
        minute: minute_u8,
        second: second_u8,
        nanoseconds,
        offset_minutes,
    })
}

/// Parsed XML Schema `xs:duration` value (`[-]?P[nY][nM][nD][T[nH][nM][n(.n)?S]]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct XsdDuration {
    /// Whether the duration is negative.
    pub negative: bool,
    /// Years component.
    pub years: u64,
    /// Months component.
    pub months: u64,
    /// Days component.
    pub days: u64,
    /// Hours component.
    pub hours: u64,
    /// Minutes component.
    pub minutes: u64,
    /// Whole seconds component.
    pub seconds: u64,
    /// Fractional seconds scaled to nanoseconds (`0..=999_999_999`).
    pub nanoseconds: u32,
}

/// Parses a strict XML Schema `xs:duration` value.
pub fn parse_xsd_duration(value: &str) -> Result<XsdDuration, XmlProcessingError> {
    let bad = || {
        XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid xs:duration lexical value.",
        )
    };
    let s = value.as_bytes();
    let mut pos = 0usize;
    let negative = if s.get(pos) == Some(&b'-') {
        pos += 1;
        true
    } else {
        false
    };
    if s.get(pos) != Some(&b'P') {
        return Err(bad());
    }
    pos += 1;

    let mut dur = XsdDuration {
        negative,
        ..XsdDuration::default()
    };
    let mut in_time = false;
    let mut saw_any = false;
    let mut date_stage = 0u8;
    let mut time_stage = 0u8;

    while pos < s.len() {
        if s.get(pos) == Some(&b'T') {
            if in_time {
                return Err(bad());
            }
            in_time = true;
            pos += 1;
            // Trailing 'T' with no time components is invalid.
            if pos >= s.len() {
                return Err(bad());
            }
            continue;
        }

        let num_start = pos;
        let mut num = 0u64;
        while let Some(&b) = s.get(pos) {
            if b.is_ascii_digit() {
                num = num
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(b - b'0')))
                    .ok_or_else(bad)?;
                pos += 1;
            } else {
                break;
            }
        }
        if pos == num_start {
            return Err(bad());
        }

        let mut frac_ns = 0u32;
        let mut has_frac = false;
        if s.get(pos) == Some(&b'.') {
            has_frac = true;
            pos += 1;
            let frac_start = pos;
            let mut scale = 100_000_000u32;
            while let Some(&b) = s.get(pos) {
                if b.is_ascii_digit() {
                    if scale > 0 {
                        frac_ns = frac_ns.saturating_add(u32::from(b - b'0').saturating_mul(scale));
                        scale /= 10;
                    }
                    pos += 1;
                } else {
                    break;
                }
            }
            if pos == frac_start {
                return Err(bad());
            }
        }

        let &designator = s.get(pos).ok_or_else(bad)?;
        pos += 1;
        saw_any = true;

        if !in_time {
            if has_frac {
                return Err(bad());
            }
            match designator {
                b'Y' if date_stage < 1 => {
                    dur.years = num;
                    date_stage = 1;
                }
                b'M' if date_stage < 2 => {
                    dur.months = num;
                    date_stage = 2;
                }
                b'D' if date_stage < 3 => {
                    dur.days = num;
                    date_stage = 3;
                }
                _ => return Err(bad()),
            }
        } else {
            match designator {
                b'H' if !has_frac && time_stage < 1 => {
                    dur.hours = num;
                    time_stage = 1;
                }
                b'M' if !has_frac && time_stage < 2 => {
                    dur.minutes = num;
                    time_stage = 2;
                }
                b'S' if time_stage < 3 => {
                    dur.seconds = num;
                    dur.nanoseconds = frac_ns;
                    time_stage = 3;
                }
                _ => return Err(bad()),
            }
        }
    }

    if !saw_any {
        return Err(bad());
    }
    Ok(dur)
}

#[inline]
const fn is_canonical_padding_tail(last3: u8, last2: u8, last1: u8) -> bool {
    if last1 != b'=' {
        return true;
    }
    if last2 == b'=' {
        return matches!(last3, b'A' | b'Q' | b'g' | b'w');
    }
    matches!(
        last2,
        b'A' | b'E'
            | b'I'
            | b'M'
            | b'Q'
            | b'U'
            | b'Y'
            | b'c'
            | b'g'
            | b'k'
            | b'o'
            | b's'
            | b'w'
            | b'0'
            | b'4'
            | b'8'
    )
}

fn decode_base64_inner(
    input: &str,
    max_decoded_bytes: usize,
    allow_whitespace: bool,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let bytes = input.as_bytes();
    let mut non_ws_len = 0usize;
    let mut saw_ws = false;
    let mut last1 = b'\0';
    let mut last2 = b'\0';
    let mut last3 = b'\0';
    for &b in bytes {
        if is_xml_whitespace(b) {
            if !allow_whitespace {
                return Err(XmlProcessingError::with_static_message(
                    XmlProcessingFailureKind::MalformedXml,
                    "Invalid Base64 encoding.",
                ));
            }
            saw_ws = true;
        } else {
            non_ws_len = non_ws_len.saturating_add(1);
            last3 = last2;
            last2 = last1;
            last1 = b;
        }
    }
    if non_ws_len == 0 {
        return Ok(ScrubbedBuf::new());
    }
    if !non_ws_len.is_multiple_of(4) {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Invalid xs:base64Binary length.",
        ));
    }
    if !is_canonical_padding_tail(last3, last2, last1) {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MalformedXml,
            "Non-canonical Base64 padding.",
        ));
    }
    let pad = if last1 == b'=' && last2 == b'=' {
        2usize
    } else if last1 == b'=' {
        1usize
    } else {
        0usize
    };
    let expected_len = (non_ws_len / 4)
        .checked_mul(3)
        .and_then(|v| v.checked_sub(pad))
        .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
    if expected_len > max_decoded_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }

    // `base64::engine::general_purpose::STANDARD` enforces strict canonical trailing bits.
    let decoded = if !saw_ws {
        STANDARD.decode(bytes).map_err(|_| {
            XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "Invalid xs:base64Binary encoding.",
            )
        })?
    } else {
        let mut compact = ScrubbedBuf::with_capacity(non_ws_len);
        for &b in bytes {
            if !is_xml_whitespace(b) {
                compact.extend_from_slice(&[b]);
            }
        }
        STANDARD.decode(compact.as_slice()).map_err(|_| {
            XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "Invalid xs:base64Binary encoding.",
            )
        })?
    };
    if decoded.len() > max_decoded_bytes {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxSizeExceeded,
        ));
    }
    Ok(ScrubbedBuf::from_vec(decoded))
}

/// Strictly decodes an XML Schema `xs:base64Binary` string into a [`ScrubbedBuf`].
///
/// Strips XML whitespace (` `, `\t`, `\r`, `\n`), enforces `max_decoded_bytes` prior to
/// allocation, and rejects non-canonical trailing padding bits (RFC 4648 §3.5) in a single pass.
pub fn decode_xsd_base64(
    value: &str,
    max_decoded_bytes: usize,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    decode_base64_inner(value, max_decoded_bytes, true)
}

/// Returns `true` when `input` (ignoring XML whitespace ` `, `\t`, `\r`, `\n`) has a valid
/// Base64 length multiple of 4 and canonical zeroed trailing padding bits per RFC 4648 §3.5.
#[must_use]
pub fn has_canonical_base64_padding(input: &str) -> bool {
    let mut non_ws_len = 0usize;
    let mut last1 = b'\0';
    let mut last2 = b'\0';
    let mut last3 = b'\0';
    for b in input.bytes() {
        if !is_xml_whitespace(b) {
            non_ws_len = non_ws_len.saturating_add(1);
            last3 = last2;
            last2 = last1;
            last1 = b;
        }
    }
    if non_ws_len == 0 {
        return true;
    }
    if non_ws_len < 4 || !non_ws_len.is_multiple_of(4) {
        return false;
    }
    is_canonical_padding_tail(last3, last2, last1)
}

/// Strictly decodes RFC 4648 Base64 into a zero-on-drop [`ScrubbedBuf`] enforcing canonical
/// padding bits and `max_decoded_bytes` prior to allocation in a single pass.
///
/// Unlike [`decode_xsd_base64`], rejects any XML whitespace characters inside `input` when
/// `allow_whitespace` is `false` (non-XML control characters such as `\x0B`/`\x0C` are always
/// rejected).
pub fn decode_strict_base64(
    input: &str,
    max_decoded_bytes: usize,
    allow_whitespace: bool,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    decode_base64_inner(input, max_decoded_bytes, allow_whitespace)
}

/// Strictly decodes RFC 4648 Base64 into a zero-on-drop [`ScrubbedBuf`] while enforcing and
/// decrementing a shared `remaining_budget` prior to allocation.
///
/// Rejects non-canonical trailing padding bits (RFC 4648 §3.5), rejects whitespace when
/// `allow_whitespace` is `false`, and leaves `remaining_budget` unchanged on error.
pub fn decode_strict_base64_budgeted(
    input: &str,
    remaining_budget: &mut usize,
    allow_whitespace: bool,
) -> Result<ScrubbedBuf, XmlProcessingError> {
    let decoded = decode_strict_base64(input, *remaining_budget, allow_whitespace)?;
    *remaining_budget = remaining_budget.saturating_sub(decoded.len());
    Ok(decoded)
}

/// Encodes binary bytes as canonical RFC 4648 `xs:base64Binary`.
#[must_use]
pub fn encode_xsd_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn trim_xml_whitespace(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    while let Some(&b) = bytes.get(start) {
        if is_xml_whitespace(b) {
            start += 1;
        } else {
            break;
        }
    }
    let mut end = bytes.len();
    while end > start {
        if let Some(&b) = bytes.get(end - 1)
            && is_xml_whitespace(b)
        {
            end -= 1;
            continue;
        }
        break;
    }
    value.get(start..end).unwrap_or("")
}

fn parse_fixed_digits(bytes: &[u8]) -> Result<u32, XmlProcessingError> {
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "Invalid numeric component in XML scalar value.",
            ));
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
    }
    Ok(acc)
}

/// Returns `true` when `year` is a proleptic Gregorian leap year.
#[must_use]
pub const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns the number of calendar days in `(year, month)` (`1..=12`), or `0` for invalid months.
#[must_use]
pub const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts a proleptic Gregorian civil date `(year, month, day)` to signed days since
/// `1970-01-01` (Howard Hinnant algorithm).
#[must_use]
pub const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Converts signed days since `1970-01-01` to a proleptic Gregorian civil date
/// `(year, month, day)` (Howard Hinnant algorithm).
#[must_use]
pub const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Converts a UTC Unix timestamp in seconds (including pre-1970 negative timestamps) to
/// `(year, month, day, hour, minute, second)`.
#[must_use]
pub const fn civil_from_unix_secs(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    (year, month, day, hour, minute, second)
}

/// Formats a UTC Unix timestamp in seconds as canonical RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_rfc3339_utc(unix_secs: i64) -> String {
    use std::fmt::Write as _;
    let (year, month, day, hour, minute, second) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(20);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    );
    out
}
