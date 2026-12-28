//! Exact rational `i128` TTML timecode arithmetic (zero floating-point).

use std::cmp::Ordering;
use std::fmt;

use crate::error::{TtmlError, TtmlFailureKind};

/// TTML `ttp:timeBase` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TtmlTimebase {
    /// Continuous media timeline (`media`).
    #[default]
    Media,
    /// Frame-addressed SMPTE timebase (`smpte`).
    Smpte,
    /// Wall-clock timebase (`clock`).
    Clock,
}

/// TTML `ttp:dropMode` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TtmlDropMode {
    /// Non-drop counting (`nonDrop`).
    #[default]
    NonDrop,
    /// NTSC drop-frame counting (`dropNTSC`).
    DropNtsc,
    /// W3C TTML PAL drop-frame counting (`dropPAL`).
    DropPal,
}

/// Timing context governing TTML frame-rate, multiplier, sub-frame, tick, and drop-mode math.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlTimecodeContext {
    /// Timebase (`media`, `smpte`, or `clock`).
    pub timebase: TtmlTimebase,
    /// Nominal integer frame rate (frames per second).
    pub frame_rate: i64,
    /// Frame-rate multiplier numerator (e.g., `1000` for `29.97`).
    pub frame_rate_multiplier_numerator: i64,
    /// Frame-rate multiplier denominator (e.g., `1001` for `29.97`).
    pub frame_rate_multiplier_denominator: i64,
    /// Sub-frames per frame (default `1`).
    pub sub_frame_rate: i64,
    /// Ticks per second (default `1`).
    pub tick_rate: i64,
    /// Drop-frame mode.
    pub drop_mode: TtmlDropMode,
}

impl Default for TtmlTimecodeContext {
    fn default() -> Self {
        Self::default_context()
    }
}

impl TtmlTimecodeContext {
    /// Default media timing context (30 fps non-drop, tick rate 1).
    #[must_use]
    pub const fn default_context() -> Self {
        Self {
            timebase: TtmlTimebase::Media,
            frame_rate: 30,
            frame_rate_multiplier_numerator: 1,
            frame_rate_multiplier_denominator: 1,
            sub_frame_rate: 1,
            tick_rate: 1,
            drop_mode: TtmlDropMode::NonDrop,
        }
    }

    /// 24 fps film preset.
    #[must_use]
    pub const fn film_24() -> Self {
        Self {
            frame_rate: 24,
            ..Self::default_context()
        }
    }

    /// 23.976 fps NTSC film preset (`24 * 1000/1001`).
    #[must_use]
    pub const fn ntsc_23976() -> Self {
        Self {
            frame_rate: 24,
            frame_rate_multiplier_numerator: 1000,
            frame_rate_multiplier_denominator: 1001,
            ..Self::default_context()
        }
    }

    /// 29.97 fps NTSC non-drop preset.
    #[must_use]
    pub const fn ntsc_2997_non_drop() -> Self {
        Self {
            timebase: TtmlTimebase::Smpte,
            frame_rate: 30,
            frame_rate_multiplier_numerator: 1000,
            frame_rate_multiplier_denominator: 1001,
            ..Self::default_context()
        }
    }

    /// 29.97 fps NTSC drop-frame preset.
    #[must_use]
    pub const fn ntsc_2997_drop() -> Self {
        Self {
            drop_mode: TtmlDropMode::DropNtsc,
            ..Self::ntsc_2997_non_drop()
        }
    }

    /// 59.94 fps NTSC non-drop preset.
    #[must_use]
    pub const fn ntsc_5994_non_drop() -> Self {
        Self {
            timebase: TtmlTimebase::Smpte,
            frame_rate: 60,
            frame_rate_multiplier_numerator: 1000,
            frame_rate_multiplier_denominator: 1001,
            ..Self::default_context()
        }
    }

    /// 59.94 fps NTSC drop-frame preset.
    #[must_use]
    pub const fn ntsc_5994_drop() -> Self {
        Self {
            drop_mode: TtmlDropMode::DropNtsc,
            ..Self::ntsc_5994_non_drop()
        }
    }

    /// 25 fps PAL non-drop preset.
    #[must_use]
    pub const fn pal_25() -> Self {
        Self {
            frame_rate: 25,
            ..Self::default_context()
        }
    }

    /// 25 fps PAL drop-frame preset (W3C TTML even-minute non-multiple-of-20 rule).
    #[must_use]
    pub const fn pal_25_drop() -> Self {
        Self {
            timebase: TtmlTimebase::Smpte,
            frame_rate: 25,
            drop_mode: TtmlDropMode::DropPal,
            ..Self::default_context()
        }
    }

    /// 50 fps PAL preset.
    #[must_use]
    pub const fn pal_50() -> Self {
        Self {
            frame_rate: 50,
            ..Self::default_context()
        }
    }

    /// Validates all rates and drop-mode preconditions.
    pub fn validate(&self) -> Result<(), TtmlError> {
        if self.frame_rate <= 0
            || self.frame_rate_multiplier_numerator <= 0
            || self.frame_rate_multiplier_denominator <= 0
            || self.sub_frame_rate <= 0
            || self.tick_rate <= 0
        {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_CONTEXT",
                "Frame rate, multiplier, sub-frame rate, and tick rate must be positive.",
            ));
        }
        if self.drop_mode == TtmlDropMode::DropNtsc && !matches!(self.frame_rate, 30 | 60) {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_DROP_RATE",
                "dropNTSC is only defined for nominal 30 or 60 fps.",
            ));
        }
        if self.drop_mode == TtmlDropMode::DropPal && self.frame_rate < 4 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_DROP_RATE",
                "dropPAL requires nominal frame rate >= 4.",
            ));
        }
        Ok(())
    }

    /// Returns the effective frame-rate numerator (`frame_rate * multiplier_numerator`).
    pub fn effective_frame_rate_numerator(&self) -> Result<i128, TtmlError> {
        i128::from(self.frame_rate)
            .checked_mul(i128::from(self.frame_rate_multiplier_numerator))
            .ok_or_else(overflow_err)
    }

    /// Returns the effective frame-rate denominator (`multiplier_denominator`).
    #[must_use]
    pub const fn effective_frame_rate_denominator(&self) -> i128 {
        self.frame_rate_multiplier_denominator as i128
    }
}

/// Exact rational time value in seconds backed by `i128` numerator and strictly positive reduced
/// denominator. Never uses floating-point arithmetic.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TtmlTimecode {
    numerator: i128,
    denominator: i128,
}

impl Default for TtmlTimecode {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for TtmlTimecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TtmlTimecode({}/{}s)", self.numerator, self.denominator)
    }
}

impl fmt::Display for TtmlTimecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_offset_seconds(9))
    }
}

impl TtmlTimecode {
    /// Zero timecode (`0/1s`).
    pub const ZERO: Self = Self {
        numerator: 0,
        denominator: 1,
    };

    /// Reduced numerator in seconds.
    #[must_use]
    pub const fn numerator(self) -> i128 {
        self.numerator
    }

    /// Strictly positive reduced denominator in seconds.
    #[must_use]
    pub const fn denominator(self) -> i128 {
        self.denominator
    }

    /// Returns `true` when strictly negative.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.numerator < 0
    }

    /// Returns `true` when equal to zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.numerator == 0
    }

    /// Constructs a normalized exact rational timecode in seconds.
    pub fn from_rational(mut numerator: i128, mut denominator: i128) -> Result<Self, TtmlError> {
        if denominator == 0 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_DIVIDE_BY_ZERO",
                "Timecode denominator cannot be zero.",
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
            numerator: numerator.checked_div(g_i).ok_or_else(overflow_err)?,
            denominator: denominator.checked_div(g_i).ok_or_else(overflow_err)?,
        })
    }

    /// Creates a timecode representing an exact number of seconds.
    #[must_use]
    pub const fn from_seconds(seconds: i64) -> Self {
        Self {
            numerator: seconds as i128,
            denominator: 1,
        }
    }

    /// Creates a timecode representing an exact number of milliseconds.
    pub fn from_milliseconds(milliseconds: i64) -> Result<Self, TtmlError> {
        Self::from_rational(i128::from(milliseconds), 1_000)
    }

    /// Creates a timecode from an exact integer tick count and tick rate.
    pub fn from_ticks(ticks: i64, tick_rate: i64) -> Result<Self, TtmlError> {
        if tick_rate <= 0 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_TICK_RATE",
                "Tick rate must be positive.",
            ));
        }
        Self::from_rational(i128::from(ticks), i128::from(tick_rate))
    }

    /// Creates a timecode from a linear frame index in `context`.
    pub fn from_frames(frames: i64, context: &TtmlTimecodeContext) -> Result<Self, TtmlError> {
        context.validate()?;
        let fps_num = context.effective_frame_rate_numerator()?;
        let fps_den = context.effective_frame_rate_denominator();
        let num = i128::from(frames)
            .checked_mul(fps_den)
            .ok_or_else(overflow_err)?;
        Self::from_rational(num, fps_num)
    }

    /// Parses a TTML offset-time (`1.5s`, `100ms`, `24f`, `1000t`, `2m`, `1h`) or clock-time
    /// (`HH:MM:SS`, `HH:MM:SS.frac`, `HH:MM:SS:FF(.sub)?`, `HH:MM:SS;FF(.sub)?`) expression.
    pub fn parse(value: &str, context: &TtmlTimecodeContext) -> Result<Self, TtmlError> {
        context.validate()?;
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_EMPTY_TIMECODE",
                "Timecode string cannot be empty.",
            ));
        }
        if trimmed.contains(':') {
            return parse_clock_time(trimmed, context);
        }
        parse_offset_time(trimmed, context)
    }

    /// Converts this timecode to an exact linear frame number if it lands on a frame boundary.
    pub fn to_exact_frame_number(self, context: &TtmlTimecodeContext) -> Result<i64, TtmlError> {
        context.validate()?;
        let fps_num = context.effective_frame_rate_numerator()?;
        let fps_den = context.effective_frame_rate_denominator();
        let scaled_num = self
            .numerator
            .checked_mul(fps_num)
            .ok_or_else(overflow_err)?;
        let scaled_den = self
            .denominator
            .checked_mul(fps_den)
            .ok_or_else(overflow_err)?;
        let q = scaled_num
            .checked_div(scaled_den)
            .ok_or_else(overflow_err)?;
        let r = scaled_num
            .checked_rem(scaled_den)
            .ok_or_else(overflow_err)?;
        if r == 0
            && let Ok(frame) = i64::try_from(q)
        {
            return Ok(frame);
        }
        Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INEXACT_FRAME",
            "Timecode does not fall on an exact frame boundary for the supplied context.",
        ))
    }

    /// Converts this timecode to an exact integer tick count when aligned to `tick_rate`.
    pub fn try_to_exact_ticks(self, tick_rate: i64) -> Result<Option<i64>, TtmlError> {
        if tick_rate <= 0 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_TICK_RATE",
                "Tick rate must be positive.",
            ));
        }
        let scaled = self
            .numerator
            .checked_mul(i128::from(tick_rate))
            .ok_or_else(overflow_err)?;
        let q = scaled
            .checked_div(self.denominator)
            .ok_or_else(overflow_err)?;
        let r = scaled
            .checked_rem(self.denominator)
            .ok_or_else(overflow_err)?;
        if r == 0 {
            return Ok(i64::try_from(q).ok());
        }
        Ok(None)
    }

    /// Formats this timecode as SMPTE clock time (`HH:MM:SS:FF` or `HH:MM:SS;FF` when requested).
    pub fn format_clock_time(
        self,
        context: &TtmlTimecodeContext,
        use_semicolon_for_drop: bool,
    ) -> Result<String, TtmlError> {
        context.validate()?;
        if self.is_negative() {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_NEGATIVE_CLOCK_TIME",
                "Negative timecodes cannot be formatted as SMPTE clock time.",
            ));
        }
        let fps_num = context.effective_frame_rate_numerator()?;
        let fps_den = context.effective_frame_rate_denominator();
        let sub_rate = i128::from(context.sub_frame_rate);
        let total_sub_num = self
            .numerator
            .checked_mul(fps_num)
            .and_then(|v| v.checked_mul(sub_rate))
            .ok_or_else(overflow_err)?;
        let total_sub_den = self
            .denominator
            .checked_mul(fps_den)
            .ok_or_else(overflow_err)?;
        let total_sub = total_sub_num
            .checked_div(total_sub_den)
            .ok_or_else(overflow_err)?;
        let rem = total_sub_num
            .checked_rem(total_sub_den)
            .ok_or_else(overflow_err)?;
        if rem != 0 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INEXACT_FRAME",
                "Timecode is not an exact frame or subframe boundary.",
            ));
        }
        let frame_idx_128 = total_sub.checked_div(sub_rate).ok_or_else(overflow_err)?;
        let sub_frame_128 = total_sub.checked_rem(sub_rate).ok_or_else(overflow_err)?;
        let frame_index = i64::try_from(frame_idx_128).map_err(|_| overflow_err())?;
        let sub_frame = i64::try_from(sub_frame_128).map_err(|_| overflow_err())?;

        let adjusted = apply_drop_offset_inverse(frame_index, context)?;
        let fps = context.frame_rate;
        let ff = adjusted % fps;
        let total_seconds = adjusted / fps;
        let ss = total_seconds % 60;
        let total_minutes = total_seconds / 60;
        let mm = total_minutes % 60;
        let hh = total_minutes / 60;
        let sep = if use_semicolon_for_drop && context.drop_mode != TtmlDropMode::NonDrop {
            ';'
        } else {
            ':'
        };
        if sub_frame > 0 {
            Ok(format!("{hh:02}:{mm:02}:{ss:02}{sep}{ff:02}.{sub_frame}"))
        } else {
            Ok(format!("{hh:02}:{mm:02}:{ss:02}{sep}{ff:02}"))
        }
    }

    /// Formats this timecode as an exact tick offset (`{ticks}t`).
    pub fn format_ticks(self, tick_rate: i64) -> Result<String, TtmlError> {
        match self.try_to_exact_ticks(tick_rate)? {
            Some(ticks) => Ok(format!("{ticks}t")),
            None => Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INEXACT_TICK",
                format!("Timecode does not align to tickRate {tick_rate}."),
            )),
        }
    }

    /// Formats this timecode as a decimal second offset string up to `max_fraction_digits` (`<= 28`).
    #[must_use]
    pub fn format_offset_seconds(self, max_fraction_digits: usize) -> String {
        if self.numerator == 0 {
            return "0s".to_owned();
        }
        let digits = max_fraction_digits.min(28);
        let mut out = String::with_capacity(24);
        let num = self.numerator.unsigned_abs();
        let den = self.denominator.unsigned_abs().max(1);
        if self.numerator < 0 {
            out.push('-');
        }
        let whole = num / den;
        let mut rem = num % den;
        out.push_str(&whole.to_string());
        if rem != 0 && digits > 0 {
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
                let ch = char::from(b'0'.saturating_add(u8::try_from(d).unwrap_or(0)));
                out.push(ch);
            }
            while out.len() > start && out.ends_with('0') {
                let _ = out.pop();
            }
            if out.len() == start {
                let _ = out.pop();
            }
        }
        out.push('s');
        out
    }

    /// Checked rational addition.
    pub fn checked_add(self, rhs: Self) -> Result<Self, TtmlError> {
        let g = gcd_u128(
            self.denominator.unsigned_abs(),
            rhs.denominator.unsigned_abs(),
        );
        let g_i = i128::try_from(g).map_err(|_| overflow_err())?;
        let rd_g = rhs.denominator.checked_div(g_i).ok_or_else(overflow_err)?;
        let ld_g = self.denominator.checked_div(g_i).ok_or_else(overflow_err)?;
        let left_term = self.numerator.checked_mul(rd_g).ok_or_else(overflow_err)?;
        let right_term = rhs.numerator.checked_mul(ld_g).ok_or_else(overflow_err)?;
        let num = left_term.checked_add(right_term).ok_or_else(overflow_err)?;
        let den = ld_g.checked_mul(rhs.denominator).ok_or_else(overflow_err)?;
        Self::from_rational(num, den)
    }

    /// Checked rational subtraction.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, TtmlError> {
        let neg_num = rhs.numerator.checked_neg().ok_or_else(overflow_err)?;
        self.checked_add(Self {
            numerator: neg_num,
            denominator: rhs.denominator,
        })
    }

    /// Checked multiplication by an integer scalar.
    pub fn checked_mul(self, rhs: i64) -> Result<Self, TtmlError> {
        let num = self
            .numerator
            .checked_mul(i128::from(rhs))
            .ok_or_else(overflow_err)?;
        Self::from_rational(num, self.denominator)
    }

    /// Checked division by a non-zero integer scalar.
    pub fn checked_div(self, rhs: i64) -> Result<Self, TtmlError> {
        if rhs == 0 {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_DIVIDE_BY_ZERO",
                "Cannot divide timecode by zero.",
            ));
        }
        let den = self
            .denominator
            .checked_mul(i128::from(rhs))
            .ok_or_else(overflow_err)?;
        Self::from_rational(self.numerator, den)
    }
}

impl Ord for TtmlTimecode {
    fn cmp(&self, other: &Self) -> Ordering {
        let sign_l = self.numerator.cmp(&0);
        let sign_r = other.numerator.cmp(&0);
        if sign_l != sign_r {
            return sign_l.cmp(&sign_r);
        }
        if sign_l == Ordering::Equal {
            return Ordering::Equal;
        }
        let mag = compare_positive_rationals(
            self.numerator.unsigned_abs(),
            self.denominator.unsigned_abs().max(1),
            other.numerator.unsigned_abs(),
            other.denominator.unsigned_abs().max(1),
        );
        if sign_l == Ordering::Greater {
            mag
        } else {
            mag.reverse()
        }
    }
}

impl PartialOrd for TtmlTimecode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn overflow_err() -> TtmlError {
    TtmlError::new(
        TtmlFailureKind::InvalidTimecode,
        "TTML_TIMECODE_OVERFLOW",
        "Rational timecode arithmetic overflowed i128 bounds.",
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

fn parse_offset_time(s: &str, context: &TtmlTimecodeContext) -> Result<TtmlTimecode, TtmlError> {
    let (metric, num_str) = if let Some(rest) = s.strip_suffix("ms") {
        ("ms", rest)
    } else if let Some(rest) = s.strip_suffix('h') {
        ("h", rest)
    } else if let Some(rest) = s.strip_suffix('m') {
        ("m", rest)
    } else if let Some(rest) = s.strip_suffix('s') {
        ("s", rest)
    } else if let Some(rest) = s.strip_suffix('f') {
        ("f", rest)
    } else if let Some(rest) = s.strip_suffix('t') {
        ("t", rest)
    } else {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_OFFSET_TIME",
            "Offset time must end with h, m, s, ms, f, or t.",
        ));
    };
    let (neg, unsigned) = match num_str.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, num_str),
    };
    let (mut num, den) = parse_exact_decimal(unsigned)?;
    if neg {
        num = num.checked_neg().ok_or_else(overflow_err)?;
    }
    match metric {
        "h" => TtmlTimecode::from_rational(num.checked_mul(3_600).ok_or_else(overflow_err)?, den),
        "m" => TtmlTimecode::from_rational(num.checked_mul(60).ok_or_else(overflow_err)?, den),
        "s" => TtmlTimecode::from_rational(num, den),
        "ms" => TtmlTimecode::from_rational(num, den.checked_mul(1_000).ok_or_else(overflow_err)?),
        "f" => {
            let fps_num = context.effective_frame_rate_numerator()?;
            let fps_den = context.effective_frame_rate_denominator();
            TtmlTimecode::from_rational(
                num.checked_mul(fps_den).ok_or_else(overflow_err)?,
                den.checked_mul(fps_num).ok_or_else(overflow_err)?,
            )
        }
        "t" => TtmlTimecode::from_rational(
            num,
            den.checked_mul(i128::from(context.tick_rate))
                .ok_or_else(overflow_err)?,
        ),
        _ => Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_OFFSET_TIME",
            "Unsupported offset metric.",
        )),
    }
}

fn parse_clock_time(s: &str, context: &TtmlTimecodeContext) -> Result<TtmlTimecode, TtmlError> {
    let invalid = || {
        TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_CLOCK_TIME",
            "Invalid TTML clock time expression.",
        )
    };
    let (hh_str, rest) = s.split_once(':').ok_or_else(invalid)?;
    if hh_str.len() < 2 {
        return Err(invalid());
    }
    let hh = parse_non_negative_i64(hh_str)?;
    let (mm_str, rest) = rest.split_once(':').ok_or_else(invalid)?;
    let mm = parse_two_digits(mm_str)?;
    if mm >= 60 {
        return Err(invalid());
    }
    let ss_str = rest.get(..2).ok_or_else(invalid)?;
    let ss = parse_two_digits(ss_str)?;
    if ss >= 60 {
        return Err(invalid());
    }
    let tail = rest.get(2..).unwrap_or("");
    let base_seconds = i128::from(hh)
        .checked_mul(3_600)
        .and_then(|v| v.checked_add(i128::from(mm).checked_mul(60)?))
        .and_then(|v| v.checked_add(i128::from(ss)))
        .ok_or_else(overflow_err)?;

    if tail.is_empty() {
        return TtmlTimecode::from_rational(base_seconds, 1);
    }
    if let Some(frac_str) = tail.strip_prefix('.') {
        if frac_str.is_empty() {
            return Err(invalid());
        }
        let (frac_num, frac_den) = parse_digits_fraction(frac_str)?;
        let num = base_seconds
            .checked_mul(frac_den)
            .and_then(|v| v.checked_add(frac_num))
            .ok_or_else(overflow_err)?;
        return TtmlTimecode::from_rational(num, frac_den);
    }
    let (is_semi, frame_tail) = if let Some(r) = tail.strip_prefix(':') {
        (false, r)
    } else if let Some(r) = tail.strip_prefix(';') {
        (true, r)
    } else {
        return Err(invalid());
    };
    if is_semi && context.drop_mode == TtmlDropMode::NonDrop {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_DROP_DELIMITER_MISMATCH",
            "Semicolon drop-frame delimiter is not valid in NonDrop mode.",
        ));
    }
    let (frame_part, sub_part_opt) = match frame_tail.split_once('.') {
        Some((f, sub)) => (f, Some(sub)),
        None => (frame_tail, None),
    };
    if frame_part.len() < 2 {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_FRAME_COMPONENT",
            "Frame component must have at least two digits.",
        ));
    }
    let ff = parse_non_negative_i64(frame_part)?;
    if ff >= context.frame_rate {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_FRAME_COMPONENT",
            format!(
                "Frame component must be in [0, {}].",
                context.frame_rate - 1
            ),
        ));
    }
    let sub_frame = match sub_part_opt {
        Some(sub_str) => {
            let sf = parse_non_negative_i64(sub_str)?;
            if sf >= context.sub_frame_rate {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_INVALID_SUBFRAME_COMPONENT",
                    format!(
                        "Sub-frame component must be in [0, {}].",
                        context.sub_frame_rate - 1
                    ),
                ));
            }
            sf
        }
        None => 0,
    };
    let linear_frame = compute_dropped_frame_index(hh, mm, ss, ff, context)?;
    let sub_rate = i128::from(context.sub_frame_rate);
    let total_sub = i128::from(linear_frame)
        .checked_mul(sub_rate)
        .and_then(|v| v.checked_add(i128::from(sub_frame)))
        .ok_or_else(overflow_err)?;
    let fps_num = context.effective_frame_rate_numerator()?;
    let fps_den = context.effective_frame_rate_denominator();
    let num = total_sub.checked_mul(fps_den).ok_or_else(overflow_err)?;
    let den = fps_num.checked_mul(sub_rate).ok_or_else(overflow_err)?;
    TtmlTimecode::from_rational(num, den)
}

fn compute_dropped_frame_index(
    hh: i64,
    mm: i64,
    ss: i64,
    ff: i64,
    context: &TtmlTimecodeContext,
) -> Result<i64, TtmlError> {
    let nominal = context.frame_rate;
    let total_minutes = hh
        .checked_mul(60)
        .and_then(|v| v.checked_add(mm))
        .ok_or_else(overflow_err)?;
    let raw_frames = total_minutes
        .checked_mul(60)
        .and_then(|v| v.checked_add(ss))
        .and_then(|v| v.checked_mul(nominal))
        .and_then(|v| v.checked_add(ff))
        .ok_or_else(overflow_err)?;
    match context.drop_mode {
        TtmlDropMode::NonDrop => Ok(raw_frames),
        TtmlDropMode::DropNtsc => {
            let drop_per_min = nominal / 15;
            if ss == 0 && (mm % 10 != 0) && ff < drop_per_min {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_DROPPED_TIMECODE",
                    format!("Timecode {hh:02}:{mm:02}:{ss:02}:{ff:02} is dropped under dropNTSC."),
                ));
            }
            let dropped = drop_per_min
                .checked_mul(total_minutes - total_minutes / 10)
                .ok_or_else(overflow_err)?;
            raw_frames.checked_sub(dropped).ok_or_else(overflow_err)
        }
        TtmlDropMode::DropPal => {
            let min_mod_20 = mm % 20;
            if ss == 0 && min_mod_20 != 0 && (min_mod_20 % 2 == 0) && ff < 4 {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_DROPPED_TIMECODE",
                    format!("Timecode {hh:02}:{mm:02}:{ss:02}:{ff:02} is dropped under dropPAL."),
                ));
            }
            let drop_events = (total_minutes / 20)
                .checked_mul(9)
                .and_then(|v| v.checked_add((total_minutes % 20) / 2))
                .ok_or_else(overflow_err)?;
            let dropped = drop_events.checked_mul(4).ok_or_else(overflow_err)?;
            raw_frames.checked_sub(dropped).ok_or_else(overflow_err)
        }
    }
}

fn apply_drop_offset_inverse(
    frame_index: i64,
    context: &TtmlTimecodeContext,
) -> Result<i64, TtmlError> {
    let fps = context.frame_rate;
    match context.drop_mode {
        TtmlDropMode::NonDrop => Ok(frame_index),
        TtmlDropMode::DropNtsc => {
            let drop_per_min = fps / 15;
            let frames_per_10min = 10 * 60 * fps - 9 * drop_per_min;
            let frames_per_min = 60 * fps - drop_per_min;
            let d = frame_index / frames_per_10min;
            let r = frame_index % frames_per_10min;
            if r < drop_per_min {
                frame_index
                    .checked_add(9 * drop_per_min * d)
                    .ok_or_else(overflow_err)
            } else {
                let extra = drop_per_min
                    .checked_mul((r - drop_per_min) / frames_per_min)
                    .ok_or_else(overflow_err)?;
                frame_index
                    .checked_add(9 * drop_per_min * d)
                    .and_then(|v| v.checked_add(extra))
                    .ok_or_else(overflow_err)
            }
        }
        TtmlDropMode::DropPal => {
            let frames_per_20min = 20 * 60 * fps - 9 * 4;
            let frames_per_2min = 2 * 60 * fps - 4;
            let first_2min = 2 * 60 * fps;
            let d = frame_index / frames_per_20min;
            let r = frame_index % frames_per_20min;
            let base_drop = d.checked_mul(36).ok_or_else(overflow_err)?;
            if r < first_2min {
                frame_index.checked_add(base_drop).ok_or_else(overflow_err)
            } else {
                let extra = 4i64
                    .checked_mul(1 + (r - first_2min) / frames_per_2min)
                    .ok_or_else(overflow_err)?;
                frame_index
                    .checked_add(base_drop)
                    .and_then(|v| v.checked_add(extra))
                    .ok_or_else(overflow_err)
            }
        }
    }
}

fn parse_exact_decimal(s: &str) -> Result<(i128, i128), TtmlError> {
    if s.is_empty() {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_NUMBER",
            "Missing numeric value in timecode.",
        ));
    }
    let mut num = 0i128;
    let mut den = 1i128;
    let mut saw_int = false;
    let mut saw_frac = false;
    let mut saw_dot = false;
    for b in s.bytes() {
        if b == b'.' {
            if saw_dot || !saw_int {
                return Err(TtmlError::new(
                    TtmlFailureKind::InvalidTimecode,
                    "TTML_INVALID_NUMBER",
                    "Invalid decimal point in timecode.",
                ));
            }
            saw_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_NUMBER",
                "Non-digit character in timecode.",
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
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_NUMBER",
            "Incomplete decimal number in timecode.",
        ));
    }
    Ok((num, den))
}

fn parse_digits_fraction(s: &str) -> Result<(i128, i128), TtmlError> {
    let mut num = 0i128;
    let mut den = 1i128;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_CLOCK_TIME",
                "Invalid fractional seconds digit.",
            ));
        }
        num = num
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(b - b'0')))
            .ok_or_else(overflow_err)?;
        den = den.checked_mul(10).ok_or_else(overflow_err)?;
    }
    Ok((num, den))
}

fn parse_two_digits(s: &str) -> Result<i64, TtmlError> {
    let bytes = s.as_bytes();
    let (Some(&b0), Some(&b1)) = (bytes.first(), bytes.get(1)) else {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_CLOCK_TIME",
            "Expected two-digit clock time component.",
        ));
    };
    if bytes.len() != 2 || !b0.is_ascii_digit() || !b1.is_ascii_digit() {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_CLOCK_TIME",
            "Expected two-digit clock time component.",
        ));
    }
    Ok(i64::from(b0 - b'0') * 10 + i64::from(b1 - b'0'))
}

fn parse_non_negative_i64(s: &str) -> Result<i64, TtmlError> {
    if s.is_empty() {
        return Err(TtmlError::new(
            TtmlFailureKind::InvalidTimecode,
            "TTML_INVALID_NUMBER",
            "Empty numeric field in clock time.",
        ));
    }
    let mut value = 0i64;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(TtmlError::new(
                TtmlFailureKind::InvalidTimecode,
                "TTML_INVALID_NUMBER",
                "Non-digit character in clock time.",
            ));
        }
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(i64::from(b - b'0')))
            .ok_or_else(overflow_err)?;
    }
    Ok(value)
}
