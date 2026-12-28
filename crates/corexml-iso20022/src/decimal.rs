//! Exact lexical ISO 20022 `xs:decimal` validation with zero binary float/double rounding.

use crate::codelist::Iso20022CodeListProvider;
use crate::error::Iso20022ErrorCode;

/// Options controlling exact lexical ISO 20022 `xs:decimal` validation.
#[derive(Debug, Clone)]
pub struct Iso20022DecimalOptions {
    /// Maximum number of digits (integer + fraction combined). Defaults to `18`.
    pub max_total_digits: usize,
    /// Optional upper bound on fraction digits independent of currency scale. Defaults to `Some(5)`.
    pub max_fraction_digits: Option<usize>,
    /// Whether a leading `+` sign is permitted. Defaults to `false`.
    pub allow_leading_plus: bool,
    /// Whether negative values (and `-0`) are permitted. Defaults to `false`.
    pub allow_negative: bool,
    /// Whether zero values are permitted. Defaults to `true`.
    pub allow_zero: bool,
    /// Offline code list snapshot used to enforce currency minor-unit scales.
    pub code_list_provider: Iso20022CodeListProvider,
}

impl Default for Iso20022DecimalOptions {
    fn default() -> Self {
        Self::active_currency_and_amount()
    }
}

impl Iso20022DecimalOptions {
    /// Profile matching ISO 20022 `ActiveCurrencyAndAmount` (max 18 total digits, max 5 fraction
    /// digits, non-negative, no leading `+`).
    #[must_use]
    pub fn active_currency_and_amount() -> Self {
        Self {
            max_total_digits: 18,
            max_fraction_digits: Some(5),
            allow_leading_plus: false,
            allow_negative: false,
            allow_zero: true,
            code_list_provider: Iso20022CodeListProvider::built_in_default(),
        }
    }
}

/// Result returned by [`validate_decimal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022DecimalValidationResult {
    /// Whether the decimal value satisfied all lexical, precision, sign, and currency rules.
    pub is_valid: bool,
    /// Structured error code (`None` when valid).
    pub error_code: Iso20022ErrorCode,
    /// Total number of digits written (integer + fraction).
    pub total_digits: usize,
    /// Number of fractional digits written.
    pub fraction_digits: usize,
    /// Whether the lexical value carries a leading `-`.
    pub is_negative: bool,
    /// Whether all written digits are zero.
    pub is_zero: bool,
    /// Non-sensitive error message (never echoes amount text), if invalid.
    pub error_message: Option<String>,
}

impl Iso20022DecimalValidationResult {
    fn invalid(
        error_code: Iso20022ErrorCode,
        message: impl Into<String>,
        total_digits: usize,
        fraction_digits: usize,
    ) -> Self {
        Self {
            is_valid: false,
            error_code,
            total_digits,
            fraction_digits,
            is_negative: false,
            is_zero: false,
            error_message: Some(message.into()),
        }
    }
}

/// Validates a lexical ISO 20022 `xs:decimal` amount without binary floating-point conversion.
#[must_use]
pub fn validate_decimal(
    lexical_value: &str,
    currency_code: Option<&str>,
    options: &Iso20022DecimalOptions,
) -> Iso20022DecimalValidationResult {
    if lexical_value.is_empty() {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::DecimalFormatViolation,
            "Decimal amount cannot be empty.",
            0,
            0,
        );
    }

    let mut is_negative = false;
    let body = if let Some(rest) = lexical_value.strip_prefix('-') {
        is_negative = true;
        rest
    } else if let Some(rest) = lexical_value.strip_prefix('+') {
        if !options.allow_leading_plus {
            return Iso20022DecimalValidationResult::invalid(
                Iso20022ErrorCode::DecimalFormatViolation,
                "Leading '+' sign is prohibited by the active ISO 20022 decimal profile.",
                0,
                0,
            );
        }
        rest
    } else {
        lexical_value
    };

    if body.is_empty() {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::DecimalFormatViolation,
            "Decimal amount contains a sign without digits.",
            0,
            0,
        );
    }

    let mut int_digits = 0usize;
    let mut frac_digits = 0usize;
    let mut seen_dot = false;
    let mut all_zero = true;

    for b in body.bytes() {
        if b.is_ascii_digit() {
            if b != b'0' {
                all_zero = false;
            }
            if seen_dot {
                frac_digits = frac_digits.saturating_add(1);
            } else {
                int_digits = int_digits.saturating_add(1);
            }
        } else if b == b'.' && !seen_dot {
            if int_digits == 0 {
                return Iso20022DecimalValidationResult::invalid(
                    Iso20022ErrorCode::DecimalFormatViolation,
                    "Decimal amount must include at least one integer digit before '.'.",
                    0,
                    0,
                );
            }
            seen_dot = true;
        } else {
            return Iso20022DecimalValidationResult::invalid(
                Iso20022ErrorCode::DecimalFormatViolation,
                "Decimal amount contains prohibited syntax (scientific notation, NaN, INF, whitespace, or non-ASCII character).",
                0,
                0,
            );
        }
    }

    if int_digits == 0 || (seen_dot && frac_digits == 0) {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::DecimalFormatViolation,
            "Decimal amount must have digits on both sides of '.'.",
            int_digits.saturating_add(frac_digits),
            frac_digits,
        );
    }

    let total_digits = int_digits.saturating_add(frac_digits);
    if total_digits > options.max_total_digits {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::DecimalPrecisionExceeded,
            format!(
                "Decimal amount has {total_digits} total digits, exceeding limit {}.",
                options.max_total_digits
            ),
            total_digits,
            frac_digits,
        );
    }

    if let Some(max_frac) = options.max_fraction_digits
        && frac_digits > max_frac
    {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::DecimalPrecisionExceeded,
            format!(
                "Decimal amount has {frac_digits} fraction digits, exceeding limit {max_frac}."
            ),
            total_digits,
            frac_digits,
        );
    }

    if let Some(ccy) = currency_code {
        let Some(info) = options.code_list_provider.get_currency(ccy) else {
            return Iso20022DecimalValidationResult::invalid(
                Iso20022ErrorCode::UnknownCurrencyCode,
                "Currency code is not present in the configured offline ISO 4217 code list snapshot.",
                total_digits,
                frac_digits,
            );
        };
        if frac_digits > usize::from(info.minor_unit_digits) {
            return Iso20022DecimalValidationResult::invalid(
                Iso20022ErrorCode::CurrencyScaleMismatch,
                format!(
                    "Amount fraction scale ({frac_digits}) exceeds currency {} minor-unit scale ({}).",
                    info.code, info.minor_unit_digits
                ),
                total_digits,
                frac_digits,
            );
        }
    }

    if is_negative && !options.allow_negative {
        let msg = if all_zero {
            "Signed negative zero is prohibited by the active ISO 20022 decimal profile."
        } else {
            "Negative amounts are prohibited by the active ISO 20022 decimal profile."
        };
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::AmountSignViolation,
            msg,
            total_digits,
            frac_digits,
        );
    }

    if all_zero && !options.allow_zero {
        return Iso20022DecimalValidationResult::invalid(
            Iso20022ErrorCode::AmountSignViolation,
            "Zero amounts are prohibited by the active ISO 20022 decimal profile.",
            total_digits,
            frac_digits,
        );
    }

    Iso20022DecimalValidationResult {
        is_valid: true,
        error_code: Iso20022ErrorCode::None,
        total_digits,
        fraction_digits: frac_digits,
        is_negative,
        is_zero: all_zero,
        error_message: None,
    }
}
