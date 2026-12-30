//! W3C XSD 1.0 built-in datatypes, whitespace normalization, and facet validation.

use corexml_core::{
    decode_xsd_base64, is_name_char_5e, is_name_start_char_5e, is_ncname_5e, is_xml_whitespace,
    parse_xsd_bool, parse_xsd_datetime, parse_xsd_duration,
};
use regex::Regex;

use crate::error::XmlSchemaErrorCode;

/// XSD `whiteSpace` facet behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XsdWhiteSpace {
    /// Keep all whitespace verbatim (`xs:string`).
    Preserve,
    /// Replace `#x9`, `#xA`, `#xD` with `#x20` (`xs:normalizedString`).
    Replace,
    /// Replace, collapse contiguous spaces to one, and trim ends.
    Collapse,
}

/// Built-in W3C XSD 1.0 datatypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XsdBuiltInType {
    /// `xs:anyType`
    AnyType,
    /// `xs:anySimpleType`
    AnySimpleType,
    /// `xs:string`
    String,
    /// `xs:normalizedString`
    NormalizedString,
    /// `xs:token`
    Token,
    /// `xs:language`
    Language,
    /// `xs:NMTOKEN`
    NmToken,
    /// `xs:NMTOKENS`
    NmTokens,
    /// `xs:Name`
    Name,
    /// `xs:NCName`
    NcName,
    /// `xs:ID`
    Id,
    /// `xs:IDREF`
    IdRef,
    /// `xs:IDREFS`
    IdRefs,
    /// `xs:ENTITY`
    Entity,
    /// `xs:ENTITIES`
    Entities,
    /// `xs:boolean`
    Boolean,
    /// `xs:base64Binary`
    Base64Binary,
    /// `xs:hexBinary`
    HexBinary,
    /// `xs:anyURI`
    AnyUri,
    /// `xs:QName`
    QName,
    /// `xs:NOTATION`
    Notation,
    /// `xs:decimal`
    Decimal,
    /// `xs:integer`
    Integer,
    /// `xs:nonPositiveInteger`
    NonPositiveInteger,
    /// `xs:negativeInteger`
    NegativeInteger,
    /// `xs:long`
    Long,
    /// `xs:int`
    Int,
    /// `xs:short`
    Short,
    /// `xs:byte`
    Byte,
    /// `xs:nonNegativeInteger`
    NonNegativeInteger,
    /// `xs:unsignedLong`
    UnsignedLong,
    /// `xs:unsignedInt`
    UnsignedInt,
    /// `xs:unsignedShort`
    UnsignedShort,
    /// `xs:unsignedByte`
    UnsignedByte,
    /// `xs:positiveInteger`
    PositiveInteger,
    /// `xs:float`
    Float,
    /// `xs:double`
    Double,
    /// `xs:dateTime`
    DateTime,
    /// `xs:date`
    Date,
    /// `xs:time`
    Time,
    /// `xs:duration`
    Duration,
    /// `xs:gYearMonth`
    GYearMonth,
    /// `xs:gYear`
    GYear,
    /// `xs:gMonthDay`
    GMonthDay,
    /// `xs:gDay`
    GDay,
    /// `xs:gMonth`
    GMonth,
}

impl XsdBuiltInType {
    /// Parses a local XSD built-in type name (e.g. `"positiveInteger"`).
    #[must_use]
    pub fn from_local_name(name: &str) -> Option<Self> {
        match name {
            "anyType" => Some(Self::AnyType),
            "anySimpleType" => Some(Self::AnySimpleType),
            "string" => Some(Self::String),
            "normalizedString" => Some(Self::NormalizedString),
            "token" => Some(Self::Token),
            "language" => Some(Self::Language),
            "NMTOKEN" => Some(Self::NmToken),
            "NMTOKENS" => Some(Self::NmTokens),
            "Name" => Some(Self::Name),
            "NCName" => Some(Self::NcName),
            "ID" => Some(Self::Id),
            "IDREF" => Some(Self::IdRef),
            "IDREFS" => Some(Self::IdRefs),
            "ENTITY" => Some(Self::Entity),
            "ENTITIES" => Some(Self::Entities),
            "boolean" => Some(Self::Boolean),
            "base64Binary" => Some(Self::Base64Binary),
            "hexBinary" => Some(Self::HexBinary),
            "anyURI" => Some(Self::AnyUri),
            "QName" => Some(Self::QName),
            "NOTATION" => Some(Self::Notation),
            "decimal" => Some(Self::Decimal),
            "integer" => Some(Self::Integer),
            "nonPositiveInteger" => Some(Self::NonPositiveInteger),
            "negativeInteger" => Some(Self::NegativeInteger),
            "long" => Some(Self::Long),
            "int" => Some(Self::Int),
            "short" => Some(Self::Short),
            "byte" => Some(Self::Byte),
            "nonNegativeInteger" => Some(Self::NonNegativeInteger),
            "unsignedLong" => Some(Self::UnsignedLong),
            "unsignedInt" => Some(Self::UnsignedInt),
            "unsignedShort" => Some(Self::UnsignedShort),
            "unsignedByte" => Some(Self::UnsignedByte),
            "positiveInteger" => Some(Self::PositiveInteger),
            "float" => Some(Self::Float),
            "double" => Some(Self::Double),
            "dateTime" => Some(Self::DateTime),
            "date" => Some(Self::Date),
            "time" => Some(Self::Time),
            "duration" => Some(Self::Duration),
            "gYearMonth" => Some(Self::GYearMonth),
            "gYear" => Some(Self::GYear),
            "gMonthDay" => Some(Self::GMonthDay),
            "gDay" => Some(Self::GDay),
            "gMonth" => Some(Self::GMonth),
            _ => None,
        }
    }

    /// Returns the default `whiteSpace` facet for this built-in type.
    #[must_use]
    pub const fn default_whitespace(self) -> XsdWhiteSpace {
        match self {
            Self::AnyType | Self::AnySimpleType | Self::String => XsdWhiteSpace::Preserve,
            Self::NormalizedString => XsdWhiteSpace::Replace,
            _ => XsdWhiteSpace::Collapse,
        }
    }

    /// Returns `true` for numeric built-in types.
    #[must_use]
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::Decimal
                | Self::Integer
                | Self::NonPositiveInteger
                | Self::NegativeInteger
                | Self::Long
                | Self::Int
                | Self::Short
                | Self::Byte
                | Self::NonNegativeInteger
                | Self::UnsignedLong
                | Self::UnsignedInt
                | Self::UnsignedShort
                | Self::UnsignedByte
                | Self::PositiveInteger
                | Self::Float
                | Self::Double
        )
    }

    /// Validates lexical value space against this built-in type.
    pub fn validate_lexical(self, normalized: &str) -> Result<(), &'static str> {
        match self {
            Self::AnyType
            | Self::AnySimpleType
            | Self::String
            | Self::NormalizedString
            | Self::Token
            | Self::AnyUri => Ok(()),
            Self::Language => validate_language(normalized),
            Self::NmToken => validate_nmtoken(normalized),
            Self::NmTokens => validate_non_empty_list(normalized, validate_nmtoken),
            Self::Name | Self::Entity | Self::Notation => validate_xml_name(normalized),
            Self::Entities => validate_non_empty_list(normalized, validate_xml_name),
            Self::NcName | Self::Id | Self::IdRef => {
                if is_ncname_5e(normalized) {
                    Ok(())
                } else {
                    Err("value is not a valid XML NCName")
                }
            }
            Self::IdRefs => validate_non_empty_list(normalized, |t| {
                if is_ncname_5e(t) {
                    Ok(())
                } else {
                    Err("IDREFS item is not a valid NCName")
                }
            }),
            Self::QName => validate_qname_lexical(normalized),
            Self::Boolean => parse_xsd_bool(normalized)
                .map(|_| ())
                .map_err(|_| "value is not a valid xs:boolean"),
            Self::Base64Binary => decode_xsd_base64(normalized, 16 * 1024 * 1024)
                .map(|_| ())
                .map_err(|_| "value is not valid canonical xs:base64Binary"),
            Self::HexBinary => {
                if normalized.len().is_multiple_of(2)
                    && normalized.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    Ok(())
                } else {
                    Err("value is not valid xs:hexBinary")
                }
            }
            Self::Decimal => validate_decimal(normalized),
            Self::Integer => parse_xsd_i128(normalized)
                .map(|_| ())
                .or_else(|_| validate_big_integer(normalized)),
            Self::NonPositiveInteger => validate_big_int_sign(normalized, false, true),
            Self::NegativeInteger => validate_big_int_sign(normalized, false, false),
            Self::NonNegativeInteger => validate_big_int_sign(normalized, true, true),
            Self::PositiveInteger => validate_big_int_sign(normalized, true, false),
            Self::Long => parse_xsd_i128(normalized).and_then(|v| {
                if i64::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:long out of range")
                }
            }),
            Self::Int => parse_xsd_i128(normalized).and_then(|v| {
                if i32::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:int out of range")
                }
            }),
            Self::Short => parse_xsd_i128(normalized).and_then(|v| {
                if i16::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:short out of range")
                }
            }),
            Self::Byte => parse_xsd_i128(normalized).and_then(|v| {
                if i8::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:byte out of range")
                }
            }),
            Self::UnsignedLong => parse_xsd_u128(normalized).and_then(|v| {
                if u64::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:unsignedLong out of range")
                }
            }),
            Self::UnsignedInt => parse_xsd_u128(normalized).and_then(|v| {
                if u32::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:unsignedInt out of range")
                }
            }),
            Self::UnsignedShort => parse_xsd_u128(normalized).and_then(|v| {
                if u16::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:unsignedShort out of range")
                }
            }),
            Self::UnsignedByte => parse_xsd_u128(normalized).and_then(|v| {
                if u8::try_from(v).is_ok() {
                    Ok(())
                } else {
                    Err("xs:unsignedByte out of range")
                }
            }),
            Self::Float | Self::Double => validate_float_double(normalized),
            Self::DateTime => parse_xsd_datetime(normalized)
                .map(|_| ())
                .map_err(|_| "value is not a valid xs:dateTime"),
            Self::Duration => parse_xsd_duration(normalized)
                .map(|_| ())
                .map_err(|_| "value is not a valid xs:duration"),
            Self::Date => validate_date(normalized),
            Self::Time => validate_time(normalized),
            Self::GYearMonth => validate_g_year_month(normalized),
            Self::GYear => validate_g_year(normalized),
            Self::GMonthDay => validate_g_month_day(normalized),
            Self::GDay => validate_g_day(normalized),
            Self::GMonth => validate_g_month(normalized),
        }
    }
}

/// Constraining facets collected on a simple-type restriction step.
#[derive(Debug, Clone, Default)]
pub struct XsdFacets {
    /// Explicit whitespace normalization mode.
    pub white_space: Option<XsdWhiteSpace>,
    /// Exact length facet.
    pub length: Option<usize>,
    /// Minimum length facet.
    pub min_length: Option<usize>,
    /// Maximum length facet.
    pub max_length: Option<usize>,
    /// Allowed enumeration values.
    pub enumerations: Vec<String>,
    /// Pattern groups across derivation steps (each inner `Vec` is OR'd; outer `Vec` is AND'd).
    pub pattern_groups: Vec<Vec<Regex>>,
    /// Inclusive lower bound (lexical decimal/float representation).
    pub min_inclusive: Option<String>,
    /// Inclusive upper bound.
    pub max_inclusive: Option<String>,
    /// Exclusive lower bound.
    pub min_exclusive: Option<String>,
    /// Exclusive upper bound.
    pub max_exclusive: Option<String>,
    /// Maximum total significant digits.
    pub total_digits: Option<usize>,
    /// Maximum fractional digits.
    pub fraction_digits: Option<usize>,
}

/// Applies XSD 1.0 `whiteSpace` normalization.
#[must_use]
pub fn apply_whitespace(raw: &str, mode: XsdWhiteSpace) -> String {
    match mode {
        XsdWhiteSpace::Preserve => raw.to_owned(),
        XsdWhiteSpace::Replace => raw
            .chars()
            .map(|c| {
                if matches!(c, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect(),
        XsdWhiteSpace::Collapse => {
            let mut out = String::with_capacity(raw.len());
            let mut pending = false;
            let mut started = false;
            for ch in raw.chars() {
                if ch.is_ascii() && is_xml_whitespace(ch as u8) {
                    if started {
                        pending = true;
                    }
                } else {
                    if pending {
                        out.push(' ');
                        pending = false;
                    }
                    out.push(ch);
                    started = true;
                }
            }
            out
        }
    }
}

/// Validates a normalized value against a built-in base type and accumulated facets.
pub fn validate_facets(
    base: XsdBuiltInType,
    normalized: &str,
    facets: &XsdFacets,
) -> Result<(), (XmlSchemaErrorCode, &'static str)> {
    // 1. Patterns (each restriction step's group is OR'd; steps are AND'd).
    for group in &facets.pattern_groups {
        if !group.is_empty() && !group.iter().any(|re| re.is_match(normalized)) {
            return Err((
                XmlSchemaErrorCode::PatternMismatch,
                "Value does not match required xs:pattern facet.",
            ));
        }
    }

    // 2. Enumeration.
    if !facets.enumerations.is_empty() && !facets.enumerations.iter().any(|e| e == normalized) {
        return Err((
            XmlSchemaErrorCode::EnumerationMismatch,
            "Value is not in allowed xs:enumeration set.",
        ));
    }

    // 3. Length facets (character count for strings, decoded byte len for binary, token count for built-in lists).
    let measured_len = match base {
        XsdBuiltInType::Base64Binary => decode_xsd_base64(normalized, 16 * 1024 * 1024)
            .map(|b| b.len())
            .unwrap_or(0),
        XsdBuiltInType::HexBinary => normalized.len() / 2,
        XsdBuiltInType::NmTokens | XsdBuiltInType::IdRefs | XsdBuiltInType::Entities => {
            normalized.split(' ').filter(|s| !s.is_empty()).count()
        }
        _ => normalized.chars().count(),
    };
    if let Some(exact) = facets.length
        && measured_len != exact
    {
        return Err((
            XmlSchemaErrorCode::FacetViolation,
            "Value does not satisfy xs:length facet.",
        ));
    }
    if let Some(min) = facets.min_length
        && measured_len < min
    {
        return Err((
            XmlSchemaErrorCode::FacetViolation,
            "Value is shorter than xs:minLength facet.",
        ));
    }
    if let Some(max) = facets.max_length
        && measured_len > max
    {
        return Err((
            XmlSchemaErrorCode::FacetViolation,
            "Value exceeds xs:maxLength facet.",
        ));
    }

    // 4. Numeric range and digit facets.
    if base.is_numeric() {
        let val = parse_comparable_num(normalized);
        if let Some(bound) = facets.min_inclusive.as_deref()
            && let (Some(v), Some(b)) = (val, parse_comparable_num(bound))
            && v < b
        {
            return Err((
                XmlSchemaErrorCode::FacetViolation,
                "Value is below xs:minInclusive facet.",
            ));
        }
        if let Some(bound) = facets.max_inclusive.as_deref()
            && let (Some(v), Some(b)) = (val, parse_comparable_num(bound))
            && v > b
        {
            return Err((
                XmlSchemaErrorCode::FacetViolation,
                "Value exceeds xs:maxInclusive facet.",
            ));
        }
        if let Some(bound) = facets.min_exclusive.as_deref()
            && let (Some(v), Some(b)) = (val, parse_comparable_num(bound))
            && v <= b
        {
            return Err((
                XmlSchemaErrorCode::FacetViolation,
                "Value is not strictly greater than xs:minExclusive facet.",
            ));
        }
        if let Some(bound) = facets.max_exclusive.as_deref()
            && let (Some(v), Some(b)) = (val, parse_comparable_num(bound))
            && v >= b
        {
            return Err((
                XmlSchemaErrorCode::FacetViolation,
                "Value is not strictly less than xs:maxExclusive facet.",
            ));
        }

        if facets.total_digits.is_some() || facets.fraction_digits.is_some() {
            let (total, frac) = count_decimal_digits(normalized);
            if let Some(max_total) = facets.total_digits
                && total > max_total
            {
                return Err((
                    XmlSchemaErrorCode::FacetViolation,
                    "Value exceeds xs:totalDigits facet.",
                ));
            }
            if let Some(max_frac) = facets.fraction_digits
                && frac > max_frac
            {
                return Err((
                    XmlSchemaErrorCode::FacetViolation,
                    "Value exceeds xs:fractionDigits facet.",
                ));
            }
        }
    }

    Ok(())
}

fn parse_comparable_num(s: &str) -> Option<f64> {
    match s {
        "INF" | "+INF" => Some(f64::INFINITY),
        "-INF" => Some(f64::NEG_INFINITY),
        "NaN" => None,
        _ => s.parse::<f64>().ok(),
    }
}

fn count_decimal_digits(s: &str) -> (usize, usize) {
    let body = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, f),
        None => (body, ""),
    };
    let int_trimmed = int_part.trim_start_matches('0');
    let frac_trimmed = frac_part.trim_end_matches('0');
    let int_digits = int_trimmed.bytes().filter(u8::is_ascii_digit).count();
    let frac_digits = frac_trimmed.bytes().filter(u8::is_ascii_digit).count();
    let total = int_digits.saturating_add(frac_digits).max(1);
    (total, frac_digits)
}

fn validate_non_empty_list(
    value: &str,
    item_fn: fn(&str) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut saw = false;
    for tok in value.split([' ', '\t', '\r', '\n']) {
        if tok.is_empty() {
            continue;
        }
        item_fn(tok)?;
        saw = true;
    }
    if saw {
        Ok(())
    } else {
        Err("list datatype requires at least one item")
    }
}

fn validate_language(s: &str) -> Result<(), &'static str> {
    let mut parts = s.split('-');
    let Some(first) = parts.next() else {
        return Err("invalid xs:language");
    };
    if first.is_empty() || first.len() > 8 || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("invalid xs:language primary subtag");
    }
    for sub in parts {
        if sub.is_empty() || sub.len() > 8 || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("invalid xs:language subtag");
        }
    }
    Ok(())
}

fn validate_nmtoken(s: &str) -> Result<(), &'static str> {
    if !s.is_empty() && s.chars().all(is_name_char_5e) {
        Ok(())
    } else {
        Err("invalid xs:NMTOKEN")
    }
}

fn validate_xml_name(s: &str) -> Result<(), &'static str> {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("empty XML Name");
    };
    if is_name_start_char_5e(first) && chars.all(is_name_char_5e) {
        Ok(())
    } else {
        Err("invalid XML Name")
    }
}

fn validate_qname_lexical(s: &str) -> Result<(), &'static str> {
    match s.split_once(':') {
        Some((p, l)) => {
            if is_ncname_5e(p) && is_ncname_5e(l) {
                Ok(())
            } else {
                Err("invalid xs:QName")
            }
        }
        None => {
            if is_ncname_5e(s) {
                Ok(())
            } else {
                Err("invalid xs:QName")
            }
        }
    }
}

fn validate_decimal(s: &str) -> Result<(), &'static str> {
    let body = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if body.is_empty() {
        return Err("invalid xs:decimal");
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in body.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return Err("invalid xs:decimal");
        }
    }
    if saw_digit {
        Ok(())
    } else {
        Err("invalid xs:decimal")
    }
}

fn validate_big_integer(s: &str) -> Result<(), &'static str> {
    let body = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err("invalid xs:integer")
    }
}

fn validate_big_int_sign(
    s: &str,
    positive_side: bool,
    allow_zero: bool,
) -> Result<(), &'static str> {
    validate_big_integer(s)?;
    let neg = s.starts_with('-');
    let digits = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    let is_zero = digits.bytes().all(|b| b == b'0');
    if is_zero {
        return if allow_zero {
            Ok(())
        } else {
            Err("zero is disallowed by integer subtype")
        };
    }
    if positive_side && neg {
        return Err("negative value disallowed by integer subtype");
    }
    if !positive_side && !neg {
        return Err("positive value disallowed by integer subtype");
    }
    Ok(())
}

fn parse_xsd_i128(s: &str) -> Result<i128, &'static str> {
    validate_big_integer(s)?;
    s.parse::<i128>().map_err(|_| "integer out of range")
}

fn parse_xsd_u128(s: &str) -> Result<u128, &'static str> {
    validate_big_int_sign(s, true, true)?;
    let digits = s.strip_prefix('+').unwrap_or(s);
    digits
        .parse::<u128>()
        .map_err(|_| "unsigned integer out of range")
}

fn validate_float_double(s: &str) -> Result<(), &'static str> {
    if matches!(s, "INF" | "+INF" | "-INF" | "NaN") {
        return Ok(());
    }
    let mantissa_exp = s.split_once(['e', 'E']);
    match mantissa_exp {
        Some((m, e)) => {
            validate_decimal(m)?;
            validate_big_integer(e)
        }
        None => validate_decimal(s),
    }
}

fn validate_date(s: &str) -> Result<(), &'static str> {
    let body = s.strip_prefix('-').unwrap_or(s);
    let (date_part, tz_part) = split_trailing_tz(body)?;
    if let Some(tz) = tz_part {
        validate_tz(tz)?;
    }
    let mut parts = date_part.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("invalid xs:date format");
    };
    if y.len() < 4 || !y.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid xs:date year");
    }
    let year: i32 = y.parse().map_err(|_| "invalid xs:date year")?;
    if year == 0 || m.len() != 2 || d.len() != 2 {
        return Err("invalid xs:date components");
    }
    let month: u32 = m.parse().map_err(|_| "invalid xs:date month")?;
    let day: u32 = d.parse().map_err(|_| "invalid xs:date day")?;
    let max_day = days_in_month(year, month)?;
    if (1..=max_day).contains(&day) {
        Ok(())
    } else {
        Err("xs:date day out of range")
    }
}

fn validate_time(s: &str) -> Result<(), &'static str> {
    let (time_part, tz_part) = split_trailing_tz(s)?;
    if let Some(tz) = tz_part {
        validate_tz(tz)?;
    }
    let (hms, frac) = match time_part.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time_part, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("invalid fractional seconds in xs:time");
    }
    let mut parts = hms.split(':');
    let (Some(hh), Some(mm), Some(ss), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("invalid xs:time format");
    };
    if hh.len() != 2 || mm.len() != 2 || ss.len() != 2 {
        return Err("invalid xs:time component width");
    }
    let h: u32 = hh.parse().map_err(|_| "invalid xs:time hour")?;
    let m: u32 = mm.parse().map_err(|_| "invalid xs:time minute")?;
    let sec: u32 = ss.parse().map_err(|_| "invalid xs:time second")?;
    if h == 24 && m == 0 && sec == 0 && frac.is_none_or(|f| f.bytes().all(|b| b == b'0')) {
        return Ok(());
    }
    if h < 24 && m < 60 && sec < 60 {
        Ok(())
    } else {
        Err("xs:time out of range")
    }
}

fn validate_g_year_month(s: &str) -> Result<(), &'static str> {
    let body = s.strip_prefix('-').unwrap_or(s);
    let (ym, tz) = split_trailing_tz(body)?;
    if let Some(t) = tz {
        validate_tz(t)?;
    }
    let (y, m) = ym.split_once('-').ok_or("invalid xs:gYearMonth")?;
    if y.len() < 4 || !y.bytes().all(|b| b.is_ascii_digit()) || m.len() != 2 {
        return Err("invalid xs:gYearMonth");
    }
    let month: u32 = m.parse().map_err(|_| "invalid xs:gYearMonth month")?;
    if (1..=12).contains(&month) {
        Ok(())
    } else {
        Err("xs:gYearMonth month out of range")
    }
}

fn validate_g_year(s: &str) -> Result<(), &'static str> {
    let body = s.strip_prefix('-').unwrap_or(s);
    let (y, tz) = split_trailing_tz(body)?;
    if let Some(t) = tz {
        validate_tz(t)?;
    }
    if y.len() >= 4 && y.bytes().all(|b| b.is_ascii_digit()) && !y.bytes().all(|b| b == b'0') {
        Ok(())
    } else {
        Err("invalid xs:gYear")
    }
}

fn validate_g_month_day(s: &str) -> Result<(), &'static str> {
    let rest = s.strip_prefix("--").ok_or("invalid xs:gMonthDay")?;
    let (md, tz) = split_trailing_tz(rest)?;
    if let Some(t) = tz {
        validate_tz(t)?;
    }
    let (m, d) = md.split_once('-').ok_or("invalid xs:gMonthDay")?;
    if m.len() != 2 || d.len() != 2 {
        return Err("invalid xs:gMonthDay");
    }
    let month: u32 = m.parse().map_err(|_| "invalid xs:gMonthDay month")?;
    let day: u32 = d.parse().map_err(|_| "invalid xs:gMonthDay day")?;
    let max_d = days_in_month(2000, month)?;
    if (1..=max_d).contains(&day) {
        Ok(())
    } else {
        Err("xs:gMonthDay day out of range")
    }
}

fn validate_g_day(s: &str) -> Result<(), &'static str> {
    let rest = s.strip_prefix("---").ok_or("invalid xs:gDay")?;
    let (d, tz) = split_trailing_tz(rest)?;
    if let Some(t) = tz {
        validate_tz(t)?;
    }
    if d.len() != 2 {
        return Err("invalid xs:gDay");
    }
    let day: u32 = d.parse().map_err(|_| "invalid xs:gDay")?;
    if (1..=31).contains(&day) {
        Ok(())
    } else {
        Err("xs:gDay out of range")
    }
}

fn validate_g_month(s: &str) -> Result<(), &'static str> {
    let rest = s.strip_prefix("--").ok_or("invalid xs:gMonth")?;
    let (m, tz) = split_trailing_tz(rest)?;
    if let Some(t) = tz {
        validate_tz(t)?;
    }
    if m.len() != 2 {
        return Err("invalid xs:gMonth");
    }
    let month: u32 = m.parse().map_err(|_| "invalid xs:gMonth")?;
    if (1..=12).contains(&month) {
        Ok(())
    } else {
        Err("xs:gMonth out of range")
    }
}

fn split_trailing_tz(s: &str) -> Result<(&str, Option<&str>), &'static str> {
    if let Some(stripped) = s.strip_suffix('Z') {
        return Ok((stripped, Some("Z")));
    }
    if s.len() >= 6 {
        let idx = s.len().saturating_sub(6);
        let sign = s.as_bytes().get(idx).copied();
        if matches!(sign, Some(b'+' | b'-'))
            && s.as_bytes().get(idx.saturating_add(3)) == Some(&b':')
        {
            let head = s.get(..idx).unwrap_or("");
            let tz = s.get(idx..).unwrap_or("");
            return Ok((head, Some(tz)));
        }
    }
    Ok((s, None))
}

fn validate_tz(tz: &str) -> Result<(), &'static str> {
    if tz == "Z" {
        return Ok(());
    }
    let body = tz
        .strip_prefix('+')
        .or_else(|| tz.strip_prefix('-'))
        .ok_or("invalid timezone")?;
    let (hh, mm) = body.split_once(':').ok_or("invalid timezone")?;
    if hh.len() != 2 || mm.len() != 2 {
        return Err("invalid timezone");
    }
    let h: u32 = hh.parse().map_err(|_| "invalid timezone hour")?;
    let m: u32 = mm.parse().map_err(|_| "invalid timezone minute")?;
    if (h < 14 && m < 60) || (h == 14 && m == 0) {
        Ok(())
    } else {
        Err("timezone out of ±14:00 range")
    }
}

fn days_in_month(year: i32, month: u32) -> Result<u32, &'static str> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Ok(31),
        4 | 6 | 9 | 11 => Ok(30),
        2 => Ok(if is_leap { 29 } else { 28 }),
        _ => Err("month out of 1..=12 range"),
    }
}
