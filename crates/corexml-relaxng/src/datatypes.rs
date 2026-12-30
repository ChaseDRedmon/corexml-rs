//! RELAX NG built-in and W3C XML Schema datatype validation backed by `corexml-schema`,
//! enforcing OASIS RELAX NG XSD Datatype Compatibility facet applicability, multi-pattern
//! intersection semantics, temporal/numeric bounds, and full XSD value-space equality.

use std::cmp::Ordering;

use corexml_core::{
    XsdDateTime, XsdDuration, decode_xsd_base64, is_xml_whitespace, parse_xsd_datetime,
    parse_xsd_duration,
};
use corexml_schema::compile_xsd_regex;
use corexml_schema::datatypes::{
    XsdBuiltInType, XsdFacets, XsdWhiteSpace, apply_whitespace, validate_facets,
};

use crate::ast::{DatatypeSpec, XSD_DATATYPES_NS_URI};
use crate::error::{RelaxNgError, RelaxNgErrorCode};

/// Compiled datatype validator for `<data>` patterns.
#[derive(Debug, Clone)]
pub(crate) struct CompiledDatatype {
    kind: DatatypeKind,
}

#[derive(Debug, Clone)]
enum DatatypeKind {
    BuiltinString,
    BuiltinToken,
    Xsd {
        base: XsdBuiltInType,
        facets: Box<XsdFacets>,
    },
}

impl CompiledDatatype {
    /// Compiles a `<data>` specification and validates library, type, facet applicability,
    /// facet consistency, lexical bounds, and regex patterns.
    pub(crate) fn compile(
        spec: &DatatypeSpec,
        max_regex_pattern_length: usize,
    ) -> Result<Self, RelaxNgError> {
        let kind = match spec.library_uri.as_str() {
            "" => {
                if !spec.params.is_empty() {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        "Built-in RELAX NG datatype library does not accept facet parameters.",
                    ));
                }
                match spec.type_name.as_str() {
                    "string" => DatatypeKind::BuiltinString,
                    "token" => DatatypeKind::BuiltinToken,
                    other => {
                        return Err(RelaxNgError::new(
                            RelaxNgErrorCode::SchemaCompileError,
                            format!("Unknown built-in RELAX NG datatype '{other}'."),
                        ));
                    }
                }
            }
            XSD_DATATYPES_NS_URI => {
                let Some(base) = XsdBuiltInType::from_local_name(&spec.type_name) else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        format!("Unknown W3C XSD datatype '{}'.", spec.type_name),
                    ));
                };
                let mut facets = XsdFacets::default();
                for (name, value) in &spec.params {
                    match name.as_str() {
                        "length" => {
                            ensure_length_applicable(base, name)?;
                            facets.length = Some(parse_usize_param(name, value)?);
                        }
                        "minLength" => {
                            ensure_length_applicable(base, name)?;
                            facets.min_length = Some(parse_usize_param(name, value)?);
                        }
                        "maxLength" => {
                            ensure_length_applicable(base, name)?;
                            facets.max_length = Some(parse_usize_param(name, value)?);
                        }
                        "totalDigits" => {
                            ensure_digits_applicable(base, name)?;
                            let v = parse_usize_param(name, value)?;
                            if v == 0 {
                                return Err(RelaxNgError::new(
                                    RelaxNgErrorCode::SchemaCompileError,
                                    "totalDigits must be positive.",
                                ));
                            }
                            facets.total_digits = Some(v);
                        }
                        "fractionDigits" => {
                            ensure_digits_applicable(base, name)?;
                            let v = parse_usize_param(name, value)?;
                            if is_integer_type(base) && v != 0 {
                                return Err(RelaxNgError::new(
                                    RelaxNgErrorCode::SchemaCompileError,
                                    "fractionDigits must be 0 for integer datatypes.",
                                ));
                            }
                            facets.fraction_digits = Some(v);
                        }
                        "minInclusive" => {
                            ensure_bound_applicable(base, name, value)?;
                            facets.min_inclusive = Some(value.trim().to_owned());
                        }
                        "maxInclusive" => {
                            ensure_bound_applicable(base, name, value)?;
                            facets.max_inclusive = Some(value.trim().to_owned());
                        }
                        "minExclusive" => {
                            ensure_bound_applicable(base, name, value)?;
                            facets.min_exclusive = Some(value.trim().to_owned());
                        }
                        "maxExclusive" => {
                            ensure_bound_applicable(base, name, value)?;
                            facets.max_exclusive = Some(value.trim().to_owned());
                        }
                        "whiteSpace" => {
                            facets.white_space = Some(match value.trim() {
                                "preserve" => XsdWhiteSpace::Preserve,
                                "replace" => XsdWhiteSpace::Replace,
                                "collapse" => XsdWhiteSpace::Collapse,
                                _ => {
                                    return Err(RelaxNgError::new(
                                        RelaxNgErrorCode::SchemaCompileError,
                                        "Invalid whiteSpace facet value.",
                                    ));
                                }
                            });
                        }
                        "pattern" => {
                            if value.len() > max_regex_pattern_length {
                                return Err(RelaxNgError::new(
                                    RelaxNgErrorCode::LimitExceeded,
                                    "RELAX NG regex pattern exceeds max_regex_pattern_length.",
                                ));
                            }
                            let re = compile_xsd_regex(value, max_regex_pattern_length, 1_024)
                                .map_err(|err| {
                                    RelaxNgError::new(
                                        RelaxNgErrorCode::SchemaCompileError,
                                        format!("Invalid XSD regex pattern: {err}"),
                                    )
                                })?;
                            // Per OASIS RELAX NG XSD Datatype Compatibility §2, multiple
                            // `<param name="pattern">` elements on the same `<data>` are AND'd.
                            facets.pattern_groups.push(vec![re]);
                        }
                        other => {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                format!("Unsupported XSD datatype facet parameter '{other}'."),
                            ));
                        }
                    }
                }
                validate_facet_consistency(&facets)?;
                DatatypeKind::Xsd {
                    base,
                    facets: Box::new(facets),
                }
            }
            other => {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    format!("Unsupported RELAX NG datatypeLibrary '{other}'."),
                ));
            }
        };

        Ok(Self { kind })
    }

    /// Returns `true` when `raw` belongs to this datatype's lexical and facet value space.
    pub(crate) fn is_valid(&self, raw: &str) -> bool {
        match &self.kind {
            DatatypeKind::BuiltinString | DatatypeKind::BuiltinToken => true,
            DatatypeKind::Xsd { base, facets } => {
                let ws = facets
                    .white_space
                    .unwrap_or_else(|| base.default_whitespace());
                let normalized = apply_whitespace(raw, ws);
                if base.validate_lexical(&normalized).is_err() {
                    return false;
                }
                if validate_facets(*base, &normalized, facets).is_err() {
                    return false;
                }
                if is_temporal_ordered(*base)
                    && !validate_temporal_bounds(*base, &normalized, facets)
                {
                    return false;
                }
                true
            }
        }
    }
}

/// Validates a `<value>` library/type pair at compile time.
pub(crate) fn validate_value_datatype(
    library_uri: &str,
    type_name: &str,
) -> Result<(), RelaxNgError> {
    match library_uri {
        "" => match type_name {
            "string" | "token" => Ok(()),
            other => Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                format!("Unknown built-in RELAX NG value datatype '{other}'."),
            )),
        },
        XSD_DATATYPES_NS_URI => {
            if XsdBuiltInType::from_local_name(type_name).is_some() {
                Ok(())
            } else {
                Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    format!("Unknown W3C XSD value datatype '{type_name}'."),
                ))
            }
        }
        other => Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Unsupported RELAX NG datatypeLibrary '{other}'."),
        )),
    }
}

/// Compares two values for equality according to the specified RELAX NG datatype value space.
pub(crate) fn values_equal(
    library_uri: &str,
    type_name: &str,
    expected: &str,
    actual: &str,
) -> bool {
    match library_uri {
        "" => {
            if type_name == "string" {
                expected == actual
            } else {
                collapse_xml_ws(expected) == collapse_xml_ws(actual)
            }
        }
        XSD_DATATYPES_NS_URI => {
            let Some(base) = XsdBuiltInType::from_local_name(type_name) else {
                return false;
            };
            let ws = base.default_whitespace();
            let e = apply_whitespace(expected, ws);
            let a = apply_whitespace(actual, ws);
            if base.validate_lexical(&a).is_err() || base.validate_lexical(&e).is_err() {
                return false;
            }
            match base {
                XsdBuiltInType::Boolean => matches!(
                    (e.as_str(), a.as_str()),
                    ("true" | "1", "true" | "1") | ("false" | "0", "false" | "0")
                ),
                XsdBuiltInType::HexBinary => e.eq_ignore_ascii_case(&a),
                XsdBuiltInType::Base64Binary => {
                    match (
                        decode_xsd_base64(&e, 16 * 1024 * 1024),
                        decode_xsd_base64(&a, 16 * 1024 * 1024),
                    ) {
                        (Ok(eb), Ok(ab)) => eb.as_slice() == ab.as_slice(),
                        _ => false,
                    }
                }
                XsdBuiltInType::Float | XsdBuiltInType::Double => {
                    let ev = parse_xsd_float_val(&e);
                    let av = parse_xsd_float_val(&a);
                    match (ev, av) {
                        (Some(x), Some(y)) if x.is_nan() && y.is_nan() => true,
                        (Some(x), Some(y)) => x == y,
                        _ => false,
                    }
                }
                b if is_decimal_or_integer(b) => canonical_decimal(&e) == canonical_decimal(&a),
                XsdBuiltInType::DateTime => {
                    compare_datetime_values(&e, &a) == Some(Ordering::Equal)
                }
                XsdBuiltInType::Date => compare_date_values(&e, &a) == Some(Ordering::Equal),
                XsdBuiltInType::Time => compare_time_values(&e, &a) == Some(Ordering::Equal),
                XsdBuiltInType::Duration => {
                    compare_duration_values(&e, &a) == Some(Ordering::Equal)
                }
                _ => e == a,
            }
        }
        _ => false,
    }
}

/// Splits text into XML-whitespace-delimited tokens (used by `<list>`).
pub(crate) fn split_xml_tokens(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_ascii() && is_xml_whitespace(c as u8))
        .filter(|tok| !tok.is_empty())
        .collect()
}

/// Returns `true` when `text` contains only XML whitespace characters.
pub(crate) fn is_only_xml_whitespace(text: &str) -> bool {
    text.bytes().all(is_xml_whitespace)
}

fn collapse_xml_ws(raw: &str) -> String {
    apply_whitespace(raw, XsdWhiteSpace::Collapse)
}

fn parse_usize_param(name: &str, value: &str) -> Result<usize, RelaxNgError> {
    value.trim().parse::<usize>().map_err(|_| {
        RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Invalid non-negative integer for facet '{name}'."),
        )
    })
}

fn is_integer_type(base: XsdBuiltInType) -> bool {
    matches!(
        base,
        XsdBuiltInType::Integer
            | XsdBuiltInType::NonPositiveInteger
            | XsdBuiltInType::NegativeInteger
            | XsdBuiltInType::Long
            | XsdBuiltInType::Int
            | XsdBuiltInType::Short
            | XsdBuiltInType::Byte
            | XsdBuiltInType::NonNegativeInteger
            | XsdBuiltInType::UnsignedLong
            | XsdBuiltInType::UnsignedInt
            | XsdBuiltInType::UnsignedShort
            | XsdBuiltInType::UnsignedByte
            | XsdBuiltInType::PositiveInteger
    )
}

fn is_decimal_or_integer(base: XsdBuiltInType) -> bool {
    base == XsdBuiltInType::Decimal || is_integer_type(base)
}

fn is_temporal_ordered(base: XsdBuiltInType) -> bool {
    matches!(
        base,
        XsdBuiltInType::DateTime
            | XsdBuiltInType::Date
            | XsdBuiltInType::Time
            | XsdBuiltInType::Duration
            | XsdBuiltInType::GYear
            | XsdBuiltInType::GYearMonth
            | XsdBuiltInType::GMonthDay
            | XsdBuiltInType::GDay
            | XsdBuiltInType::GMonth
    )
}

fn ensure_length_applicable(base: XsdBuiltInType, facet: &str) -> Result<(), RelaxNgError> {
    let ok = matches!(
        base,
        XsdBuiltInType::String
            | XsdBuiltInType::NormalizedString
            | XsdBuiltInType::Token
            | XsdBuiltInType::Language
            | XsdBuiltInType::NmToken
            | XsdBuiltInType::NmTokens
            | XsdBuiltInType::Name
            | XsdBuiltInType::NcName
            | XsdBuiltInType::Id
            | XsdBuiltInType::IdRef
            | XsdBuiltInType::IdRefs
            | XsdBuiltInType::Entity
            | XsdBuiltInType::Entities
            | XsdBuiltInType::HexBinary
            | XsdBuiltInType::Base64Binary
            | XsdBuiltInType::AnyUri
            | XsdBuiltInType::QName
            | XsdBuiltInType::Notation
    );
    if !ok {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Facet '{facet}' is not applicable to XSD datatype '{base:?}'."),
        ));
    }
    Ok(())
}

fn ensure_digits_applicable(base: XsdBuiltInType, facet: &str) -> Result<(), RelaxNgError> {
    if !is_decimal_or_integer(base) {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Facet '{facet}' is only applicable to decimal and integer datatypes."),
        ));
    }
    Ok(())
}

fn ensure_bound_applicable(
    base: XsdBuiltInType,
    facet: &str,
    raw_bound: &str,
) -> Result<(), RelaxNgError> {
    if !base.is_numeric() && !is_temporal_ordered(base) {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Range facet '{facet}' is not applicable to unordered datatype '{base:?}'."),
        ));
    }
    let normalized = apply_whitespace(raw_bound, base.default_whitespace());
    if base.validate_lexical(&normalized).is_err() {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Range facet '{facet}' value '{raw_bound}' is not valid for datatype."),
        ));
    }
    Ok(())
}

fn validate_facet_consistency(facets: &XsdFacets) -> Result<(), RelaxNgError> {
    if let (Some(min_l), Some(max_l)) = (facets.min_length, facets.max_length)
        && min_l > max_l
    {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "minLength cannot exceed maxLength.",
        ));
    }
    if let Some(exact) = facets.length {
        if let Some(min_l) = facets.min_length
            && min_l > exact
        {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                "minLength cannot exceed length.",
            ));
        }
        if let Some(max_l) = facets.max_length
            && max_l < exact
        {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                "maxLength cannot be less than length.",
            ));
        }
    }
    if let (Some(total), Some(frac)) = (facets.total_digits, facets.fraction_digits)
        && frac > total
    {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "fractionDigits cannot exceed totalDigits.",
        ));
    }
    if facets.min_inclusive.is_some() && facets.min_exclusive.is_some() {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "Cannot specify both minInclusive and minExclusive on the same datatype.",
        ));
    }
    if facets.max_inclusive.is_some() && facets.max_exclusive.is_some() {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "Cannot specify both maxInclusive and maxExclusive on the same datatype.",
        ));
    }
    Ok(())
}

fn validate_temporal_bounds(base: XsdBuiltInType, value: &str, facets: &XsdFacets) -> bool {
    let cmp_fn = |a: &str, b: &str| -> Option<Ordering> {
        match base {
            XsdBuiltInType::DateTime => compare_datetime_values(a, b),
            XsdBuiltInType::Date => compare_date_values(a, b),
            XsdBuiltInType::Time => compare_time_values(a, b),
            XsdBuiltInType::Duration => compare_duration_values(a, b),
            _ => Some(a.cmp(b)),
        }
    };
    if let Some(ref bound) = facets.min_inclusive
        && !matches!(
            cmp_fn(value, bound),
            Some(Ordering::Equal | Ordering::Greater)
        )
    {
        return false;
    }
    if let Some(ref bound) = facets.max_inclusive
        && !matches!(cmp_fn(value, bound), Some(Ordering::Equal | Ordering::Less))
    {
        return false;
    }
    if let Some(ref bound) = facets.min_exclusive
        && cmp_fn(value, bound) != Some(Ordering::Greater)
    {
        return false;
    }
    if let Some(ref bound) = facets.max_exclusive
        && cmp_fn(value, bound) != Some(Ordering::Less)
    {
        return false;
    }
    true
}

fn parse_xsd_float_val(s: &str) -> Option<f64> {
    match s {
        "INF" => Some(f64::INFINITY),
        "-INF" => Some(f64::NEG_INFINITY),
        "NaN" => Some(f64::NAN),
        _ => s.parse::<f64>().ok(),
    }
}

/// Normalizes an XSD lexical decimal/integer into `(negative, int_digits, frac_digits)` so
/// `"01.50" == "+1.5"` and `"-0.0" == "0"` with arbitrary precision.
fn canonical_decimal(raw: &str) -> (bool, String, String) {
    let (neg, rest) = if let Some(r) = raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, raw)
    };
    let (int_raw, frac_raw) = match rest.split_once('.') {
        Some((i, f)) => (i, f),
        None => (rest, ""),
    };
    let int_trimmed = int_raw.trim_start_matches('0');
    let frac_trimmed = frac_raw.trim_end_matches('0');
    if int_trimmed.is_empty() && frac_trimmed.is_empty() {
        return (false, "0".to_owned(), String::new());
    }
    let int_norm = if int_trimmed.is_empty() {
        "0".to_owned()
    } else {
        int_trimmed.to_owned()
    };
    (neg, int_norm, frac_trimmed.to_owned())
}

fn compare_datetime_values(a: &str, b: &str) -> Option<Ordering> {
    let da = parse_xsd_datetime(a).ok()?;
    let db = parse_xsd_datetime(b).ok()?;
    if da.offset_minutes.is_some() != db.offset_minutes.is_some() {
        return None;
    }
    Some(datetime_to_instant_nanos(&da).cmp(&datetime_to_instant_nanos(&db)))
}

fn compare_date_values(a: &str, b: &str) -> Option<Ordering> {
    let da = parse_date_as_datetime(a)?;
    let db = parse_date_as_datetime(b)?;
    if da.offset_minutes.is_some() != db.offset_minutes.is_some() {
        return None;
    }
    Some(datetime_to_instant_nanos(&da).cmp(&datetime_to_instant_nanos(&db)))
}

fn compare_time_values(a: &str, b: &str) -> Option<Ordering> {
    let da = parse_time_as_datetime(a)?;
    let db = parse_time_as_datetime(b)?;
    if da.offset_minutes.is_some() != db.offset_minutes.is_some() {
        return None;
    }
    Some(datetime_to_instant_nanos(&da).cmp(&datetime_to_instant_nanos(&db)))
}

fn compare_duration_values(a: &str, b: &str) -> Option<Ordering> {
    let da = parse_xsd_duration(a).ok()?;
    let db = parse_xsd_duration(b).ok()?;
    let (ya, dta) = duration_parts(&da);
    let (yb, dtb) = duration_parts(&db);
    if ya == yb && dta == dtb {
        return Some(Ordering::Equal);
    }
    if ya == yb {
        return Some(dta.cmp(&dtb));
    }
    if dta == dtb {
        return Some(ya.cmp(&yb));
    }
    None
}

fn duration_parts(d: &XsdDuration) -> (i128, i128) {
    let ym = i128::from(d.years) * 12 + i128::from(d.months);
    let dt = (i128::from(d.days) * 86_400
        + i128::from(d.hours) * 3_600
        + i128::from(d.minutes) * 60
        + i128::from(d.seconds))
        * 1_000_000_000
        + i128::from(d.nanoseconds);
    if d.negative { (-ym, -dt) } else { (ym, dt) }
}

fn parse_date_as_datetime(s: &str) -> Option<XsdDateTime> {
    let date_part = s.get(0..10)?;
    let tz = s.get(10..).unwrap_or("");
    let synthetic = format!("{date_part}T00:00:00{tz}");
    parse_xsd_datetime(&synthetic).ok()
}

fn parse_time_as_datetime(s: &str) -> Option<XsdDateTime> {
    let synthetic = format!("2000-01-01T{s}");
    parse_xsd_datetime(&synthetic).ok()
}

fn datetime_to_instant_nanos(dt: &XsdDateTime) -> i128 {
    let y = i64::from(dt.year) - i64::from(dt.month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(dt.month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(dt.day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let tz = i64::from(dt.offset_minutes.unwrap_or(0));
    let secs = days * 86_400
        + i64::from(dt.hour) * 3_600
        + i64::from(dt.minute) * 60
        + i64::from(dt.second)
        - tz * 60;
    i128::from(secs) * 1_000_000_000 + i128::from(dt.nanoseconds)
}
