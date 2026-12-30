//! XPath 2.0 / 3.1 XDM (XQuery and XPath Data Model) atomic values, items, sequences,
//! subtype promotion, strict casting, and temporal/duration helpers.

use std::cmp::Ordering;

use corexml_core::{
    ScrubbedString, XsdDateTime, XsdDuration, decode_xsd_base64, encode_xsd_base64, parse_xsd_bool,
    parse_xsd_datetime, parse_xsd_duration,
};
use corexml_schema::datatypes::{XsdBuiltInType, apply_whitespace};
use corexml_xpath::{
    XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeRef, number_to_xpath_string,
    xpath_string_to_number,
};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};

/// Typed atomic value in the XDM value space.
#[derive(Debug, Clone)]
pub enum XdmAtomic {
    /// `xs:string` (and string subtypes such as `xs:normalizedString`, `xs:token`, `xs:NCName`).
    String(ScrubbedString),
    /// `xs:untypedAtomic` (auto-promoted in comparisons/arithmetic).
    UntypedAtomic(ScrubbedString),
    /// `xs:boolean`.
    Boolean(bool),
    /// `xs:integer` (bounded `i128` covering all XSD integer subtypes).
    Integer(i128),
    /// `xs:decimal` (lexical form retained; evaluated via checked `f64` for arithmetic/ordering).
    Decimal(String),
    /// `xs:float` (IEEE-754 binary32).
    Float(f32),
    /// `xs:double` (IEEE-754 binary64).
    Double(f64),
    /// `xs:anyURI`.
    AnyUri(String),
    /// `xs:hexBinary`.
    HexBinary(Vec<u8>),
    /// `xs:base64Binary`.
    Base64Binary(Vec<u8>),
    /// `xs:QName`.
    QName {
        /// Namespace URI (`""` when empty).
        namespace_uri: String,
        /// Local name.
        local_name: String,
        /// Optional prefix.
        prefix: String,
    },
    /// `xs:dateTime`.
    DateTime(XsdDateTime),
    /// `xs:date` (`YYYY-MM-DD(Z|±HH:MM)?`).
    Date(String),
    /// `xs:time` (`HH:MM:SS(.f)?(Z|±HH:MM)?`).
    Time(String),
    /// `xs:duration`.
    Duration(XsdDuration),
    /// `xs:yearMonthDuration` (total signed months).
    YearMonthDuration(i64),
    /// `xs:dayTimeDuration` (total signed nanoseconds).
    DayTimeDuration(i128),
    /// `xs:gYear`.
    GYear(String),
    /// `xs:gYearMonth`.
    GYearMonth(String),
    /// `xs:gMonthDay`.
    GMonthDay(String),
    /// `xs:gDay`.
    GDay(String),
    /// `xs:gMonth`.
    GMonth(String),
}

/// Parsed components of an `xs:date` lexical value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedDate {
    pub(crate) year: u16,
    pub(crate) month: u8,
    pub(crate) day: u8,
    pub(crate) offset_minutes: Option<i16>,
}

/// Parsed components of an `xs:time` lexical value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedTime {
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
    pub(crate) nanoseconds: u32,
    pub(crate) offset_minutes: Option<i16>,
}

impl XdmAtomic {
    /// Creates an [`XdmAtomic::String`] from `&str`.
    #[must_use]
    pub fn string(s: &str) -> Self {
        let mut out = ScrubbedString::with_capacity(s.len());
        out.push_str(s);
        Self::String(out)
    }

    /// Creates an [`XdmAtomic::UntypedAtomic`] from `&str`.
    #[must_use]
    pub fn untyped(s: &str) -> Self {
        let mut out = ScrubbedString::with_capacity(s.len());
        out.push_str(s);
        Self::UntypedAtomic(out)
    }

    /// Formats this atomic value according to XPath 2.0 `xs:string` casting rules.
    #[must_use]
    pub fn to_string_value(&self) -> String {
        match self {
            Self::String(s) | Self::UntypedAtomic(s) => s.as_str().to_owned(),
            Self::Boolean(true) => "true".to_owned(),
            Self::Boolean(false) => "false".to_owned(),
            Self::Integer(i) => i.to_string(),
            Self::Decimal(d) => d.clone(),
            Self::Float(f) => number_to_xpath_string(f64::from(*f)),
            Self::Double(f) => number_to_xpath_string(*f),
            Self::AnyUri(u) => u.clone(),
            Self::HexBinary(bytes) => encode_hex_upper(bytes),
            Self::Base64Binary(bytes) => encode_xsd_base64(bytes),
            Self::QName {
                prefix, local_name, ..
            } => {
                if prefix.is_empty() {
                    local_name.clone()
                } else {
                    format!("{prefix}:{local_name}")
                }
            }
            Self::DateTime(dt) => format_datetime(dt),
            Self::Date(d) => d.clone(),
            Self::Time(t) => t.clone(),
            Self::Duration(dur) => format_duration(dur),
            Self::YearMonthDuration(months) => format_ym_duration(*months),
            Self::DayTimeDuration(nanos) => format_dt_duration(*nanos),
            Self::GYear(s)
            | Self::GYearMonth(s)
            | Self::GMonthDay(s)
            | Self::GDay(s)
            | Self::GMonth(s) => s.clone(),
        }
    }

    /// Converts this atomic value to `f64` when numeric or untyped/string-parseable.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(i) => Some(*i as f64),
            Self::Decimal(d) => d.trim().parse::<f64>().ok(),
            Self::Float(f) => Some(f64::from(*f)),
            Self::Double(f) => Some(*f),
            Self::UntypedAtomic(s) => {
                let t = s.as_str().trim();
                match t {
                    "INF" => Some(f64::INFINITY),
                    "-INF" => Some(f64::NEG_INFINITY),
                    "NaN" => Some(f64::NAN),
                    _ => t.parse::<f64>().ok(),
                }
            }
            _ => None,
        }
    }

    /// Returns `true` when this value is `xs:integer`, `xs:decimal`, `xs:float`, or `xs:double`.
    #[must_use]
    pub const fn is_numeric(&self) -> bool {
        matches!(
            self,
            Self::Integer(_) | Self::Decimal(_) | Self::Float(_) | Self::Double(_)
        )
    }

    /// Casts this atomic value to the named XSD built-in type local name, enforcing strict
    /// XPath 2.0/3.1 lexical rules and exact integer subtype range bounds (`FORG0001`).
    pub fn cast_to(&self, target_local: &str) -> Result<Self, XmlXPath2Error> {
        let s = self.to_string_value();
        let trimmed = s.trim();
        match target_local {
            "string" => Ok(Self::string(&s)),
            "untypedAtomic" => Ok(Self::untyped(&s)),
            "normalizedString" | "token" | "language" | "NMTOKEN" | "Name" | "NCName" | "ID"
            | "IDREF" | "ENTITY" => {
                let bt = XsdBuiltInType::from_local_name(target_local).ok_or_else(|| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "XPST0051",
                        "Unknown string subtype in cast expression.",
                    )
                })?;
                let norm = apply_whitespace(&s, bt.default_whitespace());
                bt.validate_lexical(&norm).map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        format!("Invalid cast to xs:{target_local}."),
                    )
                })?;
                Ok(Self::string(&norm))
            }
            "anyURI" => {
                let norm = apply_whitespace(&s, XsdBuiltInType::AnyUri.default_whitespace());
                XsdBuiltInType::AnyUri
                    .validate_lexical(&norm)
                    .map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:anyURI.",
                        )
                    })?;
                Ok(Self::AnyUri(norm))
            }
            "hexBinary" => match self {
                Self::HexBinary(b) | Self::Base64Binary(b) => Ok(Self::HexBinary(b.clone())),
                _ => decode_hex(trimmed).map(Self::HexBinary).ok_or_else(|| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:hexBinary.",
                    )
                }),
            },
            "base64Binary" => match self {
                Self::Base64Binary(b) | Self::HexBinary(b) => Ok(Self::Base64Binary(b.clone())),
                _ => decode_xsd_base64(trimmed, 16 * 1024 * 1024)
                    .map(|buf| Self::Base64Binary(buf.as_slice().to_vec()))
                    .map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:base64Binary.",
                        )
                    }),
            },
            "boolean" => match self {
                Self::Boolean(b) => Ok(Self::Boolean(*b)),
                Self::Integer(i) => Ok(Self::Boolean(*i != 0)),
                Self::Decimal(d) => Ok(Self::Boolean(
                    d.trim()
                        .parse::<f64>()
                        .is_ok_and(|f| f != 0.0 && !f.is_nan()),
                )),
                Self::Float(f) => Ok(Self::Boolean(*f != 0.0 && !f.is_nan())),
                Self::Double(f) => Ok(Self::Boolean(*f != 0.0 && !f.is_nan())),
                _ => parse_xsd_bool(trimmed).map(Self::Boolean).map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:boolean.",
                    )
                }),
            },
            "integer" | "long" | "int" | "short" | "byte" | "nonNegativeInteger"
            | "positiveInteger" | "nonPositiveInteger" | "negativeInteger" | "unsignedLong"
            | "unsignedInt" | "unsignedShort" | "unsignedByte" => {
                let raw_val: i128 = match self {
                    Self::Integer(i) => *i,
                    Self::Boolean(b) => i128::from(*b),
                    Self::Decimal(d) => {
                        let f = d.trim().parse::<f64>().map_err(|_| {
                            XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FORG0001",
                                "Invalid xs:decimal to xs:integer cast.",
                            )
                        })?;
                        if !f.is_finite() {
                            return Err(XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FOCA0002",
                                "Cannot cast non-finite value to xs:integer.",
                            ));
                        }
                        f.trunc() as i128
                    }
                    Self::Float(f) => {
                        if !f.is_finite() {
                            return Err(XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FOCA0002",
                                "Cannot cast NaN or INF to xs:integer.",
                            ));
                        }
                        f.trunc() as i128
                    }
                    Self::Double(f) => {
                        if !f.is_finite() {
                            return Err(XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FOCA0002",
                                "Cannot cast NaN or INF to xs:integer.",
                            ));
                        }
                        f.trunc() as i128
                    }
                    _ => trimmed.parse::<i128>().map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:integer.",
                        )
                    })?,
                };
                check_integer_subtype_range(target_local, raw_val)?;
                Ok(Self::Integer(raw_val))
            }
            "decimal" => match self {
                Self::Decimal(d) => Ok(Self::Decimal(d.clone())),
                Self::Integer(i) => Ok(Self::Decimal(i.to_string())),
                Self::Boolean(b) => Ok(Self::Decimal(if *b { "1" } else { "0" }.to_owned())),
                Self::Float(f) => {
                    if !f.is_finite() {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOCA0002",
                            "xs:decimal cannot represent NaN or INF.",
                        ));
                    }
                    Ok(Self::Decimal(format_decimal_f64(f64::from(*f))))
                }
                Self::Double(f) => {
                    if !f.is_finite() {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FOCA0002",
                            "xs:decimal cannot represent NaN or INF.",
                        ));
                    }
                    Ok(Self::Decimal(format_decimal_f64(*f)))
                }
                _ => {
                    XsdBuiltInType::Decimal
                        .validate_lexical(trimmed)
                        .map_err(|_| {
                            XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FORG0001",
                                "Invalid cast to xs:decimal.",
                            )
                        })?;
                    Ok(Self::Decimal(trimmed.to_owned()))
                }
            },
            "float" => match self {
                Self::Float(f) => Ok(Self::Float(*f)),
                Self::Double(f) => Ok(Self::Float(*f as f32)),
                Self::Integer(i) => Ok(Self::Float(*i as f32)),
                Self::Boolean(b) => Ok(Self::Float(if *b { 1.0 } else { 0.0 })),
                _ => {
                    let f = match trimmed {
                        "INF" => f32::INFINITY,
                        "-INF" => f32::NEG_INFINITY,
                        "NaN" => f32::NAN,
                        _ => trimmed.parse::<f32>().map_err(|_| {
                            XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FORG0001",
                                "Invalid cast to xs:float.",
                            )
                        })?,
                    };
                    Ok(Self::Float(f))
                }
            },
            "double" => match self {
                Self::Double(f) => Ok(Self::Double(*f)),
                Self::Float(f) => Ok(Self::Double(f64::from(*f))),
                Self::Integer(i) => Ok(Self::Double(*i as f64)),
                Self::Boolean(b) => Ok(Self::Double(if *b { 1.0 } else { 0.0 })),
                _ => {
                    let f = match trimmed {
                        "INF" => f64::INFINITY,
                        "-INF" => f64::NEG_INFINITY,
                        "NaN" => f64::NAN,
                        _ => trimmed.parse::<f64>().map_err(|_| {
                            XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FORG0001",
                                "Invalid cast to xs:double.",
                            )
                        })?,
                    };
                    Ok(Self::Double(f))
                }
            },
            "dateTime" => match self {
                Self::DateTime(dt) => Ok(Self::DateTime(*dt)),
                Self::Date(d) => {
                    let p = parse_date_parts(d).ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid xs:date in cast to xs:dateTime.",
                        )
                    })?;
                    Ok(Self::DateTime(XsdDateTime {
                        year: p.year,
                        month: p.month,
                        day: p.day,
                        hour: 0,
                        minute: 0,
                        second: 0,
                        nanoseconds: 0,
                        offset_minutes: p.offset_minutes,
                    }))
                }
                _ => parse_xsd_datetime(trimmed)
                    .map(Self::DateTime)
                    .map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:dateTime.",
                        )
                    }),
            },
            "date" => match self {
                Self::Date(d) => Ok(Self::Date(d.clone())),
                Self::DateTime(dt) => Ok(Self::Date(format_date_parts(ParsedDate {
                    year: dt.year,
                    month: dt.month,
                    day: dt.day,
                    offset_minutes: dt.offset_minutes,
                }))),
                _ => {
                    let p = parse_date_parts(trimmed).ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:date.",
                        )
                    })?;
                    Ok(Self::Date(format_date_parts(p)))
                }
            },
            "time" => match self {
                Self::Time(t) => Ok(Self::Time(t.clone())),
                Self::DateTime(dt) => Ok(Self::Time(format_time_parts(ParsedTime {
                    hour: dt.hour,
                    minute: dt.minute,
                    second: dt.second,
                    nanoseconds: dt.nanoseconds,
                    offset_minutes: dt.offset_minutes,
                }))),
                _ => {
                    let p = parse_time_parts(trimmed).ok_or_else(|| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:time.",
                        )
                    })?;
                    Ok(Self::Time(format_time_parts(p)))
                }
            },
            "duration" => match self {
                Self::Duration(d) => Ok(Self::Duration(*d)),
                Self::YearMonthDuration(m) => Ok(Self::Duration(ym_to_xsd_duration(*m))),
                Self::DayTimeDuration(ns) => Ok(Self::Duration(dt_to_xsd_duration(*ns))),
                _ => parse_xsd_duration(trimmed)
                    .map(Self::Duration)
                    .map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:duration.",
                        )
                    }),
            },
            "yearMonthDuration" => match self {
                Self::YearMonthDuration(m) => Ok(Self::YearMonthDuration(*m)),
                Self::DayTimeDuration(_) => Ok(Self::YearMonthDuration(0)),
                Self::Duration(d) => Ok(Self::YearMonthDuration(xsd_duration_to_ym(d))),
                _ => {
                    let d = parse_xsd_duration(trimmed).map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:yearMonthDuration.",
                        )
                    })?;
                    if d.days != 0
                        || d.hours != 0
                        || d.minutes != 0
                        || d.seconds != 0
                        || d.nanoseconds != 0
                    {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "xs:yearMonthDuration must not contain day or time components.",
                        ));
                    }
                    Ok(Self::YearMonthDuration(xsd_duration_to_ym(&d)))
                }
            },
            "dayTimeDuration" => match self {
                Self::DayTimeDuration(ns) => Ok(Self::DayTimeDuration(*ns)),
                Self::YearMonthDuration(_) => Ok(Self::DayTimeDuration(0)),
                Self::Duration(d) => Ok(Self::DayTimeDuration(xsd_duration_to_dt_nanos(d))),
                _ => {
                    let d = parse_xsd_duration(trimmed).map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:dayTimeDuration.",
                        )
                    })?;
                    if d.years != 0 || d.months != 0 {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "xs:dayTimeDuration must not contain year or month components.",
                        ));
                    }
                    Ok(Self::DayTimeDuration(xsd_duration_to_dt_nanos(&d)))
                }
            },
            "gYear" => validate_gregorian(XsdBuiltInType::GYear, trimmed).map(Self::GYear),
            "gYearMonth" => {
                validate_gregorian(XsdBuiltInType::GYearMonth, trimmed).map(Self::GYearMonth)
            }
            "gMonthDay" => {
                validate_gregorian(XsdBuiltInType::GMonthDay, trimmed).map(Self::GMonthDay)
            }
            "gDay" => validate_gregorian(XsdBuiltInType::GDay, trimmed).map(Self::GDay),
            "gMonth" => validate_gregorian(XsdBuiltInType::GMonth, trimmed).map(Self::GMonth),
            "QName" => match self {
                Self::QName { .. } => Ok(self.clone()),
                _ => {
                    XsdBuiltInType::NcName
                        .validate_lexical(trimmed)
                        .map_err(|_| {
                            XmlXPath2Error::new(
                                XmlXPath2FailureKind::DynamicError,
                                "FORG0001",
                                "Invalid cast to xs:QName (use fn:QName for prefixed names).",
                            )
                        })?;
                    Ok(Self::QName {
                        namespace_uri: String::new(),
                        local_name: trimmed.to_owned(),
                        prefix: String::new(),
                    })
                }
            },
            _ => Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::TypeError,
                "XPST0051",
                "Unknown target XSD atomic type in cast expression.",
            )),
        }
    }

    /// Returns `true` when this atomic value matches `target_local` under `instance of` / `treat as`,
    /// enforcing the W3C XSD atomic subtype hierarchy.
    #[must_use]
    pub fn matches_type_name(&self, target_local: &str) -> bool {
        match target_local {
            "anyAtomicType" | "item" => true,
            "string" => matches!(self, Self::String(_)),
            "normalizedString" | "token" | "language" | "NMTOKEN" | "Name" | "NCName" | "ID"
            | "IDREF" | "ENTITY" => {
                if let Self::String(s) = self
                    && let Some(bt) = XsdBuiltInType::from_local_name(target_local)
                {
                    bt.validate_lexical(s.as_str()).is_ok()
                } else {
                    false
                }
            }
            "untypedAtomic" => matches!(self, Self::UntypedAtomic(_)),
            "boolean" => matches!(self, Self::Boolean(_)),
            "integer" => matches!(self, Self::Integer(_)),
            "long" | "int" | "short" | "byte" | "nonNegativeInteger" | "positiveInteger"
            | "nonPositiveInteger" | "negativeInteger" | "unsignedLong" | "unsignedInt"
            | "unsignedShort" | "unsignedByte" => {
                matches!(self, Self::Integer(v) if check_integer_subtype_range(target_local, *v).is_ok())
            }
            "decimal" => matches!(self, Self::Decimal(_) | Self::Integer(_)),
            "float" => matches!(self, Self::Float(_)),
            "double" => matches!(self, Self::Double(_)),
            "numeric" => self.is_numeric(),
            "anyURI" => matches!(self, Self::AnyUri(_)),
            "hexBinary" => matches!(self, Self::HexBinary(_)),
            "base64Binary" => matches!(self, Self::Base64Binary(_)),
            "QName" => matches!(self, Self::QName { .. }),
            "dateTime" => matches!(self, Self::DateTime(_)),
            "date" => matches!(self, Self::Date(_)),
            "time" => matches!(self, Self::Time(_)),
            "duration" => matches!(
                self,
                Self::Duration(_) | Self::YearMonthDuration(_) | Self::DayTimeDuration(_)
            ),
            "yearMonthDuration" => matches!(self, Self::YearMonthDuration(_)),
            "dayTimeDuration" => matches!(self, Self::DayTimeDuration(_)),
            "gYear" => matches!(self, Self::GYear(_)),
            "gYearMonth" => matches!(self, Self::GYearMonth(_)),
            "gMonthDay" => matches!(self, Self::GMonthDay(_)),
            "gDay" => matches!(self, Self::GDay(_)),
            "gMonth" => matches!(self, Self::GMonth(_)),
            _ => false,
        }
    }
}

/// Single item in an XDM sequence: either a node reference or an atomic value.
#[derive(Debug, Clone)]
pub enum XdmItem {
    /// Node reference inside the active [`XmlXPathDocument`].
    Node(XmlXPathNodeRef),
    /// Atomic typed value.
    Atomic(XdmAtomic),
}

/// Ordered XDM sequence of zero or more [`XdmItem`]s.
#[derive(Debug, Clone, Default)]
pub struct XdmSequence(pub Vec<XdmItem>);

impl XdmSequence {
    /// Returns the empty sequence `()`.
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// Wraps a single item into a singleton sequence.
    #[must_use]
    pub fn singleton(item: XdmItem) -> Self {
        Self(vec![item])
    }

    /// Wraps a single atomic value.
    #[must_use]
    pub fn atomic(a: XdmAtomic) -> Self {
        Self::singleton(XdmItem::Atomic(a))
    }

    /// Wraps a single boolean.
    #[must_use]
    pub fn bool_val(b: bool) -> Self {
        Self::atomic(XdmAtomic::Boolean(b))
    }

    /// Wraps a single string.
    #[must_use]
    pub fn string_val(s: &str) -> Self {
        Self::atomic(XdmAtomic::string(s))
    }

    /// Wraps a single integer.
    #[must_use]
    pub fn int_val(i: i128) -> Self {
        Self::atomic(XdmAtomic::Integer(i))
    }

    /// Wraps a single node.
    #[must_use]
    pub fn node_val(n: XmlXPathNodeRef) -> Self {
        Self::singleton(XdmItem::Node(n))
    }

    /// Wraps a list of nodes.
    #[must_use]
    pub fn nodes(nodes: Vec<XmlXPathNodeRef>) -> Self {
        Self(nodes.into_iter().map(XdmItem::Node).collect())
    }

    /// Returns `true` when the sequence is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the number of items in the sequence.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns the items slice.
    #[must_use]
    pub fn items(&self) -> &[XdmItem] {
        self.0.as_slice()
    }

    /// Computes the XPath 2.0 Effective Boolean Value (`fn:boolean`).
    pub fn effective_boolean_value(&self) -> Result<bool, XmlXPath2Error> {
        let Some(first) = self.0.first() else {
            return Ok(false);
        };
        if matches!(first, XdmItem::Node(_)) {
            return Ok(true);
        }
        if self.0.len() > 1 {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::TypeError,
                "FORG0006",
                "Effective boolean value is not defined for multi-item atomic sequences.",
            ));
        }
        match first {
            XdmItem::Atomic(XdmAtomic::Boolean(b)) => Ok(*b),
            XdmItem::Atomic(XdmAtomic::String(s) | XdmAtomic::UntypedAtomic(s)) => {
                Ok(!s.is_empty())
            }
            XdmItem::Atomic(XdmAtomic::AnyUri(u)) => Ok(!u.is_empty()),
            XdmItem::Atomic(XdmAtomic::Integer(i)) => Ok(*i != 0),
            XdmItem::Atomic(XdmAtomic::Decimal(d)) => {
                Ok(d.parse::<f64>().is_ok_and(|f| f != 0.0 && !f.is_nan()))
            }
            XdmItem::Atomic(XdmAtomic::Float(f)) => Ok(*f != 0.0 && !f.is_nan()),
            XdmItem::Atomic(XdmAtomic::Double(f)) => Ok(*f != 0.0 && !f.is_nan()),
            _ => Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::TypeError,
                "FORG0006",
                "Invalid item type for effective boolean value.",
            )),
        }
    }

    /// Atomizes every item in this sequence (`fn:data`).
    pub fn atomize(
        &self,
        doc: &XmlXPathDocument<'_>,
        budget: &XmlXPathExecutionBudget,
        max_string_len: usize,
    ) -> Result<Vec<XdmAtomic>, XmlXPath2Error> {
        let mut out = Vec::with_capacity(self.0.len());
        for item in &self.0 {
            match item {
                XdmItem::Atomic(a) => out.push(a.clone()),
                XdmItem::Node(n) => {
                    let sv = doc.string_value(*n, budget, max_string_len).map_err(|e| {
                        XmlXPath2Error::new(
                            if e.kind == corexml_xpath::XmlXPathFailureKind::LimitExceeded {
                                XmlXPath2FailureKind::LimitExceeded
                            } else {
                                XmlXPath2FailureKind::DynamicError
                            },
                            "CXML_XP2_ATOMIZE",
                            e.message,
                        )
                    })?;
                    out.push(XdmAtomic::UntypedAtomic(sv));
                }
            }
        }
        Ok(out)
    }

    /// Converts the first item (or empty string if empty) into a string value.
    pub fn to_string_value(
        &self,
        doc: &XmlXPathDocument<'_>,
        budget: &XmlXPathExecutionBudget,
        max_string_len: usize,
    ) -> Result<String, XmlXPath2Error> {
        let Some(first) = self.0.first() else {
            return Ok(String::new());
        };
        match first {
            XdmItem::Atomic(a) => Ok(a.to_string_value()),
            XdmItem::Node(n) => doc
                .string_value(*n, budget, max_string_len)
                .map(|s| s.as_str().to_owned())
                .map_err(|e| {
                    XmlXPath2Error::new(
                        if e.kind == corexml_xpath::XmlXPathFailureKind::LimitExceeded {
                            XmlXPath2FailureKind::LimitExceeded
                        } else {
                            XmlXPath2FailureKind::DynamicError
                        },
                        "CXML_XP2_STRING",
                        e.message,
                    )
                }),
        }
    }

    /// Converts this sequence to an `f64` following XPath numeric coercion.
    pub fn to_number(
        &self,
        doc: &XmlXPathDocument<'_>,
        budget: &XmlXPathExecutionBudget,
        max_string_len: usize,
    ) -> Result<f64, XmlXPath2Error> {
        let Some(first) = self.0.first() else {
            return Ok(f64::NAN);
        };
        match first {
            XdmItem::Atomic(XdmAtomic::Integer(i)) => Ok(*i as f64),
            XdmItem::Atomic(XdmAtomic::Decimal(d)) => Ok(xpath_string_to_number(d)),
            XdmItem::Atomic(XdmAtomic::Float(f)) => Ok(f64::from(*f)),
            XdmItem::Atomic(XdmAtomic::Double(f)) => Ok(*f),
            XdmItem::Atomic(XdmAtomic::Boolean(b)) => Ok(if *b { 1.0 } else { 0.0 }),
            XdmItem::Atomic(a) => Ok(xpath_string_to_number(&a.to_string_value())),
            XdmItem::Node(n) => {
                let sv = doc.string_value(*n, budget, max_string_len).map_err(|e| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::LimitExceeded,
                        "CXML_XP2_NUM",
                        e.message,
                    )
                })?;
                Ok(xpath_string_to_number(sv.as_str()))
            }
        }
    }

    /// Extracts all node references from this sequence (failing on atomic items).
    pub fn as_nodes(&self) -> Result<Vec<XmlXPathNodeRef>, XmlXPath2Error> {
        let mut out = Vec::with_capacity(self.0.len());
        for item in &self.0 {
            match item {
                XdmItem::Node(n) => out.push(*n),
                XdmItem::Atomic(_) => {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::TypeError,
                        "XPTY0004",
                        "Expected node sequence, found atomic value.",
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// Compares two atomic values according to XPath 2.0 / 3.1 ordering rules.
#[must_use]
pub fn compare_atomic(left: &XdmAtomic, right: &XdmAtomic) -> Option<Ordering> {
    if left.is_numeric() && right.is_numeric() {
        if let (XdmAtomic::Integer(a), XdmAtomic::Integer(b)) = (left, right) {
            return Some(a.cmp(b));
        }
        let a = left.as_f64()?;
        let b = right.as_f64()?;
        return a.partial_cmp(&b);
    }
    match (left, right) {
        (XdmAtomic::Boolean(a), XdmAtomic::Boolean(b)) => Some(a.cmp(b)),
        (XdmAtomic::UntypedAtomic(_), r) if r.is_numeric() => {
            let a = left.as_f64()?;
            let b = r.as_f64()?;
            a.partial_cmp(&b)
        }
        (l, XdmAtomic::UntypedAtomic(_)) if l.is_numeric() => {
            let a = l.as_f64()?;
            let b = right.as_f64()?;
            a.partial_cmp(&b)
        }
        (
            XdmAtomic::String(_) | XdmAtomic::UntypedAtomic(_) | XdmAtomic::AnyUri(_),
            XdmAtomic::String(_) | XdmAtomic::UntypedAtomic(_) | XdmAtomic::AnyUri(_),
        ) => Some(left.to_string_value().cmp(&right.to_string_value())),
        (XdmAtomic::HexBinary(a), XdmAtomic::HexBinary(b))
        | (XdmAtomic::Base64Binary(a), XdmAtomic::Base64Binary(b)) => Some(a.cmp(b)),
        (XdmAtomic::YearMonthDuration(a), XdmAtomic::YearMonthDuration(b)) => Some(a.cmp(b)),
        (XdmAtomic::DayTimeDuration(a), XdmAtomic::DayTimeDuration(b)) => Some(a.cmp(b)),
        (XdmAtomic::Duration(a), XdmAtomic::Duration(b)) => {
            if xsd_duration_to_ym(a) == xsd_duration_to_ym(b)
                && xsd_duration_to_dt_nanos(a) == xsd_duration_to_dt_nanos(b)
            {
                Some(Ordering::Equal)
            } else {
                None
            }
        }
        (XdmAtomic::DateTime(a), XdmAtomic::DateTime(b)) => {
            let an = datetime_to_utc_nanos(a, 0);
            let bn = datetime_to_utc_nanos(b, 0);
            Some(an.cmp(&bn))
        }
        (XdmAtomic::Date(a), XdmAtomic::Date(b)) => {
            if let (Some(pa), Some(pb)) = (parse_date_parts(a), parse_date_parts(b)) {
                let da = XsdDateTime {
                    year: pa.year,
                    month: pa.month,
                    day: pa.day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    nanoseconds: 0,
                    offset_minutes: pa.offset_minutes,
                };
                let db = XsdDateTime {
                    year: pb.year,
                    month: pb.month,
                    day: pb.day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    nanoseconds: 0,
                    offset_minutes: pb.offset_minutes,
                };
                Some(datetime_to_utc_nanos(&da, 0).cmp(&datetime_to_utc_nanos(&db, 0)))
            } else {
                Some(a.cmp(b))
            }
        }
        (XdmAtomic::Time(a), XdmAtomic::Time(b)) => {
            if let (Some(pa), Some(pb)) = (parse_time_parts(a), parse_time_parts(b)) {
                let ta = time_to_utc_nanos(&pa, 0);
                let tb = time_to_utc_nanos(&pb, 0);
                Some(ta.cmp(&tb))
            } else {
                Some(a.cmp(b))
            }
        }
        (XdmAtomic::GYear(a), XdmAtomic::GYear(b))
        | (XdmAtomic::GYearMonth(a), XdmAtomic::GYearMonth(b))
        | (XdmAtomic::GMonthDay(a), XdmAtomic::GMonthDay(b))
        | (XdmAtomic::GDay(a), XdmAtomic::GDay(b))
        | (XdmAtomic::GMonth(a), XdmAtomic::GMonth(b)) => Some(a.cmp(b)),
        (
            XdmAtomic::QName {
                namespace_uri: n1,
                local_name: l1,
                ..
            },
            XdmAtomic::QName {
                namespace_uri: n2,
                local_name: l2,
                ..
            },
        ) => Some((n1, l1).cmp(&(n2, l2))),
        _ => None,
    }
}

/// Checks deep equality of two atomic values.
#[must_use]
pub fn atomic_eq(left: &XdmAtomic, right: &XdmAtomic) -> bool {
    compare_atomic(left, right) == Some(Ordering::Equal)
}

fn check_integer_subtype_range(target: &str, v: i128) -> Result<(), XmlXPath2Error> {
    let ok = match target {
        "integer" => true,
        "long" => v >= i128::from(i64::MIN) && v <= i128::from(i64::MAX),
        "int" => v >= i128::from(i32::MIN) && v <= i128::from(i32::MAX),
        "short" => v >= i128::from(i16::MIN) && v <= i128::from(i16::MAX),
        "byte" => v >= i128::from(i8::MIN) && v <= i128::from(i8::MAX),
        "nonNegativeInteger" => v >= 0,
        "positiveInteger" => v >= 1,
        "nonPositiveInteger" => v <= 0,
        "negativeInteger" => v <= -1,
        "unsignedLong" => v >= 0 && v <= i128::from(u64::MAX),
        "unsignedInt" => v >= 0 && v <= i128::from(u32::MAX),
        "unsignedShort" => v >= 0 && v <= i128::from(u16::MAX),
        "unsignedByte" => v >= 0 && v <= i128::from(u8::MAX),
        _ => false,
    };
    if !ok {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FORG0001",
            format!("Value out of range for xs:{target}."),
        ));
    }
    Ok(())
}

fn validate_gregorian(bt: XsdBuiltInType, trimmed: &str) -> Result<String, XmlXPath2Error> {
    bt.validate_lexical(trimmed).map_err(|_| {
        XmlXPath2Error::new(
            XmlXPath2FailureKind::DynamicError,
            "FORG0001",
            "Invalid Gregorian temporal cast.",
        )
    })?;
    Ok(trimmed.to_owned())
}

pub(crate) fn format_decimal_f64(f: f64) -> String {
    if f == 0.0 {
        return "0".to_owned();
    }
    let s = format!("{f}");
    if s.contains('.') {
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        if trimmed.is_empty() || trimmed == "-" {
            "0".to_owned()
        } else {
            trimmed.to_owned()
        }
    } else {
        s
    }
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn format_datetime(dt: &XsdDateTime) -> String {
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    );
    if dt.nanoseconds > 0 {
        let frac = format!("{:09}", dt.nanoseconds);
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    append_tz_suffix(&mut s, dt.offset_minutes);
    s
}

pub(crate) fn format_date_parts(p: ParsedDate) -> String {
    let mut s = format!("{:04}-{:02}-{:02}", p.year, p.month, p.day);
    append_tz_suffix(&mut s, p.offset_minutes);
    s
}

pub(crate) fn format_time_parts(p: ParsedTime) -> String {
    let mut s = format!("{:02}:{:02}:{:02}", p.hour, p.minute, p.second);
    if p.nanoseconds > 0 {
        let frac = format!("{:09}", p.nanoseconds);
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    append_tz_suffix(&mut s, p.offset_minutes);
    s
}

fn append_tz_suffix(s: &mut String, offset_minutes: Option<i16>) {
    if let Some(off) = offset_minutes {
        if off == 0 {
            s.push('Z');
        } else {
            let sign = if off < 0 { '-' } else { '+' };
            let abs = off.unsigned_abs();
            s.push(sign);
            s.push_str(&format!("{:02}:{:02}", abs / 60, abs % 60));
        }
    }
}

pub(crate) fn format_duration(dur: &XsdDuration) -> String {
    let mut s = String::new();
    if dur.negative {
        s.push('-');
    }
    s.push('P');
    if dur.years > 0 {
        s.push_str(&format!("{}Y", dur.years));
    }
    if dur.months > 0 {
        s.push_str(&format!("{}M", dur.months));
    }
    if dur.days > 0 {
        s.push_str(&format!("{}D", dur.days));
    }
    if dur.hours > 0 || dur.minutes > 0 || dur.seconds > 0 || dur.nanoseconds > 0 {
        s.push('T');
        if dur.hours > 0 {
            s.push_str(&format!("{}H", dur.hours));
        }
        if dur.minutes > 0 {
            s.push_str(&format!("{}M", dur.minutes));
        }
        if dur.seconds > 0 || dur.nanoseconds > 0 {
            s.push_str(&format!("{}", dur.seconds));
            if dur.nanoseconds > 0 {
                let frac = format!("{:09}", dur.nanoseconds);
                s.push('.');
                s.push_str(frac.trim_end_matches('0'));
            }
            s.push('S');
        }
    } else if dur.years == 0 && dur.months == 0 && dur.days == 0 {
        s.push_str("T0S");
    }
    s
}

pub(crate) fn format_ym_duration(total_months: i64) -> String {
    if total_months == 0 {
        return "P0M".to_owned();
    }
    let neg = total_months < 0;
    let abs = total_months.unsigned_abs();
    let years = abs / 12;
    let months = abs % 12;
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    s.push('P');
    if years > 0 {
        s.push_str(&format!("{years}Y"));
    }
    if months > 0 {
        s.push_str(&format!("{months}M"));
    }
    s
}

pub(crate) fn format_dt_duration(total_nanos: i128) -> String {
    if total_nanos == 0 {
        return "PT0S".to_owned();
    }
    let dur = dt_to_xsd_duration(total_nanos);
    format_duration(&dur)
}

pub(crate) fn xsd_duration_to_ym(d: &XsdDuration) -> i64 {
    let total = (d.years as i64)
        .saturating_mul(12)
        .saturating_add(d.months as i64);
    if d.negative { -total } else { total }
}

pub(crate) fn ym_to_xsd_duration(total_months: i64) -> XsdDuration {
    let abs = total_months.unsigned_abs();
    XsdDuration {
        negative: total_months < 0,
        years: abs / 12,
        months: abs % 12,
        days: 0,
        hours: 0,
        minutes: 0,
        seconds: 0,
        nanoseconds: 0,
    }
}

pub(crate) fn xsd_duration_to_dt_nanos(d: &XsdDuration) -> i128 {
    let secs = i128::from(d.days)
        .saturating_mul(86_400)
        .saturating_add(i128::from(d.hours).saturating_mul(3_600))
        .saturating_add(i128::from(d.minutes).saturating_mul(60))
        .saturating_add(i128::from(d.seconds));
    let total = secs
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(d.nanoseconds));
    if d.negative { -total } else { total }
}

pub(crate) fn dt_to_xsd_duration(total_nanos: i128) -> XsdDuration {
    let neg = total_nanos < 0;
    let abs = total_nanos.unsigned_abs();
    let nanos = (abs % 1_000_000_000) as u32;
    let total_secs = (abs / 1_000_000_000) as u64;
    let days = total_secs / 86_400;
    let rem = total_secs % 86_400;
    let hours = rem / 3_600;
    let rem = rem % 3_600;
    let minutes = rem / 60;
    let seconds = rem % 60;
    XsdDuration {
        negative: neg,
        years: 0,
        months: 0,
        days,
        hours,
        minutes,
        seconds,
        nanoseconds: nanos,
    }
}

pub(crate) fn parse_tz_suffix(s: &str) -> Option<(Option<i16>, usize)> {
    if s.is_empty() {
        return Some((None, 0));
    }
    if s == "Z" {
        return Some((Some(0), 1));
    }
    let bytes = s.as_bytes();
    if bytes.len() == 6 && matches!(bytes.first(), Some(b'+' | b'-')) && bytes.get(3) == Some(&b':')
    {
        let sign: i16 = if bytes.first() == Some(&b'-') { -1 } else { 1 };
        let hh: i16 = s.get(1..3)?.parse().ok()?;
        let mm: i16 = s.get(4..6)?.parse().ok()?;
        if hh > 14 || mm >= 60 || (hh == 14 && mm != 0) {
            return None;
        }
        return Some((Some(sign * (hh * 60 + mm)), 6));
    }
    None
}

pub(crate) fn parse_date_parts(s: &str) -> Option<ParsedDate> {
    let trimmed = s.trim();
    if trimmed.len() < 10 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let year: u16 = trimmed.get(0..4)?.parse().ok()?;
    let month: u8 = trimmed.get(5..7)?.parse().ok()?;
    let day: u8 = trimmed.get(8..10)?.parse().ok()?;
    if year == 0
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(i32::from(year), month)
    {
        return None;
    }
    let tz_part = trimmed.get(10..)?;
    let (offset_minutes, _) = parse_tz_suffix(tz_part)?;
    Some(ParsedDate {
        year,
        month,
        day,
        offset_minutes,
    })
}

pub(crate) fn parse_time_parts(s: &str) -> Option<ParsedTime> {
    let trimmed = s.trim();
    if trimmed.len() < 8 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(2) != Some(&b':') || bytes.get(5) != Some(&b':') {
        return None;
    }
    let hour: u8 = trimmed.get(0..2)?.parse().ok()?;
    let minute: u8 = trimmed.get(3..5)?.parse().ok()?;
    let second: u8 = trimmed.get(6..8)?.parse().ok()?;
    let mut pos = 8usize;
    let mut nanoseconds = 0u32;
    if bytes.get(pos) == Some(&b'.') {
        pos = pos.saturating_add(1);
        let frac_start = pos;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos = pos.saturating_add(1);
        }
        if pos == frac_start {
            return None;
        }
        let frac_str = trimmed.get(frac_start..pos)?;
        let mut scale = 100_000_000u32;
        for &b in frac_str.as_bytes() {
            if scale == 0 {
                break;
            }
            nanoseconds = nanoseconds.saturating_add(u32::from(b - b'0').saturating_mul(scale));
            scale /= 10;
        }
    }
    if (hour == 24 && (minute != 0 || second != 0 || nanoseconds != 0))
        || hour > 24
        || minute >= 60
        || second >= 60
    {
        return None;
    }
    let tz_part = trimmed.get(pos..)?;
    let (offset_minutes, _) = parse_tz_suffix(tz_part)?;
    Some(ParsedTime {
        hour: if hour == 24 { 0 } else { hour },
        minute,
        second,
        nanoseconds,
        offset_minutes,
    })
}

pub(crate) fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a civil date `(year, month, day)` into days since Unix epoch (`1970-01-01`).
pub(crate) fn civil_to_epoch_days(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts days since Unix epoch (`1970-01-01`) into `(year, month, day)`.
pub(crate) fn epoch_days_to_civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

pub(crate) fn datetime_to_utc_nanos(dt: &XsdDateTime, implicit_tz_minutes: i32) -> i128 {
    let days = civil_to_epoch_days(i32::from(dt.year), dt.month, dt.day);
    let tz_mins = i64::from(dt.offset_minutes.map_or(implicit_tz_minutes, i32::from));
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(dt.hour) * 3_600)
        .saturating_add(i64::from(dt.minute) * 60)
        .saturating_add(i64::from(dt.second))
        .saturating_sub(tz_mins * 60);
    i128::from(secs)
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(dt.nanoseconds))
}

pub(crate) fn utc_nanos_to_datetime(utc_nanos: i128, target_offset: Option<i16>) -> XsdDateTime {
    let off_mins = i128::from(target_offset.unwrap_or(0));
    let local_nanos = utc_nanos.saturating_add(off_mins * 60 * 1_000_000_000);
    let total_secs = local_nanos.div_euclid(1_000_000_000);
    let nanos = local_nanos.rem_euclid(1_000_000_000) as u32;
    let days = total_secs.div_euclid(86_400) as i64;
    let sec_of_day = total_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = epoch_days_to_civil(days);
    let hour = (sec_of_day / 3_600) as u8;
    let minute = ((sec_of_day % 3_600) / 60) as u8;
    let second = (sec_of_day % 60) as u8;
    XsdDateTime {
        year: year.clamp(1, 9999) as u16,
        month,
        day,
        hour,
        minute,
        second,
        nanoseconds: nanos,
        offset_minutes: target_offset,
    }
}

pub(crate) fn time_to_utc_nanos(t: &ParsedTime, implicit_tz_minutes: i32) -> i128 {
    let tz_mins = i64::from(t.offset_minutes.map_or(implicit_tz_minutes, i32::from));
    let secs =
        i64::from(t.hour) * 3_600 + i64::from(t.minute) * 60 + i64::from(t.second) - tz_mins * 60;
    i128::from(secs)
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(t.nanoseconds))
}

pub(crate) fn add_months_to_datetime(dt: &XsdDateTime, months_delta: i64) -> XsdDateTime {
    let total_m = i64::from(dt.year) * 12 + i64::from(dt.month - 1) + months_delta;
    let new_year = total_m.div_euclid(12).clamp(1, 9999) as i32;
    let new_month = (total_m.rem_euclid(12) + 1) as u8;
    let max_d = days_in_month(new_year, new_month);
    let new_day = dt.day.min(max_d);
    XsdDateTime {
        year: new_year as u16,
        month: new_month,
        day: new_day,
        hour: dt.hour,
        minute: dt.minute,
        second: dt.second,
        nanoseconds: dt.nanoseconds,
        offset_minutes: dt.offset_minutes,
    }
}
