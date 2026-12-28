//! XPath 2.0 / 3.1 XDM (XQuery and XPath Data Model) atomic values, items, and sequences.

use std::cmp::Ordering;

use corexml_core::{
    ScrubbedString, XsdDateTime, XsdDuration, parse_xsd_bool, parse_xsd_datetime,
    parse_xsd_duration,
};
use corexml_xpath::{
    XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeRef, number_to_xpath_string,
    xpath_string_to_number,
};

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};

/// Typed atomic value in the XDM value space.
#[derive(Debug, Clone)]
pub enum XdmAtomic {
    /// `xs:string`.
    String(ScrubbedString),
    /// `xs:untypedAtomic` (auto-promoted in comparisons/arithmetic).
    UntypedAtomic(ScrubbedString),
    /// `xs:boolean`.
    Boolean(bool),
    /// `xs:integer` (bounded `i128`).
    Integer(i128),
    /// `xs:decimal` (lexical form retained; evaluated via checked `f64` for arithmetic/ordering).
    Decimal(String),
    /// `xs:double` (IEEE-754 binary64).
    Double(f64),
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
    /// `xs:date` (`YYYY-MM-DD`).
    Date(String),
    /// `xs:time` (`HH:MM:SS(.f)?(Z|±HH:MM)?`).
    Time(String),
    /// `xs:duration`.
    Duration(XsdDuration),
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
            Self::Double(f) => number_to_xpath_string(*f),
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
        }
    }

    /// Converts this atomic value to `f64` when numeric or untyped/string-parseable.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(i) => Some(*i as f64),
            Self::Decimal(d) => d.trim().parse::<f64>().ok(),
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

    /// Returns `true` when this value is `xs:integer`, `xs:decimal`, or `xs:double`.
    #[must_use]
    pub const fn is_numeric(&self) -> bool {
        matches!(self, Self::Integer(_) | Self::Decimal(_) | Self::Double(_))
    }

    /// Casts this atomic value to the named XSD built-in type local name.
    pub fn cast_to(&self, target_local: &str) -> Result<Self, XmlXPath2Error> {
        let s = self.to_string_value();
        let trimmed = s.trim();
        match target_local {
            "string" => Ok(Self::string(&s)),
            "untypedAtomic" => Ok(Self::untyped(&s)),
            "boolean" => match self {
                Self::Boolean(b) => Ok(Self::Boolean(*b)),
                Self::Integer(i) => Ok(Self::Boolean(*i != 0)),
                Self::Double(f) => Ok(Self::Boolean(*f != 0.0 && !f.is_nan())),
                _ => parse_xsd_bool(trimmed).map(Self::Boolean).map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:boolean.",
                    )
                }),
            },
            "integer" | "int" | "long" | "short" | "byte" | "nonNegativeInteger"
            | "positiveInteger" | "unsignedInt" | "unsignedLong" => match self {
                Self::Integer(i) => Ok(Self::Integer(*i)),
                Self::Boolean(b) => Ok(Self::Integer(i128::from(*b))),
                Self::Double(f) if f.is_finite() => Ok(Self::Integer(f.trunc() as i128)),
                _ => {
                    let parsed = trimmed.parse::<i128>().map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:integer.",
                        )
                    })?;
                    Ok(Self::Integer(parsed))
                }
            },
            "decimal" => match self {
                Self::Decimal(d) => Ok(Self::Decimal(d.clone())),
                Self::Integer(i) => Ok(Self::Decimal(i.to_string())),
                Self::Boolean(b) => Ok(Self::Decimal(if *b { "1" } else { "0" }.to_owned())),
                _ => {
                    let f = trimmed.parse::<f64>().map_err(|_| {
                        XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "Invalid cast to xs:decimal.",
                        )
                    })?;
                    if !f.is_finite() {
                        return Err(XmlXPath2Error::new(
                            XmlXPath2FailureKind::DynamicError,
                            "FORG0001",
                            "xs:decimal cannot represent NaN or INF.",
                        ));
                    }
                    Ok(Self::Decimal(trimmed.to_owned()))
                }
            },
            "double" | "float" => match self {
                Self::Double(f) => Ok(Self::Double(*f)),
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
            "dateTime" => parse_xsd_datetime(trimmed)
                .map(Self::DateTime)
                .map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:dateTime.",
                    )
                }),
            "date" => {
                if is_valid_date_lexeme(trimmed) {
                    Ok(Self::Date(trimmed.to_owned()))
                } else {
                    Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:date.",
                    ))
                }
            }
            "time" => {
                if is_valid_time_lexeme(trimmed) {
                    Ok(Self::Time(trimmed.to_owned()))
                } else {
                    Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:time.",
                    ))
                }
            }
            "duration" | "yearMonthDuration" | "dayTimeDuration" => parse_xsd_duration(trimmed)
                .map(Self::Duration)
                .map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::DynamicError,
                        "FORG0001",
                        "Invalid cast to xs:duration.",
                    )
                }),
            _ => Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::TypeError,
                "XPST0051",
                "Unknown target XSD atomic type in cast expression.",
            )),
        }
    }

    /// Returns `true` when this atomic value matches `target_local` under `instance of`.
    #[must_use]
    pub fn matches_type_name(&self, target_local: &str) -> bool {
        match target_local {
            "anyAtomicType" => true,
            "string" => matches!(self, Self::String(_)),
            "untypedAtomic" => matches!(self, Self::UntypedAtomic(_)),
            "boolean" => matches!(self, Self::Boolean(_)),
            "integer" | "int" | "long" | "short" | "byte" => matches!(self, Self::Integer(_)),
            "decimal" => matches!(self, Self::Decimal(_) | Self::Integer(_)),
            "double" | "float" => matches!(self, Self::Double(_)),
            "numeric" => self.is_numeric(),
            "QName" => matches!(self, Self::QName { .. }),
            "dateTime" => matches!(self, Self::DateTime(_)),
            "date" => matches!(self, Self::Date(_)),
            "time" => matches!(self, Self::Time(_)),
            "duration" => matches!(self, Self::Duration(_)),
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
            XdmItem::Atomic(XdmAtomic::Integer(i)) => Ok(*i != 0),
            XdmItem::Atomic(XdmAtomic::Decimal(d)) => {
                Ok(d.parse::<f64>().is_ok_and(|f| f != 0.0 && !f.is_nan()))
            }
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

/// Compares two atomic values according to XPath 2.0 ordering rules.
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
            XdmAtomic::String(_) | XdmAtomic::UntypedAtomic(_),
            XdmAtomic::String(_) | XdmAtomic::UntypedAtomic(_),
        ) => Some(left.to_string_value().cmp(&right.to_string_value())),
        (XdmAtomic::Date(a), XdmAtomic::Date(b)) => Some(a.cmp(b)),
        (XdmAtomic::Time(a), XdmAtomic::Time(b)) => Some(a.cmp(b)),
        (XdmAtomic::DateTime(_), XdmAtomic::DateTime(_)) => {
            Some(left.to_string_value().cmp(&right.to_string_value()))
        }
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

fn format_datetime(dt: &XsdDateTime) -> String {
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    );
    if dt.nanoseconds > 0 {
        let frac = format!("{:09}", dt.nanoseconds);
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    if let Some(off) = dt.offset_minutes {
        if off == 0 {
            s.push('Z');
        } else {
            let sign = if off < 0 { '-' } else { '+' };
            let abs = off.unsigned_abs();
            s.push(sign);
            s.push_str(&format!("{:02}:{:02}", abs / 60, abs % 60));
        }
    }
    s
}

fn format_duration(dur: &XsdDuration) -> String {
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

fn is_valid_date_lexeme(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(0..4)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
        && b.get(5..7)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
        && b.get(8..10)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
}

fn is_valid_time_lexeme(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 8
        && b.get(2) == Some(&b':')
        && b.get(5) == Some(&b':')
        && b.get(0..2)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
        && b.get(3..5)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
        && b.get(6..8)
            .is_some_and(|x| x.iter().all(u8::is_ascii_digit))
}
