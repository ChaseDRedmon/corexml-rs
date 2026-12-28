//! W3C XPath 1.0 value representation and exact §4 type conversion semantics.

use corexml_core::{ScrubbedString, is_xml_whitespace};

use crate::document::{XmlXPathDocument, XmlXPathNodeRef};
use crate::error::{XmlXPathError, XmlXPathFailureKind};
use crate::options::XmlXPathExecutionBudget;

/// Discriminated XPath 1.0 runtime value.
#[derive(Debug, Clone)]
pub enum XmlXPathValue {
    /// XPath boolean value.
    Boolean(bool),
    /// XPath IEEE-754 double-precision number.
    Number(f64),
    /// XPath string stored in a zero-on-drop [`ScrubbedString`].
    String(ScrubbedString),
    /// Deduplicated document-order node-set.
    NodeSet(Vec<XmlXPathNodeRef>),
}

impl PartialEq for XmlXPathValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Boolean(a), Self::Boolean(b)) => a == b,
            (Self::Number(a), Self::Number(b)) => a.to_bits() == b.to_bits(),
            (Self::String(a), Self::String(b)) => a.as_str() == b.as_str(),
            (Self::NodeSet(a), Self::NodeSet(b)) => a == b,
            _ => false,
        }
    }
}

impl XmlXPathValue {
    /// Creates a string value from a borrowed `&str` stored in a [`ScrubbedString`].
    #[must_use]
    pub fn from_string(s: &str) -> Self {
        let mut buf = ScrubbedString::with_capacity(s.len());
        buf.push_str(s);
        Self::String(buf)
    }

    /// Creates a normalized (deduplicated, document-order sorted) node-set value.
    #[must_use]
    pub fn from_node_set(mut nodes: Vec<XmlXPathNodeRef>) -> Self {
        nodes.sort_unstable();
        nodes.dedup();
        Self::NodeSet(nodes)
    }

    /// Creates a singleton node-set value containing `node`.
    #[must_use]
    pub fn from_node(node: XmlXPathNodeRef) -> Self {
        Self::NodeSet(vec![node])
    }

    /// Converts this value to a boolean per W3C XPath 1.0 §4.3.
    #[must_use]
    pub fn as_boolean(&self) -> bool {
        match self {
            Self::Boolean(b) => *b,
            Self::Number(n) => !n.is_nan() && *n != 0.0,
            Self::String(s) => !s.is_empty(),
            Self::NodeSet(nodes) => !nodes.is_empty(),
        }
    }

    /// Converts this value to a string per W3C XPath 1.0 §4.2, enforcing string quotas.
    pub fn as_string(
        &self,
        doc: &XmlXPathDocument<'_>,
        budget: &XmlXPathExecutionBudget,
        max_string_length: usize,
    ) -> Result<ScrubbedString, XmlXPathError> {
        match self {
            Self::Boolean(b) => {
                let s = if *b { "true" } else { "false" };
                checked_str(s, budget, max_string_length)
            }
            Self::Number(n) => {
                let formatted = number_to_xpath_string(*n);
                checked_str(&formatted, budget, max_string_length)
            }
            Self::String(s) => checked_str(s.as_str(), budget, max_string_length),
            Self::NodeSet(nodes) => match nodes.first().copied() {
                Some(first) => doc.string_value(first, budget, max_string_length),
                None => Ok(ScrubbedString::new()),
            },
        }
    }

    /// Converts this value to an IEEE-754 number per W3C XPath 1.0 §4.4.
    pub fn as_number(
        &self,
        doc: &XmlXPathDocument<'_>,
        budget: &XmlXPathExecutionBudget,
        max_string_length: usize,
    ) -> Result<f64, XmlXPathError> {
        match self {
            Self::Boolean(b) => Ok(if *b { 1.0 } else { 0.0 }),
            Self::Number(n) => Ok(*n),
            Self::String(s) => Ok(xpath_string_to_number(s.as_str())),
            Self::NodeSet(_) => {
                let s = self.as_string(doc, budget, max_string_length)?;
                Ok(xpath_string_to_number(s.as_str()))
            }
        }
    }

    /// Extracts the underlying node-set slice, returning `InvalidType` for non-node-set values.
    pub fn as_node_set(&self) -> Result<&[XmlXPathNodeRef], XmlXPathError> {
        match self {
            Self::NodeSet(nodes) => Ok(nodes.as_slice()),
            _ => Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidType,
                "CXML_XPATH_EXPECTED_NODESET",
                "Expected an XPath node-set value.",
            )),
        }
    }
}

fn checked_str(
    s: &str,
    budget: &XmlXPathExecutionBudget,
    max_string_length: usize,
) -> Result<ScrubbedString, XmlXPathError> {
    if s.len() > max_string_length {
        return Err(XmlXPathError::new(
            XmlXPathFailureKind::LimitExceeded,
            "CXML_XPATH_LIMIT_STRING_LENGTH",
            "Materialized XPath string exceeded max_string_length.",
        ));
    }
    budget.charge_string_chars(s.len() as u64)?;
    let mut out = ScrubbedString::with_capacity(s.len());
    out.push_str(s);
    Ok(out)
}

/// Formats an IEEE-754 `f64` strictly per W3C XPath 1.0 §4.2 (no scientific notation, `-0.0` -> `"0"`).
#[must_use]
pub fn number_to_xpath_string(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_owned();
    }
    if n == 0.0 {
        return "0".to_owned();
    }
    if n.is_infinite() {
        return if n.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        };
    }
    // Rust's Display for f64 already emits exact decimal digits without scientific notation
    // (never `e`/`E`) and trims redundant trailing fractional zeroes.
    format!("{n}")
}

/// Parses a string into an IEEE-754 `f64` strictly per W3C XPath 1.0 §4.4:
/// optional XML whitespace, optional `-`, ASCII digits/decimal point; rejects `+`, `e`/`E`, `NaN`, `Infinity`.
#[must_use]
pub fn xpath_string_to_number(raw: &str) -> f64 {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && bytes.get(start).is_some_and(|&b| is_xml_whitespace(b)) {
        start = start.saturating_add(1);
    }
    let mut end = bytes.len();
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|&b| is_xml_whitespace(b))
    {
        end = end.saturating_sub(1);
    }
    let Some(trimmed) = raw.get(start..end) else {
        return f64::NAN;
    };
    if trimmed.is_empty() {
        return f64::NAN;
    }

    let body = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if body.is_empty() {
        return f64::NAN;
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in body.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return f64::NAN;
        }
    }
    if !saw_digit {
        return f64::NAN;
    }

    trimmed.parse::<f64>().unwrap_or(f64::NAN)
}

/// W3C XPath 1.0 §4.4 `round(x)`:
/// returns the integer closest to `x` (breaking `.5` ties toward `+Infinity`), preserving
/// `NaN`, `±Infinity`, and returning `-0.0` for values in `[-0.5, -0.0]`.
#[must_use]
pub fn xpath_round(n: f64) -> f64 {
    if n.is_nan() || n.is_infinite() || n == 0.0 {
        return n;
    }
    if (-0.5..-0.0).contains(&n) {
        return -0.0;
    }
    (n + 0.5).floor()
}
