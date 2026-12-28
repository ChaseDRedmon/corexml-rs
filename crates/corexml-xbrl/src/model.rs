//! XBRL 2.1 instance data model preserving exact decimal values (`XbrlDecimal`).

use std::collections::BTreeMap;

use crate::error::XbrlDecimal;

/// Qualified expanded XML name (`namespace_uri`, `local_name`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XbrlExpandedName {
    /// Namespace URI (empty string when unqualified).
    pub namespace_uri: String,
    /// Local element/attribute name.
    pub local_name: String,
}

impl XbrlExpandedName {
    /// Creates a new expanded name.
    #[must_use]
    pub fn new(namespace_uri: impl Into<String>, local_name: impl Into<String>) -> Self {
        Self {
            namespace_uri: namespace_uri.into(),
            local_name: local_name.into(),
        }
    }
}

/// Identifies the period shape of an XBRL context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XbrlPeriodKind {
    /// Point-in-time instant period.
    Instant,
    /// Bounded start/end duration period.
    Duration,
    /// Unbounded forever period.
    Forever,
}

/// Period element of an XBRL context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlPeriod {
    /// Period kind.
    pub kind: XbrlPeriodKind,
    /// Instant date/datetime string (for `Instant`).
    pub instant: Option<String>,
    /// Start date/datetime string (for `Duration`).
    pub start_date: Option<String>,
    /// End date/datetime string (for `Duration`).
    pub end_date: Option<String>,
}

impl XbrlPeriod {
    /// Formats this period as an OIM 1.0 period string.
    #[must_use]
    pub fn to_oim_string(&self) -> String {
        match self.kind {
            XbrlPeriodKind::Instant => self.instant.clone().unwrap_or_default(),
            XbrlPeriodKind::Duration => format!(
                "{}/{}",
                self.start_date.as_deref().unwrap_or(""),
                self.end_date.as_deref().unwrap_or("")
            ),
            XbrlPeriodKind::Forever => "forever".to_owned(),
        }
    }
}

/// Explicit or typed dimension member inside an XBRL context segment or scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlDimensionMember {
    /// Dimension expanded name.
    pub dimension: XbrlExpandedName,
    /// `true` for typed dimensions; `false` for explicit dimensions.
    pub is_typed: bool,
    /// Explicit member expanded name (when `!is_typed`).
    pub explicit_member: Option<XbrlExpandedName>,
    /// Typed domain element local name (when `is_typed`).
    pub typed_member_element_name: Option<String>,
    /// Typed domain element text value (when `is_typed`).
    pub typed_member_value: Option<String>,
    /// Typed domain element namespace URI (when `is_typed`).
    pub typed_member_namespace_uri: Option<String>,
}

/// Entity element of an XBRL context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlEntity {
    /// Identifier `@scheme` URI.
    pub scheme: String,
    /// Identifier value.
    pub identifier: String,
    /// Segment dimensions (`xbrli:segment`).
    pub segment_dimensions: Vec<XbrlDimensionMember>,
}

/// XBRL 2.1 context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlContext {
    /// Unique context `id`.
    pub id: String,
    /// Entity metadata + segment dimensions.
    pub entity: XbrlEntity,
    /// Context period.
    pub period: XbrlPeriod,
    /// Scenario dimensions (`xbrli:scenario`).
    pub scenario_dimensions: Vec<XbrlDimensionMember>,
}

impl XbrlContext {
    /// Iterates over all segment and scenario dimensions in document order.
    pub fn all_dimensions(&self) -> impl Iterator<Item = &XbrlDimensionMember> {
        self.entity
            .segment_dimensions
            .iter()
            .chain(self.scenario_dimensions.iter())
    }
}

/// XBRL 2.1 unit (simple measure list or numerator/denominator divide).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlUnit {
    /// Unique unit `id`.
    pub id: String,
    /// Simple or numerator measures.
    pub numerator_measures: Vec<XbrlExpandedName>,
    /// Denominator measures (non-empty for `xbrli:divide`).
    pub denominator_measures: Vec<XbrlExpandedName>,
}

impl XbrlUnit {
    /// Returns `true` if this unit is a divide unit.
    #[must_use]
    pub fn is_divide(&self) -> bool {
        !self.denominator_measures.is_empty()
    }
}

/// Classifies an XBRL fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XbrlFactKind {
    /// Numeric item fact with exact lexical + [`XbrlDecimal`] preservation.
    Numeric,
    /// Non-numeric item fact.
    NonNumeric,
    /// Tuple grouping fact.
    Tuple,
}

/// XBRL fact preserving exact lexical text and optional [`XbrlDecimal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlFact {
    /// Optional fact `id`.
    pub id: Option<String>,
    /// Concept expanded name.
    pub name: XbrlExpandedName,
    /// Fact kind.
    pub kind: XbrlFactKind,
    /// Optional `contextRef`.
    pub context_ref: Option<String>,
    /// Optional `unitRef`.
    pub unit_ref: Option<String>,
    /// Optional `decimals`.
    pub decimals: Option<String>,
    /// Optional `precision`.
    pub precision: Option<String>,
    /// Exact raw lexical value string.
    pub raw_value: String,
    /// Exact decimal value when numeric and non-nil.
    pub decimal_value: Option<XbrlDecimal>,
    /// Whether `xsi:nil="true"`.
    pub is_nil: bool,
    /// Optional `xml:lang`.
    pub language: Option<String>,
    /// Whether `ix:nonNumeric/@escape="true"`.
    pub is_escaped: bool,
    /// Linked footnote IDs.
    pub footnote_refs: Vec<String>,
    /// Optional enclosing tuple ID.
    pub parent_tuple_id: Option<String>,
}

/// XBRL footnote resource linked to one or more facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlFootnote {
    /// Footnote `id`.
    pub id: String,
    /// Optional `xml:lang`.
    pub language: Option<String>,
    /// Optional role URI.
    pub role: Option<String>,
    /// Text body.
    pub text: String,
}

/// Parsed XBRL 2.1 or Inline XBRL 1.1 instance report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbrlInstance {
    /// Declared `link:schemaRef` href values.
    pub schema_refs: Vec<String>,
    /// Declared `link:linkbaseRef` href values.
    pub linkbase_refs: Vec<String>,
    /// Contexts keyed by ID (deterministic ordering).
    pub contexts: BTreeMap<String, XbrlContext>,
    /// Units keyed by ID (deterministic ordering).
    pub units: BTreeMap<String, XbrlUnit>,
    /// Extracted facts in document order.
    pub facts: Vec<XbrlFact>,
    /// Footnotes keyed by ID (deterministic ordering).
    pub footnotes: BTreeMap<String, XbrlFootnote>,
    /// Observed prefix-to-namespace URI map.
    pub namespaces: BTreeMap<String, String>,
}
