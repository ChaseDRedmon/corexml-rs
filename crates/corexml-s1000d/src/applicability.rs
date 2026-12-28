//! S1000D ACT / CCT / PCT applicability tables and bounded boolean `<applic>` evaluator.

use std::collections::BTreeMap;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{S1000DError, S1000DFailureKind};

/// S1000D applicability property category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ApplicabilityPropertyType {
    /// Product attribute (`prodattr`).
    ProductAttribute,
    /// Condition (`condition`).
    Condition,
}

/// Boolean combinator in an `<applic>` expression tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicabilityOperator {
    /// Logical AND.
    And,
    /// Logical OR.
    Or,
    /// Logical NOT (single child).
    Not,
}

/// Node in a parsed S1000D `<applic>` expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicabilityNode {
    /// Leaf assertion checking a property against single value, `low~high` range, or `|` list.
    Assert {
        /// Property identifier (`applicPropertyIdent`).
        property_ident: String,
        /// Property category (`prodattr` or `condition`).
        property_type: ApplicabilityPropertyType,
        /// Value specification (`applicPropertyValues`).
        property_values: String,
    },
    /// Boolean combinator group.
    Group {
        /// Operator (`and`, `or`, `not`).
        operator: ApplicabilityOperator,
        /// Child expression nodes.
        children: Vec<ApplicabilityNode>,
    },
}

/// Product attribute definition in an ACT table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActPropertyDefinition {
    /// Attribute identifier.
    pub id: String,
    /// Allowed value specifications.
    pub allowed_value_specs: Vec<String>,
    /// Optional value pattern string.
    pub value_pattern: Option<String>,
}

/// Parsed Applicability Cross-reference Table (ACT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActTable {
    /// Registered product attributes keyed by ID.
    pub product_attributes: BTreeMap<String, ActPropertyDefinition>,
}

impl ActTable {
    /// Parses an ACT XML document (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        let mut attrs = BTreeMap::new();
        for el in doc.root().descendants(true) {
            if el.local_name() != "productAttribute" {
                continue;
            }
            let id = el
                .attribute("id", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_ACT_MISSING_ID",
                        "ACT productAttribute element is missing required id attribute.",
                    )
                })?;
            if attrs.contains_key(id) {
                return Err(S1000DError::new(
                    S1000DFailureKind::DuplicateElement,
                    "S1000D_ACT_DUPLICATE_ATTR",
                    "Duplicate productAttribute identifier in ACT.",
                ));
            }
            let mut allowed = Vec::new();
            for ch in el.child_elements() {
                if ch.local_name() == "enumeration"
                    && let Some(vals) = ch.attribute("applicPropertyValues", "")
                    && !vals.is_empty()
                {
                    allowed.push(vals.to_owned());
                }
            }
            attrs.insert(
                id.to_owned(),
                ActPropertyDefinition {
                    id: id.to_owned(),
                    allowed_value_specs: allowed,
                    value_pattern: el.attribute("valuePattern", "").map(str::to_owned),
                },
            );
        }
        Ok(Self {
            product_attributes: attrs,
        })
    }
}

/// Condition type definition in a CCT table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctConditionType {
    /// Condition type ID.
    pub id: String,
    /// Allowed value specs.
    pub allowed_value_specs: Vec<String>,
    /// Optional value pattern.
    pub value_pattern: Option<String>,
}

/// Condition declaration in a CCT table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctCondition {
    /// Condition ID.
    pub id: String,
    /// Referenced condition type ID.
    pub condition_type_ref_id: String,
}

/// Parsed Conditions Cross-reference Table (CCT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CctTable {
    /// Condition types keyed by ID.
    pub condition_types: BTreeMap<String, CctConditionType>,
    /// Conditions keyed by ID.
    pub conditions: BTreeMap<String, CctCondition>,
}

impl CctTable {
    /// Parses a CCT XML document (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        let mut condition_types = BTreeMap::new();
        let mut conditions = BTreeMap::new();
        for el in doc.root().descendants(true) {
            match el.local_name() {
                "condType" => {
                    let id = el
                        .attribute("id", "")
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            S1000DError::new(
                                S1000DFailureKind::MissingRequiredContent,
                                "S1000D_CCT_MISSING_ID",
                                "CCT condType element is missing required id attribute.",
                            )
                        })?;
                    let mut allowed = Vec::new();
                    for ch in el.child_elements() {
                        if ch.local_name() == "enumeration"
                            && let Some(v) = ch.attribute("applicPropertyValues", "")
                            && !v.is_empty()
                        {
                            allowed.push(v.to_owned());
                        }
                    }
                    condition_types.insert(
                        id.to_owned(),
                        CctConditionType {
                            id: id.to_owned(),
                            allowed_value_specs: allowed,
                            value_pattern: el.attribute("valuePattern", "").map(str::to_owned),
                        },
                    );
                }
                "cond" => {
                    if let (Some(id), Some(ref_id)) =
                        (el.attribute("id", ""), el.attribute("condTypeRefId", ""))
                    {
                        conditions.insert(
                            id.to_owned(),
                            CctCondition {
                                id: id.to_owned(),
                                condition_type_ref_id: ref_id.to_owned(),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            condition_types,
            conditions,
        })
    }
}

/// Product configuration entry inside a PCT table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PctProduct {
    /// Product ID.
    pub id: String,
    /// Property assignments `(type, ident) -> value`.
    pub assignments: BTreeMap<(ApplicabilityPropertyType, String), String>,
}

/// Parsed Product Cross-reference Table (PCT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PctTable {
    /// Products keyed by ID.
    pub products: BTreeMap<String, PctProduct>,
}

impl PctTable {
    /// Parses a PCT XML document (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        let mut products = BTreeMap::new();
        for el in doc.root().descendants(true) {
            if el.local_name() != "product" {
                continue;
            }
            let id = el
                .attribute("id", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_PCT_MISSING_ID",
                        "PCT product element is missing id attribute.",
                    )
                })?;
            let mut assignments = BTreeMap::new();
            for ch in el.child_elements() {
                if ch.local_name() == "assign"
                    && let (Some(ident), Some(val)) = (
                        ch.attribute("applicPropertyIdent", ""),
                        ch.attribute("applicPropertyValue", ""),
                    )
                {
                    let kind = match ch.attribute("applicPropertyType", "") {
                        Some("condition") => ApplicabilityPropertyType::Condition,
                        _ => ApplicabilityPropertyType::ProductAttribute,
                    };
                    assignments.insert((kind, ident.to_owned()), val.to_owned());
                }
            }
            products.insert(
                id.to_owned(),
                PctProduct {
                    id: id.to_owned(),
                    assignments,
                },
            );
        }
        Ok(Self { products })
    }
}

/// Quotas and optional ACT/CCT validation tables for `<applic>` evaluation.
#[derive(Debug, Clone)]
pub struct ApplicabilityEvaluationOptions<'a> {
    /// Maximum nesting depth (default 32).
    pub max_depth: usize,
    /// Maximum AST nodes evaluated (default 1,024).
    pub max_nodes: usize,
    /// Maximum `|`-separated value alternates per assertion (default 256).
    pub max_value_alternates: usize,
    /// Optional ACT table validating product attribute identifiers.
    pub act: Option<&'a ActTable>,
    /// Optional CCT table validating condition identifiers.
    pub cct: Option<&'a CctTable>,
}

impl Default for ApplicabilityEvaluationOptions<'_> {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_nodes: 1_024,
            max_value_alternates: 256,
            act: None,
            cct: None,
        }
    }
}

/// Result returned by [`ApplicabilityEvaluator::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplicabilityEvaluationResult {
    /// Whether the expression evaluated to applicable.
    pub is_applicable: bool,
    /// Total expression nodes evaluated.
    pub nodes_evaluated: usize,
}

/// Bounded S1000D `<applic>` parser and evaluator.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApplicabilityEvaluator;

impl ApplicabilityEvaluator {
    /// Parses an `<applic>` (or `<evaluate>` / `<assert>`) element into an [`ApplicabilityNode`].
    pub fn parse_applic_element(
        applic_el: XmlElementView<'_>,
        options: &ApplicabilityEvaluationOptions<'_>,
    ) -> Result<ApplicabilityNode, S1000DError> {
        let mut nodes = 0usize;
        if applic_el.local_name() == "applic" {
            let child = applic_el
                .child_elements()
                .find(|c| matches!(c.local_name(), "evaluate" | "assert" | "not"))
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_EMPTY",
                        "applic element contains no evaluate or assert child.",
                    )
                })?;
            parse_node(child, 0, &mut nodes, options)
        } else {
            parse_node(applic_el, 0, &mut nodes, options)
        }
    }

    /// Evaluates `node` against explicit property assignments.
    pub fn evaluate(
        node: &ApplicabilityNode,
        assignments: &BTreeMap<(ApplicabilityPropertyType, String), String>,
        options: &ApplicabilityEvaluationOptions<'_>,
    ) -> Result<ApplicabilityEvaluationResult, S1000DError> {
        let mut count = 0usize;
        let ok = eval_node(node, assignments, 0, &mut count, options)?;
        Ok(ApplicabilityEvaluationResult {
            is_applicable: ok,
            nodes_evaluated: count,
        })
    }

    /// Evaluates `node` against a [`PctProduct`] entry.
    pub fn evaluate_product(
        node: &ApplicabilityNode,
        product: &PctProduct,
        options: &ApplicabilityEvaluationOptions<'_>,
    ) -> Result<ApplicabilityEvaluationResult, S1000DError> {
        Self::evaluate(node, &product.assignments, options)
    }
}

fn parse_node(
    el: XmlElementView<'_>,
    depth: usize,
    nodes: &mut usize,
    options: &ApplicabilityEvaluationOptions<'_>,
) -> Result<ApplicabilityNode, S1000DError> {
    if depth > options.max_depth {
        return Err(S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_APPLIC_DEPTH",
            "Applicability expression exceeded max_depth.",
        ));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > options.max_nodes {
        return Err(S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_APPLIC_NODES",
            "Applicability expression exceeded max_nodes.",
        ));
    }
    match el.local_name() {
        "assert" => {
            let ident = el
                .attribute("applicPropertyIdent", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_NO_IDENT",
                        "assert element is missing applicPropertyIdent.",
                    )
                })?;
            let values = el
                .attribute("applicPropertyValues", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_NO_VALUES",
                        "assert element is missing applicPropertyValues.",
                    )
                })?;
            let prop_type = match el.attribute("applicPropertyType", "") {
                Some("condition") => ApplicabilityPropertyType::Condition,
                _ => ApplicabilityPropertyType::ProductAttribute,
            };
            Ok(ApplicabilityNode::Assert {
                property_ident: ident.to_owned(),
                property_type: prop_type,
                property_values: values.to_owned(),
            })
        }
        "evaluate" => {
            let op = match el.attribute("andOr", "") {
                Some("or") => ApplicabilityOperator::Or,
                Some("not") => ApplicabilityOperator::Not,
                _ => ApplicabilityOperator::And,
            };
            let mut children = Vec::new();
            for ch in el.child_elements() {
                if matches!(ch.local_name(), "evaluate" | "assert" | "not") {
                    children.push(parse_node(ch, depth.saturating_add(1), nodes, options)?);
                }
            }
            if children.is_empty() {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_EMPTY_GROUP",
                    "evaluate element contains no child predicates.",
                ));
            }
            Ok(ApplicabilityNode::Group {
                operator: op,
                children,
            })
        }
        "not" => {
            let ch = el
                .child_elements()
                .find(|c| matches!(c.local_name(), "evaluate" | "assert" | "not"))
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_EMPTY_NOT",
                        "not element requires one child predicate.",
                    )
                })?;
            Ok(ApplicabilityNode::Group {
                operator: ApplicabilityOperator::Not,
                children: vec![parse_node(ch, depth.saturating_add(1), nodes, options)?],
            })
        }
        _ => Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_APPLIC_BAD_NODE",
            "Unsupported applicability element.",
        )),
    }
}

fn eval_node(
    node: &ApplicabilityNode,
    assignments: &BTreeMap<(ApplicabilityPropertyType, String), String>,
    depth: usize,
    count: &mut usize,
    options: &ApplicabilityEvaluationOptions<'_>,
) -> Result<bool, S1000DError> {
    if depth > options.max_depth {
        return Err(S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_APPLIC_DEPTH",
            "Applicability evaluation exceeded max_depth.",
        ));
    }
    *count = count.saturating_add(1);
    if *count > options.max_nodes {
        return Err(S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_APPLIC_NODES",
            "Applicability evaluation exceeded max_nodes.",
        ));
    }

    match node {
        ApplicabilityNode::Assert {
            property_ident,
            property_type,
            property_values,
        } => {
            if *property_type == ApplicabilityPropertyType::ProductAttribute
                && let Some(act) = options.act
                && !act.product_attributes.contains_key(property_ident)
            {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_UNKNOWN_ATTR",
                    "Applicability references undefined ACT product attribute.",
                ));
            }
            if *property_type == ApplicabilityPropertyType::Condition
                && let Some(cct) = options.cct
                && !cct.conditions.contains_key(property_ident)
            {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_UNKNOWN_COND",
                    "Applicability references undefined CCT condition.",
                ));
            }
            let Some(actual) = assignments.get(&(*property_type, property_ident.clone())) else {
                return Ok(false);
            };
            matches_value_spec(actual, property_values, options.max_value_alternates)
        }
        ApplicabilityNode::Group { operator, children } => match operator {
            ApplicabilityOperator::And => {
                for ch in children {
                    if !eval_node(ch, assignments, depth.saturating_add(1), count, options)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            ApplicabilityOperator::Or => {
                for ch in children {
                    if eval_node(ch, assignments, depth.saturating_add(1), count, options)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            ApplicabilityOperator::Not => {
                let Some(first) = children.first() else {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_EMPTY_NOT",
                        "NOT operator requires a child node.",
                    ));
                };
                Ok(!eval_node(
                    first,
                    assignments,
                    depth.saturating_add(1),
                    count,
                    options,
                )?)
            }
        },
    }
}

pub(crate) fn matches_value_spec(
    actual: &str,
    spec: &str,
    max_alternates: usize,
) -> Result<bool, S1000DError> {
    let mut alts = 0usize;
    for part in spec.split('|') {
        alts = alts.saturating_add(1);
        if alts > max_alternates {
            return Err(S1000DError::new(
                S1000DFailureKind::LimitExceeded,
                "S1000D_APPLIC_ALTERNATES",
                "Applicability value list exceeded max_value_alternates.",
            ));
        }
        let tok = part.trim();
        if let Some((low, high)) = tok.split_once('~') {
            let low_t = low.trim();
            let high_t = high.trim();
            if let (Ok(a), Ok(lo), Ok(hi)) = (
                actual.parse::<i128>(),
                low_t.parse::<i128>(),
                high_t.parse::<i128>(),
            ) {
                if (lo..=hi).contains(&a) {
                    return Ok(true);
                }
            } else if actual >= low_t && actual <= high_t {
                return Ok(true);
            }
        } else if actual == tok {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn parse_xml_safe(utf8_xml: &[u8]) -> Result<XmlDocument, S1000DError> {
    let opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            allow_dtd: false,
            max_depth: 64,
            ..Utf8XmlReaderOptions::default()
        },
        ..XmlDocumentOptions::default()
    };
    XmlDocument::parse(utf8_xml, opts).map_err(|e| {
        let kind = if e.kind == XmlProcessingFailureKind::DtdProhibited {
            S1000DFailureKind::DtdProhibited
        } else {
            S1000DFailureKind::InvalidXml
        };
        S1000DError::new(kind, "S1000D_XML_INVALID", e.to_string())
    })
}
