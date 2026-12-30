//! S1000D ACT / CCT / PCT applicability tables and bounded boolean `<applic>` evaluator with
//! exact 28-digit decimal ranges, ACT/CCT domain validation, and non-backtracking bounded regex
//! pattern validation.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use regex::RegexBuilder;

use crate::error::{S1000DError, S1000DFailureKind};

const MAX_REGEX_PATTERN_LENGTH: usize = 256;
const MAX_REGEX_QUANTIFIER_BOUND: u64 = 1_024;
const MAX_APPLIC_DEPTH_CAP: usize = 1_024;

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
    /// Parses an ACT XML document from UTF-8 bytes (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        Self::parse_document(&doc)
    }

    /// Parses an ACT XML document from a parsed [`XmlDocument`].
    pub fn parse_document(doc: &XmlDocument) -> Result<Self, S1000DError> {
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
    /// Parses a CCT XML document from UTF-8 bytes (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        Self::parse_document(&doc)
    }

    /// Parses a CCT XML document from a parsed [`XmlDocument`], validating uniqueness and
    /// `condTypeRefId` resolution.
    pub fn parse_document(doc: &XmlDocument) -> Result<Self, S1000DError> {
        let mut condition_types = BTreeMap::new();
        for el in doc.root().descendants(true) {
            if el.local_name() != "condType" {
                continue;
            }
            let id = el
                .attribute("id", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_CCT_MISSING_TYPE_ID",
                        "CCT condType element is missing required id attribute.",
                    )
                })?;
            if condition_types.contains_key(id) {
                return Err(S1000DError::new(
                    S1000DFailureKind::DuplicateElement,
                    "S1000D_CCT_DUPLICATE_TYPE",
                    "Duplicate condType identifier in CCT.",
                ));
            }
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

        let mut conditions = BTreeMap::new();
        for el in doc.root().descendants(true) {
            if el.local_name() != "cond" {
                continue;
            }
            let id = el
                .attribute("id", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_CCT_MISSING_COND_ATTR",
                        "CCT cond element is missing required id attribute.",
                    )
                })?;
            let ref_id = el
                .attribute("condTypeRefId", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_CCT_MISSING_COND_ATTR",
                        "CCT cond element is missing required condTypeRefId attribute.",
                    )
                })?;
            if conditions.contains_key(id) {
                return Err(S1000DError::new(
                    S1000DFailureKind::DuplicateElement,
                    "S1000D_CCT_DUPLICATE_COND",
                    "Duplicate cond identifier in CCT.",
                ));
            }
            if !condition_types.contains_key(ref_id) {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_CCT_UNKNOWN_TYPE",
                    "CCT cond element references an unknown condType.",
                ));
            }
            conditions.insert(
                id.to_owned(),
                CctCondition {
                    id: id.to_owned(),
                    condition_type_ref_id: ref_id.to_owned(),
                },
            );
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
    /// Parses a PCT XML document from UTF-8 bytes (DTDs rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        Self::parse_document(&doc)
    }

    /// Parses a PCT XML document from a parsed [`XmlDocument`], rejecting duplicate products,
    /// duplicate assignments, and invalid property types.
    pub fn parse_document(doc: &XmlDocument) -> Result<Self, S1000DError> {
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
            if products.contains_key(id) {
                return Err(S1000DError::new(
                    S1000DFailureKind::DuplicateElement,
                    "S1000D_PCT_DUPLICATE_PRODUCT",
                    "Duplicate product identifier in PCT.",
                ));
            }
            let mut assignments = BTreeMap::new();
            for ch in el.child_elements() {
                if ch.local_name() != "assign" {
                    continue;
                }
                let ident = ch
                    .attribute("applicPropertyIdent", "")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        S1000DError::new(
                            S1000DFailureKind::MissingRequiredContent,
                            "S1000D_PCT_MISSING_ASSIGN",
                            "PCT assign element is missing applicPropertyIdent.",
                        )
                    })?;
                let type_text = ch
                    .attribute("applicPropertyType", "")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        S1000DError::new(
                            S1000DFailureKind::MissingRequiredContent,
                            "S1000D_PCT_MISSING_ASSIGN",
                            "PCT assign element is missing applicPropertyType.",
                        )
                    })?;
                let val = ch.attribute("applicPropertyValue", "").ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_PCT_MISSING_ASSIGN",
                        "PCT assign element is missing applicPropertyValue.",
                    )
                })?;
                let kind = parse_property_type(type_text)?;
                let key = (kind, ident.to_owned());
                if assignments.contains_key(&key) {
                    return Err(S1000DError::new(
                        S1000DFailureKind::DuplicateElement,
                        "S1000D_PCT_DUPLICATE_ASSIGN",
                        "Duplicate applicability assignment on PCT product.",
                    ));
                }
                assignments.insert(key, val.to_owned());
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
    /// Maximum nesting depth (default 32, max 1,024).
    pub max_depth: usize,
    /// Maximum AST nodes evaluated (default 1,024).
    pub max_nodes: usize,
    /// Maximum `|`-separated value alternates per assertion (default 256).
    pub max_value_alternates: usize,
    /// Optional ACT table validating product attribute identifiers and domains.
    pub act: Option<&'a ActTable>,
    /// Optional CCT table validating condition identifiers and domains.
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

impl ApplicabilityEvaluationOptions<'_> {
    /// Validates positive quota bounds (`max_depth` in `1..=1024`).
    pub fn validate(&self) -> Result<(), S1000DError> {
        if self.max_depth == 0
            || self.max_depth > MAX_APPLIC_DEPTH_CAP
            || self.max_nodes == 0
            || self.max_value_alternates == 0
        {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_INVALID_OPTS",
                "ApplicabilityEvaluationOptions quotas must be positive (max_depth <= 1024).",
            ));
        }
        Ok(())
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
    /// Parses an `<applic>` (or `<evaluate>` / `<assert>` / `<not>`) element into a validated
    /// [`ApplicabilityNode`] tree.
    pub fn parse_applic_element(
        applic_el: XmlElementView<'_>,
        options: &ApplicabilityEvaluationOptions<'_>,
    ) -> Result<ApplicabilityNode, S1000DError> {
        options.validate()?;
        let mut nodes = 0usize;
        if applic_el.local_name() == "applic" {
            let mut root_expr: Option<ApplicabilityNode> = None;
            for ch in applic_el.child_elements() {
                if ch.local_name() == "displayText" {
                    continue;
                }
                if matches!(ch.local_name(), "evaluate" | "assert" | "not") {
                    if root_expr.is_some() {
                        return Err(S1000DError::new(
                            S1000DFailureKind::DuplicateElement,
                            "S1000D_APPLIC_MULTIPLE_ROOTS",
                            "An applic element must contain only one root evaluation expression.",
                        ));
                    }
                    root_expr = Some(parse_node(ch, 1, &mut nodes, options)?);
                } else {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_UNKNOWN_ELEMENT",
                        "applic element contains an unsupported child element.",
                    ));
                }
            }
            root_expr.ok_or_else(|| {
                S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_EMPTY",
                    "applic element contains no evaluate or assert child.",
                )
            })
        } else {
            parse_node(applic_el, 1, &mut nodes, options)
        }
    }

    /// Evaluates `node` against explicit property assignments.
    pub fn evaluate(
        node: &ApplicabilityNode,
        assignments: &BTreeMap<(ApplicabilityPropertyType, String), String>,
        options: &ApplicabilityEvaluationOptions<'_>,
    ) -> Result<ApplicabilityEvaluationResult, S1000DError> {
        options.validate()?;
        let mut count = 0usize;
        let ok = eval_node(node, assignments, 1, &mut count, options)?;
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

fn parse_property_type(raw: &str) -> Result<ApplicabilityPropertyType, S1000DError> {
    match raw {
        "prodattr" => Ok(ApplicabilityPropertyType::ProductAttribute),
        "condition" => Ok(ApplicabilityPropertyType::Condition),
        _ => Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_APPLIC_INVALID_PROP_TYPE",
            "Unsupported applicability property type; expected 'prodattr' or 'condition'.",
        )),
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
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_APPLIC_NO_IDENT",
                        "assert element is missing applicPropertyIdent.",
                    )
                })?;
            let type_text = el
                .attribute("applicPropertyType", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_APPLIC_NO_TYPE",
                        "assert element is missing applicPropertyType.",
                    )
                })?;
            let values = el
                .attribute("applicPropertyValues", "")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::MissingRequiredContent,
                        "S1000D_APPLIC_NO_VALUES",
                        "assert element is missing applicPropertyValues.",
                    )
                })?;
            let prop_type = parse_property_type(type_text)?;
            validate_against_tables(ident, prop_type, values, options)?;
            Ok(ApplicabilityNode::Assert {
                property_ident: ident.to_owned(),
                property_type: prop_type,
                property_values: values.to_owned(),
            })
        }
        "evaluate" => {
            let op = match el.attribute("andOr", "") {
                Some("and") => ApplicabilityOperator::And,
                Some("or") => ApplicabilityOperator::Or,
                Some("not") => ApplicabilityOperator::Not,
                _ => {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_INVALID_OPERATOR",
                        "evaluate element has an invalid or missing andOr operator.",
                    ));
                }
            };
            let mut children = Vec::new();
            for ch in el.child_elements() {
                children.push(parse_node(ch, depth.saturating_add(1), nodes, options)?);
            }
            if children.is_empty() || (op == ApplicabilityOperator::Not && children.len() != 1) {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_EMPTY_GROUP",
                    "evaluate element has invalid child count for its operator.",
                ));
            }
            Ok(ApplicabilityNode::Group {
                operator: op,
                children,
            })
        }
        "not" => {
            let mut children = Vec::new();
            for ch in el.child_elements() {
                children.push(parse_node(ch, depth.saturating_add(1), nodes, options)?);
            }
            if children.len() != 1 {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_NOT_ARITY",
                    "not element must contain exactly one child predicate.",
                ));
            }
            Ok(ApplicabilityNode::Group {
                operator: ApplicabilityOperator::Not,
                children,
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
            validate_against_tables(property_ident, *property_type, property_values, options)?;
            let Some(actual) = assignments.get(&(*property_type, property_ident.clone())) else {
                return Ok(false);
            };
            matches_value_spec(actual, property_values, options.max_value_alternates)
        }
        ApplicabilityNode::Group { operator, children } => {
            if children.is_empty() {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_EMPTY_GROUP",
                    "Applicability group contains no child expressions.",
                ));
            }
            match operator {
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
                    if children.len() != 1 {
                        return Err(S1000DError::new(
                            S1000DFailureKind::InvalidApplicability,
                            "S1000D_APPLIC_NOT_ARITY",
                            "NOT operator requires exactly one child node.",
                        ));
                    }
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
            }
        }
    }
}

fn validate_against_tables(
    ident: &str,
    prop_type: ApplicabilityPropertyType,
    value_spec: &str,
    options: &ApplicabilityEvaluationOptions<'_>,
) -> Result<(), S1000DError> {
    if prop_type == ApplicabilityPropertyType::ProductAttribute
        && let Some(act) = options.act
    {
        let Some(def) = act.product_attributes.get(ident) else {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_UNKNOWN_ATTR",
                "Applicability references undefined ACT product attribute.",
            ));
        };
        validate_spec_against_domain(
            value_spec,
            &def.allowed_value_specs,
            def.value_pattern.as_deref(),
            options.max_value_alternates,
        )?;
    } else if prop_type == ApplicabilityPropertyType::Condition
        && let Some(cct) = options.cct
    {
        let Some(cond) = cct.conditions.get(ident) else {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_UNKNOWN_COND",
                "Applicability references undefined CCT condition.",
            ));
        };
        let Some(type_def) = cct.condition_types.get(&cond.condition_type_ref_id) else {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_CCT_UNKNOWN_TYPE",
                "CCT condition references an undefined condType.",
            ));
        };
        validate_spec_against_domain(
            value_spec,
            &type_def.allowed_value_specs,
            type_def.value_pattern.as_deref(),
            options.max_value_alternates,
        )?;
    }
    Ok(())
}

fn validate_spec_against_domain(
    value_spec: &str,
    allowed_specs: &[String],
    pattern: Option<&str>,
    max_alternates: usize,
) -> Result<(), S1000DError> {
    let mut alts = 0usize;
    for part in value_spec.split('|') {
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
            if high.contains('~') {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_INVALID_RANGE",
                    "Applicability range contains multiple tilde separators.",
                ));
            }
            let low_t = low.trim();
            let high_t = high.trim();
            if low_t.is_empty() || high_t.is_empty() {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_INVALID_RANGE",
                    "Applicability range is missing a bound.",
                ));
            }
            if is_numeric_syntax(low_t) || is_numeric_syntax(high_t) {
                let lo = parse_exact_decimal(low_t)?;
                let hi = parse_exact_decimal(high_t)?;
                if compare_exact_decimal(lo, hi) == Ordering::Greater {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_APPLIC_RANGE_ORDER",
                        "Applicability numeric range lower bound exceeds upper bound.",
                    ));
                }
            } else if low_t > high_t {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_RANGE_ORDER",
                    "Applicability range lower bound exceeds upper bound.",
                ));
            }
            continue;
        }

        if allowed_specs.is_empty() && pattern.is_none_or(str::is_empty) {
            continue;
        }
        if !allowed_specs.is_empty() {
            let mut ok = false;
            for allowed in allowed_specs {
                if matches_value_spec(tok, allowed, max_alternates)? {
                    ok = true;
                    break;
                }
            }
            if !ok {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_VALUE_OUT_OF_DOMAIN",
                    "Applicability assertion value is outside declared cross-reference domain.",
                ));
            }
        }
        if let Some(pat) = pattern
            && !pat.is_empty()
            && !matches_safe_regex(tok, pat)?
        {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_VALUE_PATTERN",
                "Applicability assertion value does not match declared valuePattern.",
            ));
        }
    }
    Ok(())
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
            if high.contains('~') {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_INVALID_RANGE",
                    "Applicability range contains multiple tilde separators.",
                ));
            }
            let low_t = low.trim();
            let high_t = high.trim();
            if low_t.is_empty() || high_t.is_empty() {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_INVALID_RANGE",
                    "Applicability range is missing a bound.",
                ));
            }
            if is_numeric_syntax(low_t) || is_numeric_syntax(high_t) {
                let lo = parse_exact_decimal(low_t)?;
                let hi = parse_exact_decimal(high_t)?;
                if compare_exact_decimal(lo, hi) == Ordering::Greater {
                    continue;
                }
                if let Ok(act_dec) = parse_exact_decimal(actual.trim())
                    && compare_exact_decimal(act_dec, lo) != Ordering::Less
                    && compare_exact_decimal(act_dec, hi) != Ordering::Greater
                {
                    return Ok(true);
                }
            } else if low_t <= high_t && actual >= low_t && actual <= high_t {
                return Ok(true);
            }
        } else if actual == tok {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy)]
struct ExactDecimal {
    mantissa: i128,
    scale: u32,
}

fn is_numeric_syntax(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    if body.is_empty() {
        return false;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    for b in body.bytes() {
        if b == b'.' {
            if seen_dot {
                return false;
            }
            seen_dot = true;
        } else if b.is_ascii_digit() {
            seen_digit = true;
        } else {
            return false;
        }
    }
    seen_digit
}

fn parse_exact_decimal(raw: &str) -> Result<ExactDecimal, S1000DError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_APPLIC_RANGE_PRECISION",
            "Applicability numeric value is empty.",
        ));
    }
    let (neg, body) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if body.is_empty() || body.ends_with('.') {
        return Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_APPLIC_RANGE_PRECISION",
            "Applicability numeric range value is invalid.",
        ));
    }
    let mut mantissa = 0i128;
    let mut scale = 0u32;
    let mut seen_dot = false;
    let mut saw_digit = false;
    let mut saw_nonzero = false;
    let mut sig_digits = 0usize;
    for b in body.bytes() {
        if b == b'.' {
            if seen_dot {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_RANGE_PRECISION",
                    "Applicability numeric range value has multiple decimal points.",
                ));
            }
            seen_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_RANGE_PRECISION",
                "Applicability numeric range value contains invalid characters.",
            ));
        }
        saw_digit = true;
        let d = (b - b'0') as i128;
        if d != 0 || saw_nonzero {
            saw_nonzero = true;
            sig_digits = sig_digits.saturating_add(1);
            if sig_digits > 28 {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_RANGE_PRECISION",
                    "Applicability numeric range exceeds exact 28-digit decimal precision.",
                ));
            }
        }
        if seen_dot {
            scale = scale.saturating_add(1);
            if scale > 28 {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_RANGE_PRECISION",
                    "Applicability numeric range exceeds scale 28.",
                ));
            }
        }
        mantissa = mantissa
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| {
                S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_APPLIC_RANGE_PRECISION",
                    "Applicability numeric range overflowed exact decimal representation.",
                )
            })?;
    }
    if !saw_digit {
        return Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_APPLIC_RANGE_PRECISION",
            "Applicability numeric range value has no digits.",
        ));
    }
    if neg {
        mantissa = mantissa.checked_neg().ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_APPLIC_RANGE_PRECISION",
                "Applicability numeric range overflowed exact decimal representation.",
            )
        })?;
    }
    Ok(normalize_decimal(ExactDecimal { mantissa, scale }))
}

fn normalize_decimal(mut d: ExactDecimal) -> ExactDecimal {
    if d.mantissa == 0 {
        return ExactDecimal {
            mantissa: 0,
            scale: 0,
        };
    }
    while d.scale > 0 && d.mantissa % 10 == 0 {
        d.mantissa /= 10;
        d.scale = d.scale.saturating_sub(1);
    }
    d
}

fn compare_exact_decimal(a: ExactDecimal, b: ExactDecimal) -> Ordering {
    let a = normalize_decimal(a);
    let b = normalize_decimal(b);
    if a.mantissa < 0 && b.mantissa >= 0 {
        return Ordering::Less;
    }
    if a.mantissa >= 0 && b.mantissa < 0 {
        return Ordering::Greater;
    }
    let target_scale = a.scale.max(b.scale);
    let scale_pow = |mut m: i128, by: u32| -> Option<i128> {
        for _ in 0..by {
            m = m.checked_mul(10)?;
        }
        Some(m)
    };
    if let (Some(am), Some(bm)) = (
        scale_pow(a.mantissa, target_scale.saturating_sub(a.scale)),
        scale_pow(b.mantissa, target_scale.saturating_sub(b.scale)),
    ) {
        return am.cmp(&bm);
    }
    // Fallback when scales differ wildly: compare integer parts first, then scaled fractions.
    let split = |d: ExactDecimal| -> (i128, i128) {
        let mut div = 1i128;
        for _ in 0..d.scale {
            div = div.saturating_mul(10);
        }
        (d.mantissa / div, d.mantissa % div)
    };
    let (ai, af) = split(a);
    let (bi, bf) = split(b);
    match ai.cmp(&bi) {
        Ordering::Equal => af.cmp(&bf),
        other => other,
    }
}

#[derive(Clone, Copy)]
struct RegexGroupFrame {
    branch_sum: u64,
    max_branch: u64,
    last_atom: u64,
    saved_ignore_ws: bool,
}

/// Validates and executes a bounded, non-backtracking regex pattern against `input`.
pub(crate) fn matches_safe_regex(input: &str, pattern: &str) -> Result<bool, S1000DError> {
    if pattern.len() > MAX_REGEX_PATTERN_LENGTH {
        return Err(S1000DError::new(
            S1000DFailureKind::LimitExceeded,
            "S1000D_PATTERN_TOO_LONG",
            "Regular expression pattern exceeds the maximum allowed length.",
        ));
    }
    validate_safe_regex_pattern(pattern)?;
    let anchored = format!("^(?:{pattern})$");
    let re = RegexBuilder::new(&anchored)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|_| {
            S1000DError::new(
                S1000DFailureKind::InvalidApplicability,
                "S1000D_PATTERN_INVALID",
                "Regular expression pattern is invalid or exceeded compilation limits.",
            )
        })?;
    Ok(re.is_match(input))
}

fn validate_safe_regex_pattern(pattern: &str) -> Result<(), S1000DError> {
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let mut char_class_depth = 0usize;
    let mut has_element = false;
    let mut prev_was_atom = false;
    let mut in_range = false;
    let mut expecting_closing_bracket = false;
    let mut ignore_ws = false;
    let mut group_stack = vec![RegexGroupFrame {
        branch_sum: 0,
        max_branch: 0,
        last_atom: 0,
        saved_ignore_ws: false,
    }];

    let mut i = 0usize;
    while i < len {
        let c = chars.get(i).copied().unwrap_or('\0');
        let in_char_class = char_class_depth > 0;

        if in_char_class && expecting_closing_bracket {
            if c != ']' {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_PATTERN_INVALID",
                    "Regular expression pattern contains an invalid character class subtraction.",
                ));
            }
            char_class_depth = char_class_depth.saturating_sub(1);
            if char_class_depth == 0 {
                expecting_closing_bracket = false;
                record_regex_atom(&mut group_stack, 1)?;
            }
            i = i.saturating_add(1);
            continue;
        }

        if c == '\\' {
            i = i.saturating_add(1);
            let Some(&next) = chars.get(i) else {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_PATTERN_INVALID",
                    "Regular expression pattern contains a trailing escape.",
                ));
            };
            if !in_char_class && (('1'..='9').contains(&next) || next == 'k') {
                return Err(S1000DError::new(
                    S1000DFailureKind::InvalidApplicability,
                    "S1000D_PATTERN_INVALID",
                    "Regular expression backreferences are not supported.",
                ));
            }
            let is_multi_escape = matches!(next, 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P');
            let is_anchor = !in_char_class && matches!(next, 'b' | 'B' | 'A' | 'Z' | 'z' | 'G');
            if matches!(next, 'p' | 'P') && chars.get(i.saturating_add(1)) == Some(&'{') {
                let Some(rel_close) = chars
                    .get(i.saturating_add(1)..)
                    .and_then(|s| s.iter().position(|&ch| ch == '}'))
                else {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_PATTERN_INVALID",
                        "Regular expression pattern contains an unterminated property escape.",
                    ));
                };
                i = i.saturating_add(rel_close).saturating_add(1);
            }
            if in_char_class {
                has_element = true;
                if in_range {
                    in_range = false;
                    prev_was_atom = false;
                } else {
                    prev_was_atom = !is_multi_escape;
                }
            } else if !is_anchor {
                record_regex_atom(&mut group_stack, 1)?;
            }
            i = i.saturating_add(1);
            continue;
        }

        if in_char_class {
            if c == ']' {
                if !has_element {
                    has_element = true;
                    prev_was_atom = true;
                    i = i.saturating_add(1);
                    continue;
                }
                char_class_depth = char_class_depth.saturating_sub(1);
                if char_class_depth > 0 {
                    expecting_closing_bracket = true;
                } else {
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                    record_regex_atom(&mut group_stack, 1)?;
                }
                i = i.saturating_add(1);
                continue;
            }
            if c == '-' && !in_range {
                if has_element && chars.get(i.saturating_add(1)) == Some(&'[') {
                    char_class_depth = char_class_depth.saturating_add(1);
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                    i = i.saturating_add(2);
                    if chars.get(i) == Some(&'^') {
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                if prev_was_atom && chars.get(i.saturating_add(1)) != Some(&']') {
                    in_range = true;
                    prev_was_atom = false;
                    i = i.saturating_add(1);
                    continue;
                }
            }
            has_element = true;
            if in_range {
                in_range = false;
                prev_was_atom = false;
            } else {
                prev_was_atom = true;
            }
            i = i.saturating_add(1);
            continue;
        }

        if ignore_ws {
            if c == '#' {
                while i < len && chars.get(i) != Some(&'\n') {
                    i = i.saturating_add(1);
                }
                i = i.saturating_add(1);
                continue;
            }
            if c.is_whitespace() {
                i = i.saturating_add(1);
                continue;
            }
        }

        match c {
            '[' => {
                char_class_depth = 1;
                has_element = false;
                prev_was_atom = false;
                in_range = false;
                expecting_closing_bracket = false;
                i = i.saturating_add(1);
                if chars.get(i) == Some(&'^') {
                    i = i.saturating_add(1);
                }
                continue;
            }
            '(' => {
                if chars.get(i.saturating_add(1)) == Some(&'?') {
                    let Some(&kind) = chars.get(i.saturating_add(2)) else {
                        return Err(S1000DError::new(
                            S1000DFailureKind::InvalidApplicability,
                            "S1000D_PATTERN_INVALID",
                            "Regular expression contains an incomplete group construct.",
                        ));
                    };
                    if matches!(kind, '=' | '!' | '>' | '(') {
                        return Err(S1000DError::new(
                            S1000DFailureKind::InvalidApplicability,
                            "S1000D_PATTERN_INVALID",
                            "Regular expression contains an unsupported lookaround or group construct.",
                        ));
                    }
                    if kind == '<' {
                        if matches!(chars.get(i.saturating_add(3)), Some('=' | '!')) {
                            return Err(S1000DError::new(
                                S1000DFailureKind::InvalidApplicability,
                                "S1000D_PATTERN_INVALID",
                                "Regular expression lookbehind constructs are not supported.",
                            ));
                        }
                        let Some(rel_close) = chars
                            .get(i.saturating_add(3)..)
                            .and_then(|s| s.iter().position(|&ch| ch == '>'))
                        else {
                            return Err(S1000DError::new(
                                S1000DFailureKind::InvalidApplicability,
                                "S1000D_PATTERN_INVALID",
                                "Regular expression contains an unterminated named group.",
                            ));
                        };
                        group_stack.push(RegexGroupFrame {
                            branch_sum: 0,
                            max_branch: 0,
                            last_atom: 0,
                            saved_ignore_ws: ignore_ws,
                        });
                        i = i.saturating_add(4).saturating_add(rel_close);
                        continue;
                    }
                    if kind == '#' {
                        let Some(rel_close) = chars
                            .get(i.saturating_add(3)..)
                            .and_then(|s| s.iter().position(|&ch| ch == ')'))
                        else {
                            return Err(S1000DError::new(
                                S1000DFailureKind::InvalidApplicability,
                                "S1000D_PATTERN_INVALID",
                                "Regular expression contains an unterminated comment.",
                            ));
                        };
                        i = i.saturating_add(4).saturating_add(rel_close);
                        continue;
                    }
                    let mut opt_pos = i.saturating_add(2);
                    let mut next_ignore_ws = ignore_ws;
                    let mut neg = false;
                    while let Some(&oc) = chars.get(opt_pos) {
                        match oc {
                            '-' => neg = true,
                            '+' => neg = false,
                            'i' | 'I' | 'm' | 'M' | 's' | 'S' | 'u' | 'U' => {}
                            'x' | 'X' => next_ignore_ws = !neg,
                            _ => break,
                        }
                        opt_pos = opt_pos.saturating_add(1);
                    }
                    match chars.get(opt_pos) {
                        Some(')') => {
                            ignore_ws = next_ignore_ws;
                            i = opt_pos.saturating_add(1);
                            continue;
                        }
                        Some(':') => {
                            group_stack.push(RegexGroupFrame {
                                branch_sum: 0,
                                max_branch: 0,
                                last_atom: 0,
                                saved_ignore_ws: ignore_ws,
                            });
                            ignore_ws = next_ignore_ws;
                            i = opt_pos.saturating_add(1);
                            continue;
                        }
                        _ => {
                            return Err(S1000DError::new(
                                S1000DFailureKind::InvalidApplicability,
                                "S1000D_PATTERN_INVALID",
                                "Regular expression contains an unsupported inline option construct.",
                            ));
                        }
                    }
                }
                group_stack.push(RegexGroupFrame {
                    branch_sum: 0,
                    max_branch: 0,
                    last_atom: 0,
                    saved_ignore_ws: ignore_ws,
                });
            }
            ')' => {
                if group_stack.len() <= 1 {
                    return Err(S1000DError::new(
                        S1000DFailureKind::InvalidApplicability,
                        "S1000D_PATTERN_INVALID",
                        "Regular expression contains unbalanced parentheses.",
                    ));
                }
                if let Some(closed) = group_stack.pop() {
                    ignore_ws = closed.saved_ignore_ws;
                    let group_cost = closed.max_branch.max(closed.branch_sum).max(1);
                    record_regex_atom(&mut group_stack, group_cost)?;
                }
            }
            '|' => {
                if let Some(cur) = group_stack.last_mut() {
                    if cur.branch_sum > cur.max_branch {
                        cur.max_branch = cur.branch_sum;
                    }
                    cur.branch_sum = 0;
                    cur.last_atom = 0;
                }
            }
            '^' | '$' | '?' | '*' | '+' => {}
            '{' => {
                let mut pos = i.saturating_add(1);
                if let Some(min_bound) = parse_quantifier_num(&chars, &mut pos) {
                    let mut exceeded = min_bound > MAX_REGEX_QUANTIFIER_BOUND;
                    let mut eff_bound = min_bound;
                    let mut valid_quant = true;
                    if chars.get(pos) == Some(&',') {
                        pos = pos.saturating_add(1);
                        if chars.get(pos) != Some(&'}') {
                            if let Some(max_bound) = parse_quantifier_num(&chars, &mut pos) {
                                if max_bound > MAX_REGEX_QUANTIFIER_BOUND {
                                    exceeded = true;
                                }
                                if max_bound > eff_bound {
                                    eff_bound = max_bound;
                                }
                            } else {
                                valid_quant = false;
                            }
                        }
                    }
                    if valid_quant && chars.get(pos) == Some(&'}') {
                        if exceeded {
                            return Err(S1000DError::new(
                                S1000DFailureKind::LimitExceeded,
                                "S1000D_PATTERN_QUANTIFIER_LIMIT",
                                "Regular expression quantifier bound exceeds maximum allowed limit.",
                            ));
                        }
                        apply_regex_quantifier(&mut group_stack, eff_bound.max(1))?;
                        i = pos.saturating_add(1);
                        continue;
                    }
                }
                record_regex_atom(&mut group_stack, 1)?;
            }
            _ => {
                record_regex_atom(&mut group_stack, 1)?;
            }
        }
        i = i.saturating_add(1);
    }

    if char_class_depth != 0 || group_stack.len() != 1 {
        return Err(S1000DError::new(
            S1000DFailureKind::InvalidApplicability,
            "S1000D_PATTERN_INVALID",
            "Regular expression contains unbalanced brackets or parentheses.",
        ));
    }
    Ok(())
}

fn parse_quantifier_num(chars: &[char], pos: &mut usize) -> Option<u64> {
    let start = *pos;
    let mut val = 0u64;
    while let Some(&c) = chars.get(*pos) {
        if !c.is_ascii_digit() {
            break;
        }
        let d = (c as u64).saturating_sub('0' as u64);
        if val <= MAX_REGEX_QUANTIFIER_BOUND {
            val = val.saturating_mul(10).saturating_add(d);
        }
        *pos = pos.saturating_add(1);
    }
    (*pos > start).then_some(val)
}

fn record_regex_atom(stack: &mut [RegexGroupFrame], atom_cost: u64) -> Result<(), S1000DError> {
    if let Some(frame) = stack.last_mut() {
        frame.last_atom = atom_cost;
        frame.branch_sum = frame.branch_sum.saturating_add(atom_cost);
        if frame.branch_sum > MAX_REGEX_QUANTIFIER_BOUND {
            return Err(S1000DError::new(
                S1000DFailureKind::LimitExceeded,
                "S1000D_PATTERN_QUANTIFIER_LIMIT",
                "Regular expression quantifier bound exceeds maximum allowed limit.",
            ));
        }
    }
    Ok(())
}

fn apply_regex_quantifier(stack: &mut [RegexGroupFrame], bound: u64) -> Result<(), S1000DError> {
    if let Some(frame) = stack.last_mut() {
        let prev = if frame.last_atom > 0 {
            frame.last_atom
        } else {
            1
        };
        let multiplied = prev.saturating_mul(bound);
        let base_without_prev = if frame.last_atom > 0 {
            frame.branch_sum.saturating_sub(frame.last_atom)
        } else {
            frame.branch_sum
        };
        let next_sum = base_without_prev.saturating_add(multiplied);
        if multiplied > MAX_REGEX_QUANTIFIER_BOUND || next_sum > MAX_REGEX_QUANTIFIER_BOUND {
            return Err(S1000DError::new(
                S1000DFailureKind::LimitExceeded,
                "S1000D_PATTERN_QUANTIFIER_LIMIT",
                "Regular expression quantifier bound exceeds maximum allowed limit.",
            ));
        }
        frame.last_atom = multiplied;
        frame.branch_sum = next_sum;
    }
    Ok(())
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
