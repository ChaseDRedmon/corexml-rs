//! XBRL Dimensions 1.0 (XDT) schema builder and hypercube validator.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::dts::XbrlDts;
use crate::error::{
    ARCROLE_ALL, ARCROLE_DIMENSION_DEFAULT, ARCROLE_DIMENSION_DOMAIN, ARCROLE_DOMAIN_MEMBER,
    ARCROLE_HYPERCUBE_DIMENSION, ARCROLE_NOT_ALL,
};
use crate::model::{XbrlExpandedName, XbrlInstance};

/// Explicit or typed XBRL Dimensions 1.0 dimension definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdtDimensionDefinition {
    /// Dimension expanded name.
    pub name: XbrlExpandedName,
    /// `true` for typed dimensions; `false` for explicit dimensions.
    pub is_typed: bool,
    /// Allowed explicit members (for explicit dimensions with `dimension-domain` arcs).
    pub allowed_members: Option<HashSet<XbrlExpandedName>>,
    /// Optional default explicit member (`dimension-default`).
    pub default_member: Option<XbrlExpandedName>,
    /// Optional typed domain element name (`xbrldt:typedDomainRef`).
    pub typed_domain_element: Option<XbrlExpandedName>,
}

/// XBRL Dimensions 1.0 hypercube (table definition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdtHypercube {
    /// Hypercube expanded name.
    pub name: XbrlExpandedName,
    /// Whether `xbrldt:closed="true"`.
    pub closed: bool,
    /// Dimensions attached to this hypercube.
    pub dimensions: Vec<XbrlExpandedName>,
}

/// Links a primary item concept to an `all` or `notAll` hypercube.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdtPrimaryItemRule {
    /// Primary item concept.
    pub concept: XbrlExpandedName,
    /// `true` for `all` hypercube; `false` for `notAll`.
    pub is_all: bool,
    /// Context container (`"segment"` or `"scenario"`).
    pub context_element: String,
    /// Attached hypercube definition.
    pub hypercube: XdtHypercube,
}

/// Single XDT 1.0 dimension validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdtValidationFinding {
    /// Diagnostic code.
    pub code: &'static str,
    /// Context ID.
    pub context_id: String,
    /// Optional fact concept name.
    pub fact_name: Option<XbrlExpandedName>,
    /// Optional dimension name.
    pub dimension: Option<XbrlExpandedName>,
    /// Human-readable message.
    pub message: String,
}

/// Outcome of [`XdtDimensionValidator::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdtValidationResult {
    /// `true` when zero findings occurred.
    pub is_valid: bool,
    /// Recorded dimension findings.
    pub findings: Vec<XdtValidationFinding>,
}

/// Compiled XBRL Dimensions 1.0 definitions.
#[derive(Debug, Clone)]
pub struct XdtSchema {
    /// Declared dimensions indexed by expanded name.
    pub dimensions: BTreeMap<XbrlExpandedName, XdtDimensionDefinition>,
    /// Declared hypercubes indexed by expanded name.
    pub hypercubes: BTreeMap<XbrlExpandedName, XdtHypercube>,
    /// `all` / `notAll` primary item rules.
    pub primary_item_rules: Vec<XdtPrimaryItemRule>,
}

impl XdtSchema {
    /// Compiles an [`XdtSchema`] from the effective non-prohibited definition arcs in `dts`.
    #[must_use]
    pub fn from_dts(dts: &XbrlDts) -> Self {
        let mut dims: BTreeMap<XbrlExpandedName, XdtDimensionDefinition> = BTreeMap::new();
        let mut allowed_map: HashMap<XbrlExpandedName, HashSet<XbrlExpandedName>> = HashMap::new();
        let mut default_map: HashMap<XbrlExpandedName, XbrlExpandedName> = HashMap::new();
        let mut domain_to_dim: HashMap<XbrlExpandedName, Vec<XbrlExpandedName>> = HashMap::new();
        let mut domain_children: HashMap<XbrlExpandedName, Vec<XbrlExpandedName>> = HashMap::new();
        let mut hc_dims: HashMap<XbrlExpandedName, HashSet<XbrlExpandedName>> = HashMap::new();
        let mut raw_primary: Vec<(XbrlExpandedName, bool, String, bool, XbrlExpandedName)> =
            Vec::new();

        let mut concept_by_id: HashMap<String, XbrlExpandedName> = HashMap::new();
        for info in dts.concepts.values() {
            if let Some(id) = &info.schema_id {
                concept_by_id
                    .entry(id.clone())
                    .or_insert_with(|| info.name.clone());
            }
        }
        for info in dts.concepts.values() {
            if let Some(td_ref) = &info.typed_domain_ref {
                let dom_elem = resolve_concept_href(dts, &concept_by_id, td_ref);
                dims.insert(
                    info.name.clone(),
                    XdtDimensionDefinition {
                        name: info.name.clone(),
                        is_typed: true,
                        allowed_members: None,
                        default_member: None,
                        typed_domain_element: Some(dom_elem),
                    },
                );
            }
        }

        for arc in &dts.effective_definition_arcs {
            let from_name = resolve_concept_href(dts, &concept_by_id, &arc.from_href);
            let to_name = resolve_concept_href(dts, &concept_by_id, &arc.to_href);
            match arc.arcrole.as_str() {
                ARCROLE_HYPERCUBE_DIMENSION => {
                    hc_dims
                        .entry(from_name)
                        .or_default()
                        .insert(to_name.clone());
                    dims.entry(to_name.clone()).or_insert_with(|| {
                        let info = dts.get_concept(&to_name);
                        let is_typed = info
                            .and_then(|i| i.typed_domain_ref.as_deref())
                            .is_some_and(|s| !s.is_empty());
                        let typed_dom = info
                            .and_then(|i| i.typed_domain_ref.as_deref())
                            .map(|r| resolve_concept_href(dts, &concept_by_id, r));
                        XdtDimensionDefinition {
                            name: to_name,
                            is_typed,
                            allowed_members: None,
                            default_member: None,
                            typed_domain_element: typed_dom,
                        }
                    });
                }
                ARCROLE_ALL => {
                    raw_primary.push((
                        from_name,
                        true,
                        arc.context_element
                            .clone()
                            .unwrap_or_else(|| "segment".to_owned()),
                        arc.closed,
                        to_name,
                    ));
                }
                ARCROLE_NOT_ALL => {
                    raw_primary.push((
                        from_name,
                        false,
                        arc.context_element
                            .clone()
                            .unwrap_or_else(|| "segment".to_owned()),
                        arc.closed,
                        to_name,
                    ));
                }
                ARCROLE_DIMENSION_DOMAIN => {
                    allowed_map
                        .entry(from_name.clone())
                        .or_default()
                        .insert(to_name.clone());
                    domain_to_dim.entry(to_name).or_default().push(from_name);
                }
                ARCROLE_DOMAIN_MEMBER => {
                    domain_children.entry(from_name).or_default().push(to_name);
                }
                ARCROLE_DIMENSION_DEFAULT => {
                    default_map.insert(from_name, to_name);
                }
                _ => {}
            }
        }

        // Expand domain-member hierarchies transitively with cycle guard.
        for (domain_root, dim_list) in domain_to_dim {
            let mut stack = vec![domain_root];
            let mut visited = HashSet::new();
            while let Some(curr) = stack.pop() {
                if !visited.insert(curr.clone()) {
                    continue;
                }
                for dim in &dim_list {
                    allowed_map
                        .entry(dim.clone())
                        .or_default()
                        .insert(curr.clone());
                }
                if let Some(kids) = domain_children.get(&curr) {
                    for k in kids {
                        stack.push(k.clone());
                    }
                }
            }
        }

        for (dim_name, members) in allowed_map {
            if let Some(def) = dims.get_mut(&dim_name) {
                def.allowed_members = Some(members);
            } else {
                dims.insert(
                    dim_name.clone(),
                    XdtDimensionDefinition {
                        name: dim_name,
                        is_typed: false,
                        allowed_members: Some(members),
                        default_member: None,
                        typed_domain_element: None,
                    },
                );
            }
        }
        for (dim_name, default_mem) in default_map {
            if let Some(def) = dims.get_mut(&dim_name) {
                def.default_member = Some(default_mem);
            } else {
                dims.insert(
                    dim_name.clone(),
                    XdtDimensionDefinition {
                        name: dim_name,
                        is_typed: false,
                        allowed_members: None,
                        default_member: Some(default_mem),
                        typed_domain_element: None,
                    },
                );
            }
        }

        let mut hypercubes = BTreeMap::new();
        let mut primary_item_rules = Vec::with_capacity(raw_primary.len());
        for (concept, is_all, context_element, closed, hc_name) in raw_primary {
            let mut dim_list: Vec<XbrlExpandedName> = hc_dims
                .get(&hc_name)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            dim_list.sort();
            let hc = XdtHypercube {
                name: hc_name.clone(),
                closed,
                dimensions: dim_list,
            };
            hypercubes.insert(hc_name, hc.clone());
            primary_item_rules.push(XdtPrimaryItemRule {
                concept,
                is_all,
                context_element,
                hypercube: hc,
            });
        }

        Self {
            dimensions: dims,
            hypercubes,
            primary_item_rules,
        }
    }
}

fn resolve_concept_href(
    dts: &XbrlDts,
    concept_by_id: &HashMap<String, XbrlExpandedName>,
    href: &str,
) -> XbrlExpandedName {
    let frag = href.split_once('#').map_or(href, |(_, f)| f);
    if let Some(exact) = concept_by_id.get(frag) {
        return exact.clone();
    }
    for key in dts.concepts.keys() {
        if key.local_name == frag || frag.ends_with(&format!("_{}", key.local_name)) {
            return key.clone();
        }
    }
    let local = frag.split_once('_').map_or(frag, |(_, rest)| rest);
    XbrlExpandedName::new("", local)
}

/// XBRL Dimensions 1.0 validator.
#[derive(Debug, Clone, Copy)]
pub struct XdtDimensionValidator;

impl XdtDimensionValidator {
    /// Validates `instance` contexts and facts against `schema`.
    #[must_use]
    pub fn validate(instance: &XbrlInstance, schema: &XdtSchema) -> XdtValidationResult {
        let mut findings = Vec::new();

        for ctx in instance.contexts.values() {
            let mut seen_dims = HashSet::new();
            for member in ctx.all_dimensions() {
                if !seen_dims.insert(member.dimension.clone()) {
                    findings.push(XdtValidationFinding {
                        code: "XDT_DUP_DIM",
                        context_id: ctx.id.clone(),
                        fact_name: None,
                        dimension: Some(member.dimension.clone()),
                        message: "Context repeats the same dimension.".to_owned(),
                    });
                    continue;
                }
                let Some(def) = schema.dimensions.get(&member.dimension) else {
                    findings.push(XdtValidationFinding {
                        code: "XDT_UNKNOWN_DIM",
                        context_id: ctx.id.clone(),
                        fact_name: None,
                        dimension: Some(member.dimension.clone()),
                        message: "Dimension is not declared in XDT schema.".to_owned(),
                    });
                    continue;
                };
                if def.is_typed != member.is_typed {
                    findings.push(XdtValidationFinding {
                        code: "XDT_KIND_MISMATCH",
                        context_id: ctx.id.clone(),
                        fact_name: None,
                        dimension: Some(member.dimension.clone()),
                        message: "Explicit/typed dimension kind mismatch.".to_owned(),
                    });
                    continue;
                }
                if !member.is_typed {
                    if let (Some(allowed), Some(exp)) =
                        (&def.allowed_members, &member.explicit_member)
                        && !allowed.contains(exp)
                    {
                        findings.push(XdtValidationFinding {
                            code: "XDT_INVALID_MEMBER",
                            context_id: ctx.id.clone(),
                            fact_name: None,
                            dimension: Some(member.dimension.clone()),
                            message: "Explicit member is outside the dimension domain.".to_owned(),
                        });
                    }
                } else {
                    let elem_local = member
                        .typed_member_element_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if elem_local.is_none() {
                        findings.push(XdtValidationFinding {
                            code: "XDT_INVALID_TYPED_DOMAIN",
                            context_id: ctx.id.clone(),
                            fact_name: None,
                            dimension: Some(member.dimension.clone()),
                            message: "Typed member is missing required domain wrapper element."
                                .to_owned(),
                        });
                    } else if let Some(expected_dom) = &def.typed_domain_element {
                        let local_ok = elem_local == Some(expected_dom.local_name.as_str());
                        let ns_ok = expected_dom.namespace_uri.is_empty()
                            || member.typed_member_namespace_uri.as_deref()
                                == Some(expected_dom.namespace_uri.as_str());
                        if !local_ok || !ns_ok {
                            findings.push(XdtValidationFinding {
                                code: "XDT_INVALID_TYPED_DOMAIN",
                                context_id: ctx.id.clone(),
                                fact_name: None,
                                dimension: Some(member.dimension.clone()),
                                message: "Typed member wrapper element does not match typedDomainRef name or namespace."
                                    .to_owned(),
                            });
                        }
                    }
                }
            }
        }

        // Validate facts against applicable all / notAll hypercubes.
        for fact in &instance.facts {
            let Some(ctx_ref) = &fact.context_ref else {
                continue;
            };
            let Some(ctx) = instance.contexts.get(ctx_ref) else {
                continue;
            };
            let applicable: Vec<&XdtPrimaryItemRule> = schema
                .primary_item_rules
                .iter()
                .filter(|r| r.concept == fact.name)
                .collect();
            if applicable.is_empty() {
                continue;
            }

            let all_rules: Vec<&XdtPrimaryItemRule> =
                applicable.iter().copied().filter(|r| r.is_all).collect();
            let not_all_rules: Vec<&XdtPrimaryItemRule> =
                applicable.iter().copied().filter(|r| !r.is_all).collect();

            if !all_rules.is_empty() {
                let mut best_failure: Option<Vec<XdtValidationFinding>> = None;
                let mut any_satisfied = false;
                for rule in all_rules {
                    let rule_findings = evaluate_hypercube_rule(ctx, fact, rule, schema);
                    if rule_findings.is_empty() {
                        any_satisfied = true;
                        break;
                    }
                    let replace = best_failure
                        .as_ref()
                        .is_none_or(|prev| rule_findings.len() < prev.len());
                    if replace {
                        best_failure = Some(rule_findings);
                    }
                }
                if !any_satisfied && let Some(best) = best_failure {
                    findings.extend(best);
                }
            }

            for rule in not_all_rules {
                if evaluate_hypercube_rule(ctx, fact, rule, schema).is_empty() {
                    findings.push(XdtValidationFinding {
                        code: "XDT_NOT_ALL_FORBIDDEN",
                        context_id: ctx.id.clone(),
                        fact_name: Some(fact.name.clone()),
                        dimension: rule.hypercube.dimensions.first().cloned(),
                        message: "Context matches forbidden notAll hypercube.".to_owned(),
                    });
                }
            }
        }

        XdtValidationResult {
            is_valid: findings.is_empty(),
            findings,
        }
    }
}

fn evaluate_hypercube_rule(
    ctx: &crate::model::XbrlContext,
    fact: &crate::model::XbrlFact,
    rule: &XdtPrimaryItemRule,
    schema: &XdtSchema,
) -> Vec<XdtValidationFinding> {
    let mut rule_findings = Vec::new();
    let is_scenario = rule.context_element.eq_ignore_ascii_case("scenario");
    let (target_dims, other_dims): (HashSet<&XbrlExpandedName>, HashSet<&XbrlExpandedName>) =
        if is_scenario {
            (
                ctx.scenario_dimensions
                    .iter()
                    .map(|d| &d.dimension)
                    .collect(),
                ctx.entity
                    .segment_dimensions
                    .iter()
                    .map(|d| &d.dimension)
                    .collect(),
            )
        } else {
            (
                ctx.entity
                    .segment_dimensions
                    .iter()
                    .map(|d| &d.dimension)
                    .collect(),
                ctx.scenario_dimensions
                    .iter()
                    .map(|d| &d.dimension)
                    .collect(),
            )
        };
    let hc_dims: HashSet<&XbrlExpandedName> = rule.hypercube.dimensions.iter().collect();

    for d in &other_dims {
        if hc_dims.contains(d) {
            rule_findings.push(XdtValidationFinding {
                code: "XDT_WRONG_CONTEXT_ELEMENT",
                context_id: ctx.id.clone(),
                fact_name: Some(fact.name.clone()),
                dimension: Some((*d).clone()),
                message: format!(
                    "Dimension appears in wrong context container; hypercube requires '{}'.",
                    rule.context_element
                ),
            });
        }
    }

    if rule.hypercube.closed {
        for d in &target_dims {
            if !hc_dims.contains(d) {
                rule_findings.push(XdtValidationFinding {
                    code: "XDT_CLOSED_HC_EXTRA_DIM",
                    context_id: ctx.id.clone(),
                    fact_name: Some(fact.name.clone()),
                    dimension: Some((*d).clone()),
                    message: "Closed hypercube forbids undeclared dimension.".to_owned(),
                });
            }
        }
    }

    for req_dim in &rule.hypercube.dimensions {
        let has_default = schema
            .dimensions
            .get(req_dim)
            .and_then(|d| d.default_member.as_ref())
            .is_some();
        if !target_dims.contains(req_dim) && !has_default && !other_dims.contains(req_dim) {
            rule_findings.push(XdtValidationFinding {
                code: "XDT_MISSING_DIM",
                context_id: ctx.id.clone(),
                fact_name: Some(fact.name.clone()),
                dimension: Some(req_dim.clone()),
                message: "Required hypercube dimension missing with no default.".to_owned(),
            });
        }
    }

    rule_findings
}
