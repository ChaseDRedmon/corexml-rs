//! Layered S1000D BREX (`brexDmRef`) validator over `corexml-xpath` (1.0), `corexml-xpath2`
//! (2.0), and optional companion `corexml-schematron` with DTD, XSLT, external-href, and
//! safe-regex quantifier prohibition.

use std::collections::HashSet;

use corexml_dom::{XmlDocument, XmlElementView};
use corexml_linking::XLINK_NS;
use corexml_schematron::{SchematronSchema, SchematronSeverity, SchematronValidationOptions};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathOptions,
};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};

use crate::applicability::{matches_safe_regex, matches_value_spec, parse_xml_safe};
use crate::csdb::is_disallowed_external_or_traversing_href;
use crate::error::{S1000DDiagnostic, S1000DError, S1000DFailureKind};
use crate::identifiers::{DmcCode, DmcParser};

/// Selects the XPath engine used to evaluate BREX `objectPath` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BrexXPathVersion {
    /// Evaluates rules using XPath 2.0 (default, supporting XPath 1.0 and 2.0 paths).
    #[default]
    Auto,
    /// Evaluates rules strictly using XPath 1.0.
    XPath1,
    /// Evaluates rules strictly using XPath 2.0.
    XPath2,
}

/// Form of an S1000D BREX `<objectValue>` constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrexObjectValueForm {
    /// Exact single value match.
    SingleValue,
    /// Tilde-delimited (`low~high`) exact decimal or ordinal range.
    Range,
    /// Bounded non-backtracking regular expression pattern.
    Pattern,
}

/// Single `<objectValue>` constraint inside a BREX rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrexObjectValueRule {
    /// Value, range, or regex pattern string.
    pub value_allowed: String,
    /// Interpretation form.
    pub value_form: BrexObjectValueForm,
}

/// Single `<structureObjectRule>` parsed from a BREX data module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrexRule {
    /// XPath `objectPath` expression.
    pub object_path: String,
    /// `0` = prohibited, `1` = allowed (value-constrained if `allowed_values` non-empty), `2` = required.
    pub allowed_object_flag: u8,
    /// Optional value constraints.
    pub allowed_values: Vec<BrexObjectValueRule>,
    /// Optional human-readable usage note.
    pub object_use: Option<String>,
    /// Optional per-rule XPath version override.
    pub xpath_version_override: Option<BrexXPathVersion>,
}

/// Parsed S1000D BREX data module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrexDocument {
    /// Optional DMC of this BREX module.
    pub module_code: Option<DmcCode>,
    /// Optional parent `<brexDmRef>` DMC.
    pub parent_brex_dm_ref: Option<DmcCode>,
    /// Parsed structure object rules.
    pub rules: Vec<BrexRule>,
    /// Default XPath version for this document.
    pub default_xpath_version: BrexXPathVersion,
}

impl BrexDocument {
    /// Parses a BREX XML document from UTF-8 bytes (DTDs and XSLT bindings rejected).
    pub fn parse(utf8_xml: &[u8]) -> Result<Self, S1000DError> {
        let doc = parse_xml_safe(utf8_xml)?;
        Self::parse_document(&doc)
    }

    /// Parses a BREX XML document from an already-parsed [`XmlDocument`].
    pub fn parse_document(doc: &XmlDocument) -> Result<Self, S1000DError> {
        let root = doc.root();
        reject_xslt(root)?;
        let module_code = try_extract_self_dmc(root)?;
        let parent_brex_dm_ref = extract_brex_dm_ref(root)?;

        let default_xpath_version = match root.attribute("queryBinding", "") {
            Some(qb) if !qb.is_empty() => parse_query_binding(qb)?,
            _ => BrexXPathVersion::Auto,
        };

        let mut rules = Vec::new();
        for rule_el in root.descendants(true) {
            if rule_el.local_name() != "structureObjectRule" {
                continue;
            }
            let mut object_path: Option<String> = None;
            let mut allowed_flag = 1u8;
            let mut object_use = None;
            let mut version_override = None;
            let mut allowed_values = Vec::new();

            for ch in rule_el.child_elements() {
                match ch.local_name() {
                    "objectPath" => {
                        if object_path.is_some() {
                            return Err(S1000DError::new(
                                S1000DFailureKind::DuplicateElement,
                                "S1000D_BREX_DUP_PATH",
                                "BREX structureObjectRule must contain only one objectPath.",
                            ));
                        }
                        allowed_flag = match ch.attribute("allowedObjectFlag", "") {
                            None | Some("1") => 1,
                            Some("0") => 0,
                            Some("2") => 2,
                            _ => {
                                return Err(S1000DError::new(
                                    S1000DFailureKind::InvalidXml,
                                    "S1000D_BREX_INVALID_FLAG",
                                    "allowedObjectFlag must be 0, 1, or 2.",
                                ));
                            }
                        };
                        if let Some(qb) = ch.attribute("queryBinding", "")
                            && !qb.is_empty()
                        {
                            version_override = Some(parse_query_binding(qb)?);
                        }
                        let owned = ch.inner_text();
                        let trimmed = owned.as_str().trim();
                        if trimmed.is_empty() {
                            return Err(S1000DError::new(
                                S1000DFailureKind::MissingRequiredContent,
                                "S1000D_BREX_EMPTY_PATH",
                                "BREX objectPath element must not be empty.",
                            ));
                        }
                        object_path = Some(trimmed.to_owned());
                    }
                    "objectUse" => {
                        object_use = Some(ch.inner_text().as_str().trim().to_owned());
                    }
                    "objectValue" => {
                        let val = ch
                            .attribute("valueAllowed", "")
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                S1000DError::new(
                                    S1000DFailureKind::MissingRequiredContent,
                                    "S1000D_BREX_EMPTY_VALUE",
                                    "BREX objectValue is missing valueAllowed.",
                                )
                            })?;
                        let form = match ch.attribute("valueForm", "") {
                            None | Some("single") => BrexObjectValueForm::SingleValue,
                            Some("range") => BrexObjectValueForm::Range,
                            Some("pattern") => BrexObjectValueForm::Pattern,
                            _ => {
                                return Err(S1000DError::new(
                                    S1000DFailureKind::InvalidXml,
                                    "S1000D_BREX_INVALID_FORM",
                                    "BREX objectValue valueForm must be single, range, or pattern.",
                                ));
                            }
                        };
                        allowed_values.push(BrexObjectValueRule {
                            value_allowed: val.to_owned(),
                            value_form: form,
                        });
                    }
                    _ => {}
                }
            }

            let Some(path) = object_path else {
                return Err(S1000DError::new(
                    S1000DFailureKind::MissingRequiredContent,
                    "S1000D_BREX_MISSING_PATH",
                    "BREX structureObjectRule is missing objectPath.",
                ));
            };
            rules.push(BrexRule {
                object_path: path,
                allowed_object_flag: allowed_flag,
                allowed_values,
                object_use,
                xpath_version_override: version_override,
            });
        }

        Ok(Self {
            module_code,
            parent_brex_dm_ref,
            rules,
            default_xpath_version,
        })
    }
}

/// Quotas and companion validation settings for [`BrexValidator`].
pub struct BrexValidationOptions<'a> {
    /// Maximum `<brexDmRef>` inheritance chain depth (default 8).
    pub max_brex_depth: usize,
    /// Maximum total rules evaluated across all layers (default 2,048).
    pub max_total_rules: usize,
    /// Maximum diagnostic findings recorded before truncation (default 256).
    pub max_findings: usize,
    /// Maximum XPath evaluation steps across all layers (default 500,000).
    pub max_xpath_steps: u64,
    /// XPath engine selection.
    pub xpath_version: BrexXPathVersion,
    /// Optional namespace bindings for BREX XPath expressions.
    pub namespaces: Option<&'a XmlNamespaceContext>,
    /// Optional companion ISO Schematron schema.
    pub companion_schematron: Option<&'a SchematronSchema>,
}

impl Default for BrexValidationOptions<'_> {
    fn default() -> Self {
        Self {
            max_brex_depth: 8,
            max_total_rules: 2_048,
            max_findings: 256,
            max_xpath_steps: 500_000,
            xpath_version: BrexXPathVersion::Auto,
            namespaces: None,
            companion_schematron: None,
        }
    }
}

impl BrexValidationOptions<'_> {
    /// Validates positive quota bounds.
    pub fn validate(&self) -> Result<(), S1000DError> {
        if self.max_brex_depth == 0
            || self.max_total_rules == 0
            || self.max_findings == 0
            || self.max_xpath_steps == 0
        {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidXml,
                "S1000D_BREX_INVALID_OPTS",
                "BrexValidationOptions quotas must all be positive.",
            ));
        }
        Ok(())
    }
}

impl std::fmt::Debug for BrexValidationOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrexValidationOptions")
            .field("max_brex_depth", &self.max_brex_depth)
            .field("max_total_rules", &self.max_total_rules)
            .field("max_findings", &self.max_findings)
            .field("max_xpath_steps", &self.max_xpath_steps)
            .field("xpath_version", &self.xpath_version)
            .field(
                "has_companion_schematron",
                &self.companion_schematron.is_some(),
            )
            .finish()
    }
}

/// Result returned by [`BrexValidator::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrexValidationResult {
    /// `true` when zero findings occurred and evaluation was not truncated.
    pub is_valid: bool,
    /// Number of BREX layers evaluated.
    pub layers_evaluated: usize,
    /// Number of rules evaluated across all layers.
    pub rules_evaluated: usize,
    /// Collected diagnostics.
    pub diagnostics: Vec<S1000DDiagnostic>,
    /// Whether findings were truncated by `max_findings`.
    pub truncated: bool,
}

/// Layered S1000D BREX validator.
#[derive(Debug, Clone, Copy, Default)]
pub struct BrexValidator;

impl BrexValidator {
    /// Validates UTF-8 data-module XML against its resolved `<brexDmRef>` chain.
    pub fn validate<F>(
        data_module_utf8: &[u8],
        brex_resolver: F,
        options: &BrexValidationOptions<'_>,
    ) -> Result<BrexValidationResult, S1000DError>
    where
        F: Fn(&DmcCode) -> Option<Vec<u8>>,
    {
        options.validate()?;
        let doc = parse_xml_safe(data_module_utf8)?;
        Self::validate_document(&doc, brex_resolver, options)
    }

    /// Validates a parsed [`XmlDocument`] data module against its resolved `<brexDmRef>` chain.
    pub fn validate_document<F>(
        dm_doc: &XmlDocument,
        brex_resolver: F,
        options: &BrexValidationOptions<'_>,
    ) -> Result<BrexValidationResult, S1000DError>
    where
        F: Fn(&DmcCode) -> Option<Vec<u8>>,
    {
        options.validate()?;
        reject_xslt(dm_doc.root())?;
        let initial_ref = extract_brex_dm_ref(dm_doc.root())?.ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::BrexReferenceNotFound,
                "S1000D_BREX_REF_MISSING",
                "Data module is missing a required brexDmRef reference.",
            )
        })?;

        let mut next_ref = Some(initial_ref);
        let mut visited = HashSet::new();
        let mut layers = Vec::new();

        while let Some(dmc) = next_ref {
            let key = dmc.to_canonical_base_code();
            if !visited.insert(key) {
                return Err(S1000DError::new(
                    S1000DFailureKind::BrexCycleDetected,
                    "S1000D_BREX_CYCLE",
                    "Cyclic brexDmRef inheritance chain detected.",
                ));
            }
            if layers.len() >= options.max_brex_depth {
                return Err(S1000DError::new(
                    S1000DFailureKind::BrexDepthExceeded,
                    "S1000D_BREX_DEPTH",
                    "brexDmRef inheritance chain exceeded max_brex_depth.",
                ));
            }
            let brex_bytes = brex_resolver(&dmc)
                .filter(|b| !b.is_empty())
                .ok_or_else(|| {
                    S1000DError::new(
                        S1000DFailureKind::BrexReferenceNotFound,
                        "S1000D_BREX_NOT_FOUND",
                        "Referenced BREX data module could not be resolved offline.",
                    )
                })?;
            let brex_doc = BrexDocument::parse(&brex_bytes)?;
            next_ref = brex_doc.parent_brex_dm_ref.clone();
            layers.push(brex_doc);
        }

        let xp_doc = XmlXPathDocument::from_document(dm_doc);
        let root_node = xp_doc.root_node();
        let mut xp1_ctx = XmlXPathContext::new();
        xp1_ctx.options = XmlXPathOptions {
            max_evaluation_steps: options.max_xpath_steps,
            ..XmlXPathOptions::default()
        };
        let mut xp2_ctx = XmlXPath2Context::new();
        xp2_ctx.options = XmlXPath2Options {
            max_evaluation_steps: options.max_xpath_steps,
            ..XmlXPath2Options::default()
        };
        let budget = XmlXPathExecutionBudget::new(options.max_xpath_steps, 16 * 1024 * 1024);

        let mut rules_evaluated = 0usize;
        let mut diagnostics = Vec::new();
        let mut truncated = false;

        for layer in &layers {
            for (rule_idx, rule) in layer.rules.iter().enumerate() {
                if truncated {
                    break;
                }
                rules_evaluated = rules_evaluated.saturating_add(1);
                if rules_evaluated > options.max_total_rules {
                    return Err(S1000DError::new(
                        S1000DFailureKind::LimitExceeded,
                        "S1000D_BREX_RULE_LIMIT",
                        "BREX total rules evaluated exceeded max_total_rules.",
                    ));
                }

                let engine = match (
                    rule.xpath_version_override,
                    options.xpath_version,
                    layer.default_xpath_version,
                ) {
                    (Some(ov), _, _) => ov,
                    (None, BrexXPathVersion::XPath1, _) => BrexXPathVersion::XPath1,
                    (None, BrexXPathVersion::XPath2, _) => BrexXPathVersion::XPath2,
                    (None, BrexXPathVersion::Auto, def) => def,
                };

                let nodes = if engine == BrexXPathVersion::XPath1 {
                    let expr = XmlXPathExpression::compile(
                        &rule.object_path,
                        options.namespaces,
                        Some(&xp1_ctx.options),
                    )
                    .map_err(|e| {
                        S1000DError::new(
                            S1000DFailureKind::InvalidXPath,
                            "S1000D_BREX_XPATH",
                            e.to_string(),
                        )
                    })?;
                    let val = expr.evaluate(&xp_doc, root_node, &xp1_ctx).map_err(|e| {
                        S1000DError::new(
                            S1000DFailureKind::InvalidXPath,
                            "S1000D_BREX_XPATH",
                            e.to_string(),
                        )
                    })?;
                    val.as_node_set().map(<[_]>::to_vec).unwrap_or_default()
                } else {
                    let expr = XmlXPath2Expression::compile(
                        &rule.object_path,
                        options.namespaces,
                        Some(&xp2_ctx.options),
                    )
                    .map_err(|e| {
                        S1000DError::new(
                            S1000DFailureKind::InvalidXPath,
                            "S1000D_BREX_XPATH",
                            e.to_string(),
                        )
                    })?;
                    expr.evaluate(&xp_doc, root_node, &xp2_ctx)
                        .and_then(|s| s.as_nodes())
                        .map_err(|e| {
                            S1000DError::new(
                                S1000DFailureKind::InvalidXPath,
                                "S1000D_BREX_XPATH",
                                e.to_string(),
                            )
                        })?
                };

                match rule.allowed_object_flag {
                    0 if !nodes.is_empty() => {
                        push_diag(
                            &mut diagnostics,
                            &mut truncated,
                            options.max_findings,
                            S1000DDiagnostic::new(
                                S1000DFailureKind::InvalidXml,
                                "S1000D_BREX_PROHIBITED_OBJECT",
                                rule.object_use.clone().unwrap_or_else(|| {
                                    "Prohibited object matched BREX rule.".to_owned()
                                }),
                                Some(rule_idx),
                                nodes.first().map(|&n| xp_doc.local_name(n).to_owned()),
                            ),
                        );
                    }
                    2 if nodes.is_empty() => {
                        push_diag(
                            &mut diagnostics,
                            &mut truncated,
                            options.max_findings,
                            S1000DDiagnostic::new(
                                S1000DFailureKind::MissingRequiredContent,
                                "S1000D_BREX_REQUIRED_OBJECT_MISSING",
                                rule.object_use.clone().unwrap_or_else(|| {
                                    "Required object missing per BREX rule.".to_owned()
                                }),
                                Some(rule_idx),
                                None,
                            ),
                        );
                    }
                    _ if !rule.allowed_values.is_empty() => {
                        for &n in &nodes {
                            if truncated {
                                break;
                            }
                            let val = xp_doc.string_value(n, &budget, 65_536).map_err(|e| {
                                S1000DError::new(
                                    S1000DFailureKind::LimitExceeded,
                                    "S1000D_BREX_VALUE_LIMIT",
                                    e.to_string(),
                                )
                            })?;
                            let actual = val.as_str().trim();
                            if !matches_any_object_value(actual, &rule.allowed_values)? {
                                push_diag(
                                    &mut diagnostics,
                                    &mut truncated,
                                    options.max_findings,
                                    S1000DDiagnostic::new(
                                        S1000DFailureKind::InvalidXml,
                                        "S1000D_BREX_DISALLOWED_VALUE",
                                        "Matched node value violates BREX objectValue rules.",
                                        Some(rule_idx),
                                        Some(xp_doc.local_name(n).to_owned()),
                                    ),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(sch) = options.companion_schematron
            && !truncated
        {
            let remaining_findings = options
                .max_findings
                .saturating_sub(diagnostics.len())
                .max(1);
            let sch_opts = SchematronValidationOptions {
                max_findings: remaining_findings,
                max_xpath_steps: options.max_xpath_steps,
                ..SchematronValidationOptions::default()
            };
            let report = sch.validate_document(dm_doc, &sch_opts).map_err(|e| {
                S1000DError::new(
                    S1000DFailureKind::InvalidXml,
                    "S1000D_BREX_SCHEMATRON",
                    e.to_string(),
                )
            })?;
            if report.truncated {
                truncated = true;
            }
            for f in &report.findings {
                if f.severity == SchematronSeverity::Error {
                    push_diag(
                        &mut diagnostics,
                        &mut truncated,
                        options.max_findings,
                        S1000DDiagnostic::new(
                            S1000DFailureKind::InvalidXml,
                            f.assertion_id.as_deref().unwrap_or("S1000D_SCHEMATRON"),
                            f.message.clone(),
                            None,
                            None,
                        ),
                    );
                }
            }
        }

        Ok(BrexValidationResult {
            is_valid: diagnostics.is_empty() && !truncated,
            layers_evaluated: layers.len(),
            rules_evaluated,
            diagnostics,
            truncated,
        })
    }
}

fn push_diag(
    list: &mut Vec<S1000DDiagnostic>,
    truncated: &mut bool,
    max: usize,
    diag: S1000DDiagnostic,
) {
    if list.len() >= max {
        *truncated = true;
    } else {
        list.push(diag);
    }
}

fn matches_any_object_value(
    actual: &str,
    rules: &[BrexObjectValueRule],
) -> Result<bool, S1000DError> {
    for r in rules {
        match r.value_form {
            BrexObjectValueForm::SingleValue => {
                if actual == r.value_allowed {
                    return Ok(true);
                }
            }
            BrexObjectValueForm::Range => {
                if matches_value_spec(actual, &r.value_allowed, 64)? {
                    return Ok(true);
                }
            }
            BrexObjectValueForm::Pattern => {
                if matches_safe_regex(actual, &r.value_allowed)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn parse_query_binding(raw: &str) -> Result<BrexXPathVersion, S1000DError> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with("xslt") {
        return Err(S1000DError::new(
            S1000DFailureKind::XsltProhibited,
            "S1000D_XSLT_PROHIBITED",
            "XSLT query bindings are prohibited in S1000D BREX validation.",
        ));
    }
    match lower.as_str() {
        "xpath" | "xpath1" | "xpath1.0" => Ok(BrexXPathVersion::XPath1),
        "xpath2" | "xpath2.0" => Ok(BrexXPathVersion::XPath2),
        _ => Err(S1000DError::new(
            S1000DFailureKind::InvalidXPath,
            "S1000D_BREX_QUERY_BINDING",
            "Unsupported BREX queryBinding attribute.",
        )),
    }
}

fn reject_xslt(root: XmlElementView<'_>) -> Result<(), S1000DError> {
    for el in root.descendants(true) {
        // corexml-lint: allow(CXML9009) -- fail-closed XSLT namespace rejection denylist
        if el.namespace_uri() == "http://www.w3.org/1999/XSL/Transform"
            || el.local_name().eq_ignore_ascii_case("xslt")
        {
            return Err(S1000DError::new(
                S1000DFailureKind::XsltProhibited,
                "S1000D_XSLT_PROHIBITED",
                "XSLT elements are prohibited in S1000D modules.",
            ));
        }
        if let Some(qb) = el.attribute("queryBinding", "")
            && qb.trim().to_ascii_lowercase().starts_with("xslt")
        {
            return Err(S1000DError::new(
                S1000DFailureKind::XsltProhibited,
                "S1000D_XSLT_PROHIBITED",
                "XSLT query bindings are prohibited in S1000D modules.",
            ));
        }
    }
    Ok(())
}

fn try_extract_self_dmc(root: XmlElementView<'_>) -> Result<Option<DmcCode>, S1000DError> {
    for dm_ident in root.descendants(false) {
        if dm_ident.local_name() != "dmIdent" {
            continue;
        }
        if let Some(dm_code) = find_direct_child(dm_ident, "dmCode") {
            let issue_info = find_direct_child(dm_ident, "issueInfo");
            let language = find_direct_child(dm_ident, "language");
            return DmcParser::parse_element(dm_code, issue_info, language).map(Some);
        }
    }
    if let Some(dm_addr) = root
        .descendants(false)
        .find(|e| e.local_name() == "dmAddress")
        && let Some(dm_code) = dm_addr
            .descendants(false)
            .find(|e| e.local_name() == "dmCode")
    {
        let issue_info = dm_addr
            .descendants(false)
            .find(|e| e.local_name() == "issueInfo");
        let language = dm_addr
            .descendants(false)
            .find(|e| e.local_name() == "language");
        return Ok(DmcParser::parse_element(dm_code, issue_info, language).ok());
    }
    Ok(None)
}

fn extract_brex_dm_ref(root: XmlElementView<'_>) -> Result<Option<DmcCode>, S1000DError> {
    let mut found: Option<DmcCode> = None;
    for brex_ref in root.descendants(false) {
        if brex_ref.local_name() != "brexDmRef" {
            continue;
        }
        if found.is_some() {
            return Err(S1000DError::new(
                S1000DFailureKind::DuplicateElement,
                "S1000D_BREX_DUPLICATE_REF",
                "Data module contains duplicate brexDmRef elements.",
            ));
        }
        let mut dm_ref: Option<XmlElementView<'_>> = None;
        for ch in brex_ref.child_elements() {
            if ch.local_name() == "dmRef" {
                if dm_ref.is_some() {
                    return Err(S1000DError::new(
                        S1000DFailureKind::DuplicateElement,
                        "S1000D_BREX_DUPLICATE_DMREF",
                        "brexDmRef element contains duplicate dmRef children.",
                    ));
                }
                dm_ref = Some(ch);
            }
        }
        let Some(ref_el) = dm_ref else {
            return Err(S1000DError::new(
                S1000DFailureKind::MissingRequiredContent,
                "S1000D_BREX_MISSING_DMREF",
                "brexDmRef element is missing required dmRef child.",
            ));
        };

        for href in [
            ref_el.attribute("href", XLINK_NS),
            ref_el.attribute("href", ""),
        ]
        .into_iter()
        .flatten()
        {
            if is_disallowed_external_or_traversing_href(href) {
                return Err(S1000DError::new(
                    S1000DFailureKind::ExternalReferenceProhibited,
                    "S1000D_BREX_EXTERNAL_REF",
                    "External or traversing href is prohibited on brexDmRef.",
                ));
            }
        }

        let ident = find_direct_child(ref_el, "dmRefIdent");
        let code_el = ident.and_then(|id| find_direct_child(id, "dmCode"));
        let Some(c_el) = code_el else {
            return Err(S1000DError::new(
                S1000DFailureKind::MissingRequiredContent,
                "S1000D_BREX_REF_MISSING_CODE",
                "brexDmRef is missing required dmRefIdent/dmCode element.",
            ));
        };
        let issue_info = ident.and_then(|id| find_direct_child(id, "issueInfo"));
        let language = ident.and_then(|id| find_direct_child(id, "language"));
        found = Some(DmcParser::parse_element(c_el, issue_info, language)?);
    }
    Ok(found)
}

fn find_direct_child<'a>(
    parent: XmlElementView<'a>,
    local_name: &str,
) -> Option<XmlElementView<'a>> {
    parent
        .child_elements()
        .find(|c| c.local_name() == local_name)
}
