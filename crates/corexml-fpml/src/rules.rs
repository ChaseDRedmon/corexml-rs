//! FpML 5.13/5.14 XPath 2.0 validation rule packs and offline catalog-backed XSD validation.

use corexml_catalogs::{
    CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_schema::{
    CatalogSchemaResolver, XmlSchemaCompilationOptions, XmlSchemaSet, XmlSchemaSeverity,
    XmlSchemaValidationOptions,
};
use corexml_xpath::{XmlNamespaceContext, XmlXPathDocument};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};

use crate::error::{FpmlError, FpmlFailureKind, FpmlLimits, FpmlVersion};
use crate::references::FpmlReferenceGraph;

/// Severity level of an FpML validation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FpmlRuleSeverity {
    /// Blocking validation error.
    Error,
    /// Non-blocking warning.
    Warning,
}

/// Single XPath 2.0 validation rule inside an [`FpmlRulePack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlRule {
    /// Stable rule identifier.
    pub id: String,
    /// Human-readable rule description.
    pub description: String,
    /// XPath 2.0 expression selecting context nodes.
    pub context_xpath: String,
    /// XPath 2.0 assertion evaluated against each selected context node.
    pub assertion_xpath: String,
    /// Rule severity.
    pub severity: FpmlRuleSeverity,
}

/// Single failed assertion produced by [`FpmlRulePack::validate_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlRuleViolation {
    /// Failed rule identifier.
    pub rule_id: String,
    /// Severity level.
    pub severity: FpmlRuleSeverity,
    /// Local name of the offending context element.
    pub context_element: String,
    /// Description of the violated rule.
    pub description: String,
}

/// Outcome of validating an FpML document against an [`FpmlRulePack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpmlRuleValidationResult {
    /// Rule pack name.
    pub rule_pack_name: String,
    /// Targeted FpML version.
    pub version: FpmlVersion,
    /// Number of rules evaluated.
    pub rules_evaluated: usize,
    /// `true` when zero `Error`-severity violations occurred.
    pub is_valid: bool,
    /// All recorded violations.
    pub violations: Vec<FpmlRuleViolation>,
}

/// FpML 5.13/5.14 validation rule pack executed over [`XmlDocument`] via `corexml-xpath2`.
#[derive(Debug, Clone)]
pub struct FpmlRulePack {
    /// Rule pack name.
    pub name: String,
    /// Targeted FpML specification version.
    pub version: FpmlVersion,
    /// XML namespace URI bound to prefix `f`.
    pub namespace_uri: String,
    /// Validation rules in evaluation order.
    pub rules: Vec<FpmlRule>,
}

impl FpmlRulePack {
    /// Creates the representative FpML 5.13 core XPath 2.0 validation rule pack.
    #[must_use]
    pub fn core_513(namespace_uri: impl Into<String>) -> Self {
        Self {
            name: "fpml-5.13-core".to_owned(),
            version: FpmlVersion::V513,
            namespace_uri: namespace_uri.into(),
            rules: build_core_rules("5-13", false),
        }
    }

    /// Creates the representative FpML 5.14 core XPath 2.0 validation rule pack (including LEI check).
    #[must_use]
    pub fn core_514(namespace_uri: impl Into<String>) -> Self {
        Self {
            name: "fpml-5.14-core".to_owned(),
            version: FpmlVersion::V514,
            namespace_uri: namespace_uri.into(),
            rules: build_core_rules("5-14", true),
        }
    }

    /// Validates a parsed [`XmlDocument`] against all rules in this pack via `corexml-xpath2`.
    pub fn validate_document(
        &self,
        document: &XmlDocument,
        xpath_options: Option<&XmlXPath2Options>,
    ) -> Result<FpmlRuleValidationResult, FpmlError> {
        let mut ns = XmlNamespaceContext::new();
        let _ = ns.add_namespace("f", &self.namespace_uri);
        let xp_doc = XmlXPathDocument::from_document(document);
        let mut ctx = XmlXPath2Context::new();
        if let Some(opts) = xpath_options {
            ctx.options = *opts;
        }
        let mut violations = Vec::new();

        for rule in &self.rules {
            let ctx_expr =
                XmlXPath2Expression::compile(&rule.context_xpath, Some(&ns), xpath_options)
                    .map_err(|e| {
                        FpmlError::new(
                            FpmlFailureKind::ValidationFailed,
                            "CXML_FPML_RULE_COMPILE",
                            format!("Failed to compile context XPath for '{}': {e}", rule.id),
                        )
                    })?;
            let test_expr =
                XmlXPath2Expression::compile(&rule.assertion_xpath, Some(&ns), xpath_options)
                    .map_err(|e| {
                        FpmlError::new(
                            FpmlFailureKind::ValidationFailed,
                            "CXML_FPML_RULE_COMPILE",
                            format!("Failed to compile assertion XPath for '{}': {e}", rule.id),
                        )
                    })?;

            let nodes = ctx_expr
                .evaluate(&xp_doc, corexml_xpath::XmlXPathNodeRef::Node(0), &ctx)
                .and_then(|seq| seq.as_nodes())
                .map_err(|e| {
                    FpmlError::new(
                        FpmlFailureKind::ValidationFailed,
                        "CXML_FPML_RULE_EVAL",
                        format!("Failed to evaluate context XPath for '{}': {e}", rule.id),
                    )
                })?;

            for node_ref in nodes {
                let passed = test_expr
                    .evaluate(&xp_doc, node_ref, &ctx)
                    .and_then(|seq| seq.effective_boolean_value())
                    .map_err(|e| {
                        FpmlError::new(
                            FpmlFailureKind::ValidationFailed,
                            "CXML_FPML_RULE_EVAL",
                            format!("Failed to evaluate assertion XPath for '{}': {e}", rule.id),
                        )
                    })?;
                if !passed {
                    let elem_name = xp_doc.local_name(node_ref).to_owned();
                    violations.push(FpmlRuleViolation {
                        rule_id: rule.id.clone(),
                        severity: rule.severity,
                        context_element: elem_name,
                        description: rule.description.clone(),
                    });
                }
            }
        }

        let is_valid = !violations
            .iter()
            .any(|v| v.severity == FpmlRuleSeverity::Error);
        Ok(FpmlRuleValidationResult {
            rule_pack_name: self.name.clone(),
            version: self.version,
            rules_evaluated: self.rules.len(),
            is_valid,
            violations,
        })
    }

    /// Parses a UTF-8 FpML document (refusing DTDs), verifies its bounded `id`/`href` graph, and
    /// executes this XPath 2.0 rule pack.
    pub fn validate_utf8(
        &self,
        utf8_xml: &[u8],
        limits: &FpmlLimits,
        xpath_options: Option<&XmlXPath2Options>,
    ) -> Result<FpmlRuleValidationResult, FpmlError> {
        limits.validate()?;
        if utf8_xml.len() > limits.max_document_bytes {
            return Err(FpmlError::new(
                FpmlFailureKind::LimitExceeded,
                "CXML_FPML_DOC_TOO_LARGE",
                "FpML document exceeds max_document_bytes.",
            ));
        }
        let doc = XmlDocument::parse(
            utf8_xml,
            XmlDocumentOptions {
                max_document_bytes: limits.max_document_bytes,
                reader_options: Utf8XmlReaderOptions {
                    max_depth: limits.max_depth,
                    max_document_bytes: limits.max_document_bytes,
                    allow_dtd: false,
                    ..Utf8XmlReaderOptions::default()
                },
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|err| {
            if err.kind == XmlProcessingFailureKind::DtdProhibited {
                FpmlError::new(
                    FpmlFailureKind::DtdProhibited,
                    "CXML_FPML_DTD_PROHIBITED",
                    "DTD/DOCTYPE declarations are prohibited in FpML documents.",
                )
            } else {
                FpmlError::new(
                    FpmlFailureKind::InvalidEnvelope,
                    "CXML_FPML_INVALID_XML",
                    format!("Failed to parse FpML document: {err}"),
                )
            }
        })?;
        let _ = FpmlReferenceGraph::build(&doc, limits)?;
        self.validate_document(&doc, xpath_options)
    }

    /// Compiles an offline XSD schema graph strictly through an OASIS XML catalog and validates
    /// `utf8_xml` against it (zero network or filesystem bypass).
    pub fn validate_with_virtual_catalog_schema<F>(
        utf8_xml: &[u8],
        catalog: XmlCatalog,
        provider: F,
        root_schema_uri: &str,
        limits: &FpmlLimits,
    ) -> Result<bool, FpmlError>
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        limits.validate()?;
        let restricted = CatalogRestrictedResolver::from_provider(
            catalog,
            provider,
            XmlCatalogOptions::default(),
        );
        let (status, _, maybe_bytes) = restricted
            .resolve_uri_or_system_bytes(root_schema_uri)
            .map_err(|e| {
                FpmlError::new(
                    FpmlFailureKind::ValidationFailed,
                    "CXML_FPML_CATALOG_ERR",
                    format!("Offline catalog rejected schema URI: {e}"),
                )
            })?;
        let bytes = match (status, maybe_bytes) {
            (CatalogResolutionStatus::Resolved, Some(b)) => b,
            _ => {
                return Err(FpmlError::new(
                    FpmlFailureKind::ValidationFailed,
                    "CXML_FPML_SCHEMA_NOT_FOUND",
                    "Schema URI could not be resolved from the offline catalog.",
                ));
            }
        };
        let resolver = CatalogSchemaResolver::new(&restricted);
        let mut set = XmlSchemaSet::new();
        set.add_bytes(None, Some(root_schema_uri), bytes.as_slice());
        let opts = XmlSchemaCompilationOptions {
            resolver: Some(&resolver),
            ..XmlSchemaCompilationOptions::default()
        };
        let compiled = set.compile(&opts).map_err(|e| {
            FpmlError::new(
                FpmlFailureKind::ValidationFailed,
                "CXML_FPML_SCHEMA_COMPILE",
                format!("Failed to compile FpML XSD schema: {e}"),
            )
        })?;
        let result = compiled.validate_bytes(
            utf8_xml,
            &XmlSchemaValidationOptions {
                max_document_bytes: limits.max_document_bytes,
                ..XmlSchemaValidationOptions::default()
            },
        );
        if result
            .diagnostics
            .iter()
            .any(|d| d.severity == XmlSchemaSeverity::Error)
        {
            Ok(false)
        } else {
            Ok(true)
        }
    }
}

fn build_core_rules(version_token: &str, include_lei_check: bool) -> Vec<FpmlRule> {
    let mut rules = vec![
        FpmlRule {
            id: "FPML-VER-1".to_owned(),
            description: format!("Root element must declare fpmlVersion='{version_token}'."),
            context_xpath: "/*".to_owned(),
            assertion_xpath: format!("string(@fpmlVersion) eq '{version_token}'"),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-HDR-1".to_owned(),
            description: "Message header must declare non-empty messageId and sentBy.".to_owned(),
            context_xpath: "//f:header".to_owned(),
            assertion_xpath: "string-length(normalize-space(string(f:messageId))) gt 0 and string-length(normalize-space(string(f:sentBy))) gt 0".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-HDR-2".to_owned(),
            description: "Header creationTimestamp must match ISO-8601 dateTime lexical form.".to_owned(),
            context_xpath: "//f:header/f:creationTimestamp".to_owned(),
            assertion_xpath: "matches(normalize-space(string(.)), '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$') and normalize-space(string(.)) castable as xs:dateTime".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-PTY-1".to_owned(),
            description: "Every party must carry an id attribute and non-empty partyId.".to_owned(),
            context_xpath: "//f:party".to_owned(),
            assertion_xpath: "string-length(normalize-space(string(@id))) gt 0 and string-length(normalize-space(string(f:partyId[1]))) gt 0".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-TRD-1".to_owned(),
            description: "Every tradeHeader must declare a valid ISO date tradeDate and at least one non-empty tradeId.".to_owned(),
            context_xpath: "//f:trade/f:tradeHeader".to_owned(),
            assertion_xpath: "matches(normalize-space(string(f:tradeDate)), '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') and exists(f:partyTradeIdentifier/f:tradeId[string-length(normalize-space(string(.))) gt 0]) and normalize-space(string(f:tradeDate)) castable as xs:date".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-NOT-1".to_owned(),
            description: "Notional initialValue/amount must be a strictly positive exact decimal.".to_owned(),
            context_xpath: "//f:notionalStepSchedule/f:initialValue | //f:notional/f:amount".to_owned(),
            assertion_xpath: "normalize-space(string(.)) castable as xs:decimal and xs:decimal(normalize-space(string(.))) gt 0".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-CCY-1".to_owned(),
            description: "Currency codes must be 3-letter uppercase ISO 4217 codes.".to_owned(),
            context_xpath: "//f:currency".to_owned(),
            assertion_xpath: "matches(normalize-space(string(.)), '^[A-Z]{3}$')".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-STR-1".to_owned(),
            description: "Swap stream payerPartyReference and receiverPartyReference must reference internal fragment IDs and differ.".to_owned(),
            context_xpath: "//f:swapStream".to_owned(),
            assertion_xpath: "starts-with(string(f:payerPartyReference/@href), '#') and starts-with(string(f:receiverPartyReference/@href), '#') and string(f:payerPartyReference/@href) ne string(f:receiverPartyReference/@href)".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
        FpmlRule {
            id: "FPML-DT-1".to_owned(),
            description: "Calculation period terminationDate must be on or after effectiveDate.".to_owned(),
            context_xpath: "//f:calculationPeriodDates".to_owned(),
            assertion_xpath: "matches(normalize-space(string(f:effectiveDate/f:unadjustedDate)), '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') and matches(normalize-space(string(f:terminationDate/f:unadjustedDate)), '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') and normalize-space(string(f:effectiveDate/f:unadjustedDate)) castable as xs:date and normalize-space(string(f:terminationDate/f:unadjustedDate)) castable as xs:date and xs:date(normalize-space(string(f:terminationDate/f:unadjustedDate))) ge xs:date(normalize-space(string(f:effectiveDate/f:unadjustedDate)))".to_owned(),
            severity: FpmlRuleSeverity::Error,
        },
    ];

    if include_lei_check {
        rules.push(FpmlRule {
            id: "FPML-514-LEI-1".to_owned(),
            description: "ISO-17442 LEI party identifiers must match 20 alphanumeric characters.".to_owned(),
            context_xpath: "//f:partyId[contains(string(@partyIdScheme), 'iso17442') or contains(string(@partyIdScheme), 'lei') or contains(string(@partyIdScheme), 'LEI')]".to_owned(),
            assertion_xpath: "matches(normalize-space(string(.)), '^[A-Z0-9]{18}[0-9]{2}$')".to_owned(),
            severity: FpmlRuleSeverity::Error,
        });
    }

    rules
}
