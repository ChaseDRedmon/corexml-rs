//! Bounded W3C XML-Signature XPath Filter 2.0 (`REC-xmldsig-filter2-20021108`) backed by
//! `corexml-xpath` and `corexml-c14n`.
//!
//! Legacy XMLDSig XPath 1.0 (`http://www.w3.org/TR/1999/REC-xpath-19991116`) remains permanently
//! rejected.

use std::collections::HashSet;
use std::sync::Arc;

use corexml_c14n::{XmlCanonicalizationOptions, canonicalize_filtered_document};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathError, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathFailureKind, XmlXPathFunctionResolver, XmlXPathNodeKind,
    XmlXPathNodeRef, XmlXPathOptions, XmlXPathValue,
};

use crate::algorithms::XmlDigestAlgorithm;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::limits::XmlSecurityLimits;

/// Set operation performed by an XPath Filter 2.0 `<dsig-xpath:XPath Filter="...">` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlDsigXPathFilterOperation {
    /// Retains only nodes in both the active set and matched subtrees (`intersect`).
    Intersect,
    /// Removes matched subtrees from the active set (`subtract`).
    Subtract,
    /// Adds matched subtrees (clipped to the initial input node-set) into the active set (`union`).
    Union,
}

impl XmlDsigXPathFilterOperation {
    /// Parses the normative `Filter` attribute value.
    pub fn from_attr(value: &str) -> Result<Self, XmlSecurityError> {
        match value {
            "intersect" => Ok(Self::Intersect),
            "subtract" => Ok(Self::Subtract),
            "union" => Ok(Self::Union),
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_XPATH_FILTER_OP",
            )),
        }
    }

    /// Returns the normative W3C `Filter` attribute value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intersect => "intersect",
            Self::Subtract => "subtract",
            Self::Union => "union",
        }
    }
}

/// Immutable W3C XPath Filter 2.0 clause pairing a set operation with a compiled XPath 1.0 expression.
#[derive(Debug, Clone)]
pub struct XmlDsigXPathFilter {
    /// Set operation (`intersect`, `subtract`, or `union`).
    pub operation: XmlDsigXPathFilterOperation,
    /// Compiled XPath 1.0 expression.
    pub expression: XmlXPathExpression,
}

impl XmlDsigXPathFilter {
    /// Compiles an XPath Filter 2.0 clause, mapping XPath failures into privacy-safe security errors.
    pub fn compile(
        operation: XmlDsigXPathFilterOperation,
        expression: &str,
        namespaces: Option<&XmlNamespaceContext>,
        options: Option<&XmlXPathOptions>,
    ) -> Result<Self, XmlSecurityError> {
        let compiled =
            XmlXPathExpression::compile(expression, namespaces, options).map_err(map_xpath_err)?;
        Ok(Self {
            operation,
            expression: compiled,
        })
    }
}

struct HereResolver(Option<XmlXPathNodeRef>);

impl XmlXPathFunctionResolver for HereResolver {
    fn invoke_function(
        &self,
        namespace_uri: &str,
        local_name: &str,
        args: &[XmlXPathValue],
        _context_node: XmlXPathNodeRef,
    ) -> Result<Option<XmlXPathValue>, XmlXPathError> {
        if !namespace_uri.is_empty() || local_name != "here" {
            return Ok(None);
        }
        if !args.is_empty() {
            return Err(XmlXPathError::new(
                XmlXPathFailureKind::InvalidArgumentCount,
                "CXML_XPATH_HERE_ARGS",
                "XMLDSig function here() takes zero arguments.",
            ));
        }
        let here_node = self.0.ok_or_else(|| {
            XmlXPathError::new(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_HERE_UNBOUND",
                "XMLDSig function here() requires a bound signature node context.",
            )
        })?;
        Ok(Some(XmlXPathValue::from_node(here_node)))
    }
}

/// Evaluates ordered XPath Filter 2.0 clauses over an already-parsed [`XmlDocument`] and returns
/// the canonicalized filtered subset in zero-on-drop memory.
///
/// Each clause pairs an [`XmlDsigXPathFilter`] with an optional DOM [`NodeId`] bound to the
/// XMLDSig `here()` extension function (typically the `<dsig-xpath:XPath>` element itself).
pub fn apply_xpath_filter2_to_document(
    doc: &XmlDocument,
    target_root: Option<NodeId>,
    exclude_enveloped_sig: Option<NodeId>,
    filters: &[(XmlDsigXPathFilter, Option<NodeId>)],
    c14n_opts: &XmlCanonicalizationOptions,
    xpath_opts: &XmlXPathOptions,
    limits: &XmlSecurityLimits,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    limits.validate()?;
    xpath_opts.validate().map_err(map_xpath_err)?;
    if filters.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_XPATH_FILTER_EMPTY",
        ));
    }
    if filters.len() > limits.max_transforms_per_reference {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_TRANSFORMS",
        ));
    }

    let xpath_doc = XmlXPathDocument::from_document(doc);
    let mut input_elements: HashSet<NodeId> = HashSet::new();
    let initial_root = match target_root {
        None => doc.root(),
        Some(id) => doc.element(id).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            )
        })?,
    };
    for elem in initial_root.descendants(true) {
        input_elements.insert(elem.node_id());
    }
    if let Some(sig_id) = exclude_enveloped_sig
        && let Some(sig_elem) = doc.element(sig_id)
    {
        for elem in sig_elem.descendants(true) {
            input_elements.remove(&elem.node_id());
        }
    }

    let mut active_elements = input_elements.clone();
    let mut root_included = target_root.is_none();
    let budget = Arc::new(XmlXPathExecutionBudget::new(
        xpath_opts.max_evaluation_steps,
        xpath_opts.max_total_string_chars,
    ));

    for (filter, here_id) in filters {
        if filter.expression.expression().len() > xpath_opts.max_expression_length {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_EXPR_LENGTH",
            ));
        }

        let here_ref = here_id.and_then(|id| xpath_doc.node_for_element(id));
        let resolver = HereResolver(here_ref);
        let eval_ctx = XmlXPathContext {
            options: *xpath_opts,
            budget: Some(Arc::clone(&budget)),
            function_resolver: Some(&resolver),
            ..XmlXPathContext::new()
        };

        let matched = filter
            .expression
            .evaluate_node_set(&xpath_doc, xpath_doc.root_node(), &eval_ctx)
            .map_err(map_xpath_err)?;

        let mut clause_elements: HashSet<NodeId> = HashSet::new();
        let mut clause_has_root = false;

        for node in matched {
            match xpath_doc.node_kind(node) {
                XmlXPathNodeKind::Root => {
                    clause_has_root = true;
                    for elem in doc.root().descendants(true) {
                        clause_elements.insert(elem.node_id());
                    }
                }
                XmlXPathNodeKind::Element => {
                    if let Some(elem) = xpath_doc.element_view(node) {
                        for desc in elem.descendants(true) {
                            clause_elements.insert(desc.node_id());
                        }
                    }
                }
                // Fail closed: silently dropping non-element matches would fail-open on subtract.
                _ => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_XPATH_NON_ELEMENT_NODE",
                    ));
                }
            }
        }

        match filter.operation {
            XmlDsigXPathFilterOperation::Intersect => {
                root_included &= clause_has_root;
                active_elements.retain(|id| clause_elements.contains(id));
            }
            XmlDsigXPathFilterOperation::Subtract => {
                root_included &= !clause_has_root;
                active_elements.retain(|id| !clause_elements.contains(id));
            }
            XmlDsigXPathFilterOperation::Union => {
                root_included |= clause_has_root && target_root.is_none();
                for id in clause_elements {
                    if input_elements.contains(&id) {
                        active_elements.insert(id);
                    }
                }
            }
        }
    }

    canonicalize_filtered_document(doc, &active_elements, root_included, c14n_opts)
        .map_err(XmlSecurityError::from)
}

/// Evaluates ordered XPath Filter 2.0 clauses over UTF-8 XML bytes and returns the canonical
/// UTF-8 subset in zero-on-drop memory.
pub fn apply_xpath_filter2_utf8(
    utf8_xml: &[u8],
    filters: &[XmlDsigXPathFilter],
    c14n_opts: &XmlCanonicalizationOptions,
    xpath_opts: &XmlXPathOptions,
    limits: &XmlSecurityLimits,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    limits.validate()?;
    if utf8_xml.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_INPUT",
        ));
    }
    if utf8_xml.len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }
    let doc_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: limits.max_depth,
            max_document_bytes: limits.max_input_bytes,
            max_attributes_per_element: limits.max_attributes_per_element,
            max_namespace_declarations: limits.max_namespace_bindings,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: limits.max_input_bytes,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(XmlSecurityError::from)?;
    let bound: Vec<(XmlDsigXPathFilter, Option<NodeId>)> =
        filters.iter().cloned().map(|f| (f, None)).collect();
    apply_xpath_filter2_to_document(&doc, None, None, &bound, c14n_opts, xpath_opts, limits)
}

/// Evaluates ordered XPath Filter 2.0 clauses over UTF-8 XML bytes and returns the digest.
pub fn compute_xpath_filter2_digest(
    utf8_xml: &[u8],
    digest_alg: XmlDigestAlgorithm,
    filters: &[XmlDsigXPathFilter],
    c14n_opts: &XmlCanonicalizationOptions,
    xpath_opts: &XmlXPathOptions,
    limits: &XmlSecurityLimits,
) -> Result<Vec<u8>, XmlSecurityError> {
    let canonical = apply_xpath_filter2_utf8(utf8_xml, filters, c14n_opts, xpath_opts, limits)?;
    Ok(digest_alg.digest_bytes(canonical.as_slice()))
}

const fn map_xpath_err(err: XmlXPathError) -> XmlSecurityError {
    let kind = match err.kind {
        XmlXPathFailureKind::LimitExceeded => XmlSecurityFailureKind::LimitExceeded,
        _ => XmlSecurityFailureKind::InvalidInput,
    };
    XmlSecurityError::new(kind, err.code)
}
