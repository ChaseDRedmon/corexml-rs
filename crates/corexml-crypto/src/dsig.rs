//! XMLDSig 1.1 verification and signing (enveloped, enveloping, detached, multi-reference,
//! sync & async) with all 14 `XmlSecurityLimits` bounds and anti-XSW `VerifiedXmlSelection`.

use std::collections::HashMap;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalization_algorithm_uri,
    canonicalize_element, canonicalize_element_excluding_to_sink,
};
use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlProcessingFailureKind, decode_strict_base64_budgeted, is_xml_whitespace,
};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};
use corexml_xpath::{XmlNamespaceContext, XmlXPathOptions};

use crate::admission::XmlSecurityAdmissionGate;
use crate::algorithms::{
    ENVELOPED_SIGNATURE_URI, XPATH_FILTER2_URI, XmlDigestAlgorithm, XmlSignatureAlgorithm,
    XmlTransformAlgorithm, c14n_algorithm_from_uri,
};
use crate::audit::{XmlSecurityAuditSink, XmlSecurityTelemetry};
use crate::detached::{
    DetachedResourceResolver, XMLDSIG_BASE64_TRANSFORM_URI, XmlDetachedContentKind,
    XmlDetachedResource, validate_content_id_uri,
};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::key_info::XmlKeyInfoMatcher;
use crate::keys::{
    AsyncXmlDigestSigner, XmlDigestSigner, XmlKeyInfo, XmlSigningInput, XmlTrustPolicy,
};
use crate::limits::XmlSecurityLimits;
use crate::profile::XmlSignatureProfile;
use crate::xpath_filter2::{
    XmlDsigXPathFilter, XmlDsigXPathFilterOperation, apply_xpath_filter2_to_document,
};

const DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N_NS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const XENC_NS_URI: &str = "http://www.w3.org/2001/04/xmlenc#";
const PLACEHOLDER_SIG: &str = "COREXML_SIG_VALUE_PLACEHOLDER";

/// Cryptographically verified reference target returned inside [`VerifiedXmlSelection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReference {
    /// Original `<ds:Reference/@URI>` value.
    pub uri: String,
    /// Exact preorder [`NodeId`] of the verified element for same-document references.
    pub target_node: Option<NodeId>,
    /// Verified reference digest algorithm.
    pub digest_algorithm: XmlDigestAlgorithm,
    /// Exact digested canonical UTF-8 bytes (or detached payload bytes) in zero-on-drop memory.
    ///
    /// Callers MUST process these verified bytes rather than re-reading untrusted input XML.
    pub verified_target_xml_utf8: ScrubbedBuf,
}

/// Anti-XSW verification result binding the verified signature node and exact verified subtrees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedXmlSelection {
    /// Preorder [`NodeId`] of the verified `<ds:Signature>` element.
    pub signature_node: NodeId,
    /// Verified signature algorithm.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Verified `<ds:SignedInfo>` canonicalization algorithm.
    pub c14n_algorithm: XmlCanonicalizationAlgorithm,
    /// All verified references in document order.
    pub references: Vec<VerifiedReference>,
    /// Extracted `<ds:KeyInfo>` metadata matched against the caller's trust policy.
    pub signing_key_info: XmlKeyInfo,
}

impl VerifiedXmlSelection {
    /// Returns the verified bytes of the first reference, if present.
    #[must_use]
    pub fn primary_target_xml_utf8(&self) -> Option<&[u8]> {
        self.references
            .first()
            .map(|r| r.verified_target_xml_utf8.as_slice())
    }

    /// Returns the verified [`NodeId`] of the first reference, if it targeted a DOM element.
    #[must_use]
    pub fn primary_target_node(&self) -> Option<NodeId> {
        self.references.first().and_then(|r| r.target_node)
    }
}

/// Options governing detached resource resolution during XMLDSig verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DetachedVerificationOptions {
    /// Permits resolving message-local `cid:` MIME attachment references via explicit
    /// [`XmlDetachedResource::for_attachment_content_id`] bindings (default: `false`, fail-closed).
    pub allow_content_id_references: bool,
}

/// Parses and verifies the unique `<ds:Signature>` element inside `xml_bytes` against `profile`,
/// `trust_policy`, and an explicit offline [`DetachedResourceResolver`].
pub fn verify_xml_signature_with_resources(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    resolver: &dyn DetachedResourceResolver,
    detached_options: DetachedVerificationOptions,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    verify_xml_signature_with_resources_and_audit(
        xml_bytes,
        profile,
        trust_policy,
        resolver,
        detached_options,
        admission_gate,
        None,
    )
}

/// Parses and verifies the unique `<ds:Signature>` element inside `xml_bytes` against `profile`,
/// `trust_policy`, an explicit offline [`DetachedResourceResolver`], and an optional privacy-safe
/// [`XmlSecurityAuditSink`].
pub fn verify_xml_signature_with_resources_and_audit(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    resolver: &dyn DetachedResourceResolver,
    detached_options: DetachedVerificationOptions,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
    audit_sink: Option<&dyn XmlSecurityAuditSink>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let started = XmlSecurityTelemetry::start_timer(audit_sink.is_some());
    let res = verify_xml_signature_with_resources_inner(
        xml_bytes,
        profile,
        trust_policy,
        resolver,
        detached_options,
        admission_gate,
    );
    emit_dsig_telemetry("verify-detached", profile, &res, started, audit_sink);
    res
}

fn verify_xml_signature_with_resources_inner(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    resolver: &dyn DetachedResourceResolver,
    detached_options: DetachedVerificationOptions,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let _permit = match admission_gate {
        Some(gate) => Some(gate.try_acquire()?),
        None => None,
    };
    profile.limits.validate()?;
    if xml_bytes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_INPUT",
        ));
    }
    if xml_bytes.len() > profile.limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }

    let doc_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: profile.limits.max_depth,
            max_document_bytes: profile.limits.max_input_bytes,
            max_attributes_per_element: profile.limits.max_attributes_per_element,
            max_namespace_declarations: profile.limits.max_namespace_bindings,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: profile.limits.max_input_bytes,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(xml_bytes, doc_opts).map_err(XmlSecurityError::from)?;

    let sig_nodes: Vec<NodeId> = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == DSIG_NS_URI)
        .map(|e| e.node_id())
        .collect();
    if sig_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    }
    if sig_nodes.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_MULTIPLE_SIGNATURES",
        ));
    }
    let Some(&sig_id) = sig_nodes.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    };

    verify_document_signature_with_resolver(
        &doc,
        sig_id,
        profile,
        trust_policy,
        None,
        Some((resolver, detached_options)),
    )
}

/// Parses and verifies the unique `<ds:Signature>` element inside `xml_bytes` against `profile`
/// and `trust_policy`.
///
/// Fails closed with `CXML_SEC_MULTIPLE_SIGNATURES` when the document contains more than one
/// `<ds:Signature>` anywhere in the tree (for example, a signed SOAP envelope carrying an
/// embedded signed `<saml:Assertion>`). To verify a specific signature inside a multi-signature
/// document, use [`verify_document_signature`] with [`find_signature_nodes`] /
/// [`find_direct_child_signature`], or call [`verify_element_signature`].
pub fn verify_xml_signature(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    verify_xml_signature_with_audit(
        xml_bytes,
        profile,
        trust_policy,
        detached_resources,
        admission_gate,
        None,
    )
}

/// Parses and verifies the unique `<ds:Signature>` element inside `xml_bytes` against `profile`,
/// `trust_policy`, and an optional privacy-safe [`XmlSecurityAuditSink`].
pub fn verify_xml_signature_with_audit(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
    audit_sink: Option<&dyn XmlSecurityAuditSink>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let started = XmlSecurityTelemetry::start_timer(audit_sink.is_some());
    let res = verify_xml_signature_inner(
        xml_bytes,
        profile,
        trust_policy,
        detached_resources,
        admission_gate,
    );
    emit_dsig_telemetry("verify", profile, &res, started, audit_sink);
    res
}

fn verify_xml_signature_inner(
    xml_bytes: &[u8],
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let _permit = match admission_gate {
        Some(gate) => Some(gate.try_acquire()?),
        None => None,
    };
    profile.limits.validate()?;
    if xml_bytes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_INPUT",
        ));
    }
    if xml_bytes.len() > profile.limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }

    let doc_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: profile.limits.max_depth,
            max_document_bytes: profile.limits.max_input_bytes,
            max_attributes_per_element: profile.limits.max_attributes_per_element,
            max_namespace_declarations: profile.limits.max_namespace_bindings,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: profile.limits.max_input_bytes,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(xml_bytes, doc_opts).map_err(XmlSecurityError::from)?;

    let sig_nodes: Vec<NodeId> = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == DSIG_NS_URI)
        .map(|e| e.node_id())
        .collect();
    if sig_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    }
    if sig_nodes.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_MULTIPLE_SIGNATURES",
        ));
    }
    let Some(&sig_id) = sig_nodes.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        ));
    };

    verify_document_signature_inner(&doc, sig_id, profile, trust_policy, detached_resources)
}

/// Returns all `<ds:Signature>` [`NodeId`]s present in `doc` in document preorder.
#[must_use]
pub fn find_signature_nodes(doc: &XmlDocument) -> Vec<NodeId> {
    doc.root()
        .descendants(true)
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == DSIG_NS_URI)
        .map(|e| e.node_id())
        .collect()
}

/// Returns the unique direct-child `<ds:Signature>` of `parent`, if any.
///
/// Fails closed with `CXML_SEC_MULTIPLE_SIGNATURES` when `parent` has more than one direct-child
/// `<ds:Signature>`.
pub fn find_direct_child_signature(
    parent: XmlElementView<'_>,
) -> Result<Option<NodeId>, XmlSecurityError> {
    let mut matches = parent
        .child_elements()
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == DSIG_NS_URI);
    let Some(first) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_MULTIPLE_SIGNATURES",
        ));
    }
    Ok(Some(first.node_id()))
}

/// Parses `xml_bytes` under `profile.limits`, locates the unique element matching
/// `(target_parent_ns, target_parent_local)`, and verifies its unique direct-child
/// `<ds:Signature>` while permitting unrelated `<ds:Signature>` nodes elsewhere in the tree.
pub fn verify_element_signature(
    xml_bytes: &[u8],
    target_parent_local: &str,
    target_parent_ns: &str,
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let started = XmlSecurityTelemetry::start_timer(false);
    let res = (|| {
        let _permit = match admission_gate {
            Some(gate) => Some(gate.try_acquire()?),
            None => None,
        };
        profile.limits.validate()?;
        if xml_bytes.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_EMPTY_INPUT",
            ));
        }
        if xml_bytes.len() > profile.limits.max_input_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_INPUT_BYTES",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: profile.limits.max_depth,
                max_document_bytes: profile.limits.max_input_bytes,
                max_attributes_per_element: profile.limits.max_attributes_per_element,
                max_namespace_declarations: profile.limits.max_namespace_bindings,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: profile.limits.max_input_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(xml_bytes, doc_opts).map_err(XmlSecurityError::from)?;
        let mut parents = doc.root().descendants(true).filter(|e| {
            e.local_name() == target_parent_local && e.namespace_uri() == target_parent_ns
        });
        let Some(parent) = parents.next() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            ));
        };
        if parents.next().is_some() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_SEC_AMBIGUOUS_TARGET",
            ));
        }
        let Some(sig_id) = find_direct_child_signature(parent)? else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNATURE_NOT_FOUND",
            ));
        };
        verify_document_signature_inner(&doc, sig_id, profile, trust_policy, detached_resources)
    })();
    emit_dsig_telemetry("verify", profile, &res, started, None);
    res
}

/// Verifies the specified `<ds:Signature>` node inside an already-parsed [`XmlDocument`].
pub fn verify_document_signature(
    doc: &XmlDocument,
    signature_node: NodeId,
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    admission_gate: Option<&XmlSecurityAdmissionGate>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let started = XmlSecurityTelemetry::start_timer(false);
    let res = (|| {
        let _permit = match admission_gate {
            Some(gate) => Some(gate.try_acquire()?),
            None => None,
        };
        profile.limits.validate()?;
        verify_document_signature_inner(
            doc,
            signature_node,
            profile,
            trust_policy,
            detached_resources,
        )
    })();
    emit_dsig_telemetry("verify", profile, &res, started, None);
    res
}

fn emit_dsig_telemetry(
    operation: &'static str,
    profile: &XmlSignatureProfile,
    result: &Result<VerifiedXmlSelection, XmlSecurityError>,
    started: Option<std::time::Instant>,
    audit_sink: Option<&dyn XmlSecurityAuditSink>,
) {
    match result {
        Ok(sel) => {
            let thumb = sel
                .signing_key_info
                .x509_certificates_der
                .first()
                .map(|der| crate::key_info::sha256_hex_upper(der));
            XmlSecurityTelemetry::record_success(
                "xmldsig",
                operation,
                Some(profile.name),
                Some(sel.signature_algorithm.uri()),
                Some(sel.signature_algorithm.security_tier()),
                thumb,
                None,
                started,
                audit_sink,
                None,
            );
        }
        Err(err) => {
            XmlSecurityTelemetry::record_failure(
                "xmldsig",
                operation,
                "verify",
                err.kind,
                err.code,
                Some(profile.name),
                started,
                audit_sink,
                None,
            );
        }
    }
}

fn verify_document_signature_inner(
    doc: &XmlDocument,
    signature_node: NodeId,
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    verify_document_signature_with_resolver(
        doc,
        signature_node,
        profile,
        trust_policy,
        detached_resources,
        None,
    )
}

fn verify_document_signature_with_resolver(
    doc: &XmlDocument,
    signature_node: NodeId,
    profile: &XmlSignatureProfile,
    trust_policy: &dyn XmlTrustPolicy,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    resolver_ctx: Option<(&dyn DetachedResourceResolver, DetachedVerificationOptions)>,
) -> Result<VerifiedXmlSelection, XmlSecurityError> {
    let limits = &profile.limits;
    if doc.raw_utf8().len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }
    let decoded_chars = std::str::from_utf8(doc.raw_utf8())
        .map(|s| s.chars().count())
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_UTF8",
            )
        })?;
    if decoded_chars > limits.max_decoded_characters {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_CHARS",
        ));
    }

    let mut work_units = doc.row_count() as u64;
    if work_units > limits.max_aggregate_work_units {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_WORK_UNITS",
        ));
    }

    // Check max_encrypted_nodes defensively across the document.
    let enc_nodes = doc
        .root()
        .descendants(true)
        .filter(|e| {
            e.namespace_uri() == XENC_NS_URI
                && matches!(e.local_name(), "EncryptedData" | "EncryptedKey")
        })
        .count();
    if enc_nodes > limits.max_encrypted_nodes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_ENCRYPTED_NODES",
        ));
    }

    let sig_elem = doc.element(signature_node).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_SIGNATURE_NOT_FOUND",
        )
    })?;
    if sig_elem.local_name() != "Signature" || sig_elem.namespace_uri() != DSIG_NS_URI {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_INVALID_SIGNATURE_NODE",
        ));
    }

    // Enforce global cross-prefix duplicate-ID rejection (anti-XSW).
    let global_id_map = doc
        .validate_unique_ids(
            XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
            limits.max_ids_in_document,
        )
        .map_err(|err| match err.kind {
            XmlProcessingFailureKind::DuplicateAttribute => XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_SEC_DUPLICATE_ID",
            ),
            XmlProcessingFailureKind::MaxSizeExceeded => {
                XmlSecurityError::new(XmlSecurityFailureKind::LimitExceeded, "CXML_SEC_LIMIT_IDS")
            }
            _ => XmlSecurityError::from(err),
        })?;

    // Resolve the profile-scoped ID map used for #ID lookup.
    let profile_id_map = doc
        .validate_unique_ids(&profile.id_attribute_rules, limits.max_ids_in_document)
        .map_err(|err| match err.kind {
            XmlProcessingFailureKind::DuplicateAttribute => XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_SEC_DUPLICATE_ID",
            ),
            XmlProcessingFailureKind::MaxSizeExceeded => {
                XmlSecurityError::new(XmlSecurityFailureKind::LimitExceeded, "CXML_SEC_LIMIT_IDS")
            }
            _ => XmlSecurityError::from(err),
        })?;
    let _ = global_id_map;

    let signed_info_elem =
        unique_child(sig_elem, "SignedInfo", DSIG_NS_URI, "CXML_SEC_SIGNED_INFO")?;
    let sig_val_elem = unique_child(
        sig_elem,
        "SignatureValue",
        DSIG_NS_URI,
        "CXML_SEC_SIG_VALUE",
    )?;

    let mut b64_budget = limits.max_decoded_base64_bytes;

    // CanonicalizationMethod
    let c14n_elem = unique_child(
        signed_info_elem,
        "CanonicalizationMethod",
        DSIG_NS_URI,
        "CXML_SEC_C14N_METHOD",
    )?;
    let c14n_uri = c14n_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_C14N_ALG",
        )
    })?;
    let c14n_alg = c14n_algorithm_from_uri(c14n_uri)?;
    if !profile.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_C14N_NOT_ALLOWED",
        ));
    }
    let si_inclusive_prefixes = extract_inclusive_prefixes(c14n_elem)?;

    // SignatureMethod
    let sig_method_elem = unique_child(
        signed_info_elem,
        "SignatureMethod",
        DSIG_NS_URI,
        "CXML_SEC_SIG_METHOD",
    )?;
    let sig_alg_uri = sig_method_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_SIG_ALG",
        )
    })?;
    let sig_alg = XmlSignatureAlgorithm::from_uri(sig_alg_uri)?;
    if !profile.allowed_signature_algorithms.contains(&sig_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_SIG_ALG_NOT_ALLOWED",
        ));
    }
    if sig_alg.is_post_quantum() && !crate::pqc::pq_backend_supported() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedProvider,
            "CXML_SEC_UNSUPPORTED_PROVIDER_MLDSA",
        ));
    }

    // Collect & validate References
    let ref_elems: Vec<XmlElementView<'_>> = signed_info_elem
        .child_elements()
        .filter(|e| e.local_name() == "Reference" && e.namespace_uri() == DSIG_NS_URI)
        .collect();
    if ref_elems.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_REFERENCE",
        ));
    }
    if ref_elems.len() > limits.max_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_REFERENCES",
        ));
    }
    if ref_elems.len() > 1 && !profile.allow_multiple_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MULTIPLE_REFERENCES",
        ));
    }

    let mut verified_refs = Vec::with_capacity(ref_elems.len());
    for ref_elem in ref_elems {
        work_units = debit_work(work_units, 1, limits.max_aggregate_work_units)?;
        let vref = verify_reference(
            doc,
            sig_elem,
            ref_elem,
            profile,
            &profile_id_map,
            detached_resources,
            resolver_ctx,
            &mut b64_budget,
            &mut work_units,
        )?;
        verified_refs.push(vref);
    }

    // Extract KeyInfo (permanently forbidding ds:RetrievalMethod and conflicting key material).
    let key_info = extract_key_info(
        doc,
        sig_elem,
        limits,
        profile.minimum_rsa_key_size_bits,
        &mut b64_budget,
    )?;

    // Decode SignatureValue within Base64 budget.
    let sig_val_b64 = sig_val_elem.inner_text();
    let sig_bytes = decode_budgeted_base64(sig_val_b64.as_str(), &mut b64_budget)?;

    // Canonicalize <ds:SignedInfo> into ScrubbedBuf.
    let mut si_c14n_opts = XmlCanonicalizationOptions::new(c14n_alg)
        .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes);
    if c14n_alg.is_exclusive() && !si_inclusive_prefixes.is_empty() {
        si_c14n_opts = si_c14n_opts
            .with_inclusive_namespace_prefixes(si_inclusive_prefixes.iter().map(String::as_str))
            .map_err(XmlSecurityError::from)?;
    }
    let canonical_signed_info =
        canonicalize_element(signed_info_elem, &si_c14n_opts).map_err(XmlSecurityError::from)?;

    // Resolve trusted keys & verify signature within attempt budget.
    let trusted_keys = trust_policy.resolve_verification_keys(&key_info)?;
    if trusted_keys.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_SEC_NO_TRUSTED_KEYS",
        ));
    }

    let mut verified = false;
    let mut last_err: Option<XmlSecurityError> = None;
    for (attempt, key) in trusted_keys.iter().enumerate() {
        if attempt >= limits.max_candidate_verification_attempts {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_VERIFY_ATTEMPTS",
            ));
        }
        match key.verify_signature(
            sig_alg,
            profile.minimum_rsa_key_size_bits,
            canonical_signed_info.as_slice(),
            sig_bytes.as_slice(),
        ) {
            Ok(()) => {
                verified = true;
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }

    if !verified {
        return Err(last_err.unwrap_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_SIG_VERIFY_FAILED",
            )
        }));
    }

    Ok(VerifiedXmlSelection {
        signature_node,
        signature_algorithm: sig_alg,
        c14n_algorithm: c14n_alg,
        references: verified_refs,
        signing_key_info: key_info,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_reference(
    doc: &XmlDocument,
    sig_elem: XmlElementView<'_>,
    ref_elem: XmlElementView<'_>,
    profile: &XmlSignatureProfile,
    profile_id_map: &HashMap<String, NodeId>,
    detached_resources: Option<&HashMap<String, Vec<u8>>>,
    resolver_ctx: Option<(&dyn DetachedResourceResolver, DetachedVerificationOptions)>,
    b64_budget: &mut usize,
    work_units: &mut u64,
) -> Result<VerifiedReference, XmlSecurityError> {
    let limits = &profile.limits;
    let uri = ref_elem.attribute("URI", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_REF_URI",
        )
    })?;

    // DigestMethod & DigestValue
    let dm_elem = unique_child(
        ref_elem,
        "DigestMethod",
        DSIG_NS_URI,
        "CXML_SEC_DIGEST_METHOD",
    )?;
    let dm_uri = dm_elem.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_MISSING_DIGEST_ALG",
        )
    })?;
    let digest_alg = XmlDigestAlgorithm::from_uri(dm_uri)?;
    if !profile.allowed_digest_algorithms.contains(&digest_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_DIGEST_NOT_ALLOWED",
        ));
    }

    let dv_elem = unique_child(
        ref_elem,
        "DigestValue",
        DSIG_NS_URI,
        "CXML_SEC_DIGEST_VALUE",
    )?;
    let expected_digest = decode_budgeted_base64(dv_elem.inner_text().as_str(), b64_budget)?;

    // Transforms
    let mut exclude_enveloped = false;
    let mut ref_c14n = XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments;
    let mut ref_inclusive_prefixes: Vec<String> = Vec::new();
    let mut saw_c14n = false;
    let mut saw_base64_transform = false;
    let mut xpath_filter_clauses: Vec<(XmlDsigXPathFilter, Option<NodeId>)> = Vec::new();

    if let Some(transforms_elem) = ref_elem.first_child_element("Transforms", DSIG_NS_URI) {
        let tx_elems: Vec<XmlElementView<'_>> = transforms_elem
            .child_elements()
            .filter(|e| e.local_name() == "Transform" && e.namespace_uri() == DSIG_NS_URI)
            .collect();
        if tx_elems.len() > limits.max_transforms_per_reference {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_TRANSFORMS",
            ));
        }
        for tx in tx_elems {
            *work_units = debit_work(*work_units, 1, limits.max_aggregate_work_units)?;
            let tx_uri = tx.attribute("Algorithm", "").ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_MISSING_TRANSFORM_ALG",
                )
            })?;
            if tx_uri == XMLDSIG_BASE64_TRANSFORM_URI && resolver_ctx.is_some() {
                saw_base64_transform = true;
                continue;
            }
            let tx_alg = XmlTransformAlgorithm::from_uri(tx_uri)?;
            if !profile.allowed_transforms.contains(&tx_alg) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_TRANSFORM_NOT_ALLOWED",
                ));
            }
            match tx_alg {
                XmlTransformAlgorithm::EnvelopedSignature => {
                    exclude_enveloped = true;
                }
                XmlTransformAlgorithm::XPathFilter2 => {
                    let mut saw_clause = false;
                    for child in tx.child_elements() {
                        if child.local_name() != "XPath"
                            || child.namespace_uri() != XPATH_FILTER2_URI
                        {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_SEC_XPATH_FILTER_CHILD",
                            ));
                        }
                        if xpath_filter_clauses.len() >= limits.max_transforms_per_reference {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::LimitExceeded,
                                "CXML_SEC_LIMIT_TRANSFORMS",
                            ));
                        }
                        let op_attr = child.attribute("Filter", "").ok_or_else(|| {
                            XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_SEC_XPATH_FILTER_OP",
                            )
                        })?;
                        let op = XmlDsigXPathFilterOperation::from_attr(op_attr)?;
                        let ns_ctx = XmlNamespaceContext::from_element_in_scope(child);
                        let expr_text = child.inner_text();
                        let filter = XmlDsigXPathFilter::compile(
                            op,
                            expr_text.as_str(),
                            Some(&ns_ctx),
                            Some(&XmlXPathOptions::default()),
                        )?;
                        xpath_filter_clauses.push((filter, Some(child.node_id())));
                        saw_clause = true;
                    }
                    if !saw_clause {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_SEC_XPATH_FILTER_EMPTY",
                        ));
                    }
                }
                other => {
                    if let Some(c14n) = other.as_c14n_algorithm() {
                        ref_c14n = c14n;
                        saw_c14n = true;
                        ref_inclusive_prefixes = extract_inclusive_prefixes(tx)?;
                    }
                }
            }
        }
    }

    let (target_node, verified_bytes) = if uri.is_empty() {
        if !profile.allow_whole_document_reference {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_WHOLE_DOC_DISALLOWED",
            ));
        }
        let target_elem = doc.root();
        let bytes = if xpath_filter_clauses.is_empty() {
            canonicalize_ref_target(
                target_elem,
                exclude_enveloped.then_some(sig_elem.node_id()),
                ref_c14n,
                &ref_inclusive_prefixes,
                limits.max_expanded_canonical_bytes,
            )?
        } else {
            let c14n_opts = build_ref_c14n_opts(
                ref_c14n,
                &ref_inclusive_prefixes,
                limits.max_expanded_canonical_bytes,
            )?;
            apply_xpath_filter2_to_document(
                doc,
                None,
                exclude_enveloped.then_some(sig_elem.node_id()),
                &xpath_filter_clauses,
                &c14n_opts,
                &XmlXPathOptions::default(),
                limits,
            )?
        };
        (Some(target_elem.node_id()), bytes)
    } else if let Some(fragment) = uri.strip_prefix('#') {
        if !profile.allow_same_document_id_reference {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_SAME_DOC_ID_DISALLOWED",
            ));
        }
        let target_id = profile_id_map.get(fragment).copied().ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            )
        })?;
        let target_elem = doc.element(target_id).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            )
        })?;
        if target_elem.node_id() == sig_elem.node_id() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_SELF_REFERENCING_SIG",
            ));
        }
        if !saw_c14n {
            ref_c14n = XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments;
        }
        let bytes = if xpath_filter_clauses.is_empty() {
            canonicalize_ref_target(
                target_elem,
                exclude_enveloped.then_some(sig_elem.node_id()),
                ref_c14n,
                &ref_inclusive_prefixes,
                limits.max_expanded_canonical_bytes,
            )?
        } else {
            let c14n_opts = build_ref_c14n_opts(
                ref_c14n,
                &ref_inclusive_prefixes,
                limits.max_expanded_canonical_bytes,
            )?;
            apply_xpath_filter2_to_document(
                doc,
                Some(target_id),
                exclude_enveloped.then_some(sig_elem.node_id()),
                &xpath_filter_clauses,
                &c14n_opts,
                &XmlXPathOptions::default(),
                limits,
            )?
        };
        (Some(target_id), bytes)
    } else {
        // Permanently reject external network/file URI schemes.
        if crate::detached::starts_with_ignore_ascii_case(uri, b"http://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"https://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"file://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"ftp://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"data:")
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_EXTERNAL_URI_FORBIDDEN",
            ));
        }
        let is_cid = crate::detached::starts_with_ignore_ascii_case(uri, b"cid:");
        if is_cid {
            validate_content_id_uri(uri)?;
            if let Some((_, opts)) = resolver_ctx
                && !opts.allow_content_id_references
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_CID_REF_DISALLOWED",
                ));
            }
        }
        if !profile.allow_detached_reference {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_DETACHED_REF_DISALLOWED",
            ));
        }
        if let Some((resolver, _opts)) = resolver_ctx {
            let resource = resolver.resolve(uri)?.ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_DETACHED_NOT_FOUND",
                )
            })?;
            if is_cid && !resource.is_content_id() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_CID_REF_DISALLOWED",
                ));
            }
            match resource.content_kind() {
                XmlDetachedContentKind::Base64Text if !saw_base64_transform => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_SEC_MISSING_BASE64_TRANSFORM",
                    ));
                }
                XmlDetachedContentKind::BinaryOctets if saw_base64_transform => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_SEC_UNEXPECTED_TRANSFORM",
                    ));
                }
                XmlDetachedContentKind::CanonicalizedXml if saw_base64_transform => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_SEC_UNEXPECTED_TRANSFORM",
                    ));
                }
                _ => {}
            }
            let buf = resource.materialize_transformed_bytes(ref_c14n, limits)?;
            (None, buf)
        } else {
            let data = detached_resources
                .and_then(|map| map.get(uri))
                .ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::TargetNotFound,
                        "CXML_SEC_DETACHED_NOT_FOUND",
                    )
                })?;
            if data.len() > limits.max_expanded_canonical_bytes {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_SEC_LIMIT_CANONICAL_BYTES",
                ));
            }
            let mut buf = ScrubbedBuf::with_capacity(data.len());
            buf.extend_from_slice(data.as_slice());
            (None, buf)
        }
    };

    let computed = digest_alg.digest_bytes(verified_bytes.as_slice());
    verify_slices_are_equal(computed.as_slice(), expected_digest.as_slice()).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DIGEST_MISMATCH",
        )
    })?;

    Ok(VerifiedReference {
        uri: uri.to_owned(),
        target_node,
        digest_algorithm: digest_alg,
        verified_target_xml_utf8: verified_bytes,
    })
}

fn canonicalize_ref_target(
    target_elem: XmlElementView<'_>,
    excluded_sig: Option<NodeId>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[String],
    max_bytes: usize,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let mut opts =
        XmlCanonicalizationOptions::new(c14n_alg).with_max_expanded_canonical_bytes(max_bytes);
    if c14n_alg.is_exclusive() && !inclusive_prefixes.is_empty() {
        opts = opts
            .with_inclusive_namespace_prefixes(inclusive_prefixes.iter().map(String::as_str))
            .map_err(XmlSecurityError::from)?;
    }
    let mut out = ScrubbedBuf::with_capacity(target_elem.raw_utf8_length().min(65_536));
    let _ = canonicalize_element_excluding_to_sink(target_elem, excluded_sig, &opts, &mut out)
        .map_err(XmlSecurityError::from)?;
    Ok(out)
}

fn extract_key_info(
    doc: &XmlDocument,
    sig_elem: XmlElementView<'_>,
    limits: &XmlSecurityLimits,
    min_rsa_bits: usize,
    b64_budget: &mut usize,
) -> Result<XmlKeyInfo, XmlSecurityError> {
    let Some(ki_elem) = sig_elem.first_child_element("KeyInfo", DSIG_NS_URI) else {
        return Ok(XmlKeyInfo::default());
    };
    let parsed = XmlKeyInfoMatcher::parse_key_info_element_in_document(
        Some(doc),
        ki_elem,
        limits,
        min_rsa_bits,
        b64_budget,
    )?;
    Ok(parsed.to_xml_key_info())
}

fn extract_inclusive_prefixes(
    method_elem: XmlElementView<'_>,
) -> Result<Vec<String>, XmlSecurityError> {
    let Some(inc) = method_elem.first_child_element("InclusiveNamespaces", EXC_C14N_NS_URI) else {
        return Ok(Vec::new());
    };
    let Some(raw) = inc.attribute("PrefixList", "") else {
        return Ok(Vec::new());
    };
    Ok(raw
        .split([' ', '\t', '\r', '\n'])
        .filter(|tok| !tok.is_empty())
        .map(str::to_owned)
        .collect())
}

fn unique_child<'d>(
    parent: XmlElementView<'d>,
    local_name: &str,
    ns_uri: &str,
    err_code: &'static str,
) -> Result<XmlElementView<'d>, XmlSecurityError> {
    let mut matches = parent
        .child_elements()
        .filter(|e| e.local_name() == local_name && e.namespace_uri() == ns_uri);
    let Some(first) = matches.next() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            err_code,
        ));
    };
    if matches.next().is_some() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            err_code,
        ));
    }
    Ok(first)
}

fn decode_budgeted_base64(
    encoded: &str,
    remaining_budget: &mut usize,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    decode_strict_base64_budgeted(encoded, remaining_budget, true).map_err(|err| match err.kind {
        XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_BASE64",
        ),
        _ => XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_BASE64",
        ),
    })
}

fn debit_work(current: u64, delta: u64, limit: u64) -> Result<u64, XmlSecurityError> {
    let next = current.checked_add(delta).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_WORK_UNITS",
        )
    })?;
    if next > limit {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_WORK_UNITS",
        ));
    }
    Ok(next)
}

/// Controls where an enveloped `<ds:Signature>` is inserted inside the signed target element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvelopedSignaturePlacement<'a> {
    /// Insert immediately before the target element's closing tag (default).
    #[default]
    AppendEnd,
    /// Insert immediately after the first direct child matching `(namespace_uri, local_name)`,
    /// or immediately after the target element's opening tag if that child is absent.
    AfterFirstChildOrStart {
        /// Expected child XML namespace URI.
        namespace_uri: &'a str,
        /// Expected child XML local name.
        local_name: &'a str,
    },
}

fn effective_x509_chain<'a>(chain: &'a [Vec<u8>], leaf: Option<&'a [u8]>) -> Vec<&'a [u8]> {
    if !chain.is_empty() {
        chain.iter().map(Vec::as_slice).collect()
    } else if let Some(cert) = leaf {
        vec![cert]
    } else {
        Vec::new()
    }
}

/// Signs `xml_bytes` with an enveloped XMLDSig 1.1 `<ds:Signature>` inserted inside the root
/// element (or the element identified by `reference_id`).
pub fn sign_enveloped_xml(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    sign_enveloped_xml_with_placement(
        xml_bytes,
        reference_id,
        EnvelopedSignaturePlacement::AppendEnd,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer,
    )
}

/// Signs `xml_bytes` with an enveloped XMLDSig 1.1 `<ds:Signature>` placed according to
/// `placement` (for example, immediately after `<saml:Issuer>` per OASIS SAML 2.0 XSD).
pub fn sign_enveloped_xml_with_placement(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    placement: EnvelopedSignaturePlacement<'_>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let (prepared, sig_alg, canonical_si) = prepare_enveloped_sign(
        xml_bytes,
        reference_id,
        placement,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer.algorithm(),
        &cert_chain,
    )?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&prepared, sig_bytes.as_slice())
}

/// Asynchronously signs `xml_bytes` with an enveloped XMLDSig 1.1 `<ds:Signature>` using an
/// external HSM/KMS-compatible [`AsyncXmlDigestSigner`].
pub async fn sign_enveloped_xml_async(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn AsyncXmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    sign_enveloped_xml_with_placement_async(
        xml_bytes,
        reference_id,
        EnvelopedSignaturePlacement::AppendEnd,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer,
    )
    .await
}

/// Asynchronously signs `xml_bytes` with an enveloped XMLDSig 1.1 `<ds:Signature>` placed
/// according to `placement` using an [`AsyncXmlDigestSigner`].
pub async fn sign_enveloped_xml_with_placement_async(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    placement: EnvelopedSignaturePlacement<'_>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn AsyncXmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let (prepared, sig_alg, canonical_si) = prepare_enveloped_sign(
        xml_bytes,
        reference_id,
        placement,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer.algorithm(),
        &cert_chain,
    )?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer
        .sign_signed_info_async(XmlSigningInput {
            algorithm: sig_alg,
            canonical_signed_info: canonical_si.as_slice(),
            digest: digest.as_slice(),
        })
        .await?;
    finalize_placeholder(&prepared, sig_bytes.as_slice())
}

#[allow(clippy::too_many_arguments)]
fn prepare_multi_reference_enveloped_sign(
    xml_bytes: &[u8],
    signature_parent: NodeId,
    target_ids: &[&str],
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    sig_alg: XmlSignatureAlgorithm,
    x509_cert_chain_der: &[&[u8]],
) -> Result<(ScrubbedBuf, XmlSignatureAlgorithm, ScrubbedBuf), XmlSecurityError> {
    if target_ids.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_REFERENCES",
        ));
    }
    let doc = XmlDocument::parse(xml_bytes, XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let id_map = doc
        .validate_unique_ids(
            XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
            XmlSecurityLimits::default().max_ids_in_document,
        )
        .map_err(XmlSecurityError::from)?;
    let parent_elem = doc.element(signature_parent).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        )
    })?;

    let mut c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    if c14n_alg.is_exclusive() && !inclusive_prefixes.is_empty() {
        c14n_opts = c14n_opts
            .with_inclusive_namespace_prefixes(inclusive_prefixes.iter().copied())
            .map_err(XmlSecurityError::from)?;
    }

    let mut refs: Vec<(String, String)> = Vec::with_capacity(target_ids.len());
    let mut needs_enveloped_tx = false;
    for &id in target_ids {
        let target_node = id_map.get(id).copied().ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            )
        })?;
        let target_elem = doc.element(target_node).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_TARGET_NOT_FOUND",
            )
        })?;
        let mut cursor = Some(parent_elem);
        while let Some(el) = cursor {
            if el.node_id() == target_node {
                needs_enveloped_tx = true;
                break;
            }
            cursor = el.parent();
        }
        let canon =
            canonicalize_element(target_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
        let digest_b64 = BASE64_STD.encode(digest_alg.digest_bytes(canon.as_slice()));
        refs.push((format!("#{id}"), digest_b64));
    }

    let sig_xml = build_signature_xml(
        sig_alg,
        c14n_alg,
        inclusive_prefixes,
        &refs,
        digest_alg,
        needs_enveloped_tx,
        x509_cert_chain_der,
        None,
    )?;
    let spliced = splice_into_element(doc.raw_utf8(), parent_elem, sig_xml.as_slice())?;
    let reparsed = XmlDocument::parse(spliced.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = find_placeholder_signed_info(&reparsed)?;
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    Ok((spliced, sig_alg, canonical_si))
}

/// Signs a multi-reference enveloped SOAP/XML document embedding `<ds:Signature>` inside
/// `signature_parent` referencing every element ID listed in `target_ids`.
pub fn sign_multi_reference_enveloped_xml(
    xml_bytes: &[u8],
    signature_parent: NodeId,
    target_ids: &[&str],
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let (spliced, sig_alg, canonical_si) = prepare_multi_reference_enveloped_sign(
        xml_bytes,
        signature_parent,
        target_ids,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer.algorithm(),
        &cert_chain,
    )?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&spliced, sig_bytes.as_slice())
}

/// Asynchronously signs a multi-reference enveloped SOAP/XML document embedding `<ds:Signature>`
/// inside `signature_parent` referencing every element ID listed in `target_ids`.
pub async fn sign_multi_reference_enveloped_xml_async(
    xml_bytes: &[u8],
    signature_parent: NodeId,
    target_ids: &[&str],
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn AsyncXmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let (spliced, sig_alg, canonical_si) = prepare_multi_reference_enveloped_sign(
        xml_bytes,
        signature_parent,
        target_ids,
        c14n_alg,
        inclusive_prefixes,
        digest_alg,
        signer.algorithm(),
        &cert_chain,
    )?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer
        .sign_signed_info_async(XmlSigningInput {
            algorithm: sig_alg,
            canonical_signed_info: canonical_si.as_slice(),
            digest: digest.as_slice(),
        })
        .await?;
    finalize_placeholder(&spliced, sig_bytes.as_slice())
}

/// Produces an enveloping `<ds:Signature>` wrapping `payload_xml` inside `<ds:Object Id="{object_id}">`.
pub fn sign_enveloping_xml(
    object_id: &str,
    payload_xml: &[u8],
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let payload_doc = XmlDocument::parse(payload_xml, XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let mut obj_writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    obj_writer
        .write_start_element_ns(Some("ds"), "Object", Some(DSIG_NS_URI))
        .map_err(XmlSecurityError::from)?;
    obj_writer
        .write_attribute("Id", object_id)
        .map_err(XmlSecurityError::from)?;
    payload_doc
        .root()
        .write_to(&mut obj_writer)
        .map_err(XmlSecurityError::from)?;
    obj_writer
        .write_end_element()
        .map_err(XmlSecurityError::from)?;
    let obj_xml = obj_writer.finish().map_err(XmlSecurityError::from)?;

    let dummy_refs = vec![(
        format!("#{object_id}"),
        BASE64_STD.encode(digest_alg.digest_bytes(&[])),
    )];
    let sig_alg = signer.algorithm();
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let placeholder_sig = build_signature_xml(
        sig_alg,
        c14n_alg,
        &[],
        &dummy_refs,
        digest_alg,
        false,
        &cert_chain,
        Some(obj_xml.as_slice()),
    )?;
    let doc = XmlDocument::parse(placeholder_sig.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let obj_elem = doc
        .root()
        .first_child_element("Object", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_OBJECT_NOT_FOUND",
            )
        })?;
    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    let obj_canon = canonicalize_element(obj_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    let obj_digest_b64 = BASE64_STD.encode(digest_alg.digest_bytes(obj_canon.as_slice()));

    let real_refs = vec![(format!("#{object_id}"), obj_digest_b64)];
    let real_placeholder = build_signature_xml(
        sig_alg,
        c14n_alg,
        &[],
        &real_refs,
        digest_alg,
        false,
        &cert_chain,
        Some(obj_xml.as_slice()),
    )?;
    let reparsed = XmlDocument::parse(real_placeholder.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = reparsed
        .root()
        .first_child_element("SignedInfo", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNED_INFO",
            )
        })?;
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&real_placeholder, sig_bytes.as_slice())
}

/// Produces a detached `<ds:Signature>` over typed caller-bound [`XmlDetachedResource`]
/// instances (supporting raw binary / `cid:` attachments, `#base64` transform, and canonicalized
/// XML detached payloads).
pub fn sign_detached_resources(
    resources: &[XmlDetachedResource],
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if resources.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_REFERENCES",
        ));
    }
    let limits = XmlSecurityLimits::default();
    let sig_alg = signer.algorithm();

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element_ns(Some("ds"), "Signature", Some(DSIG_NS_URI))
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignedInfo")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:CanonicalizationMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignatureMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", sig_alg.uri())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;

    for res in resources {
        let digest_res = res.compute_digest(digest_alg, c14n_alg, &limits)?;
        let digest_b64 = BASE64_STD.encode(digest_res.digest.as_slice());

        w.write_start_element("ds:Reference")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("URI", res.reference_uri())
            .map_err(XmlSecurityError::from)?;
        match res.content_kind() {
            XmlDetachedContentKind::BinaryOctets => {}
            XmlDetachedContentKind::Base64Text => {
                w.write_start_element("ds:Transforms")
                    .map_err(XmlSecurityError::from)?;
                w.write_start_element("ds:Transform")
                    .map_err(XmlSecurityError::from)?;
                w.write_attribute("Algorithm", XMLDSIG_BASE64_TRANSFORM_URI)
                    .map_err(XmlSecurityError::from)?;
                w.write_end_element().map_err(XmlSecurityError::from)?;
                w.write_end_element().map_err(XmlSecurityError::from)?;
            }
            XmlDetachedContentKind::CanonicalizedXml => {
                w.write_start_element("ds:Transforms")
                    .map_err(XmlSecurityError::from)?;
                w.write_start_element("ds:Transform")
                    .map_err(XmlSecurityError::from)?;
                w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
                    .map_err(XmlSecurityError::from)?;
                if c14n_alg.is_exclusive() && !res.inclusive_namespace_prefixes().is_empty() {
                    let prefixes: Vec<&str> = res
                        .inclusive_namespace_prefixes()
                        .iter()
                        .map(String::as_str)
                        .collect();
                    write_inclusive_namespaces(&mut w, &prefixes)?;
                }
                w.write_end_element().map_err(XmlSecurityError::from)?;
                w.write_end_element().map_err(XmlSecurityError::from)?;
            }
        }
        w.write_start_element("ds:DigestMethod")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("Algorithm", digest_alg.uri())
            .map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:DigestValue")
            .map_err(XmlSecurityError::from)?;
        w.write_text(&digest_b64).map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }

    w.write_end_element().map_err(XmlSecurityError::from)?; // SignedInfo
    w.write_start_element("ds:SignatureValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(PLACEHOLDER_SIG)
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    if !cert_chain.is_empty() {
        w.write_start_element("ds:KeyInfo")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:X509Data")
            .map_err(XmlSecurityError::from)?;
        for cert_der in &cert_chain {
            w.write_start_element("ds:X509Certificate")
                .map_err(XmlSecurityError::from)?;
            w.write_text(&BASE64_STD.encode(cert_der))
                .map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?; // Signature
    let placeholder = w.finish().map_err(XmlSecurityError::from)?;

    let doc = XmlDocument::parse(placeholder.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = doc
        .root()
        .first_child_element("SignedInfo", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNED_INFO",
            )
        })?;
    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&placeholder, sig_bytes.as_slice())
}

/// Produces a detached `<ds:Signature>` over caller-supplied `(uri, bytes)` resource slices.
pub fn sign_detached_xml(
    references: &[(&str, &[u8])],
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if references.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_EMPTY_REFERENCES",
        ));
    }
    let mut refs = Vec::with_capacity(references.len());
    for &(uri, data) in references {
        if crate::detached::starts_with_ignore_ascii_case(uri, b"http://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"https://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"file://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"ftp://")
            || crate::detached::starts_with_ignore_ascii_case(uri, b"data:")
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_EXTERNAL_URI_FORBIDDEN",
            ));
        }
        let digest_b64 = BASE64_STD.encode(digest_alg.digest_bytes(data));
        refs.push((uri.to_owned(), digest_b64));
    }

    let sig_alg = signer.algorithm();
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let placeholder = build_signature_xml(
        sig_alg,
        c14n_alg,
        &[],
        &refs,
        digest_alg,
        false,
        &cert_chain,
        None,
    )?;
    let doc = XmlDocument::parse(placeholder.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = doc
        .root()
        .first_child_element("SignedInfo", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNED_INFO",
            )
        })?;
    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&placeholder, sig_bytes.as_slice())
}

#[allow(clippy::too_many_arguments)]
fn prepare_enveloped_sign(
    xml_bytes: &[u8],
    reference_id: Option<&str>,
    placement: EnvelopedSignaturePlacement<'_>,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    digest_alg: XmlDigestAlgorithm,
    sig_alg: XmlSignatureAlgorithm,
    x509_cert_chain_der: &[&[u8]],
) -> Result<(ScrubbedBuf, XmlSignatureAlgorithm, ScrubbedBuf), XmlSecurityError> {
    let doc = XmlDocument::parse(xml_bytes, XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let target_elem = match reference_id {
        None => doc.root(),
        Some(id) => {
            let map = doc
                .validate_unique_ids(
                    XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                    XmlSecurityLimits::default().max_ids_in_document,
                )
                .map_err(XmlSecurityError::from)?;
            let node_id = map.get(id).copied().ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                )
            })?;
            doc.element(node_id).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_SEC_TARGET_NOT_FOUND",
                )
            })?
        }
    };

    let mut c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    if c14n_alg.is_exclusive() && !inclusive_prefixes.is_empty() {
        c14n_opts = c14n_opts
            .with_inclusive_namespace_prefixes(inclusive_prefixes.iter().copied())
            .map_err(XmlSecurityError::from)?;
    }

    let target_canon =
        canonicalize_element(target_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    let digest_b64 = BASE64_STD.encode(digest_alg.digest_bytes(target_canon.as_slice()));
    let uri = match reference_id {
        Some(id) => format!("#{id}"),
        None => String::new(),
    };
    let refs = vec![(uri, digest_b64)];
    let sig_xml = build_signature_xml(
        sig_alg,
        c14n_alg,
        inclusive_prefixes,
        &refs,
        digest_alg,
        true,
        x509_cert_chain_der,
        None,
    )?;

    let spliced = splice_into_element_with_placement(
        doc.raw_utf8(),
        target_elem,
        sig_xml.as_slice(),
        placement,
    )?;
    let reparsed = XmlDocument::parse(spliced.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = find_placeholder_signed_info(&reparsed)?;
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;
    Ok((spliced, sig_alg, canonical_si))
}

fn find_placeholder_signed_info(doc: &XmlDocument) -> Result<XmlElementView<'_>, XmlSecurityError> {
    let sig_elem = doc
        .root()
        .descendants(true)
        .find(|s| {
            s.local_name() == "Signature"
                && s.namespace_uri() == DSIG_NS_URI
                && s.first_child_element("SignatureValue", DSIG_NS_URI)
                    .is_some_and(|v| v.inner_text().as_str() == PLACEHOLDER_SIG)
        })
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNED_INFO",
            )
        })?;
    sig_elem
        .first_child_element("SignedInfo", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_SEC_SIGNED_INFO",
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn build_signature_xml(
    sig_alg: XmlSignatureAlgorithm,
    c14n_alg: XmlCanonicalizationAlgorithm,
    inclusive_prefixes: &[&str],
    references: &[(String, String)],
    digest_alg: XmlDigestAlgorithm,
    include_enveloped_transform: bool,
    x509_cert_chain_der: &[&[u8]],
    object_raw_xml: Option<&[u8]>,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element_ns(Some("ds"), "Signature", Some(DSIG_NS_URI))
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignedInfo")
        .map_err(XmlSecurityError::from)?;

    // CanonicalizationMethod
    w.write_start_element("ds:CanonicalizationMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
        .map_err(XmlSecurityError::from)?;
    if c14n_alg.is_exclusive() && !inclusive_prefixes.is_empty() {
        write_inclusive_namespaces(&mut w, inclusive_prefixes)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?;

    // SignatureMethod
    w.write_start_element("ds:SignatureMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", sig_alg.uri())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;

    // References
    for (uri, digest_b64) in references {
        w.write_start_element("ds:Reference")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("URI", uri)
            .map_err(XmlSecurityError::from)?;
        if include_enveloped_transform || (!uri.is_empty() && object_raw_xml.is_none()) {
            w.write_start_element("ds:Transforms")
                .map_err(XmlSecurityError::from)?;
            if include_enveloped_transform {
                w.write_start_element("ds:Transform")
                    .map_err(XmlSecurityError::from)?;
                w.write_attribute("Algorithm", ENVELOPED_SIGNATURE_URI)
                    .map_err(XmlSecurityError::from)?;
                w.write_end_element().map_err(XmlSecurityError::from)?;
            }
            w.write_start_element("ds:Transform")
                .map_err(XmlSecurityError::from)?;
            w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
                .map_err(XmlSecurityError::from)?;
            if c14n_alg.is_exclusive() && !inclusive_prefixes.is_empty() {
                write_inclusive_namespaces(&mut w, inclusive_prefixes)?;
            }
            w.write_end_element().map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        w.write_start_element("ds:DigestMethod")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("Algorithm", digest_alg.uri())
            .map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:DigestValue")
            .map_err(XmlSecurityError::from)?;
        w.write_text(digest_b64).map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }

    w.write_end_element().map_err(XmlSecurityError::from)?; // SignedInfo

    // SignatureValue placeholder
    w.write_start_element("ds:SignatureValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(PLACEHOLDER_SIG)
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;

    // Optional KeyInfo with leaf-first X509Certificate chain
    if !x509_cert_chain_der.is_empty() {
        w.write_start_element("ds:KeyInfo")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:X509Data")
            .map_err(XmlSecurityError::from)?;
        for cert_der in x509_cert_chain_der {
            w.write_start_element("ds:X509Certificate")
                .map_err(XmlSecurityError::from)?;
            w.write_text(&BASE64_STD.encode(cert_der))
                .map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }

    if let Some(obj_bytes) = object_raw_xml {
        // Close with placeholder end tag by splicing object before </ds:Signature>.
        w.write_end_element().map_err(XmlSecurityError::from)?;
        let base = w.finish().map_err(XmlSecurityError::from)?;
        let close_tag = b"</ds:Signature>";
        let split_at = base.len().checked_sub(close_tag.len()).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_SPLICE_FAILED",
            )
        })?;
        let mut out = ScrubbedBuf::with_capacity(base.len().saturating_add(obj_bytes.len()));
        if let Some(head) = base.as_slice().get(..split_at) {
            out.extend_from_slice(head);
        }
        out.extend_from_slice(obj_bytes);
        out.extend_from_slice(close_tag);
        return Ok(out);
    }

    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.finish().map_err(XmlSecurityError::from)
}

fn write_inclusive_namespaces(
    w: &mut Utf8XmlWriter,
    prefixes: &[&str],
) -> Result<(), XmlSecurityError> {
    w.write_start_element_ns(Some("ec"), "InclusiveNamespaces", Some(EXC_C14N_NS_URI))
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("PrefixList", &prefixes.join(" "))
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)
}

fn splice_into_element_with_placement(
    raw_utf8: &[u8],
    elem: XmlElementView<'_>,
    child_xml: &[u8],
    placement: EnvelopedSignaturePlacement<'_>,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    match placement {
        EnvelopedSignaturePlacement::AppendEnd => splice_into_element(raw_utf8, elem, child_xml),
        EnvelopedSignaturePlacement::AfterFirstChildOrStart {
            namespace_uri,
            local_name,
        } => {
            if elem.is_empty_element() {
                return splice_into_element(raw_utf8, elem, child_xml);
            }
            let insert_at = if let Some(child) = elem.first_child_element(local_name, namespace_uri)
            {
                child
                    .raw_utf8_start_offset()
                    .saturating_add(child.raw_utf8_length())
            } else {
                find_open_tag_end_offset(raw_utf8, elem)?
            };
            let mut out =
                ScrubbedBuf::with_capacity(raw_utf8.len().saturating_add(child_xml.len()));
            if let Some(head) = raw_utf8.get(..insert_at) {
                out.extend_from_slice(head);
            }
            out.extend_from_slice(child_xml);
            if let Some(tail) = raw_utf8.get(insert_at..) {
                out.extend_from_slice(tail);
            }
            Ok(out)
        }
    }
}

fn find_open_tag_end_offset(
    raw_utf8: &[u8],
    elem: XmlElementView<'_>,
) -> Result<usize, XmlSecurityError> {
    let elem_start = elem.raw_utf8_start_offset();
    let elem_end = elem_start.saturating_add(elem.raw_utf8_length());
    let slice = raw_utf8.get(elem_start..elem_end).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_SPLICE_FAILED",
        )
    })?;
    let mut quote: Option<u8> = None;
    for (idx, &b) in slice.iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Ok(elem_start.saturating_add(idx).saturating_add(1));
        }
    }
    Err(XmlSecurityError::new(
        XmlSecurityFailureKind::InvalidInput,
        "CXML_SEC_SPLICE_FAILED",
    ))
}

fn splice_into_element(
    raw_utf8: &[u8],
    elem: XmlElementView<'_>,
    child_xml: &[u8],
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let elem_start = elem.raw_utf8_start_offset();
    let elem_end = elem_start.saturating_add(elem.raw_utf8_length());
    if elem.is_empty_element() {
        let open_end = elem_end.checked_sub(2).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_SPLICE_FAILED",
            )
        })?;
        let mut out = ScrubbedBuf::with_capacity(
            raw_utf8
                .len()
                .saturating_add(child_xml.len())
                .saturating_add(elem.qname().len())
                .saturating_add(4),
        );
        if let Some(head) = raw_utf8.get(..open_end) {
            out.extend_from_slice(head);
        }
        out.extend_from_slice(b">");
        out.extend_from_slice(child_xml);
        out.extend_from_slice(b"</");
        out.extend_from_slice(elem.qname().as_bytes());
        out.extend_from_slice(b">");
        if let Some(tail) = raw_utf8.get(elem_end..) {
            out.extend_from_slice(tail);
        }
        return Ok(out);
    }

    // Locate the matching closing tag '<' immediately before elem_end (handling trailing WS).
    let slice = raw_utf8.get(elem_start..elem_end).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_SPLICE_FAILED",
        )
    })?;
    let mut pos = slice.len();
    if pos == 0 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_SPLICE_FAILED",
        ));
    }
    // Back up past '>'.
    pos = pos.saturating_sub(1);
    while pos > 0
        && slice
            .get(pos.saturating_sub(1))
            .is_some_and(|&b| is_xml_whitespace(b))
    {
        pos = pos.saturating_sub(1);
    }
    let close_lt_rel = slice
        .get(..pos)
        .and_then(|s| s.iter().rposition(|&b| b == b'<'))
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_SPLICE_FAILED",
            )
        })?;
    let insert_at = elem_start.saturating_add(close_lt_rel);
    let mut out = ScrubbedBuf::with_capacity(raw_utf8.len().saturating_add(child_xml.len()));
    if let Some(head) = raw_utf8.get(..insert_at) {
        out.extend_from_slice(head);
    }
    out.extend_from_slice(child_xml);
    if let Some(tail) = raw_utf8.get(insert_at..) {
        out.extend_from_slice(tail);
    }
    Ok(out)
}

/// Clause specification for [`sign_xpath_filter2_xml`].
#[derive(Debug, Clone)]
pub struct XPathFilter2SignClause {
    /// Set operation (`intersect`, `subtract`, or `union`).
    pub operation: XmlDsigXPathFilterOperation,
    /// W3C XPath 1.0 filter expression (may reference `here()`).
    pub expression: String,
    /// Extra namespace bindings emitted on `<dsig-xpath:XPath>`.
    pub namespaces: Vec<(String, String)>,
}

/// Produces an enveloped whole-document `<ds:Signature>` using W3C XPath Filter 2.0
/// (`http://www.w3.org/2002/06/xmldsig-filter2`) with full `here()` binding support.
pub fn sign_xpath_filter2_xml(
    xml_bytes: &[u8],
    clauses: &[XPathFilter2SignClause],
    c14n_alg: XmlCanonicalizationAlgorithm,
    digest_alg: XmlDigestAlgorithm,
    signer: &dyn XmlDigestSigner,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if clauses.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_XPATH_FILTER_EMPTY",
        ));
    }
    let sig_alg = signer.algorithm();
    let cert_chain = effective_x509_chain(
        signer.x509_certificate_chain_der(),
        signer.x509_certificate_der(),
    );
    let digest_placeholder = "COREXML_DIGEST_PLACEHOLDER";

    let sig_placeholder = build_xpath_filter2_signature_xml(
        sig_alg,
        c14n_alg,
        clauses,
        digest_alg,
        digest_placeholder,
        &cert_chain,
    )?;
    let base_doc = XmlDocument::parse(xml_bytes, XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let spliced = splice_into_element(
        base_doc.raw_utf8(),
        base_doc.root(),
        sig_placeholder.as_slice(),
    )?;
    let doc = XmlDocument::parse(spliced.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let si_elem = find_placeholder_signed_info(&doc)?;
    let tx_elem = si_elem
        .first_child_element("Reference", DSIG_NS_URI)
        .and_then(|r| r.first_child_element("Transforms", DSIG_NS_URI))
        .and_then(|ts| {
            ts.child_elements().find(|t| {
                t.local_name() == "Transform"
                    && t.namespace_uri() == DSIG_NS_URI
                    && t.attribute("Algorithm", "") == Some(XPATH_FILTER2_URI)
            })
        })
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_XPATH_FILTER_EMPTY",
            )
        })?;

    let mut bound = Vec::with_capacity(clauses.len());
    for child in tx_elem.child_elements() {
        if child.local_name() == "XPath" && child.namespace_uri() == XPATH_FILTER2_URI {
            let op_attr = child.attribute("Filter", "").ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_XPATH_FILTER_OP",
                )
            })?;
            let op = XmlDsigXPathFilterOperation::from_attr(op_attr)?;
            let ns_ctx = XmlNamespaceContext::from_element_in_scope(child);
            let expr = child.inner_text();
            let filter = XmlDsigXPathFilter::compile(
                op,
                expr.as_str(),
                Some(&ns_ctx),
                Some(&XmlXPathOptions::default()),
            )?;
            bound.push((filter, Some(child.node_id())));
        }
    }

    let c14n_opts = XmlCanonicalizationOptions::new(c14n_alg);
    let filtered = apply_xpath_filter2_to_document(
        &doc,
        None,
        None,
        &bound,
        &c14n_opts,
        &XmlXPathOptions::default(),
        &XmlSecurityLimits::default(),
    )?;
    let digest_b64 = BASE64_STD.encode(digest_alg.digest_bytes(filtered.as_slice()));

    let with_digest_text = std::str::from_utf8(spliced.as_slice())
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_UTF8",
            )
        })?
        .replacen(digest_placeholder, &digest_b64, 1);
    let mut with_digest = ScrubbedBuf::with_capacity(with_digest_text.len());
    with_digest.extend_from_slice(with_digest_text.as_bytes());

    let reparsed = XmlDocument::parse(with_digest.as_slice(), XmlDocumentOptions::default())
        .map_err(XmlSecurityError::from)?;
    let reparsed_si = find_placeholder_signed_info(&reparsed)?;
    let canonical_si =
        canonicalize_element(reparsed_si, &c14n_opts).map_err(XmlSecurityError::from)?;
    let digest = sig_alg
        .digest_algorithm()
        .digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: digest.as_slice(),
    })?;
    finalize_placeholder(&with_digest, sig_bytes.as_slice())
}

fn build_ref_c14n_opts(
    ref_c14n: XmlCanonicalizationAlgorithm,
    ref_inclusive_prefixes: &[String],
    max_expanded_canonical_bytes: usize,
) -> Result<XmlCanonicalizationOptions, XmlSecurityError> {
    let mut opts = XmlCanonicalizationOptions::new(ref_c14n)
        .with_max_expanded_canonical_bytes(max_expanded_canonical_bytes);
    if ref_c14n.is_exclusive() && !ref_inclusive_prefixes.is_empty() {
        opts = opts
            .with_inclusive_namespace_prefixes(ref_inclusive_prefixes.iter().map(String::as_str))
            .map_err(XmlSecurityError::from)?;
    }
    Ok(opts)
}

fn build_xpath_filter2_signature_xml(
    sig_alg: XmlSignatureAlgorithm,
    c14n_alg: XmlCanonicalizationAlgorithm,
    clauses: &[XPathFilter2SignClause],
    digest_alg: XmlDigestAlgorithm,
    digest_b64: &str,
    x509_cert_chain_der: &[&[u8]],
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element_ns(Some("ds"), "Signature", Some(DSIG_NS_URI))
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignedInfo")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:CanonicalizationMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:SignatureMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", sig_alg.uri())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:Reference")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("URI", "")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:Transforms")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:Transform")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", XPATH_FILTER2_URI)
        .map_err(XmlSecurityError::from)?;
    for clause in clauses {
        w.write_start_element("dsig-xpath:XPath")
            .map_err(XmlSecurityError::from)?;
        w.write_namespace_decl(Some("dsig-xpath"), XPATH_FILTER2_URI)
            .map_err(XmlSecurityError::from)?;
        for (prefix, uri) in &clause.namespaces {
            w.write_namespace_decl(Some(prefix.as_str()), uri.as_str())
                .map_err(XmlSecurityError::from)?;
        }
        w.write_attribute("Filter", clause.operation.as_str())
            .map_err(XmlSecurityError::from)?;
        w.write_text(clause.expression.as_str())
            .map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?; // Transform
    w.write_start_element("ds:Transform")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", canonicalization_algorithm_uri(c14n_alg))
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?; // Transforms
    w.write_start_element("ds:DigestMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", digest_alg.uri())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:DigestValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(digest_b64).map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?; // Reference
    w.write_end_element().map_err(XmlSecurityError::from)?; // SignedInfo
    w.write_start_element("ds:SignatureValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(PLACEHOLDER_SIG)
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    if !x509_cert_chain_der.is_empty() {
        w.write_start_element("ds:KeyInfo")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("ds:X509Data")
            .map_err(XmlSecurityError::from)?;
        for cert_der in x509_cert_chain_der {
            w.write_start_element("ds:X509Certificate")
                .map_err(XmlSecurityError::from)?;
            w.write_text(&BASE64_STD.encode(cert_der))
                .map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?; // Signature
    w.finish().map_err(XmlSecurityError::from)
}

fn finalize_placeholder(
    prepared: &ScrubbedBuf,
    signature_bytes: &[u8],
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let text = std::str::from_utf8(prepared.as_slice()).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_UTF8",
        )
    })?;
    let b64 = BASE64_STD.encode(signature_bytes);
    let (head, tail) = text.split_once(PLACEHOLDER_SIG).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_PLACEHOLDER_MISSING",
        )
    })?;
    let mut out = ScrubbedBuf::with_capacity(
        head.len()
            .saturating_add(b64.len())
            .saturating_add(tail.len()),
    );
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(b64.as_bytes());
    out.extend_from_slice(tail.as_bytes());
    Ok(out)
}
