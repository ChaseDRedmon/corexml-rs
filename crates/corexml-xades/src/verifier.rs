//! Offline-only ETSI EN 319 132-1 V1.3.1 XAdES Baseline verifier (`B-B`, `B-T`, `B-LT`, `B-LTA`).
//!
//! Enforces strict ETSI EN 319 132-1 structural/anti-XSW invariants (rejecting legacy
//! `SigningCertificate` v1, `ds:RetrievalMethod`, misplaced `QualifyingProperties`, mismatched
//! `QualifyingProperties/@Target`, extra unsigned `ds:Object`s, and unexpected
//! `UnsignedSignatureProperties` children), `B-LT` revocation freshness, and `B-LTA`
//! archive timestamp cover ordering and monotonic chain verification.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, canonicalize_element, canonicalize_element_excluding_to_sink,
    canonicalize_element_to_sink,
};
use corexml_core::{ScrubbedBuf, XmlProcessingFailureKind};
use corexml_crypto::{
    DigestSink, ENVELOPED_SIGNATURE_URI, XmlDigestAlgorithm, XmlKeyInfo, XmlPublicKey,
    XmlSecurityError, XmlSecurityFailureKind, XmlSecurityTelemetry, XmlSignatureAlgorithm,
    XmlTrustPolicy, c14n_algorithm_from_uri, sha256_hex_upper,
};
use corexml_dom::{XmlElementView, XmlIdAttributeRule};

use crate::constants::{
    EXC_C14N_NS_URI, SIGNED_PROPERTIES_REFERENCE_TYPE, XADES_132_NS_URI, XADES_141_NS_URI,
    XMLDSIG_NS_URI,
};
use crate::der_codec::{cert_validity_unix, ct_eq, load_cert_bounded, parse_strict_rfc3339_utc};
use crate::models::{
    XadesArchiveTimestampSpec, XadesDetachedBinarySignatureInfo, XadesDetachedContentKind,
    XadesDetachedReferenceDigest, XadesDetachedResource, XadesDetachedTargetReference, XadesLevel,
    XadesLimits, XadesPackaging, XadesTimestampInfo, XadesVerificationOptions,
    XadesVerificationResult,
};
use crate::revocation::{validate_crl_der_detailed, validate_ocsp_response_der_detailed};
use crate::signer::{
    c14n_options, compute_archive_timestamp_imprint, find_descendant, find_sig_element,
    parse_xades_xml, validate_detached_resources,
};
use crate::timestamp::{
    parse_and_validate_timestamp_token, parse_timestamp_token, verify_issuer_serial_v2_matches,
};

/// Verifies an enveloped or enveloping XAdES signature offline (zero network calls).
pub fn verify_xades(
    signed_xml_utf8: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &XadesVerificationOptions,
) -> Result<XadesVerificationResult, XmlSecurityError> {
    let sink = options.audit_sink.as_deref();
    let started = XmlSecurityTelemetry::start_timer(sink.is_some());
    let res = if options.expected_packaging == Some(XadesPackaging::Detached) {
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_USE_VERIFY_DETACHED",
        ))
    } else {
        verify_core(signed_xml_utf8, &[], None, trust_policy, options)
    };
    emit_xades_telemetry(&res, started, options);
    res
}

/// Verifies a detached XAdES signature against caller-supplied detached resource(s) offline.
pub fn verify_xades_detached(
    detached_sig_xml: &[u8],
    resources: &[XadesDetachedResource],
    trust_policy: &dyn XmlTrustPolicy,
    options: &XadesVerificationOptions,
) -> Result<XadesVerificationResult, XmlSecurityError> {
    let sink = options.audit_sink.as_deref();
    let started = XmlSecurityTelemetry::start_timer(sink.is_some());
    let res = (|| {
        if let Some(exp) = options.expected_packaging
            && exp != XadesPackaging::Detached
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_PACKAGING_MISMATCH",
            ));
        }
        validate_detached_resources(resources, &options.limits)?;
        verify_core(detached_sig_xml, resources, None, trust_policy, options)
    })();
    emit_xades_telemetry(&res, started, options);
    res
}

/// Verifies a detached binary XAdES signature offline using precomputed raw-octet reference
/// digests (matching `XadesVerifier.VerifyDetachedBinaryPrehashed` for single-pass streaming
/// container verifiers such as ASiC).
pub fn verify_xades_detached_binary_prehashed(
    detached_sig_xml: &[u8],
    expected_uris: &[String],
    precomputed_digests: &[XadesDetachedReferenceDigest],
    trust_policy: &dyn XmlTrustPolicy,
    options: &XadesVerificationOptions,
) -> Result<XadesVerificationResult, XmlSecurityError> {
    let sink = options.audit_sink.as_deref();
    let started = XmlSecurityTelemetry::start_timer(sink.is_some());
    let res = (|| {
        if let Some(exp) = options.expected_packaging
            && exp != XadesPackaging::Detached
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_PACKAGING_MISMATCH",
            ));
        }
        if expected_uris.is_empty() || precomputed_digests.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_DETACHED",
            ));
        }
        verify_core(
            detached_sig_xml,
            &[],
            Some((expected_uris, precomputed_digests)),
            trust_policy,
            options,
        )
    })();
    emit_xades_telemetry(&res, started, options);
    res
}

fn emit_xades_telemetry(
    result: &Result<XadesVerificationResult, XmlSecurityError>,
    started: Option<std::time::Instant>,
    options: &XadesVerificationOptions,
) {
    let sink = options.audit_sink.as_deref();
    match result {
        Ok(res) => {
            let thumb = (!res.signer_certificate_der.is_empty())
                .then(|| sha256_hex_upper(&res.signer_certificate_der));
            XmlSecurityTelemetry::record_success(
                "xades",
                "verify",
                None,
                Some(res.signature_algorithm.uri()),
                Some(res.security_tier),
                thumb,
                None,
                started,
                sink,
                Some(options.evaluation_time_unix),
            );
        }
        Err(err) => XmlSecurityTelemetry::record_failure(
            "xades",
            "verify",
            "verify",
            err.kind,
            err.code,
            None,
            started,
            sink,
            Some(options.evaluation_time_unix),
        ),
    }
}

/// Pre-inspects a detached binary XAdES signature to discover its referenced URIs, digest
/// algorithms, and `ArchiveTimeStamp` positions before single-pass streaming verification.
pub fn inspect_detached_binary_signature(
    detached_sig_xml: &[u8],
    limits: &XadesLimits,
) -> Result<XadesDetachedBinarySignatureInfo, XmlSecurityError> {
    limits.validate()?;
    if detached_sig_xml.len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_INPUT_BYTES",
        ));
    }
    let doc = parse_xades_xml(detached_sig_xml, limits)?;
    let sig_elem = find_sig_element(&doc, XadesPackaging::Detached).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_XADES_SIGNATURE_NOT_FOUND",
        )
    })?;
    let si_elem = single_child(sig_elem, "SignedInfo", XMLDSIG_NS_URI)?;
    let mut target_references = Vec::new();
    let mut seen_uris = HashSet::new();
    for r in si_elem.child_elements() {
        if r.local_name() != "Reference" || r.namespace_uri() != XMLDSIG_NS_URI {
            continue;
        }
        if r.attribute("Type", "") == Some(SIGNED_PROPERTIES_REFERENCE_TYPE) {
            continue;
        }
        let uri = r.attribute("URI", "").unwrap_or("").to_owned();
        if uri.is_empty() || uri.bytes().any(|b| b.is_ascii_control()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_INVALID_REF_URI",
            ));
        }
        if !seen_uris.insert(uri.clone()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_XADES_DUPLICATE_REFERENCE_URI",
            ));
        }
        let dm = single_child(r, "DigestMethod", XMLDSIG_NS_URI)?;
        let digest_algorithm =
            XmlDigestAlgorithm::from_uri(dm.attribute("Algorithm", "").unwrap_or(""))?;
        target_references.push(XadesDetachedTargetReference {
            uri,
            digest_algorithm,
        });
    }

    let mut archive_timestamps = Vec::new();
    if let Some(qp) = find_descendant(sig_elem, "QualifyingProperties", XADES_132_NS_URI)
        && let Some(up) = qp.first_child_element("UnsignedProperties", XADES_132_NS_URI)
        && let Some(usp) = up.first_child_element("UnsignedSignatureProperties", XADES_132_NS_URI)
    {
        for (idx, child) in usp.child_elements().enumerate() {
            if idx >= limits.max_unsigned_properties {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_XADES_LIMIT_UNSIGNED_PROPS",
                ));
            }
            if child.local_name() == "ArchiveTimeStamp" && child.namespace_uri() == XADES_141_NS_URI
            {
                let mut b64_budget = limits.max_decoded_base64_bytes;
                let der = read_encapsulated_timestamp(child, &mut b64_budget)?;
                let parsed = parse_timestamp_token(&der, limits)?;
                archive_timestamps.push(XadesArchiveTimestampSpec {
                    child_index: idx,
                    digest_algorithm: parsed.digest_algorithm,
                });
            }
        }
    }

    Ok(XadesDetachedBinarySignatureInfo {
        target_references,
        archive_timestamps,
    })
}

fn verify_core(
    signed_xml: &[u8],
    detached: &[XadesDetachedResource],
    prehashed: Option<(&[String], &[XadesDetachedReferenceDigest])>,
    trust_policy: &dyn XmlTrustPolicy,
    options: &XadesVerificationOptions,
) -> Result<XadesVerificationResult, XmlSecurityError> {
    let limits = &options.limits;
    limits.validate()?;
    if signed_xml.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_EMPTY_INPUT",
        ));
    }
    if signed_xml.len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_INPUT_BYTES",
        ));
    }

    let doc = parse_xades_xml(signed_xml, limits)?;
    let id_map = doc
        .validate_unique_ids(
            XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
            limits.max_ids_in_document,
        )
        .map_err(|err| match err.kind {
            XmlProcessingFailureKind::DuplicateAttribute => XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_XADES_DUPLICATE_ID",
            ),
            XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XADES_LIMIT_IDS",
            ),
            _ => XmlSecurityError::from(err),
        })?;

    // Reject legacy xades:SigningCertificate (v1) anywhere in the document!
    if doc
        .root()
        .descendants(true)
        .any(|e| e.local_name() == "SigningCertificate" && e.namespace_uri() == XADES_132_NS_URI)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_LEGACY_SIGNING_CERT_REJECTED",
        ));
    }

    // Reject ds:RetrievalMethod anywhere in the document!
    if doc
        .root()
        .descendants(true)
        .any(|e| e.local_name() == "RetrievalMethod" && e.namespace_uri() == XMLDSIG_NS_URI)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_RETRIEVAL_METHOD_DISALLOWED",
        ));
    }

    // Ensure exactly one <ds:Signature> in the entire document.
    let sig_nodes: Vec<XmlElementView<'_>> = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "Signature" && e.namespace_uri() == XMLDSIG_NS_URI)
        .collect();
    if sig_nodes.len() != 1 {
        return Err(XmlSecurityError::new(
            if sig_nodes.is_empty() {
                XmlSecurityFailureKind::TargetNotFound
            } else {
                XmlSecurityFailureKind::AmbiguousTarget
            },
            "CXML_XADES_SIGNATURE_COUNT",
        ));
    }
    let Some(sig_elem) = sig_nodes.first().copied() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_XADES_SIGNATURE_NOT_FOUND",
        ));
    };

    let is_detached_mode = !detached.is_empty() || prehashed.is_some();
    let is_sig_root = sig_elem.node_id() == doc.root().node_id();
    if is_detached_mode && !is_sig_root {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_PACKAGING_MISMATCH",
        ));
    }
    // Enveloped ds:Signature MUST be a direct child of the document root element.
    if !is_sig_root {
        let direct = doc
            .root()
            .child_elements()
            .any(|c| c.node_id() == sig_elem.node_id());
        if !direct {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_SIGNATURE_NOT_DIRECT_CHILD",
            ));
        }
    }

    let sig_id = sig_elem.attribute("Id", "").unwrap_or("").to_owned();
    if !is_valid_ncname(&sig_id) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_SIGNATURE_ID",
        ));
    }

    // Validate all direct children of <ds:Signature>: no duplicates, no unexpected elements.
    let mut si_opt: Option<XmlElementView<'_>> = None;
    let mut sv_opt: Option<XmlElementView<'_>> = None;
    let mut ki_opt: Option<XmlElementView<'_>> = None;
    let mut object_elems: Vec<XmlElementView<'_>> = Vec::new();
    for ch in sig_elem.child_elements() {
        if ch.namespace_uri() != XMLDSIG_NS_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_UNEXPECTED_DS_CHILD",
            ));
        }
        match ch.local_name() {
            "SignedInfo" => {
                if si_opt.is_some() {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DUPLICATE_SIGNED_INFO",
                    ));
                }
                si_opt = Some(ch);
            }
            "SignatureValue" => {
                if sv_opt.is_some() {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DUPLICATE_SIGNATURE_VALUE",
                    ));
                }
                sv_opt = Some(ch);
            }
            "KeyInfo" => {
                if ki_opt.is_some() {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DUPLICATE_KEY_INFO",
                    ));
                }
                ki_opt = Some(ch);
            }
            "Object" => {
                if object_elems.len() >= limits.max_objects {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_LIMIT_OBJECTS",
                    ));
                }
                object_elems.push(ch);
            }
            _ => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_XADES_UNEXPECTED_DS_CHILD",
                ));
            }
        }
    }
    let (Some(si_elem), Some(sv_elem)) = (si_opt, sv_opt) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_CORE_ELEMENTS",
        ));
    };

    // Validate all direct children of <ds:SignedInfo>.
    let mut c14n_elem_opt: Option<XmlElementView<'_>> = None;
    let mut sig_method_elem_opt: Option<XmlElementView<'_>> = None;
    let mut ref_elems: Vec<XmlElementView<'_>> = Vec::new();
    for ch in si_elem.child_elements() {
        if ch.namespace_uri() != XMLDSIG_NS_URI {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_UNEXPECTED_SIGNED_INFO_CHILD",
            ));
        }
        match ch.local_name() {
            "CanonicalizationMethod" => {
                if c14n_elem_opt.is_some() {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DUPLICATE_C14N",
                    ));
                }
                c14n_elem_opt = Some(ch);
            }
            "SignatureMethod" => {
                if sig_method_elem_opt.is_some() {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DUPLICATE_SIGNATURE_METHOD",
                    ));
                }
                sig_method_elem_opt = Some(ch);
            }
            "Reference" => {
                if ref_elems.len() >= limits.max_references {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_LIMIT_REFERENCES",
                    ));
                }
                ref_elems.push(ch);
            }
            _ => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_XADES_UNEXPECTED_SIGNED_INFO_CHILD",
                ));
            }
        }
    }
    let c14n_elem = c14n_elem_opt.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_C14N",
        )
    })?;
    let c14n_alg = c14n_algorithm_from_uri(c14n_elem.attribute("Algorithm", "").unwrap_or(""))?;
    if !options.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    let si_inclusive_prefixes = parse_inclusive_prefixes(c14n_elem, c14n_alg)?;

    let sig_method_elem = sig_method_elem_opt.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_SIG_METHOD",
        )
    })?;
    let sig_alg =
        XmlSignatureAlgorithm::from_uri(sig_method_elem.attribute("Algorithm", "").unwrap_or(""))?;
    if !options.allowed_signature_algorithms.contains(&sig_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_SIG_ALG",
        ));
    }

    if ref_elems.len() < 2 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_REFERENCE_COUNT",
        ));
    }

    let mut sp_ref: Option<XmlElementView<'_>> = None;
    let mut target_refs = Vec::new();
    let mut seen_target_uris = HashSet::new();
    for r in ref_elems {
        if r.attribute("Type", "") == Some(SIGNED_PROPERTIES_REFERENCE_TYPE) {
            if sp_ref.is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_XADES_DUPLICATE_SP_REF",
                ));
            }
            sp_ref = Some(r);
        } else {
            let uri = r.attribute("URI", "").unwrap_or("");
            if !seen_target_uris.insert(uri.to_owned()) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_XADES_DUPLICATE_REFERENCE_URI",
                ));
            }
            target_refs.push(r);
        }
    }
    let sp_ref = sp_ref.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_MISSING_SP_REF",
        )
    })?;

    // Determine packaging.
    let packaging = if !is_sig_root {
        XadesPackaging::Enveloped
    } else if is_detached_mode
        || target_refs
            .first()
            .and_then(|r| r.attribute("URI", ""))
            .is_some_and(|u| !u.is_empty() && !u.starts_with('#'))
    {
        XadesPackaging::Detached
    } else {
        XadesPackaging::Enveloping
    };
    if let Some(expected) = options.expected_packaging
        && expected != packaging
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_PACKAGING_MISMATCH",
        ));
    }

    // Strict XSW check: exactly ONE xades:QualifyingProperties and ONE xades:SignedProperties
    // in the entire document, and QualifyingProperties MUST be the sole direct child of this
    // ds:Signature's own ds:Object.
    let total_qp = doc
        .root()
        .descendants(true)
        .filter(|e| {
            e.local_name() == "QualifyingProperties" && e.namespace_uri() == XADES_132_NS_URI
        })
        .count();
    if total_qp != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_QP_COUNT",
        ));
    }
    let total_sp = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "SignedProperties" && e.namespace_uri() == XADES_132_NS_URI)
        .count();
    if total_sp != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_SP_COUNT_INVALID",
        ));
    }

    let mut qp_elem_opt: Option<XmlElementView<'_>> = None;
    let mut qp_obj_opt: Option<XmlElementView<'_>> = None;
    for obj in &object_elems {
        if let Some(candidate) =
            optional_single_child(*obj, "QualifyingProperties", XADES_132_NS_URI)?
        {
            if qp_elem_opt.is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_XADES_QP_COUNT",
                ));
            }
            qp_elem_opt = Some(candidate);
            qp_obj_opt = Some(*obj);
        }
    }
    let (Some(qp_elem), Some(qp_obj)) = (qp_elem_opt, qp_obj_opt) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_XSW_SP_OUTSIDE_OBJECT",
        ));
    };
    if qp_obj.child_elements().count() != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_UNEXPECTED_OBJECT_CHILD",
        ));
    }
    if packaging == XadesPackaging::Enveloping {
        if object_elems.len() != 2 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_XADES_UNEXPECTED_OBJECT",
            ));
        }
    } else if object_elems.len() != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_UNEXPECTED_OBJECT",
        ));
    }

    let expected_qp_target = format!("#{sig_id}");
    if qp_elem.attribute("Target", "") != Some(expected_qp_target.as_str()) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_TARGET_BINDING_MISMATCH",
        ));
    }

    let signed_props_elem = single_child(qp_elem, "SignedProperties", XADES_132_NS_URI)?;
    let signed_props_id = signed_props_elem.attribute("Id", "").unwrap_or("");
    if !is_valid_ncname(signed_props_id) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_SP_ID",
        ));
    }
    let expected_sp_uri = format!("#{signed_props_id}");
    if sp_ref.attribute("URI", "") != Some(expected_sp_uri.as_str()) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_SP_REF_URI_MISMATCH",
        ));
    }

    let unsigned_props_opt =
        optional_single_child(qp_elem, "UnsignedProperties", XADES_132_NS_URI)?;
    let unsigned_sig_props_opt = match unsigned_props_opt {
        Some(up) => optional_single_child(up, "UnsignedSignatureProperties", XADES_132_NS_URI)?,
        None => None,
    };

    // Extract KeyInfo certs.
    let mut b64_budget = limits.max_decoded_base64_bytes;
    let mut key_info = XmlKeyInfo::default();
    if let Some(ki) = ki_opt {
        for ch in ki.child_elements() {
            if ch.namespace_uri() == XMLDSIG_NS_URI && ch.local_name() == "X509Data" {
                for x in ch.child_elements() {
                    if x.namespace_uri() == XMLDSIG_NS_URI && x.local_name() == "X509Certificate" {
                        if key_info.x509_certificates_der.len() >= limits.max_certificate_count {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::LimitExceeded,
                                "CXML_XADES_LIMIT_CERTS",
                            ));
                        }
                        let der = decode_b64_budgeted(x.inner_text().as_str(), &mut b64_budget)?;
                        let _ = load_cert_bounded(&der, limits.max_certificate_der_bytes)?;
                        key_info.x509_certificates_der.push(der);
                    }
                }
            }
        }
    }

    // Resolve trusted signer keys & verify ds:SignedInfo signature.
    let trusted_keys = trust_policy.resolve_verification_keys(&key_info)?;
    if trusted_keys.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_UNTRUSTED_SIGNER",
        ));
    }
    let si_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes)
        .with_inclusive_namespace_prefixes(si_inclusive_prefixes)
        .map_err(XmlSecurityError::from)?;
    let canonical_si = canonicalize_element(si_elem, &si_opts).map_err(XmlSecurityError::from)?;
    let sig_bytes = decode_b64_budgeted(sv_elem.inner_text().as_str(), &mut b64_budget)?;

    let mut verified_idx: Option<usize> = None;
    for (attempt, key) in trusted_keys.iter().enumerate() {
        if attempt >= limits.max_candidate_verification_attempts {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XADES_CANDIDATE_KEY_LIMIT",
            ));
        }
        if key
            .verify_signature(
                sig_alg,
                options.minimum_rsa_key_size_bits,
                canonical_si.as_slice(),
                &sig_bytes,
            )
            .is_ok()
        {
            verified_idx = Some(attempt);
            break;
        }
    }
    let Some(v_idx) = verified_idx else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_SIGNATURE_INVALID",
        ));
    };

    // Select the verified signer cert (must match the verified public key!).
    let verified_key = trusted_keys.get(v_idx).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_UNTRUSTED_SIGNER",
        )
    })?;
    let signer_cert_der = key_info
        .x509_certificates_der
        .iter()
        .find(|der| {
            XmlPublicKey::from_x509_der(der)
                .ok()
                .is_some_and(|pk| &pk == verified_key)
        })
        .cloned()
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_XADES_MISSING_SIGNER_CERT",
            )
        })?;

    // Verify SignedSignatureProperties (SigningCertificateV2 + optional SigningTime).
    let ssp = single_child(
        signed_props_elem,
        "SignedSignatureProperties",
        XADES_132_NS_URI,
    )?;
    verify_signing_certificate_v2(
        ssp,
        &signer_cert_der,
        &options.allowed_digest_algorithms,
        &mut b64_budget,
    )?;
    let claimed_signing_time_unix =
        if let Some(st) = optional_single_child(ssp, "SigningTime", XADES_132_NS_URI)? {
            if st.child_elements().next().is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_INVALID_SIGNING_TIME",
                ));
            }
            Some(parse_strict_rfc3339_utc(st.inner_text().as_str().trim())?)
        } else {
            None
        };

    // Verify SignedProperties digest.
    let sp_dig_alg = read_ref_digest_alg(sp_ref, &options.allowed_digest_algorithms)?;
    let sp_expected = read_ref_digest_val(sp_ref, &mut b64_budget)?;
    let (sp_c14n, sp_prefixes) = read_ref_c14n(sp_ref, c14n_alg, &options.allowed_c14n_algorithms)?;
    let mut sp_sink = DigestSink::new(sp_dig_alg);
    let sp_c14n_opts = c14n_options(sp_c14n, limits.max_expanded_canonical_bytes)
        .with_inclusive_namespace_prefixes(sp_prefixes)
        .map_err(XmlSecurityError::from)?;
    canonicalize_element_to_sink(signed_props_elem, &sp_c14n_opts, &mut sp_sink)
        .map_err(XmlSecurityError::from)?;
    if !ct_eq(sp_sink.finish().as_ref(), &sp_expected) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_SP_DIGEST_MISMATCH",
        ));
    }

    // Verify target reference(s).
    let mut enveloping_obj_id: Option<String> = None;
    let mut verified_target = ScrubbedBuf::with_capacity(0);
    if packaging == XadesPackaging::Detached {
        if let Some((expected_uris, precomputed)) = prehashed {
            if target_refs.len() != expected_uris.len() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_XADES_DETACHED_REF_MISMATCH",
                ));
            }
            let mut remaining: HashSet<&str> = expected_uris.iter().map(String::as_str).collect();
            let mut digest_map: HashMap<(&str, XmlDigestAlgorithm), &[u8]> =
                HashMap::with_capacity(precomputed.len());
            for item in precomputed {
                digest_map.insert((item.uri.as_str(), item.digest_algorithm), &item.digest);
            }
            for r in &target_refs {
                let uri = r.attribute("URI", "").unwrap_or("");
                if !remaining.remove(uri) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_DETACHED_REF_MISMATCH",
                    ));
                }
                if r.first_child_element("Transforms", XMLDSIG_NS_URI)
                    .is_some()
                {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_TRANSFORM_MISMATCH",
                    ));
                }
                let r_dig = read_ref_digest_alg(*r, &options.allowed_digest_algorithms)?;
                let r_exp = read_ref_digest_val(*r, &mut b64_budget)?;
                let Some(actual) = digest_map.get(&(uri, r_dig)) else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_XADES_DIGEST_NOT_COMPUTED",
                    ));
                };
                if !ct_eq(actual, &r_exp) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_XADES_TARGET_DIGEST_MISMATCH",
                    ));
                }
            }
            if !remaining.is_empty() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_XADES_DETACHED_REF_MISMATCH",
                ));
            }
        } else {
            if target_refs.len() != detached.len() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_XADES_DETACHED_REF_MISMATCH",
                ));
            }
            for r in &target_refs {
                let uri = r.attribute("URI", "").unwrap_or("");
                let res = detached
                    .iter()
                    .find(|d| d.reference_uri == uri)
                    .ok_or_else(|| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::TargetNotFound,
                            "CXML_XADES_DETACHED_REF_MISMATCH",
                        )
                    })?;
                let r_dig = read_ref_digest_alg(*r, &options.allowed_digest_algorithms)?;
                let r_exp = read_ref_digest_val(*r, &mut b64_budget)?;
                let actual = match res.content_kind {
                    XadesDetachedContentKind::BinaryOctets => {
                        if r.first_child_element("Transforms", XMLDSIG_NS_URI)
                            .is_some()
                        {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::ProfileMismatch,
                                "CXML_XADES_TRANSFORM_MISMATCH",
                            ));
                        }
                        r_dig.digest_bytes(&res.content)
                    }
                    XadesDetachedContentKind::CanonicalizedXml => {
                        let (r_c14n, r_prefixes) =
                            read_ref_c14n(*r, c14n_alg, &options.allowed_c14n_algorithms)?;
                        let rdoc = parse_xades_xml(&res.content, limits)?;
                        let mut sink = DigestSink::new(r_dig);
                        let r_c14n_opts = c14n_options(r_c14n, limits.max_expanded_canonical_bytes)
                            .with_inclusive_namespace_prefixes(r_prefixes)
                            .map_err(XmlSecurityError::from)?;
                        canonicalize_element_to_sink(rdoc.root(), &r_c14n_opts, &mut sink)
                            .map_err(XmlSecurityError::from)?;
                        sink.finish().as_ref().to_vec()
                    }
                };
                if !ct_eq(&actual, &r_exp) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_XADES_TARGET_DIGEST_MISMATCH",
                    ));
                }
            }
        }
    } else {
        if target_refs.len() != 1 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_REFERENCE_COUNT",
            ));
        }
        let Some(t_ref) = target_refs.first().copied() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_XADES_REFERENCE_COUNT",
            ));
        };
        let t_dig = read_ref_digest_alg(t_ref, &options.allowed_digest_algorithms)?;
        let t_exp = read_ref_digest_val(t_ref, &mut b64_budget)?;
        let (t_c14n, t_prefixes) =
            read_ref_c14n(t_ref, c14n_alg, &options.allowed_c14n_algorithms)?;
        let t_opts = c14n_options(t_c14n, limits.max_expanded_canonical_bytes)
            .with_inclusive_namespace_prefixes(t_prefixes)
            .map_err(XmlSecurityError::from)?;
        let uri = t_ref.attribute("URI", "").unwrap_or("");
        let canonical = if packaging == XadesPackaging::Enveloped {
            if !uri.is_empty() {
                let id = uri.strip_prefix('#').ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_XADES_INVALID_TARGET_URI",
                    )
                })?;
                let Some(&nid) = id_map.get(id) else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::TargetNotFound,
                        "CXML_XADES_TARGET_NOT_FOUND",
                    ));
                };
                let el = doc.element(nid).ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::TargetNotFound,
                        "CXML_XADES_TARGET_NOT_FOUND",
                    )
                })?;
                let mut sink = DigestSink::new(t_dig);
                canonicalize_element_excluding_to_sink(
                    el,
                    Some(sig_elem.node_id()),
                    &t_opts,
                    &mut sink,
                )
                .map_err(XmlSecurityError::from)?;
                if !ct_eq(sink.finish().as_ref(), &t_exp) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_XADES_TARGET_DIGEST_MISMATCH",
                    ));
                }
                let mut buf_sink = VecBufSink::new(limits.max_expanded_canonical_bytes);
                canonicalize_element_excluding_to_sink(
                    el,
                    Some(sig_elem.node_id()),
                    &t_opts,
                    &mut buf_sink,
                )
                .map_err(XmlSecurityError::from)?;
                buf_sink.finish()
            } else {
                let mut sink = DigestSink::new(t_dig);
                canonicalize_element_excluding_to_sink(
                    doc.root(),
                    Some(sig_elem.node_id()),
                    &t_opts,
                    &mut sink,
                )
                .map_err(XmlSecurityError::from)?;
                if !ct_eq(sink.finish().as_ref(), &t_exp) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_XADES_TARGET_DIGEST_MISMATCH",
                    ));
                }
                let mut buf_sink = VecBufSink::new(limits.max_expanded_canonical_bytes);
                canonicalize_element_excluding_to_sink(
                    doc.root(),
                    Some(sig_elem.node_id()),
                    &t_opts,
                    &mut buf_sink,
                )
                .map_err(XmlSecurityError::from)?;
                buf_sink.finish()
            }
        } else {
            let id = uri.strip_prefix('#').ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_INVALID_TARGET_URI",
                )
            })?;
            enveloping_obj_id = Some(id.to_owned());
            let Some(&nid) = id_map.get(id) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_XADES_TARGET_NOT_FOUND",
                ));
            };
            let el = doc.element(nid).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_XADES_TARGET_NOT_FOUND",
                )
            })?;
            let out = canonicalize_element(el, &t_opts).map_err(XmlSecurityError::from)?;
            if !ct_eq(&t_dig.digest_bytes(out.as_slice()), &t_exp) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_XADES_TARGET_DIGEST_MISMATCH",
                ));
            }
            out
        };
        verified_target = canonical;
    }

    // Parse and strictly validate UnsignedSignatureProperties (B-T, B-LT, B-LTA) in document order,
    // tracking child indices so B-LTA promotion requires SignatureTimeStamp + CertificateValues +
    // covering RevocationValues strictly preceding the ArchiveTimeStamp.
    let mut signature_timestamps: Vec<XadesTimestampInfo> = Vec::new();
    let mut archive_timestamps: Vec<XadesTimestampInfo> = Vec::new();
    let mut sig_ts_indices: Vec<usize> = Vec::new();
    let mut cert_val_indices: Vec<usize> = Vec::new();
    let mut covering_rev_indices: Vec<usize> = Vec::new();
    let mut ats_indices: Vec<usize> = Vec::new();
    let mut embedded_certs: Vec<Vec<u8>> = Vec::new();
    let mut embedded_crl_count = 0usize;
    let mut embedded_ocsp_count = 0usize;
    let mut all_rev_sigs_verified = true;
    let mut signer_revocation_covered = false;

    if let Some(usp) = unsigned_sig_props_opt {
        for (idx, child) in usp.child_elements().enumerate() {
            if idx >= limits.max_unsigned_properties {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_XADES_LIMIT_UNSIGNED_PROPS",
                ));
            }
            match (child.namespace_uri(), child.local_name()) {
                (XADES_132_NS_URI, "SignatureTimeStamp") => {
                    if signature_timestamps.len() >= limits.max_timestamp_count {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_XADES_LIMIT_TIMESTAMPS",
                        ));
                    }
                    let (ts_c14n, ts_prefixes) =
                        read_optional_c14n(child, c14n_alg, &options.allowed_c14n_algorithms)?;
                    let token_der = read_encapsulated_timestamp(child, &mut b64_budget)?;
                    let unverified = parse_timestamp_token(&token_der, limits)?;
                    let mut sv_sink = DigestSink::new(unverified.digest_algorithm);
                    let ts_c14n_opts = c14n_options(ts_c14n, limits.max_expanded_canonical_bytes)
                        .with_inclusive_namespace_prefixes(ts_prefixes)
                        .map_err(XmlSecurityError::from)?;
                    canonicalize_element_to_sink(sv_elem, &ts_c14n_opts, &mut sv_sink)
                        .map_err(XmlSecurityError::from)?;
                    let validated = parse_and_validate_timestamp_token(
                        &token_der,
                        sv_sink.finish().as_ref(),
                        &options.allowed_digest_algorithms,
                        limits,
                        options.tsa_trust_policy.as_deref(),
                        options.minimum_rsa_key_size_bits,
                        options.evaluation_time_unix,
                    )?;
                    signature_timestamps.push(validated);
                    sig_ts_indices.push(idx);
                }
                (XADES_132_NS_URI, "CertificateValues") => {
                    let mut local_count = 0usize;
                    for c in child.child_elements() {
                        if c.local_name() == "EncapsulatedX509Certificate"
                            && c.namespace_uri() == XADES_132_NS_URI
                        {
                            if embedded_certs.len() >= limits.max_certificate_count {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::LimitExceeded,
                                    "CXML_XADES_LIMIT_CERTS",
                                ));
                            }
                            let der =
                                decode_b64_budgeted(c.inner_text().as_str(), &mut b64_budget)?;
                            let _ = load_cert_bounded(&der, limits.max_certificate_der_bytes)?;
                            embedded_certs.push(der);
                            local_count += 1;
                        }
                    }
                    if local_count > 0 {
                        cert_val_indices.push(idx);
                    }
                }
                (XADES_132_NS_URI, "RevocationValues") => {
                    let mut any_covering_here = false;
                    let first_sig_ts_time = signature_timestamps.first().map(|t| t.gen_time_unix);

                    if let Some(crl_vals) = child.first_child_element("CRLValues", XADES_132_NS_URI)
                    {
                        for c in crl_vals.child_elements() {
                            if c.local_name() == "EncapsulatedCRLValue"
                                && c.namespace_uri() == XADES_132_NS_URI
                            {
                                embedded_crl_count = embedded_crl_count.saturating_add(1);
                                if embedded_crl_count > limits.max_crl_count {
                                    return Err(XmlSecurityError::new(
                                        XmlSecurityFailureKind::LimitExceeded,
                                        "CXML_XADES_LIMIT_CRLS",
                                    ));
                                }
                                let der =
                                    decode_b64_budgeted(c.inner_text().as_str(), &mut b64_budget)?;
                                let detailed = validate_crl_der_detailed(
                                    &der,
                                    &signer_cert_der,
                                    &embedded_certs,
                                    &options.allowed_digest_algorithms,
                                    limits,
                                    options.revocation_trust_policy.as_deref(),
                                    true,
                                    options.minimum_rsa_key_size_bits,
                                    options.evaluation_time_unix,
                                )?;
                                enforce_revocation_freshness(
                                    detailed.this_update_unix,
                                    first_sig_ts_time,
                                    options,
                                )?;
                                all_rev_sigs_verified &= detailed.outcome.signature_verified;
                                if detailed.outcome.covers_signer
                                    && detailed.outcome.signature_verified
                                {
                                    signer_revocation_covered = true;
                                    any_covering_here = true;
                                }
                            }
                        }
                    }
                    if let Some(ocsp_vals) =
                        child.first_child_element("OCSPValues", XADES_132_NS_URI)
                    {
                        for o in ocsp_vals.child_elements() {
                            if o.local_name() == "EncapsulatedOCSPValue"
                                && o.namespace_uri() == XADES_132_NS_URI
                            {
                                embedded_ocsp_count = embedded_ocsp_count.saturating_add(1);
                                if embedded_ocsp_count > limits.max_ocsp_count {
                                    return Err(XmlSecurityError::new(
                                        XmlSecurityFailureKind::LimitExceeded,
                                        "CXML_XADES_LIMIT_OCSPS",
                                    ));
                                }
                                let der =
                                    decode_b64_budgeted(o.inner_text().as_str(), &mut b64_budget)?;
                                let detailed = validate_ocsp_response_der_detailed(
                                    &der,
                                    &signer_cert_der,
                                    &embedded_certs,
                                    &options.allowed_digest_algorithms,
                                    limits,
                                    options.revocation_trust_policy.as_deref(),
                                    true,
                                    options.minimum_rsa_key_size_bits,
                                    options.evaluation_time_unix,
                                )?;
                                let rev_issue_time = detailed
                                    .this_update_unix
                                    .unwrap_or(detailed.produced_at_unix);
                                enforce_revocation_freshness(
                                    rev_issue_time,
                                    first_sig_ts_time,
                                    options,
                                )?;
                                all_rev_sigs_verified &= detailed.outcome.signature_verified;
                                if detailed.outcome.covers_signer
                                    && detailed.outcome.signature_verified
                                {
                                    signer_revocation_covered = true;
                                    any_covering_here = true;
                                }
                            }
                        }
                    }
                    if any_covering_here {
                        covering_rev_indices.push(idx);
                    }
                }
                (XADES_141_NS_URI, "ArchiveTimeStamp") => {
                    if archive_timestamps.len() >= limits.max_timestamp_count {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_XADES_LIMIT_TIMESTAMPS",
                        ));
                    }
                    let (ats_c14n, _ats_prefixes) =
                        read_optional_c14n(child, c14n_alg, &options.allowed_c14n_algorithms)?;
                    let token_der = read_encapsulated_timestamp(child, &mut b64_budget)?;
                    let unverified = parse_timestamp_token(&token_der, limits)?;
                    let ats_imprint = compute_archive_timestamp_imprint(
                        &doc,
                        sig_elem,
                        packaging,
                        unverified.digest_algorithm,
                        ats_c14n,
                        enveloping_obj_id.as_deref(),
                        detached,
                        Some(idx),
                        limits,
                    )?;
                    let validated = parse_and_validate_timestamp_token(
                        &token_der,
                        &ats_imprint,
                        &options.allowed_digest_algorithms,
                        limits,
                        options.tsa_trust_policy.as_deref(),
                        options.minimum_rsa_key_size_bits,
                        options.evaluation_time_unix,
                    )?;
                    // Enforce monotonic archive timestamp ordering against SignatureTimeStamp and
                    // all preceding ArchiveTimeStamp tokens in the chain.
                    if let Some(first_sig_ts) = signature_timestamps.first()
                        && validated.gen_time_unix < first_sig_ts.gen_time_unix
                    {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::ProfileMismatch,
                            "CXML_XADES_ATS_ORDER_INVALID",
                        ));
                    }
                    if let Some(prev_ats) = archive_timestamps.last()
                        && validated.gen_time_unix < prev_ats.gen_time_unix
                    {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::ProfileMismatch,
                            "CXML_XADES_ATS_ORDER_INVALID",
                        ));
                    }
                    archive_timestamps.push(validated);
                    ats_indices.push(idx);
                }
                _ => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::ProfileMismatch,
                        "CXML_XADES_UNEXPECTED_UNSIGNED_PROP",
                    ));
                }
            }
        }
    }

    // Enforce signer certificate validity window at effective signature time.
    if options.check_signer_cert_validity {
        let signer_cert = load_cert_bounded(&signer_cert_der, limits.max_certificate_der_bytes)?;
        let (not_before, not_after) = cert_validity_unix(&signer_cert)?;
        let sig_eval_time = signature_timestamps
            .first()
            .map(|t| t.gen_time_unix)
            .unwrap_or(options.evaluation_time_unix);
        if sig_eval_time < not_before || sig_eval_time > not_after {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_XADES_SIGNER_CERT_EXPIRED",
            ));
        }
    }

    // Compute highest verified XAdES level:
    // - B-T requires at least one verified SignatureTimeStamp.
    // - B-LT requires B-T + CertificateValues + verified covering RevocationValues.
    // - B-LTA requires B-LT + at least one verified ArchiveTimeStamp whose child index strictly
    //   follows SignatureTimeStamp, CertificateValues, AND covering RevocationValues!
    let mut detected_level = XadesLevel::BaselineB;
    if !signature_timestamps.is_empty() {
        detected_level = XadesLevel::BaselineT;
        let has_blt = !embedded_certs.is_empty()
            && (embedded_crl_count > 0 || embedded_ocsp_count > 0)
            && all_rev_sigs_verified
            && signer_revocation_covered;
        if has_blt {
            detected_level = XadesLevel::BaselineLT;
            for &ats_idx in &ats_indices {
                if has_index_before(&sig_ts_indices, ats_idx)
                    && has_index_before(&cert_val_indices, ats_idx)
                    && has_index_before(&covering_rev_indices, ats_idx)
                {
                    detected_level = XadesLevel::BaselineLTA;
                    break;
                }
            }
        }
    }
    if detected_level < options.minimum_level {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_LEVEL_TOO_LOW",
        ));
    }

    Ok(XadesVerificationResult {
        detected_level,
        packaging,
        signature_id: sig_id,
        signature_algorithm: sig_alg,
        c14n_algorithm: c14n_alg,
        security_tier: sig_alg.security_tier(),
        signer_certificate_der: signer_cert_der,
        claimed_signing_time_unix,
        signature_timestamps,
        archive_timestamps,
        embedded_certificate_count: embedded_certs.len(),
        embedded_crl_count,
        embedded_ocsp_count,
        verified_target_xml_utf8: verified_target,
    })
}

fn has_index_before(indices: &[usize], limit: usize) -> bool {
    indices.iter().any(|&i| i < limit)
}

fn enforce_revocation_freshness(
    rev_issue_unix: i64,
    first_sig_ts_unix: Option<i64>,
    options: &XadesVerificationOptions,
) -> Result<(), XmlSecurityError> {
    if let Some(max_age) = options.max_revocation_age_secs {
        if max_age <= 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_INVALID_LIMIT",
            ));
        }
        if options.evaluation_time_unix.saturating_sub(rev_issue_unix) > max_age {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_XADES_REVOCATION_STALE",
            ));
        }
    }
    if options.require_revocation_after_signing
        && let Some(sig_ts) = first_sig_ts_unix
        && rev_issue_unix < sig_ts
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_REVOCATION_BEFORE_SIGNING",
        ));
    }
    Ok(())
}

fn is_valid_ncname(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn parse_inclusive_prefixes(
    c14n_elem: XmlElementView<'_>,
    c14n_alg: XmlCanonicalizationAlgorithm,
) -> Result<Vec<String>, XmlSecurityError> {
    let Some(inc) = c14n_elem.first_child_element("InclusiveNamespaces", EXC_C14N_NS_URI) else {
        return Ok(Vec::new());
    };
    if !matches!(
        c14n_alg,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments
            | XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments
    ) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNEXPECTED_INCLUSIVE_PREFIXES",
        ));
    }
    Ok(inc
        .attribute("PrefixList", "")
        .unwrap_or("")
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect())
}

fn verify_signing_certificate_v2(
    ssp: XmlElementView<'_>,
    signer_cert_der: &[u8],
    allowed_digests: &[XmlDigestAlgorithm],
    b64_budget: &mut usize,
) -> Result<(), XmlSecurityError> {
    let sc = single_child(ssp, "SigningCertificateV2", XADES_132_NS_URI)?;
    let cert_el = single_child(sc, "Cert", XADES_132_NS_URI)?;
    let cert_dig = single_child(cert_el, "CertDigest", XADES_132_NS_URI)?;
    let dm = single_child(cert_dig, "DigestMethod", XMLDSIG_NS_URI)?;
    let dig_alg = XmlDigestAlgorithm::from_uri(dm.attribute("Algorithm", "").unwrap_or(""))?;
    if !allowed_digests.contains(&dig_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_DIGEST",
        ));
    }
    let dv = single_child(cert_dig, "DigestValue", XMLDSIG_NS_URI)?;
    let expected_hash = decode_b64_budgeted(dv.inner_text().as_str(), b64_budget)?;
    let actual_hash = dig_alg.digest_bytes(signer_cert_der);
    if !ct_eq(actual_hash.as_ref(), &expected_hash) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_CERT_DIGEST_MISMATCH",
        ));
    }
    if let Some(is_el) = optional_single_child(cert_el, "IssuerSerialV2", XADES_132_NS_URI)? {
        let is_der = decode_b64_budgeted(is_el.inner_text().as_str(), b64_budget)?;
        if !verify_issuer_serial_v2_matches(&is_der, signer_cert_der) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_XADES_ISSUER_SERIAL_MISMATCH",
            ));
        }
    }
    Ok(())
}

fn read_ref_digest_alg(
    r: XmlElementView<'_>,
    allowed: &[XmlDigestAlgorithm],
) -> Result<XmlDigestAlgorithm, XmlSecurityError> {
    let dm = single_child(r, "DigestMethod", XMLDSIG_NS_URI)?;
    let alg = XmlDigestAlgorithm::from_uri(dm.attribute("Algorithm", "").unwrap_or(""))?;
    if !allowed.contains(&alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_DIGEST",
        ));
    }
    Ok(alg)
}

fn read_ref_digest_val(
    r: XmlElementView<'_>,
    b64_budget: &mut usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let dv = single_child(r, "DigestValue", XMLDSIG_NS_URI)?;
    decode_b64_budgeted(dv.inner_text().as_str(), b64_budget)
}

fn read_ref_c14n(
    r: XmlElementView<'_>,
    default_c14n: XmlCanonicalizationAlgorithm,
    allowed: &[XmlCanonicalizationAlgorithm],
) -> Result<(XmlCanonicalizationAlgorithm, Vec<String>), XmlSecurityError> {
    let Some(txs) = r.first_child_element("Transforms", XMLDSIG_NS_URI) else {
        return Ok((default_c14n, Vec::new()));
    };
    let mut chosen = default_c14n;
    let mut prefixes = Vec::new();
    for tx in txs.child_elements() {
        if tx.local_name() != "Transform" || tx.namespace_uri() != XMLDSIG_NS_URI {
            continue;
        }
        let uri = tx.attribute("Algorithm", "").unwrap_or("");
        if uri == ENVELOPED_SIGNATURE_URI {
            continue;
        }
        let parsed = c14n_algorithm_from_uri(uri)?;
        if !allowed.contains(&parsed) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_XADES_UNSUPPORTED_C14N",
            ));
        }
        prefixes = parse_inclusive_prefixes(tx, parsed)?;
        chosen = parsed;
    }
    Ok((chosen, prefixes))
}

fn read_optional_c14n(
    elem: XmlElementView<'_>,
    default_c14n: XmlCanonicalizationAlgorithm,
    allowed: &[XmlCanonicalizationAlgorithm],
) -> Result<(XmlCanonicalizationAlgorithm, Vec<String>), XmlSecurityError> {
    let cm_opt = elem
        .first_child_element("CanonicalizationMethod", XMLDSIG_NS_URI)
        .or_else(|| elem.first_child_element("CanonicalizationMethod", ""));
    let Some(cm) = cm_opt else {
        return Ok((default_c14n, Vec::new()));
    };
    let parsed = c14n_algorithm_from_uri(cm.attribute("Algorithm", "").unwrap_or(""))?;
    if !allowed.contains(&parsed) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    let prefixes = parse_inclusive_prefixes(cm, parsed)?;
    Ok((parsed, prefixes))
}

fn read_encapsulated_timestamp(
    elem: XmlElementView<'_>,
    b64_budget: &mut usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let enc = single_child(elem, "EncapsulatedTimeStamp", XADES_132_NS_URI)?;
    decode_b64_budgeted(enc.inner_text().as_str(), b64_budget)
}

fn single_child<'a>(
    parent: XmlElementView<'a>,
    local: &str,
    ns: &str,
) -> Result<XmlElementView<'a>, XmlSecurityError> {
    optional_single_child(parent, local, ns)?.ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_MISSING_ELEMENT",
        )
    })
}

fn optional_single_child<'a>(
    parent: XmlElementView<'a>,
    local: &str,
    ns: &str,
) -> Result<Option<XmlElementView<'a>>, XmlSecurityError> {
    let mut found = None;
    for ch in parent.child_elements() {
        if ch.local_name() == local && ch.namespace_uri() == ns {
            if found.is_some() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AmbiguousTarget,
                    "CXML_XADES_DUPLICATE_ELEMENT",
                ));
            }
            found = Some(ch);
        }
    }
    Ok(found)
}

fn decode_b64_budgeted(input: &str, budget: &mut usize) -> Result<Vec<u8>, XmlSecurityError> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let est = compact.len().saturating_div(4).saturating_mul(3);
    if est > budget.saturating_add(3) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_BASE64",
        ));
    }
    let decoded = BASE64_STD.decode(compact.as_bytes()).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_INVALID_BASE64",
        )
    })?;
    if decoded.len() > *budget {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_BASE64",
        ));
    }
    *budget = budget.saturating_sub(decoded.len());
    Ok(decoded)
}

struct VecBufSink {
    buf: ScrubbedBuf,
    max: usize,
}
impl VecBufSink {
    fn new(max: usize) -> Self {
        Self {
            buf: ScrubbedBuf::with_capacity(256),
            max,
        }
    }
    fn finish(self) -> ScrubbedBuf {
        self.buf
    }
}
impl corexml_c14n::CanonicalSink for VecBufSink {
    fn write_canonical_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), corexml_core::XmlProcessingError> {
        let next = self.buf.len().checked_add(bytes.len()).ok_or_else(|| {
            corexml_core::XmlProcessingError::new(
                corexml_core::XmlProcessingFailureKind::MaxSizeExceeded,
            )
        })?;
        if next > self.max {
            return Err(corexml_core::XmlProcessingError::new(
                corexml_core::XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}
