//! Offline-only ETSI EN 319 132-1 V1.3.1 XAdES Baseline verifier (`B-B`, `B-T`, `B-LT`, `B-LTA`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, canonicalize_element, canonicalize_element_excluding_to_sink,
    canonicalize_element_to_sink,
};
use corexml_core::{ScrubbedBuf, XmlProcessingFailureKind};
use corexml_crypto::{
    DigestSink, ENVELOPED_SIGNATURE_URI, XmlDigestAlgorithm, XmlKeyInfo, XmlPublicKey,
    XmlSecurityError, XmlSecurityFailureKind, XmlSignatureAlgorithm, XmlTrustPolicy,
    c14n_algorithm_from_uri,
};
use corexml_dom::{XmlElementView, XmlIdAttributeRule};

use crate::constants::{
    EXC_C14N_NS_URI, SIGNED_PROPERTIES_REFERENCE_TYPE, XADES_132_NS_URI, XADES_141_NS_URI,
    XMLDSIG_NS_URI,
};
use crate::der_codec::{ct_eq, load_cert_bounded, parse_strict_rfc3339_utc};
use crate::models::{
    XadesArchiveTimestampSpec, XadesDetachedBinarySignatureInfo, XadesDetachedContentKind,
    XadesDetachedResource, XadesDetachedTargetReference, XadesLevel, XadesLimits, XadesPackaging,
    XadesTimestampInfo, XadesVerificationOptions, XadesVerificationResult,
};
use crate::revocation::{validate_crl_der, validate_ocsp_response_der};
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
    if options.expected_packaging == Some(XadesPackaging::Detached) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_USE_VERIFY_DETACHED",
        ));
    }
    verify_core(signed_xml_utf8, &[], trust_policy, options)
}

/// Verifies a detached XAdES signature against caller-supplied detached resource(s) offline.
pub fn verify_xades_detached(
    detached_sig_xml: &[u8],
    resources: &[XadesDetachedResource],
    trust_policy: &dyn XmlTrustPolicy,
    options: &XadesVerificationOptions,
) -> Result<XadesVerificationResult, XmlSecurityError> {
    if let Some(exp) = options.expected_packaging
        && exp != XadesPackaging::Detached
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_PACKAGING_MISMATCH",
        ));
    }
    validate_detached_resources(resources, &options.limits)?;
    verify_core(detached_sig_xml, resources, trust_policy, options)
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
    for r in si_elem.child_elements() {
        if r.local_name() != "Reference" || r.namespace_uri() != XMLDSIG_NS_URI {
            continue;
        }
        if r.attribute("Type", "") == Some(SIGNED_PROPERTIES_REFERENCE_TYPE) {
            continue;
        }
        let uri = r.attribute("URI", "").unwrap_or("").to_owned();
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

    // Ensure exactly one <ds:Signature>.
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

    let sig_id = sig_elem.attribute("Id", "").unwrap_or("").to_owned();
    let si_elem = single_child(sig_elem, "SignedInfo", XMLDSIG_NS_URI)?;
    let sv_elem = single_child(sig_elem, "SignatureValue", XMLDSIG_NS_URI)?;

    let c14n_elem = single_child(si_elem, "CanonicalizationMethod", XMLDSIG_NS_URI)?;
    let c14n_alg = c14n_algorithm_from_uri(c14n_elem.attribute("Algorithm", "").unwrap_or(""))?;
    if !options.allowed_c14n_algorithms.contains(&c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    let sig_method_elem = single_child(si_elem, "SignatureMethod", XMLDSIG_NS_URI)?;
    let sig_alg =
        XmlSignatureAlgorithm::from_uri(sig_method_elem.attribute("Algorithm", "").unwrap_or(""))?;
    if !options.allowed_signature_algorithms.contains(&sig_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_SIG_ALG",
        ));
    }

    // Collect References and split SignedProperties reference from target references.
    let ref_elems: Vec<XmlElementView<'_>> = si_elem
        .child_elements()
        .filter(|e| e.local_name() == "Reference" && e.namespace_uri() == XMLDSIG_NS_URI)
        .collect();
    if ref_elems.len() < 2 || ref_elems.len() > limits.max_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_REFERENCE_COUNT",
        ));
    }

    let mut sp_ref: Option<XmlElementView<'_>> = None;
    let mut target_refs = Vec::new();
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
    let is_enveloped = sig_elem.node_id() != doc.root().node_id();
    let packaging = if is_enveloped {
        XadesPackaging::Enveloped
    } else if !detached.is_empty()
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

    // Reject duplicate QualifyingProperties / SignedProperties / UnsignedProperties / UnsignedSignatureProperties.
    let qp_nodes: Vec<XmlElementView<'_>> = sig_elem
        .descendants(false)
        .filter(|e| {
            e.local_name() == "QualifyingProperties" && e.namespace_uri() == XADES_132_NS_URI
        })
        .collect();
    if qp_nodes.len() != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_XADES_QP_COUNT",
        ));
    }
    let Some(qp_elem) = qp_nodes.first().copied() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_XADES_MISSING_QP",
        ));
    };
    let signed_props_elem = single_child(qp_elem, "SignedProperties", XADES_132_NS_URI)?;
    let unsigned_props_opt =
        optional_single_child(qp_elem, "UnsignedProperties", XADES_132_NS_URI)?;
    let unsigned_sig_props_opt = match unsigned_props_opt {
        Some(up) => optional_single_child(up, "UnsignedSignatureProperties", XADES_132_NS_URI)?,
        None => None,
    };

    // Extract KeyInfo certs (reject ds:RetrievalMethod).
    let mut b64_budget = limits.max_decoded_base64_bytes;
    let mut key_info = XmlKeyInfo::default();
    if let Some(ki) = sig_elem.first_child_element("KeyInfo", XMLDSIG_NS_URI) {
        for ch in ki.child_elements() {
            if ch.namespace_uri() == XMLDSIG_NS_URI && ch.local_name() == "RetrievalMethod" {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_XADES_RETRIEVAL_METHOD_DISALLOWED",
                ));
            }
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
    let si_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes);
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
    let sp_c14n = read_ref_c14n(sp_ref, c14n_alg, &options.allowed_c14n_algorithms)?;
    let mut sp_sink = DigestSink::new(sp_dig_alg);
    canonicalize_element_to_sink(
        signed_props_elem,
        &c14n_options(sp_c14n, limits.max_expanded_canonical_bytes),
        &mut sp_sink,
    )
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
                XadesDetachedContentKind::BinaryOctets => r_dig.digest_bytes(&res.content),
                XadesDetachedContentKind::CanonicalizedXml => {
                    let r_c14n = read_ref_c14n(*r, c14n_alg, &options.allowed_c14n_algorithms)?;
                    let rdoc = parse_xades_xml(&res.content, limits)?;
                    let mut sink = DigestSink::new(r_dig);
                    canonicalize_element_to_sink(
                        rdoc.root(),
                        &c14n_options(r_c14n, limits.max_expanded_canonical_bytes),
                        &mut sink,
                    )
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
        let t_c14n = read_ref_c14n(t_ref, c14n_alg, &options.allowed_c14n_algorithms)?;
        let t_opts = c14n_options(t_c14n, limits.max_expanded_canonical_bytes);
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

    // Parse and validate UnsignedSignatureProperties (B-T, B-LT, B-LTA).
    let mut signature_timestamps: Vec<XadesTimestampInfo> = Vec::new();
    let mut archive_timestamps: Vec<XadesTimestampInfo> = Vec::new();
    let mut embedded_certs: Vec<Vec<u8>> = Vec::new();
    let mut embedded_crls: Vec<Vec<u8>> = Vec::new();
    let mut embedded_ocsps: Vec<Vec<u8>> = Vec::new();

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
                    let ts_c14n =
                        read_optional_c14n(child, c14n_alg, &options.allowed_c14n_algorithms)?;
                    let token_der = read_encapsulated_timestamp(child, &mut b64_budget)?;
                    let unverified = parse_timestamp_token(&token_der, limits)?;
                    let mut sv_sink = DigestSink::new(unverified.digest_algorithm);
                    canonicalize_element_to_sink(
                        sv_elem,
                        &c14n_options(ts_c14n, limits.max_expanded_canonical_bytes),
                        &mut sv_sink,
                    )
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
                }
                (XADES_132_NS_URI, "CertificateValues") => {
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
                        }
                    }
                }
                (XADES_132_NS_URI, "RevocationValues") => {
                    if let Some(crl_vals) = child.first_child_element("CRLValues", XADES_132_NS_URI)
                    {
                        for c in crl_vals.child_elements() {
                            if c.local_name() == "EncapsulatedCRLValue"
                                && c.namespace_uri() == XADES_132_NS_URI
                            {
                                if embedded_crls.len() >= limits.max_crl_count {
                                    return Err(XmlSecurityError::new(
                                        XmlSecurityFailureKind::LimitExceeded,
                                        "CXML_XADES_LIMIT_CRLS",
                                    ));
                                }
                                let der =
                                    decode_b64_budgeted(c.inner_text().as_str(), &mut b64_budget)?;
                                embedded_crls.push(der);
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
                                if embedded_ocsps.len() >= limits.max_ocsp_count {
                                    return Err(XmlSecurityError::new(
                                        XmlSecurityFailureKind::LimitExceeded,
                                        "CXML_XADES_LIMIT_OCSPS",
                                    ));
                                }
                                let der =
                                    decode_b64_budgeted(o.inner_text().as_str(), &mut b64_budget)?;
                                embedded_ocsps.push(der);
                            }
                        }
                    }
                }
                (XADES_141_NS_URI, "ArchiveTimeStamp") => {
                    if archive_timestamps.len() >= limits.max_timestamp_count {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_XADES_LIMIT_TIMESTAMPS",
                        ));
                    }
                    let ats_c14n =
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
                    archive_timestamps.push(validated);
                }
                _ => {}
            }
        }
    }

    // Validate embedded CRLs & OCSP responses if present (and require signer coverage for B-LT+).
    let mut signer_revocation_covered = false;
    for crl_der in &embedded_crls {
        let outcome = validate_crl_der(
            crl_der,
            &signer_cert_der,
            &embedded_certs,
            &options.allowed_digest_algorithms,
            limits,
            options.revocation_trust_policy.as_deref(),
            true,
            options.minimum_rsa_key_size_bits,
            options.evaluation_time_unix,
        )?;
        if outcome.covers_signer && outcome.signature_verified {
            signer_revocation_covered = true;
        }
    }
    for ocsp_der in &embedded_ocsps {
        let outcome = validate_ocsp_response_der(
            ocsp_der,
            &signer_cert_der,
            &embedded_certs,
            &options.allowed_digest_algorithms,
            limits,
            options.revocation_trust_policy.as_deref(),
            true,
            options.minimum_rsa_key_size_bits,
            options.evaluation_time_unix,
        )?;
        if outcome.covers_signer && outcome.signature_verified {
            signer_revocation_covered = true;
        }
    }

    let has_bt = !signature_timestamps.is_empty();
    let has_blt = has_bt && !embedded_certs.is_empty() && signer_revocation_covered;
    let has_blta = has_blt && !archive_timestamps.is_empty();
    let detected_level = if has_blta {
        XadesLevel::BaselineLTA
    } else if has_blt {
        XadesLevel::BaselineLT
    } else if has_bt {
        XadesLevel::BaselineT
    } else {
        XadesLevel::BaselineB
    };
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
        embedded_crl_count: embedded_crls.len(),
        embedded_ocsp_count: embedded_ocsps.len(),
        verified_target_xml_utf8: verified_target,
    })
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
) -> Result<XmlCanonicalizationAlgorithm, XmlSecurityError> {
    let Some(txs) = r.first_child_element("Transforms", XMLDSIG_NS_URI) else {
        return Ok(default_c14n);
    };
    let mut chosen = default_c14n;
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
        chosen = parsed;
    }
    Ok(chosen)
}

fn read_optional_c14n(
    elem: XmlElementView<'_>,
    default_c14n: XmlCanonicalizationAlgorithm,
    allowed: &[XmlCanonicalizationAlgorithm],
) -> Result<XmlCanonicalizationAlgorithm, XmlSecurityError> {
    let cm_opt = elem
        .first_child_element("CanonicalizationMethod", XMLDSIG_NS_URI)
        .or_else(|| elem.first_child_element("CanonicalizationMethod", ""));
    let Some(cm) = cm_opt else {
        return Ok(default_c14n);
    };
    let parsed = c14n_algorithm_from_uri(cm.attribute("Algorithm", "").unwrap_or(""))?;
    if !allowed.contains(&parsed) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    let _ = EXC_C14N_NS_URI;
    Ok(parsed)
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
