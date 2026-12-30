//! Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline signer (`B-B`, `B-T`, `B-LT`, `B-LTA`)
//! across `Enveloped`, `Enveloping`, and `Detached` packaging modes.

use std::collections::HashSet;

use aws_lc_rs::digest::Context as DigestContext;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_element,
    canonicalize_element_excluding_to_sink, canonicalize_element_to_sink,
};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    DigestSink, ENVELOPED_SIGNATURE_URI, XmlDigestAlgorithm, XmlDigestSigner, XmlSecurityError,
    XmlSecurityFailureKind, XmlSigningInput,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};

use crate::constants::{
    SIGNED_PROPERTIES_REFERENCE_TYPE, XADES_132_NS_URI, XADES_141_NS_URI, XMLDSIG_NS_URI, c14n_uri,
    digest_len, is_allowed_c14n,
};
use crate::der_codec::{format_rfc3339_utc, load_cert_bounded};
use crate::models::{
    XadesDetachedContentKind, XadesDetachedResource, XadesLevel, XadesLimits, XadesPackaging,
    XadesSigningOptions, XadesTimestampRequest,
};
use crate::timestamp::{encode_issuer_serial_v2, parse_timestamp_token};

/// Signs an XML payload using XAdES `Enveloped` or `Enveloping` packaging.
pub fn sign_xades(
    xml_payload_utf8: &[u8],
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    options: &XadesSigningOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if options.packaging == XadesPackaging::Detached {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_USE_SIGN_DETACHED",
        ));
    }
    if xml_payload_utf8.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_EMPTY_INPUT",
        ));
    }
    if xml_payload_utf8.len() > options.limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_INPUT_BYTES",
        ));
    }
    sign_core(
        Some(xml_payload_utf8),
        &[],
        signer,
        signer_cert_der,
        options,
    )
}

/// Signs one or more detached resources using XAdES `Detached` packaging.
pub fn sign_xades_detached(
    resources: &[XadesDetachedResource],
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    options: &XadesSigningOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    if options.packaging != XadesPackaging::Detached {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_PACKAGING_MISMATCH",
        ));
    }
    validate_detached_resources(resources, &options.limits)?;
    sign_core(None, resources, signer, signer_cert_der, options)
}

pub(crate) fn validate_detached_resources(
    resources: &[XadesDetachedResource],
    limits: &XadesLimits,
) -> Result<(), XmlSecurityError> {
    if resources.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_DETACHED",
        ));
    }
    if resources.len().saturating_add(1) > limits.max_references {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_LIMIT_REFERENCES",
        ));
    }
    let max_payload = limits
        .max_detached_payload_bytes
        .unwrap_or(limits.max_input_bytes);
    let mut seen = HashSet::with_capacity(resources.len());
    for res in resources {
        if res.reference_uri.is_empty()
            || res.reference_uri.starts_with('#')
            || res.reference_uri.len() > 2048
            || res
                .reference_uri
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_INVALID_DETACHED_URI",
            ));
        }
        if res.reference_uri.len() >= 4
            && res
                .reference_uri
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("cid:"))
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_INVALID_DETACHED_URI",
            ));
        }
        if res.content.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_EMPTY_INPUT",
            ));
        }
        if res.content.len() > max_payload {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XADES_LIMIT_INPUT_BYTES",
            ));
        }
        if !seen.insert(res.reference_uri.as_str()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_DUPLICATE_DETACHED_URI",
            ));
        }
    }
    Ok(())
}

fn sign_core(
    xml_payload_opt: Option<&[u8]>,
    detached: &[XadesDetachedResource],
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    options: &XadesSigningOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    options.limits.validate()?;
    if !is_allowed_c14n(options.canonicalization_algorithm) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    let sig_alg = signer.algorithm();
    let _ = load_cert_bounded(signer_cert_der, options.limits.max_certificate_der_bytes)?;
    if options.level >= XadesLevel::BaselineT && options.timestamp_provider.is_none() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_TSA_PROVIDER",
        ));
    }
    if options.level >= XadesLevel::BaselineLT && options.revocation_provider.is_none() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_REVOCATION_PROVIDER",
        ));
    }

    let c14n_alg = options.canonicalization_algorithm;
    let dig_alg = options.digest_algorithm;
    let limits = &options.limits;

    let mut used_ids = HashSet::new();
    if let Some(payload) = xml_payload_opt {
        let doc = parse_xades_xml(payload, limits)?;
        let map = doc
            .validate_unique_ids(
                XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                limits.max_ids_in_document,
            )
            .map_err(XmlSecurityError::from)?;
        for k in map.keys() {
            used_ids.insert(k.to_owned());
        }
    }
    let sig_id = reserve_id(&mut used_ids, options.signature_id.as_deref(), "xmldsig-1")?;
    let sig_val_id = reserve_id(
        &mut used_ids,
        options.signature_value_id.as_deref(),
        "xmldsig-sigval-1",
    )?;
    let signed_props_id = reserve_id(
        &mut used_ids,
        options.signed_properties_id.as_deref(),
        "xades-signedprops-1",
    )?;
    let enveloping_obj_id = reserve_id(&mut used_ids, None, "xmldsig-obj-1")?;

    // 1. Build target reference specifications (URI, optional transform XML, digest base64).
    let mut target_refs: Vec<(String, Option<String>, String)> = Vec::new();
    let enveloping_obj_xml = match options.packaging {
        XadesPackaging::Enveloped => {
            let payload = xml_payload_opt.ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_EMPTY_INPUT",
                )
            })?;
            let doc = parse_xades_xml(payload, limits)?;
            let c14n_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes);
            let mut sink = DigestSink::new(dig_alg);
            canonicalize_element_to_sink(doc.root(), &c14n_opts, &mut sink)
                .map_err(XmlSecurityError::from)?;
            let tx_xml = format!(
                r#"<ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE_URI}"/><ds:Transform Algorithm="{}"/></ds:Transforms>"#,
                c14n_uri(c14n_alg)
            );
            target_refs.push((
                String::new(),
                Some(tx_xml),
                BASE64_STD.encode(sink.finish().as_ref()),
            ));
            None
        }
        XadesPackaging::Enveloping => {
            let payload = xml_payload_opt.ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_EMPTY_INPUT",
                )
            })?;
            let stripped = strip_bom_and_xml_decl(payload);
            let stripped_str = std::str::from_utf8(stripped).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_INVALID_UTF8",
                )
            })?;
            let obj_xml = format!(
                r#"<ds:Object xmlns:ds="{XMLDSIG_NS_URI}" Id="{enveloping_obj_id}">{stripped_str}</ds:Object>"#
            );
            let obj_doc = parse_xades_xml(obj_xml.as_bytes(), limits)?;
            let c14n_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes);
            let mut sink = DigestSink::new(dig_alg);
            canonicalize_element_to_sink(obj_doc.root(), &c14n_opts, &mut sink)
                .map_err(XmlSecurityError::from)?;
            let tx_xml = format!(
                r#"<ds:Transforms><ds:Transform Algorithm="{}"/></ds:Transforms>"#,
                c14n_uri(c14n_alg)
            );
            target_refs.push((
                format!("#{enveloping_obj_id}"),
                Some(tx_xml),
                BASE64_STD.encode(sink.finish().as_ref()),
            ));
            Some(obj_xml)
        }
        XadesPackaging::Detached => {
            for res in detached {
                match res.content_kind {
                    XadesDetachedContentKind::BinaryOctets => {
                        let dig = dig_alg.digest_bytes(&res.content);
                        target_refs.push((
                            res.reference_uri.clone(),
                            None,
                            BASE64_STD.encode(&dig),
                        ));
                    }
                    XadesDetachedContentKind::CanonicalizedXml => {
                        let doc = parse_xades_xml(&res.content, limits)?;
                        let c14n_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes);
                        let mut sink = DigestSink::new(dig_alg);
                        canonicalize_element_to_sink(doc.root(), &c14n_opts, &mut sink)
                            .map_err(XmlSecurityError::from)?;
                        let tx_xml = format!(
                            r#"<ds:Transforms><ds:Transform Algorithm="{}"/></ds:Transforms>"#,
                            c14n_uri(c14n_alg)
                        );
                        target_refs.push((
                            res.reference_uri.clone(),
                            Some(tx_xml),
                            BASE64_STD.encode(sink.finish().as_ref()),
                        ));
                    }
                }
            }
            None
        }
    };

    // 2. Build QualifyingProperties XML (SignedProperties with SigningTime + SigningCertificateV2).
    let cert_digest_b64 = BASE64_STD.encode(dig_alg.digest_bytes(signer_cert_der));
    let issuer_serial_b64 = BASE64_STD.encode(encode_issuer_serial_v2(signer_cert_der)?);
    let signing_time_str = format_rfc3339_utc(options.signing_time_unix);
    let dof_xml = if let Some(ref dof) = options.data_object_format {
        let obj_ref = dof
            .object_reference
            .as_deref()
            .or_else(|| target_refs.first().map(|r| r.0.as_str()))
            .unwrap_or("");
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        w.write_start_element("xades:SignedDataObjectProperties")
            .map_err(XmlSecurityError::from)?;
        w.write_start_element("xades:DataObjectFormat")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("ObjectReference", obj_ref)
            .map_err(XmlSecurityError::from)?;
        if let Some(ref desc) = dof.description {
            w.write_start_element("xades:Description")
                .map_err(XmlSecurityError::from)?;
            w.write_text(desc).map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        if let Some(ref mime) = dof.mime_type {
            w.write_start_element("xades:MimeType")
                .map_err(XmlSecurityError::from)?;
            w.write_text(mime).map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        if let Some(ref enc) = dof.encoding {
            w.write_start_element("xades:Encoding")
                .map_err(XmlSecurityError::from)?;
            w.write_text(enc).map_err(XmlSecurityError::from)?;
            w.write_end_element().map_err(XmlSecurityError::from)?;
        }
        w.write_end_element().map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
        let buf = w.finish().map_err(XmlSecurityError::from)?;
        String::from_utf8(buf.as_slice().to_vec()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_INVALID_UTF8",
            )
        })?
    } else {
        String::new()
    };

    let qp_xml = format!(
        r##"<xades:QualifyingProperties xmlns:xades="{XADES_132_NS_URI}" xmlns:ds="{XMLDSIG_NS_URI}" Target="#{sig_id}"><xades:SignedProperties Id="{signed_props_id}"><xades:SignedSignatureProperties><xades:SigningTime>{signing_time_str}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{cert_digest_b64}</ds:DigestValue></xades:CertDigest><xades:IssuerSerialV2>{issuer_serial_b64}</xades:IssuerSerialV2></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>{dof_xml}</xades:SignedProperties></xades:QualifyingProperties>"##,
        dig_alg.uri(),
    );

    // 3. Canonicalize SignedProperties in its exact final ancestor context.
    let placeholder_sig = build_signature_xml(
        &sig_id,
        "",
        &sig_val_id,
        &[],
        None,
        enveloping_obj_xml.as_deref(),
        &qp_xml,
    );
    let sp_host_bytes = match (options.packaging, xml_payload_opt) {
        (XadesPackaging::Enveloped, Some(payload)) => {
            splice_before_root_close(payload, placeholder_sig.as_bytes())?
        }
        _ => placeholder_sig.as_bytes().to_vec(),
    };
    let sp_host_doc = parse_xades_xml(&sp_host_bytes, &ensure_limit(limits, sp_host_bytes.len()))?;
    let sp_elem = find_by_id(sp_host_doc.root(), &signed_props_id).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_XADES_MISSING_SIGNED_PROPS",
        )
    })?;
    let c14n_opts = c14n_options(c14n_alg, limits.max_expanded_canonical_bytes);
    let mut sp_sink = DigestSink::new(dig_alg);
    canonicalize_element_to_sink(sp_elem, &c14n_opts, &mut sp_sink)
        .map_err(XmlSecurityError::from)?;
    let sp_digest_b64 = BASE64_STD.encode(sp_sink.finish().as_ref());

    // 4. Build SignedInfo and canonicalize in final ancestor context.
    let mut refs_xml = String::new();
    for (uri, tx_opt, dig_b64) in &target_refs {
        let tx = tx_opt.as_deref().unwrap_or("");
        let esc_uri = xml_escape_attr(uri);
        refs_xml.push_str(&format!(
            r#"<ds:Reference URI="{esc_uri}">{tx}<ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{dig_b64}</ds:DigestValue></ds:Reference>"#,
            dig_alg.uri(),
        ));
    }
    refs_xml.push_str(&format!(
        r##"<ds:Reference Type="{SIGNED_PROPERTIES_REFERENCE_TYPE}" URI="#{signed_props_id}"><ds:Transforms><ds:Transform Algorithm="{}"/></ds:Transforms><ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{sp_digest_b64}</ds:DigestValue></ds:Reference>"##,
        c14n_uri(c14n_alg),
        dig_alg.uri(),
    ));
    let signed_info_xml = format!(
        r#"<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{}"/><ds:SignatureMethod Algorithm="{}"/>{refs_xml}</ds:SignedInfo>"#,
        c14n_uri(c14n_alg),
        sig_alg.uri(),
    );

    let si_placeholder_sig =
        build_signature_xml(&sig_id, &signed_info_xml, &sig_val_id, &[], None, None, "");
    let si_host_bytes = match (options.packaging, xml_payload_opt) {
        (XadesPackaging::Enveloped, Some(payload)) => {
            splice_before_root_close(payload, si_placeholder_sig.as_bytes())?
        }
        _ => si_placeholder_sig.as_bytes().to_vec(),
    };
    let si_host_doc = parse_xades_xml(&si_host_bytes, &ensure_limit(limits, si_host_bytes.len()))?;
    let si_elem = find_sig_element(&si_host_doc, options.packaging)
        .and_then(|s| s.first_child_element("SignedInfo", XMLDSIG_NS_URI))
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_MISSING_SIGNED_INFO",
            )
        })?;
    let canonical_si = canonicalize_element(si_elem, &c14n_opts).map_err(XmlSecurityError::from)?;

    // 5. Sign canonical SignedInfo.
    let si_digest = dig_alg.digest_bytes(canonical_si.as_slice());
    let sig_bytes = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: canonical_si.as_slice(),
        digest: si_digest.as_ref(),
    })?;

    // 6. Emit final XAdES-B-B XML.
    let final_sig = build_signature_xml(
        &sig_id,
        &signed_info_xml,
        &sig_val_id,
        &sig_bytes,
        if options.include_key_info_certificate {
            Some(signer_cert_der)
        } else {
            None
        },
        enveloping_obj_xml.as_deref(),
        &qp_xml,
    );
    let mut current_doc = match (options.packaging, xml_payload_opt) {
        (XadesPackaging::Enveloped, Some(payload)) => {
            splice_before_root_close(payload, final_sig.as_bytes())?
        }
        _ => final_sig.into_bytes(),
    };

    if options.level == XadesLevel::BaselineB {
        return Ok(to_scrubbed(current_doc));
    }

    // 7. Upgrade to B-T: SignatureTimeStamp over canonicalized ds:SignatureValue.
    let ts_dig_alg = options.timestamp_digest_algorithm.unwrap_or(dig_alg);
    if options.level >= XadesLevel::BaselineT {
        let Some(tsa) = options.timestamp_provider.as_deref() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_TSA_PROVIDER",
            ));
        };
        let work_limits = ensure_limit(limits, current_doc.len().saturating_add(256 * 1024));
        let doc = parse_xades_xml(&current_doc, &work_limits)?;
        let sv_elem = find_sig_element(&doc, options.packaging)
            .and_then(|s| s.first_child_element("SignatureValue", XMLDSIG_NS_URI))
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_XADES_MISSING_SIG_VAL",
                )
            })?;
        let mut sv_sink = DigestSink::new(ts_dig_alg);
        canonicalize_element_to_sink(sv_elem, &c14n_opts, &mut sv_sink)
            .map_err(XmlSecurityError::from)?;
        let req = XadesTimestampRequest {
            message_imprint: sv_sink.finish().as_ref().to_vec(),
            digest_algorithm: ts_dig_alg,
            requested_time_unix: options.signing_time_unix,
        };
        let token_der = block_on_future(tsa.request_timestamp(&req))?;
        let _ = parse_timestamp_token(&token_der, limits)?;
        let prop_xml = format!(
            r#"<xades:SignatureTimeStamp><ds:CanonicalizationMethod Algorithm="{}"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>"#,
            c14n_uri(c14n_alg),
            BASE64_STD.encode(&token_der),
        );
        current_doc = insert_unsigned_property(&current_doc, &prop_xml)?;
    }

    // 8. Upgrade to B-LT: CertificateValues + RevocationValues.
    if options.level >= XadesLevel::BaselineLT {
        let Some(rev_prov) = options.revocation_provider.as_deref() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_REVOCATION_PROVIDER",
            ));
        };
        let mat = block_on_future(rev_prov.get_revocation_material(signer_cert_der))?;
        if mat.certificates_der.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_CERT_VALUES",
            ));
        }
        if mat.crls_der.is_empty() && mat.ocsp_responses_der.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_REVOCATION_VALUES",
            ));
        }
        if mat.certificates_der.len() > limits.max_certificate_count
            || mat.crls_der.len() > limits.max_crl_count
            || mat.ocsp_responses_der.len() > limits.max_ocsp_count
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XADES_LIMIT_REVOCATION_MATERIAL",
            ));
        }
        let mut lt_xml = String::from("<xades:CertificateValues>");
        for cert in &mat.certificates_der {
            if cert.len() > limits.max_certificate_der_bytes {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_XADES_CERT_SIZE_INVALID",
                ));
            }
            lt_xml.push_str("<xades:EncapsulatedX509Certificate>");
            lt_xml.push_str(&BASE64_STD.encode(cert));
            lt_xml.push_str("</xades:EncapsulatedX509Certificate>");
        }
        lt_xml.push_str("</xades:CertificateValues><xades:RevocationValues>");
        if !mat.crls_der.is_empty() {
            lt_xml.push_str("<xades:CRLValues>");
            for crl in &mat.crls_der {
                if crl.len() > limits.max_crl_der_bytes {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_CRL_SIZE_INVALID",
                    ));
                }
                lt_xml.push_str("<xades:EncapsulatedCRLValue>");
                lt_xml.push_str(&BASE64_STD.encode(crl));
                lt_xml.push_str("</xades:EncapsulatedCRLValue>");
            }
            lt_xml.push_str("</xades:CRLValues>");
        }
        if !mat.ocsp_responses_der.is_empty() {
            lt_xml.push_str("<xades:OCSPValues>");
            for ocsp in &mat.ocsp_responses_der {
                if ocsp.len() > limits.max_ocsp_der_bytes {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_OCSP_SIZE_INVALID",
                    ));
                }
                lt_xml.push_str("<xades:EncapsulatedOCSPValue>");
                lt_xml.push_str(&BASE64_STD.encode(ocsp));
                lt_xml.push_str("</xades:EncapsulatedOCSPValue>");
            }
            lt_xml.push_str("</xades:OCSPValues>");
        }
        lt_xml.push_str("</xades:RevocationValues>");
        current_doc = insert_unsigned_property(&current_doc, &lt_xml)?;
    }

    // 9. Upgrade to B-LTA: xades141:ArchiveTimeStamp covering ETSI §5.5.2.2 canonical order.
    if options.level >= XadesLevel::BaselineLTA {
        let Some(tsa) = options.timestamp_provider.as_deref() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_XADES_MISSING_TSA_PROVIDER",
            ));
        };
        let work_limits = ensure_limit(limits, current_doc.len().saturating_add(256 * 1024));
        let doc = parse_xades_xml(&current_doc, &work_limits)?;
        let sig_elem = find_sig_element(&doc, options.packaging).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_SIGNATURE_NOT_FOUND",
            )
        })?;
        let ats_imprint = compute_archive_timestamp_imprint(
            &doc,
            sig_elem,
            options.packaging,
            ts_dig_alg,
            c14n_alg,
            Some(enveloping_obj_id.as_str()),
            detached,
            None,
            &work_limits,
        )?;
        let req = XadesTimestampRequest {
            message_imprint: ats_imprint,
            digest_algorithm: ts_dig_alg,
            requested_time_unix: options.signing_time_unix,
        };
        let ats_token_der = block_on_future(tsa.request_timestamp(&req))?;
        let _ = parse_timestamp_token(&ats_token_der, limits)?;
        let ats_xml = format!(
            r#"<xades141:ArchiveTimeStamp xmlns:xades141="{XADES_141_NS_URI}"><ds:CanonicalizationMethod Algorithm="{}"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades141:ArchiveTimeStamp>"#,
            c14n_uri(c14n_alg),
            BASE64_STD.encode(&ats_token_der),
        );
        current_doc = insert_unsigned_property(&current_doc, &ats_xml)?;
    }

    Ok(to_scrubbed(current_doc))
}

/// Appends a chained `<xades141:ArchiveTimeStamp>` onto an existing signed XAdES `B-LT` or
/// `B-LTA` XML document, covering the signed data object(s), `SignedProperties`, `SignedInfo`,
/// `SignatureValue`, optional `KeyInfo`, and ALL preceding children of
/// `<xades:UnsignedSignatureProperties>` (including any earlier `ArchiveTimeStamp`s).
#[allow(clippy::too_many_arguments)]
pub fn append_archive_timestamp(
    signed_xml_utf8: &[u8],
    packaging: XadesPackaging,
    detached: &[XadesDetachedResource],
    digest_alg: XmlDigestAlgorithm,
    c14n_alg: XmlCanonicalizationAlgorithm,
    timestamp_provider: &dyn crate::models::XadesTimestampProvider,
    requested_time_unix: i64,
    limits: &XadesLimits,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    limits.validate()?;
    if !is_allowed_c14n(c14n_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_C14N",
        ));
    }
    if packaging == XadesPackaging::Detached {
        validate_detached_resources(detached, limits)?;
    }
    let work_limits = ensure_limit(limits, signed_xml_utf8.len().saturating_add(256 * 1024));
    let doc = parse_xades_xml(signed_xml_utf8, &work_limits)?;
    let sig_elem = find_sig_element(&doc, packaging).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_XADES_SIGNATURE_NOT_FOUND",
        )
    })?;
    let enveloping_obj_id = if packaging == XadesPackaging::Enveloping {
        let si_elem = sig_elem
            .first_child_element("SignedInfo", XMLDSIG_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_XADES_MISSING_SIGNED_INFO",
                )
            })?;
        si_elem
            .child_elements()
            .filter(|e| e.local_name() == "Reference" && e.namespace_uri() == XMLDSIG_NS_URI)
            .find(|r| r.attribute("Type", "") != Some(SIGNED_PROPERTIES_REFERENCE_TYPE))
            .and_then(|r| r.attribute("URI", ""))
            .and_then(|u| u.strip_prefix('#'))
            .map(str::to_owned)
    } else {
        None
    };

    let ats_imprint = compute_archive_timestamp_imprint(
        &doc,
        sig_elem,
        packaging,
        digest_alg,
        c14n_alg,
        enveloping_obj_id.as_deref(),
        detached,
        None,
        &work_limits,
    )?;
    let req = XadesTimestampRequest {
        message_imprint: ats_imprint,
        digest_algorithm: digest_alg,
        requested_time_unix,
    };
    let ats_token_der = block_on_future(timestamp_provider.request_timestamp(&req))?;
    let _ = parse_timestamp_token(&ats_token_der, limits)?;
    let ats_xml = format!(
        r#"<xades141:ArchiveTimeStamp xmlns:xades141="{XADES_141_NS_URI}"><ds:CanonicalizationMethod Algorithm="{}"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades141:ArchiveTimeStamp>"#,
        c14n_uri(c14n_alg),
        BASE64_STD.encode(&ats_token_der),
    );
    let updated = insert_unsigned_property(signed_xml_utf8, &ats_xml)?;
    Ok(to_scrubbed(updated))
}

/// Computes the exact ETSI EN 319 132-1 §5.5.2.2 ArchiveTimeStamp message imprint:
/// data object(s) -> `SignedProperties` -> `SignedInfo` -> `SignatureValue` -> optional `KeyInfo`
/// -> preceding children of `UnsignedSignatureProperties`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_archive_timestamp_imprint(
    doc: &XmlDocument,
    sig_elem: XmlElementView<'_>,
    packaging: XadesPackaging,
    ats_digest_alg: XmlDigestAlgorithm,
    ats_c14n_alg: XmlCanonicalizationAlgorithm,
    enveloping_obj_id: Option<&str>,
    detached: &[XadesDetachedResource],
    exclusive_ats_index: Option<usize>,
    limits: &XadesLimits,
) -> Result<Vec<u8>, XmlSecurityError> {
    let mut ctx = DigestContext::new(ats_digest_alg.aws_lc_algorithm());
    let c14n_opts = c14n_options(ats_c14n_alg, limits.max_expanded_canonical_bytes);

    struct CtxSink<'a> {
        ctx: &'a mut DigestContext,
        written: usize,
        max: usize,
    }
    impl corexml_c14n::CanonicalSink for CtxSink<'_> {
        fn write_canonical_bytes(
            &mut self,
            bytes: &[u8],
        ) -> Result<(), corexml_core::XmlProcessingError> {
            let next = self.written.checked_add(bytes.len()).ok_or_else(|| {
                corexml_core::XmlProcessingError::new(
                    corexml_core::XmlProcessingFailureKind::MaxSizeExceeded,
                )
            })?;
            if next > self.max {
                return Err(corexml_core::XmlProcessingError::new(
                    corexml_core::XmlProcessingFailureKind::MaxSizeExceeded,
                ));
            }
            self.ctx.update(bytes);
            self.written = next;
            Ok(())
        }
    }

    let mut sink = CtxSink {
        ctx: &mut ctx,
        written: 0,
        max: limits.max_expanded_canonical_bytes,
    };

    // 1. Signed data object(s).
    match packaging {
        XadesPackaging::Enveloped => {
            canonicalize_element_excluding_to_sink(
                doc.root(),
                Some(sig_elem.node_id()),
                &c14n_opts,
                &mut sink,
            )
            .map_err(XmlSecurityError::from)?;
        }
        XadesPackaging::Enveloping => {
            let obj_id = enveloping_obj_id.ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_XADES_MISSING_OBJECT_ID",
                )
            })?;
            let obj_elem = find_by_id(sig_elem, obj_id).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::TargetNotFound,
                    "CXML_XADES_MISSING_OBJECT_ID",
                )
            })?;
            canonicalize_element_to_sink(obj_elem, &c14n_opts, &mut sink)
                .map_err(XmlSecurityError::from)?;
        }
        XadesPackaging::Detached => {
            for res in detached {
                match res.content_kind {
                    XadesDetachedContentKind::BinaryOctets => {
                        sink.ctx.update(&res.content);
                    }
                    XadesDetachedContentKind::CanonicalizedXml => {
                        let rdoc = parse_xades_xml(&res.content, limits)?;
                        canonicalize_element_to_sink(rdoc.root(), &c14n_opts, &mut sink)
                            .map_err(XmlSecurityError::from)?;
                    }
                }
            }
        }
    }

    // 2. SignedProperties.
    let sp_elem =
        find_descendant(sig_elem, "SignedProperties", XADES_132_NS_URI).ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_MISSING_SIGNED_PROPS",
            )
        })?;
    canonicalize_element_to_sink(sp_elem, &c14n_opts, &mut sink).map_err(XmlSecurityError::from)?;

    // 3. SignedInfo.
    let si_elem = sig_elem
        .first_child_element("SignedInfo", XMLDSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_MISSING_SIGNED_INFO",
            )
        })?;
    canonicalize_element_to_sink(si_elem, &c14n_opts, &mut sink).map_err(XmlSecurityError::from)?;

    // 4. SignatureValue.
    let sv_elem = sig_elem
        .first_child_element("SignatureValue", XMLDSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::TargetNotFound,
                "CXML_XADES_MISSING_SIG_VAL",
            )
        })?;
    canonicalize_element_to_sink(sv_elem, &c14n_opts, &mut sink).map_err(XmlSecurityError::from)?;

    // 5. Optional KeyInfo.
    if let Some(ki_elem) = sig_elem.first_child_element("KeyInfo", XMLDSIG_NS_URI) {
        canonicalize_element_to_sink(ki_elem, &c14n_opts, &mut sink)
            .map_err(XmlSecurityError::from)?;
    }

    // 6. Preceding children of UnsignedSignatureProperties.
    if let Some(qp_elem) = find_descendant(sig_elem, "QualifyingProperties", XADES_132_NS_URI)
        && let Some(up_elem) = qp_elem.first_child_element("UnsignedProperties", XADES_132_NS_URI)
        && let Some(usp_elem) =
            up_elem.first_child_element("UnsignedSignatureProperties", XADES_132_NS_URI)
    {
        for (idx, child) in usp_elem.child_elements().enumerate() {
            if let Some(stop) = exclusive_ats_index
                && idx >= stop
            {
                break;
            }
            if idx >= limits.max_unsigned_properties {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_XADES_LIMIT_UNSIGNED_PROPS",
                ));
            }
            canonicalize_element_to_sink(child, &c14n_opts, &mut sink)
                .map_err(XmlSecurityError::from)?;
        }
    }

    let out = ctx.finish();
    debug_assert_eq!(out.as_ref().len(), digest_len(ats_digest_alg));
    Ok(out.as_ref().to_vec())
}

fn build_signature_xml(
    sig_id: &str,
    signed_info_xml: &str,
    sig_val_id: &str,
    sig_bytes: &[u8],
    cert_der_opt: Option<&[u8]>,
    enveloping_obj_xml: Option<&str>,
    qp_xml: &str,
) -> String {
    let ki_xml = match cert_der_opt {
        Some(cert) => format!(
            r#"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#,
            BASE64_STD.encode(cert)
        ),
        None => String::new(),
    };
    let env_obj = enveloping_obj_xml.unwrap_or("");
    let qp_obj = if qp_xml.is_empty() {
        String::new()
    } else {
        format!(r#"<ds:Object>{qp_xml}</ds:Object>"#)
    };
    format!(
        r#"<ds:Signature xmlns:ds="{XMLDSIG_NS_URI}" Id="{sig_id}">{signed_info_xml}<ds:SignatureValue Id="{sig_val_id}">{}</ds:SignatureValue>{ki_xml}{env_obj}{qp_obj}</ds:Signature>"#,
        BASE64_STD.encode(sig_bytes),
    )
}

fn insert_unsigned_property(doc_bytes: &[u8], prop_xml: &str) -> Result<Vec<u8>, XmlSecurityError> {
    let doc_str = std::str::from_utf8(doc_bytes).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_INVALID_UTF8",
        )
    })?;
    if let Some(pos) = doc_str.find("</xades:UnsignedSignatureProperties>") {
        let head = doc_str.get(..pos).unwrap_or("");
        let tail = doc_str.get(pos..).unwrap_or("");
        return Ok(format!("{head}{prop_xml}{tail}").into_bytes());
    }
    let close_qp = "</xades:QualifyingProperties>";
    let Some(pos) = doc_str.find(close_qp) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_MISSING_QP",
        ));
    };
    let head = doc_str.get(..pos).unwrap_or("");
    let tail = doc_str.get(pos..).unwrap_or("");
    Ok(format!(
        "{head}<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{prop_xml}</xades:UnsignedSignatureProperties></xades:UnsignedProperties>{tail}"
    )
    .into_bytes())
}

fn splice_before_root_close(payload: &[u8], fragment: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
    let mut idx = payload.len();
    while idx > 0 {
        idx -= 1;
        if payload.get(idx) == Some(&b'<') && payload.get(idx + 1) == Some(&b'/') {
            let head = payload.get(..idx).unwrap_or(&[]);
            let tail = payload.get(idx..).unwrap_or(&[]);
            let mut out = Vec::with_capacity(
                head.len()
                    .saturating_add(fragment.len())
                    .saturating_add(tail.len()),
            );
            out.extend_from_slice(head);
            out.extend_from_slice(fragment);
            out.extend_from_slice(tail);
            return Ok(out);
        }
    }
    Err(XmlSecurityError::new(
        XmlSecurityFailureKind::InvalidInput,
        "CXML_XADES_SELF_CLOSING_ROOT",
    ))
}

fn strip_bom_and_xml_decl(bytes: &[u8]) -> &[u8] {
    let mut s = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    if s.starts_with(b"<?xml") {
        let mut i = 5usize;
        while i + 1 < s.len() {
            if s.get(i) == Some(&b'?') && s.get(i + 1) == Some(&b'>') {
                s = s.get(i + 2..).unwrap_or(&[]);
                break;
            }
            i += 1;
        }
    }
    s
}

fn reserve_id(
    used: &mut HashSet<String>,
    explicit: Option<&str>,
    default_id: &str,
) -> Result<String, XmlSecurityError> {
    if let Some(id) = explicit {
        if id.is_empty() || !used.insert(id.to_owned()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AmbiguousTarget,
                "CXML_XADES_DUPLICATE_ID",
            ));
        }
        return Ok(id.to_owned());
    }
    let mut candidate = default_id.to_owned();
    let mut n = 2usize;
    while !used.insert(candidate.clone()) {
        candidate = format!("{default_id}-{n}");
        n += 1;
    }
    Ok(candidate)
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn parse_xades_xml(
    xml: &[u8],
    limits: &XadesLimits,
) -> Result<XmlDocument, XmlSecurityError> {
    XmlDocument::parse(
        xml,
        XmlDocumentOptions {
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
        },
    )
    .map_err(XmlSecurityError::from)
}

pub(crate) fn c14n_options(
    alg: XmlCanonicalizationAlgorithm,
    max_bytes: usize,
) -> XmlCanonicalizationOptions {
    XmlCanonicalizationOptions::new(alg).with_max_expanded_canonical_bytes(max_bytes)
}

pub(crate) fn ensure_limit(limits: &XadesLimits, min_bytes: usize) -> XadesLimits {
    let mut copy = limits.clone();
    if copy.max_input_bytes < min_bytes {
        copy.max_input_bytes = min_bytes;
    }
    if copy.max_decoded_characters < min_bytes {
        copy.max_decoded_characters = min_bytes;
    }
    copy
}

pub(crate) fn find_sig_element<'a>(
    doc: &'a XmlDocument,
    packaging: XadesPackaging,
) -> Option<XmlElementView<'a>> {
    match packaging {
        XadesPackaging::Enveloped => doc.root().first_child_element("Signature", XMLDSIG_NS_URI),
        _ => {
            let root = doc.root();
            if root.local_name() == "Signature" && root.namespace_uri() == XMLDSIG_NS_URI {
                Some(root)
            } else {
                None
            }
        }
    }
}

pub(crate) fn find_by_id<'a>(root: XmlElementView<'a>, id: &str) -> Option<XmlElementView<'a>> {
    root.descendants(true)
        .find(|el| el.attribute("Id", "") == Some(id))
}

pub(crate) fn find_descendant<'a>(
    root: XmlElementView<'a>,
    local: &str,
    ns: &str,
) -> Option<XmlElementView<'a>> {
    root.descendants(true)
        .find(|el| el.local_name() == local && el.namespace_uri() == ns)
}

fn to_scrubbed(bytes: Vec<u8>) -> ScrubbedBuf {
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    out.extend_from_slice(&bytes);
    out
}

/// Polls an immediately-ready offline future without requiring a Tokio runtime.
fn block_on_future<T>(mut fut: crate::models::XadesBoxFuture<'_, T>) -> T {
    use std::task::{Context, Poll, Waker};
    let waker: &Waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
        std::thread::yield_now();
    }
}
