//! OASIS SAML 2.0 federation metadata (`md:EntityDescriptor` & `md:EntitiesDescriptor`)
//! reader, writer, signer, verifier, and key-separation materializer.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    XmlDigestAlgorithm, XmlDigestSigner, XmlTrustPolicy, sign_enveloped_xml, verify_xml_signature,
};
use corexml_dom::{XmlElementView, XmlIdAttributeRule};
use der::Decode;
use x509_cert::Certificate;

use crate::constants::SAML2_METADATA_NS_URI;
use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;
use crate::models::{
    Saml2Endpoint, Saml2EntitiesDescriptor, Saml2EntityDescriptor, Saml2IdpSsoDescriptor,
    Saml2IndexedEndpoint, Saml2KeyDescriptor, Saml2KeyUse, Saml2SpSsoDescriptor,
    Saml2TrustedEntity, Saml2VerificationOptions,
};
use crate::protocol::{
    expect_elem, format_instant, parse_strict_doc, parse_strict_instant, req_attr, validate_saml_id,
};

const XMLDSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Reads a single `<md:EntityDescriptor>` from bounded UTF-8 XML bytes.
pub fn read_entity_descriptor(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
    eval_time_unix: Option<i64>,
    clock_skew_secs: i64,
) -> Result<Saml2EntityDescriptor, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    expect_elem(doc.root(), SAML2_METADATA_NS_URI, "EntityDescriptor")?;
    let entity = parse_entity_descriptor(doc.root(), limits)?;
    if let Some(now) = eval_time_unix {
        check_valid_until(entity.valid_until_unix, now, clock_skew_secs)?;
    }
    Ok(entity)
}

/// Reads an `<md:EntitiesDescriptor>` federation bundle enforcing `max_entities_in_bundle` and
/// `max_certificates_per_entity`.
pub fn read_entities_descriptor(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
    eval_time_unix: Option<i64>,
    clock_skew_secs: i64,
) -> Result<Saml2EntitiesDescriptor, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    let r = doc.root();
    expect_elem(r, SAML2_METADATA_NS_URI, "EntitiesDescriptor")?;
    let valid_until_unix = match r.attribute("validUntil", "") {
        Some(v) => Some(parse_strict_instant(v)?),
        None => None,
    };
    if let Some(now) = eval_time_unix {
        check_valid_until(valid_until_unix, now, clock_skew_secs)?;
    }
    let mut entities = Vec::new();
    for ch in r.child_elements() {
        if ch.namespace_uri() == SAML2_METADATA_NS_URI && ch.local_name() == "EntityDescriptor" {
            if entities.len() >= limits.max_entities_in_bundle {
                return Err(Saml2Error::new(
                    Saml2FailureKind::LimitExceeded,
                    "CXML_SAML2_LIMIT_ENTITIES",
                ));
            }
            let entity = parse_entity_descriptor(ch, limits)?;
            if let Some(now) = eval_time_unix {
                check_valid_until(entity.valid_until_unix, now, clock_skew_secs)?;
            }
            entities.push(entity);
        }
    }
    Ok(Saml2EntitiesDescriptor {
        name: r.attribute("Name", "").map(str::to_owned),
        valid_until_unix,
        entities,
    })
}

/// Materializes signing and encryption DER certificate sets (including rollover certs).
pub fn resolve_trusted_entity(descriptor: &Saml2EntityDescriptor) -> Saml2TrustedEntity {
    let mut signing = Vec::new();
    let mut encryption = Vec::new();
    let mut sso = Vec::new();
    let mut acs = Vec::new();
    if let Some(ref idp) = descriptor.idp_sso_descriptor {
        collect_role_certs(&idp.key_descriptors, &mut signing, &mut encryption);
        sso.extend(idp.single_sign_on_services.iter().cloned());
    }
    if let Some(ref sp) = descriptor.sp_sso_descriptor {
        collect_role_certs(&sp.key_descriptors, &mut signing, &mut encryption);
        acs.extend(sp.assertion_consumer_services.iter().cloned());
    }
    Saml2TrustedEntity {
        entity_id: descriptor.entity_id.clone(),
        valid_until_unix: descriptor.valid_until_unix,
        signing_certificates_der: signing,
        encryption_certificates_der: encryption,
        sso_services: sso,
        acs_services: acs,
    }
}

/// Serializes an `<md:EntityDescriptor>` into zero-on-drop UTF-8 XML.
pub fn write_entity_descriptor(
    entity: &Saml2EntityDescriptor,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("md:EntityDescriptor")?;
    w.write_attribute("xmlns:md", SAML2_METADATA_NS_URI)?;
    w.write_attribute("xmlns:ds", XMLDSIG_NS_URI)?;
    if let Some(ref id) = entity.id {
        validate_saml_id(id)?;
        w.write_attribute("ID", id)?;
    }
    w.write_attribute("entityID", &entity.entity_id)?;
    if let Some(vu) = entity.valid_until_unix {
        w.write_attribute("validUntil", &format_instant(vu))?;
    }
    if let Some(ref idp) = entity.idp_sso_descriptor {
        w.write_start_element("md:IDPSSODescriptor")?;
        w.write_attribute(
            "protocolSupportEnumeration",
            &idp.protocol_support_enumeration.join(" "),
        )?;
        if let Some(w_) = idp.want_authn_requests_signed {
            w.write_attribute("WantAuthnRequestsSigned", if w_ { "true" } else { "false" })?;
        }
        write_key_descriptors(&mut w, &idp.key_descriptors)?;
        for ep in &idp.single_sign_on_services {
            write_endpoint(&mut w, "md:SingleSignOnService", ep)?;
        }
        for ep in &idp.single_logout_services {
            write_endpoint(&mut w, "md:SingleLogoutService", ep)?;
        }
        for nf in &idp.name_id_formats {
            w.write_start_element("md:NameIDFormat")?;
            w.write_text(nf)?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    if let Some(ref sp) = entity.sp_sso_descriptor {
        w.write_start_element("md:SPSSODescriptor")?;
        w.write_attribute(
            "protocolSupportEnumeration",
            &sp.protocol_support_enumeration.join(" "),
        )?;
        if let Some(a) = sp.authn_requests_signed {
            w.write_attribute("AuthnRequestsSigned", if a { "true" } else { "false" })?;
        }
        if let Some(wa) = sp.want_assertions_signed {
            w.write_attribute("WantAssertionsSigned", if wa { "true" } else { "false" })?;
        }
        write_key_descriptors(&mut w, &sp.key_descriptors)?;
        for ep in &sp.single_logout_services {
            write_endpoint(&mut w, "md:SingleLogoutService", ep)?;
        }
        for nf in &sp.name_id_formats {
            w.write_start_element("md:NameIDFormat")?;
            w.write_text(nf)?;
            w.write_end_element()?;
        }
        for acs in &sp.assertion_consumer_services {
            w.write_start_element("md:AssertionConsumerService")?;
            w.write_attribute("Binding", &acs.binding)?;
            w.write_attribute("Location", &acs.location)?;
            w.write_attribute("index", &acs.index.to_string())?;
            if let Some(def) = acs.is_default {
                w.write_attribute("isDefault", if def { "true" } else { "false" })?;
            }
            if let Some(ref rl) = acs.response_location {
                w.write_attribute("ResponseLocation", rl)?;
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Signs an `<md:EntityDescriptor>` with an enveloped `#ID` Exclusive C14N 1.0 signature.
pub fn sign_entity_descriptor(
    entity: &Saml2EntityDescriptor,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let Some(ref id) = entity.id else {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_MISSING_ID",
        ));
    };
    let xml = write_entity_descriptor(entity, limits)?;
    sign_enveloped_xml(
        xml.as_slice(),
        Some(id),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .map_err(Saml2Error::from)
}

/// Verifies a signed `<md:EntityDescriptor>` strictly from verified canonical bytes.
pub fn verify_signed_entity_descriptor(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<Saml2EntityDescriptor, Saml2Error> {
    options.limits.validate()?;
    let mut profile = options.signature_profile.clone();
    profile.limits = options.limits.to_xml_security_limits();
    profile.id_attribute_rules = vec![XmlIdAttributeRule::SAML_ID];
    profile.allow_whole_document_reference = false;
    profile.allow_same_document_id_reference = true;
    profile.allow_multiple_references = false;
    let verified = verify_xml_signature(signed_xml, &profile, trust_policy, None, None)?;
    let bytes = verified.primary_target_xml_utf8().ok_or_else(|| {
        Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_MISSING_VERIFIED_TARGET",
        )
    })?;
    read_entity_descriptor(
        bytes,
        &options.limits,
        Some(options.evaluation_time_unix),
        options.clock_skew_secs,
    )
}

fn parse_entity_descriptor(
    el: XmlElementView<'_>,
    limits: &Saml2Limits,
) -> Result<Saml2EntityDescriptor, Saml2Error> {
    let entity_id = req_attr(el, "entityID")?;
    let id = match el.attribute("ID", "") {
        Some(v) => {
            validate_saml_id(v)?;
            Some(v.to_owned())
        }
        None => None,
    };
    let valid_until_unix = match el.attribute("validUntil", "") {
        Some(v) => Some(parse_strict_instant(v)?),
        None => None,
    };

    let mut entity_cert_count = 0usize;
    let idp_sso_descriptor = match el.first_child_element("IDPSSODescriptor", SAML2_METADATA_NS_URI)
    {
        Some(idp) => Some(parse_idp_descriptor(idp, limits, &mut entity_cert_count)?),
        None => None,
    };
    let sp_sso_descriptor = match el.first_child_element("SPSSODescriptor", SAML2_METADATA_NS_URI) {
        Some(sp) => Some(parse_sp_descriptor(sp, limits, &mut entity_cert_count)?),
        None => None,
    };
    Ok(Saml2EntityDescriptor {
        entity_id,
        id,
        valid_until_unix,
        idp_sso_descriptor,
        sp_sso_descriptor,
    })
}

fn parse_idp_descriptor(
    el: XmlElementView<'_>,
    limits: &Saml2Limits,
    entity_cert_count: &mut usize,
) -> Result<Saml2IdpSsoDescriptor, Saml2Error> {
    let protos = req_attr(el, "protocolSupportEnumeration")?
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    let key_descriptors = parse_key_descriptors(el, limits, entity_cert_count)?;
    let mut sso = Vec::new();
    let mut slo = Vec::new();
    let mut name_id_formats = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() != SAML2_METADATA_NS_URI {
            continue;
        }
        match ch.local_name() {
            "SingleSignOnService" => {
                if sso.len() >= limits.max_endpoints_per_role {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_ENDPOINTS",
                    ));
                }
                sso.push(parse_endpoint(ch)?);
            }
            "SingleLogoutService" => {
                if slo.len() >= limits.max_endpoints_per_role {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_ENDPOINTS",
                    ));
                }
                slo.push(parse_endpoint(ch)?);
            }
            "NameIDFormat" => name_id_formats.push(ch.inner_text().as_str().to_owned()),
            _ => {}
        }
    }
    Ok(Saml2IdpSsoDescriptor {
        protocol_support_enumeration: protos,
        key_descriptors,
        single_sign_on_services: sso,
        single_logout_services: slo,
        name_id_formats,
        want_authn_requests_signed: el
            .attribute("WantAuthnRequestsSigned", "")
            .map(|v| v == "true" || v == "1"),
    })
}

fn parse_sp_descriptor(
    el: XmlElementView<'_>,
    limits: &Saml2Limits,
    entity_cert_count: &mut usize,
) -> Result<Saml2SpSsoDescriptor, Saml2Error> {
    let protos = req_attr(el, "protocolSupportEnumeration")?
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    let key_descriptors = parse_key_descriptors(el, limits, entity_cert_count)?;
    let mut acs = Vec::new();
    let mut slo = Vec::new();
    let mut name_id_formats = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() != SAML2_METADATA_NS_URI {
            continue;
        }
        match ch.local_name() {
            "AssertionConsumerService" => {
                if acs.len() >= limits.max_endpoints_per_role {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_ENDPOINTS",
                    ));
                }
                let index = req_attr(ch, "index")?.parse::<u32>().map_err(|_| {
                    Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_INDEX")
                })?;
                acs.push(Saml2IndexedEndpoint {
                    binding: req_attr(ch, "Binding")?,
                    location: req_attr(ch, "Location")?,
                    index,
                    is_default: ch
                        .attribute("isDefault", "")
                        .map(|v| v == "true" || v == "1"),
                    response_location: ch.attribute("ResponseLocation", "").map(str::to_owned),
                });
            }
            "SingleLogoutService" => {
                if slo.len() >= limits.max_endpoints_per_role {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_ENDPOINTS",
                    ));
                }
                slo.push(parse_endpoint(ch)?);
            }
            "NameIDFormat" => name_id_formats.push(ch.inner_text().as_str().to_owned()),
            _ => {}
        }
    }
    Ok(Saml2SpSsoDescriptor {
        protocol_support_enumeration: protos,
        key_descriptors,
        assertion_consumer_services: acs,
        single_logout_services: slo,
        name_id_formats,
        authn_requests_signed: el
            .attribute("AuthnRequestsSigned", "")
            .map(|v| v == "true" || v == "1"),
        want_assertions_signed: el
            .attribute("WantAssertionsSigned", "")
            .map(|v| v == "true" || v == "1"),
    })
}

fn parse_key_descriptors(
    role_el: XmlElementView<'_>,
    limits: &Saml2Limits,
    entity_cert_count: &mut usize,
) -> Result<Vec<Saml2KeyDescriptor>, Saml2Error> {
    let mut out = Vec::new();
    for ch in role_el.child_elements() {
        if ch.namespace_uri() != SAML2_METADATA_NS_URI || ch.local_name() != "KeyDescriptor" {
            continue;
        }
        if out.len() >= limits.max_key_descriptors_per_role {
            return Err(Saml2Error::new(
                Saml2FailureKind::LimitExceeded,
                "CXML_SAML2_LIMIT_KEY_DESCRIPTORS",
            ));
        }
        let key_use = match ch.attribute("use", "") {
            None => Saml2KeyUse::Unspecified,
            Some("signing") => Saml2KeyUse::Signing,
            Some("encryption") => Saml2KeyUse::Encryption,
            Some(_) => {
                return Err(Saml2Error::new(
                    Saml2FailureKind::InvalidInput,
                    "CXML_SAML2_INVALID_KEY_USE",
                ));
            }
        };
        let mut certs = Vec::new();
        let mut key_name = None;
        if let Some(ki) = ch.first_child_element("KeyInfo", XMLDSIG_NS_URI) {
            key_name = ki
                .first_child_element("KeyName", XMLDSIG_NS_URI)
                .map(|e| e.inner_text().as_str().trim().to_owned());
            for xd in ki.child_elements() {
                if xd.namespace_uri() == XMLDSIG_NS_URI && xd.local_name() == "X509Data" {
                    for xc in xd.child_elements() {
                        if xc.namespace_uri() == XMLDSIG_NS_URI
                            && xc.local_name() == "X509Certificate"
                        {
                            *entity_cert_count = entity_cert_count.saturating_add(1);
                            if *entity_cert_count > limits.max_certificates_per_entity {
                                return Err(Saml2Error::new(
                                    Saml2FailureKind::LimitExceeded,
                                    "CXML_SAML2_LIMIT_CERTS_PER_ENTITY",
                                ));
                            }
                            let compact: String = xc
                                .inner_text()
                                .as_str()
                                .chars()
                                .filter(|c| !c.is_ascii_whitespace())
                                .collect();
                            let der = BASE64_STD.decode(compact.as_bytes()).map_err(|_| {
                                Saml2Error::new(
                                    Saml2FailureKind::InvalidInput,
                                    "CXML_SAML2_INVALID_BASE64",
                                )
                            })?;
                            let _ = Certificate::from_der(&der).map_err(|_| {
                                Saml2Error::new(
                                    Saml2FailureKind::InvalidInput,
                                    "CXML_SAML2_INVALID_CERTIFICATE",
                                )
                            })?;
                            certs.push(der);
                        }
                    }
                }
            }
        }
        out.push(Saml2KeyDescriptor {
            key_use,
            certificates_der: certs,
            key_name,
        });
    }
    Ok(out)
}

fn parse_endpoint(el: XmlElementView<'_>) -> Result<Saml2Endpoint, Saml2Error> {
    Ok(Saml2Endpoint {
        binding: req_attr(el, "Binding")?,
        location: req_attr(el, "Location")?,
        response_location: el.attribute("ResponseLocation", "").map(str::to_owned),
    })
}

fn collect_role_certs(
    kds: &[Saml2KeyDescriptor],
    signing: &mut Vec<Vec<u8>>,
    encryption: &mut Vec<Vec<u8>>,
) {
    for kd in kds {
        for c in &kd.certificates_der {
            if matches!(kd.key_use, Saml2KeyUse::Signing | Saml2KeyUse::Unspecified)
                && !signing.contains(c)
            {
                signing.push(c.clone());
            }
            if matches!(
                kd.key_use,
                Saml2KeyUse::Encryption | Saml2KeyUse::Unspecified
            ) && !encryption.contains(c)
            {
                encryption.push(c.clone());
            }
        }
    }
}

fn write_key_descriptors(
    w: &mut Utf8XmlWriter,
    kds: &[Saml2KeyDescriptor],
) -> Result<(), Saml2Error> {
    for kd in kds {
        w.write_start_element("md:KeyDescriptor")?;
        match kd.key_use {
            Saml2KeyUse::Signing => w.write_attribute("use", "signing")?,
            Saml2KeyUse::Encryption => w.write_attribute("use", "encryption")?,
            Saml2KeyUse::Unspecified => {}
        }
        w.write_start_element("ds:KeyInfo")?;
        if let Some(ref kn) = kd.key_name {
            w.write_start_element("ds:KeyName")?;
            w.write_text(kn)?;
            w.write_end_element()?;
        }
        for cert in &kd.certificates_der {
            w.write_start_element("ds:X509Data")?;
            w.write_start_element("ds:X509Certificate")?;
            w.write_text(&BASE64_STD.encode(cert))?;
            w.write_end_element()?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
        w.write_end_element()?;
    }
    Ok(())
}

fn write_endpoint(w: &mut Utf8XmlWriter, tag: &str, ep: &Saml2Endpoint) -> Result<(), Saml2Error> {
    w.write_start_element(tag)?;
    w.write_attribute("Binding", &ep.binding)?;
    w.write_attribute("Location", &ep.location)?;
    if let Some(ref rl) = ep.response_location {
        w.write_attribute("ResponseLocation", rl)?;
    }
    w.write_end_element()?;
    Ok(())
}

fn check_valid_until(
    valid_until: Option<i64>,
    now_unix: i64,
    skew_secs: i64,
) -> Result<(), Saml2Error> {
    if let Some(vu) = valid_until
        && now_unix.saturating_sub(skew_secs.max(0)) >= vu
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::ValidityWindowFailed,
            "CXML_SAML2_METADATA_EXPIRED",
        ));
    }
    Ok(())
}
