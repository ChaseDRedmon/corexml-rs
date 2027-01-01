//! OASIS SAML 2.0 XML serializer, bounded parser, enveloped signer, and anti-XSW verifier.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlEvent,
};
use corexml_crypto::{
    AsyncXmlDigestSigner, EnvelopedSignaturePlacement, XmlDigestAlgorithm, XmlDigestSigner,
    XmlKeyInfoMatcher, XmlSecurityFailureKind, XmlSecurityLimits, XmlSecurityTelemetry,
    XmlTrustPolicy, sha256_hex_upper, sign_enveloped_xml_with_placement,
    sign_enveloped_xml_with_placement_async, verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};

use crate::constants::{SAML2_ASSERTION_NS_URI, SAML2_PROTOCOL_NS_URI, STATUS_SUCCESS};
use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;
use crate::models::{
    Saml2Action, Saml2Assertion, Saml2Attribute, Saml2AttributeStatement, Saml2AttributeValue,
    Saml2AudienceRestriction, Saml2AuthnContext, Saml2AuthnRequest, Saml2AuthnStatement,
    Saml2AuthzDecisionStatement, Saml2Conditions, Saml2Issuer, Saml2LogoutRequest,
    Saml2LogoutResponse, Saml2NameId, Saml2ProxyRestriction, Saml2Response, Saml2Status,
    Saml2StatusCode, Saml2Subject, Saml2SubjectConfirmation, Saml2SubjectConfirmationData,
    Saml2SubjectLocality, Saml2VerificationOptions, Saml2VerifiedAssertion, Saml2VerifiedResponse,
};
use crate::scanner::inspect_wire_safety;

const XMLDSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const XSI_NS_URI: &str = "http://www.w3.org/2001/XMLSchema-instance";

const SAML2_AFTER_ISSUER_PLACEMENT: EnvelopedSignaturePlacement<'static> =
    EnvelopedSignaturePlacement::AfterFirstChildOrStart {
        namespace_uri: SAML2_ASSERTION_NS_URI,
        local_name: "Issuer",
    };

/// Serializes a `<saml:Assertion>` into zero-on-drop UTF-8 XML.
pub fn write_assertion(
    assertion: &Saml2Assertion,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(&assertion.id)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    write_assertion_elem(&mut w, assertion, true, limits)?;
    w.finish().map_err(Saml2Error::from)
}

/// Serializes a `<samlp:AuthnRequest>` into zero-on-drop UTF-8 XML.
pub fn write_authn_request(
    req: &Saml2AuthnRequest,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(&req.id)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("samlp:AuthnRequest")?;
    w.write_attribute("xmlns:samlp", SAML2_PROTOCOL_NS_URI)?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    w.write_attribute("ID", &req.id)?;
    w.write_attribute("Version", &req.version)?;
    w.write_attribute("IssueInstant", &format_instant(req.issue_instant_unix))?;
    if let Some(ref d) = req.destination {
        w.write_attribute("Destination", d)?;
    }
    if let Some(ref acs) = req.assertion_consumer_service_url {
        w.write_attribute("AssertionConsumerServiceURL", acs)?;
    }
    if let Some(ref pb) = req.protocol_binding {
        w.write_attribute("ProtocolBinding", pb)?;
    }
    if let Some(fa) = req.force_authn {
        w.write_attribute("ForceAuthn", if fa { "true" } else { "false" })?;
    }
    if let Some(ip) = req.is_passive {
        w.write_attribute("IsPassive", if ip { "true" } else { "false" })?;
    }
    write_issuer(&mut w, &req.issuer)?;
    if req.name_id_policy_format.is_some() || req.name_id_policy_allow_create.is_some() {
        w.write_start_element("samlp:NameIDPolicy")?;
        if let Some(ref fmt) = req.name_id_policy_format {
            w.write_attribute("Format", fmt)?;
        }
        if let Some(ac) = req.name_id_policy_allow_create {
            w.write_attribute("AllowCreate", if ac { "true" } else { "false" })?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Serializes a `<samlp:Response>` into zero-on-drop UTF-8 XML.
pub fn write_response(
    resp: &Saml2Response,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(&resp.id)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("samlp:Response")?;
    w.write_attribute("xmlns:samlp", SAML2_PROTOCOL_NS_URI)?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    w.write_attribute("ID", &resp.id)?;
    w.write_attribute("Version", &resp.version)?;
    w.write_attribute("IssueInstant", &format_instant(resp.issue_instant_unix))?;
    if let Some(ref d) = resp.destination {
        w.write_attribute("Destination", d)?;
    }
    if let Some(ref irt) = resp.in_response_to {
        w.write_attribute("InResponseTo", irt)?;
    }
    if let Some(ref issuer) = resp.issuer {
        write_issuer(&mut w, issuer)?;
    }
    write_status(&mut w, &resp.status)?;
    for a in &resp.assertions {
        write_assertion_elem(&mut w, a, false, limits)?;
    }
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Serializes a `<samlp:LogoutRequest>` into zero-on-drop UTF-8 XML.
pub fn write_logout_request(
    req: &Saml2LogoutRequest,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(&req.id)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("samlp:LogoutRequest")?;
    w.write_attribute("xmlns:samlp", SAML2_PROTOCOL_NS_URI)?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    w.write_attribute("ID", &req.id)?;
    w.write_attribute("Version", &req.version)?;
    w.write_attribute("IssueInstant", &format_instant(req.issue_instant_unix))?;
    if let Some(ref d) = req.destination {
        w.write_attribute("Destination", d)?;
    }
    if let Some(ref r) = req.reason {
        w.write_attribute("Reason", r)?;
    }
    if let Some(noa) = req.not_on_or_after_unix {
        w.write_attribute("NotOnOrAfter", &format_instant(noa))?;
    }
    write_issuer(&mut w, &req.issuer)?;
    write_name_id(&mut w, &req.name_id)?;
    if let Some(ref si) = req.session_index {
        w.write_start_element("samlp:SessionIndex")?;
        w.write_text(si)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Serializes a `<samlp:LogoutResponse>` into zero-on-drop UTF-8 XML.
pub fn write_logout_response(
    resp: &Saml2LogoutResponse,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(&resp.id)?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("samlp:LogoutResponse")?;
    w.write_attribute("xmlns:samlp", SAML2_PROTOCOL_NS_URI)?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    w.write_attribute("ID", &resp.id)?;
    w.write_attribute("Version", &resp.version)?;
    w.write_attribute("IssueInstant", &format_instant(resp.issue_instant_unix))?;
    if let Some(ref d) = resp.destination {
        w.write_attribute("Destination", d)?;
    }
    if let Some(ref irt) = resp.in_response_to {
        w.write_attribute("InResponseTo", irt)?;
    }
    if let Some(ref issuer) = resp.issuer {
        write_issuer(&mut w, issuer)?;
    }
    write_status(&mut w, &resp.status)?;
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Signs a `<saml:Assertion>` with an enveloped `#ID` Exclusive C14N 1.0 signature placed
/// immediately after `<saml:Issuer>` per OASIS `saml-schema-assertion-2.0.xsd`.
pub fn sign_assertion(
    assertion: &Saml2Assertion,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let xml = write_assertion(assertion, limits)?;
    sign_assertion_xml(xml.as_slice(), &assertion.id, signer, digest_alg, limits)
}

/// Asynchronously signs a `<saml:Assertion>` with an enveloped `#ID` Exclusive C14N 1.0
/// signature placed immediately after `<saml:Issuer>` per OASIS `saml-schema-assertion-2.0.xsd`.
pub async fn sign_assertion_async(
    assertion: &Saml2Assertion,
    signer: &dyn AsyncXmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let xml = write_assertion(assertion, limits)?;
    sign_assertion_xml_async(xml.as_slice(), &assertion.id, signer, digest_alg, limits).await
}

/// Signs a raw UTF-8 `<saml:Assertion>` XML document with an enveloped `#ID` Exclusive C14N 1.0
/// signature placed immediately after `<saml:Issuer>` per OASIS `saml-schema-assertion-2.0.xsd`.
pub fn sign_assertion_xml(
    assertion_xml: &[u8],
    assertion_id: &str,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(assertion_id)?;
    let _ = inspect_wire_safety(assertion_xml, limits)?;
    sign_enveloped_xml_with_placement(
        assertion_xml,
        Some(assertion_id),
        SAML2_AFTER_ISSUER_PLACEMENT,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .map_err(Saml2Error::from)
}

/// Asynchronously signs a raw UTF-8 `<saml:Assertion>` XML document with an enveloped `#ID`
/// Exclusive C14N 1.0 signature placed immediately after `<saml:Issuer>` per OASIS
/// `saml-schema-assertion-2.0.xsd`.
pub async fn sign_assertion_xml_async(
    assertion_xml: &[u8],
    assertion_id: &str,
    signer: &dyn AsyncXmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(assertion_id)?;
    let _ = inspect_wire_safety(assertion_xml, limits)?;
    sign_enveloped_xml_with_placement_async(
        assertion_xml,
        Some(assertion_id),
        SAML2_AFTER_ISSUER_PLACEMENT,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .await
    .map_err(Saml2Error::from)
}

/// Signs a `<samlp:Response>` with an enveloped `#ID` Exclusive C14N 1.0 signature placed
/// immediately after `<saml:Issuer>` (or at the start if omitted) per SAML 2.0 protocol XSD.
pub fn sign_response(
    resp: &Saml2Response,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let xml = write_response(resp, limits)?;
    sign_enveloped_xml_with_placement(
        xml.as_slice(),
        Some(&resp.id),
        SAML2_AFTER_ISSUER_PLACEMENT,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .map_err(Saml2Error::from)
}

/// Signs a `<samlp:AuthnRequest>` with an enveloped `#ID` Exclusive C14N 1.0 signature placed
/// immediately after `<saml:Issuer>` per SAML 2.0 protocol XSD.
pub fn sign_authn_request(
    req: &Saml2AuthnRequest,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let xml = write_authn_request(req, limits)?;
    sign_enveloped_xml_with_placement(
        xml.as_slice(),
        Some(&req.id),
        SAML2_AFTER_ISSUER_PLACEMENT,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .map_err(Saml2Error::from)
}

/// Signs a `<samlp:LogoutRequest>` with an enveloped `#ID` Exclusive C14N 1.0 signature placed
/// immediately after `<saml:Issuer>` per SAML 2.0 protocol XSD.
pub fn sign_logout_request(
    req: &Saml2LogoutRequest,
    signer: &dyn XmlDigestSigner,
    digest_alg: XmlDigestAlgorithm,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let xml = write_logout_request(req, limits)?;
    sign_enveloped_xml_with_placement(
        xml.as_slice(),
        Some(&req.id),
        SAML2_AFTER_ISSUER_PLACEMENT,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        digest_alg,
        signer,
    )
    .map_err(Saml2Error::from)
}

/// Parses a `<saml:Assertion>` from bounded UTF-8 XML bytes (DTDs rejected).
pub fn parse_assertion(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<Saml2Assertion, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    expect_elem(doc.root(), SAML2_ASSERTION_NS_URI, "Assertion")?;
    parse_assertion_elem(doc.root(), limits)
}

/// Parses a `<samlp:AuthnRequest>` from bounded UTF-8 XML bytes (DTDs rejected).
pub fn parse_authn_request(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<Saml2AuthnRequest, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    let r = doc.root();
    expect_elem(r, SAML2_PROTOCOL_NS_URI, "AuthnRequest")?;
    let id = req_attr(r, "ID")?;
    validate_saml_id(&id)?;
    let issue_instant_unix = parse_strict_instant(&req_attr(r, "IssueInstant")?)?;
    let version = r.attribute("Version", "").unwrap_or("2.0").to_owned();
    let issuer = parse_issuer(req_child(r, SAML2_ASSERTION_NS_URI, "Issuer")?)?;
    let (name_id_policy_format, name_id_policy_allow_create) =
        if let Some(nip) = r.first_child_element("NameIDPolicy", SAML2_PROTOCOL_NS_URI) {
            (
                nip.attribute("Format", "").map(str::to_owned),
                parse_opt_bool(nip.attribute("AllowCreate", ""))?,
            )
        } else {
            (None, None)
        };
    Ok(Saml2AuthnRequest {
        id,
        issue_instant_unix,
        issuer,
        destination: r.attribute("Destination", "").map(str::to_owned),
        assertion_consumer_service_url: r
            .attribute("AssertionConsumerServiceURL", "")
            .map(str::to_owned),
        protocol_binding: r.attribute("ProtocolBinding", "").map(str::to_owned),
        force_authn: parse_opt_bool(r.attribute("ForceAuthn", ""))?,
        is_passive: parse_opt_bool(r.attribute("IsPassive", ""))?,
        name_id_policy_format,
        name_id_policy_allow_create,
        version,
    })
}

/// Parses a `<samlp:Response>` from bounded UTF-8 XML bytes (DTDs rejected).
pub fn parse_response(utf8_xml: &[u8], limits: &Saml2Limits) -> Result<Saml2Response, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    expect_elem(doc.root(), SAML2_PROTOCOL_NS_URI, "Response")?;
    parse_response_elem(doc.root(), limits)
}

/// Parses a `<samlp:LogoutRequest>` from bounded UTF-8 XML bytes (DTDs rejected).
pub fn parse_logout_request(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<Saml2LogoutRequest, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    let r = doc.root();
    expect_elem(r, SAML2_PROTOCOL_NS_URI, "LogoutRequest")?;
    let id = req_attr(r, "ID")?;
    validate_saml_id(&id)?;
    let issue_instant_unix = parse_strict_instant(&req_attr(r, "IssueInstant")?)?;
    let issuer = parse_issuer(req_child(r, SAML2_ASSERTION_NS_URI, "Issuer")?)?;
    let name_id = parse_name_id(req_child(r, SAML2_ASSERTION_NS_URI, "NameID")?)?;
    let not_on_or_after_unix = match r.attribute("NotOnOrAfter", "") {
        Some(v) => Some(parse_strict_instant(v)?),
        None => None,
    };
    let session_index = r
        .first_child_element("SessionIndex", SAML2_PROTOCOL_NS_URI)
        .map(|e| e.inner_text().as_str().to_owned());
    Ok(Saml2LogoutRequest {
        id,
        issue_instant_unix,
        issuer,
        name_id,
        destination: r.attribute("Destination", "").map(str::to_owned),
        reason: r.attribute("Reason", "").map(str::to_owned),
        not_on_or_after_unix,
        session_index,
        version: r.attribute("Version", "").unwrap_or("2.0").to_owned(),
    })
}

/// Parses a `<samlp:LogoutResponse>` from bounded UTF-8 XML bytes (DTDs rejected).
pub fn parse_logout_response(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<Saml2LogoutResponse, Saml2Error> {
    let doc = parse_strict_doc(utf8_xml, limits)?;
    let r = doc.root();
    expect_elem(r, SAML2_PROTOCOL_NS_URI, "LogoutResponse")?;
    let id = req_attr(r, "ID")?;
    validate_saml_id(&id)?;
    let issue_instant_unix = parse_strict_instant(&req_attr(r, "IssueInstant")?)?;
    let issuer = match r.first_child_element("Issuer", SAML2_ASSERTION_NS_URI) {
        Some(e) => Some(parse_issuer(e)?),
        None => None,
    };
    let status = parse_status(req_child(r, SAML2_PROTOCOL_NS_URI, "Status")?)?;
    Ok(Saml2LogoutResponse {
        id,
        issue_instant_unix,
        status,
        issuer,
        destination: r.attribute("Destination", "").map(str::to_owned),
        in_response_to: r.attribute("InResponseTo", "").map(str::to_owned),
        version: r.attribute("Version", "").unwrap_or("2.0").to_owned(),
    })
}

pub(crate) fn map_saml2_failure_kind(kind: Saml2FailureKind) -> XmlSecurityFailureKind {
    match kind {
        Saml2FailureKind::ReplayDetected
        | Saml2FailureKind::ClaimMismatch
        | Saml2FailureKind::ValidityWindowFailed => XmlSecurityFailureKind::AuthenticationFailed,
        Saml2FailureKind::UntrustedSigner => XmlSecurityFailureKind::UntrustedSigner,
        Saml2FailureKind::LimitExceeded => XmlSecurityFailureKind::LimitExceeded,
        Saml2FailureKind::UnsupportedAlgorithm => XmlSecurityFailureKind::UnsupportedAlgorithm,
        Saml2FailureKind::SecurityViolation => XmlSecurityFailureKind::ProfileMismatch,
        Saml2FailureKind::InvalidInput => XmlSecurityFailureKind::InvalidInput,
    }
}

pub(crate) fn emit_saml2_failure(
    operation: &'static str,
    stage_override: Option<&'static str>,
    err: &Saml2Error,
    started: Option<std::time::Instant>,
    options: &Saml2VerificationOptions,
) {
    let stage = stage_override.unwrap_or(if err.kind == Saml2FailureKind::ReplayDetected {
        "replay"
    } else {
        "verify"
    });
    XmlSecurityTelemetry::record_failure(
        "saml2",
        operation,
        stage,
        map_saml2_failure_kind(err.kind),
        err.code,
        Some(options.signature_profile.name),
        started,
        options.audit_sink.as_deref(),
        Some(options.evaluation_time_unix),
    );
}

/// Verifies a signed `<saml:Assertion>` (or a signed assertion inside `<samlp:Response>`) using
/// anti-XSW `VerifiedXmlSelection`, parsing the returned model strictly from verified canonical
/// bytes — never from untrusted input bytes.
pub fn verify_signed_assertion(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<Saml2VerifiedAssertion, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(options.audit_sink.is_some());
    match verify_signed_assertion_core(signed_xml, trust_policy, options) {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "verify-assertion",
                Some(options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                options.audit_sink.as_deref(),
                Some(options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("verify-assertion", None, &err, started, options);
            Err(err)
        }
    }
}

pub(crate) fn verify_signed_assertion_core(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<(Saml2VerifiedAssertion, Option<String>, Option<String>), Saml2Error> {
    let (verified, thumb) =
        verify_signed_assertion_without_replay(signed_xml, trust_policy, options)?;
    let replay_hash = if let Some(ref cache) = options.replay_cache {
        let replay_expiry = compute_assertion_replay_expiry(&verified.assertion, options);
        let scoped_key = format!(
            "{}\x1f{}",
            verified.assertion.issuer.value, verified.assertion.id
        );
        cache.check_and_record(&scoped_key, replay_expiry, options.evaluation_time_unix)?;
        Some(crate::models::saml2_replay_key_hash_hex(
            &verified.assertion.issuer.value,
            &verified.assertion.id,
        ))
    } else {
        None
    };
    Ok((verified, thumb, replay_hash))
}

fn verify_signed_assertion_without_replay(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<(Saml2VerifiedAssertion, Option<String>), Saml2Error> {
    options.limits.validate()?;
    let _ = inspect_wire_safety(signed_xml, &options.limits)?;
    let mut profile = options.signature_profile.clone();
    profile.limits = options.limits.to_xml_security_limits();
    profile.id_attribute_rules = vec![XmlIdAttributeRule::SAML_ID];
    profile.allow_whole_document_reference = false;
    profile.allow_same_document_id_reference = true;
    profile.allow_multiple_references = false;

    let verified = verify_xml_signature(signed_xml, &profile, trust_policy, None, None)?;
    let thumb = verified
        .signing_key_info
        .x509_certificates_der
        .first()
        .map(|der| sha256_hex_upper(der));
    let verified_bytes = verified.primary_target_xml_utf8().ok_or_else(|| {
        Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_MISSING_VERIFIED_TARGET",
        )
    })?;
    let assertion = parse_assertion(verified_bytes, &options.limits)?;
    validate_assertion_claims(&assertion, options, false)?;
    Ok((
        Saml2VerifiedAssertion {
            signature_algorithm: verified.signature_algorithm,
            security_tier: verified.signature_algorithm.security_tier(),
            assertion,
        },
        thumb,
    ))
}

/// Strictly verifies a signed `<saml:Assertion>` enforcing full XSW 1–8 structural slot
/// constraints (`signature_count == 1`, `total_assertion_count == 1`, and signature directly on
/// the assertion element) in addition to [`verify_signed_assertion`].
pub fn verify_signed_assertion_strict(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<Saml2VerifiedAssertion, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(options.audit_sink.is_some());
    let res = (|| {
        options.limits.validate()?;
        let inspection = inspect_wire_safety(signed_xml, &options.limits)?;
        let valid_standalone = inspection.root_namespace_uri == SAML2_ASSERTION_NS_URI
            && inspection.root_local_name == "Assertion"
            && inspection.signature_count == 1
            && inspection.root_has_direct_signature
            && inspection.total_assertion_count == 1;
        let valid_response_wrapped = inspection.root_namespace_uri == SAML2_PROTOCOL_NS_URI
            && inspection.root_local_name == "Response"
            && inspection.signature_count == 1
            && inspection.direct_assertion_count == 1
            && inspection.total_assertion_count == 1
            && inspection.direct_assertion_has_direct_signature;
        if !valid_standalone && !valid_response_wrapped {
            return Err(Saml2Error::new(
                Saml2FailureKind::SecurityViolation,
                "CXML_SAML2_XSW_SLOT_VIOLATION",
            ));
        }
        verify_signed_assertion_core(signed_xml, trust_policy, options)
    })();
    match res {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "verify-assertion",
                Some(options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                options.audit_sink.as_deref(),
                Some(options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("verify-assertion", None, &err, started, options);
            Err(err)
        }
    }
}

/// Verifies a signed `<samlp:Response>` using anti-XSW `VerifiedXmlSelection` and structural
/// slot checks, parsing the returned response strictly from verified canonical bytes.
pub fn verify_signed_response(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<Saml2VerifiedResponse, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(options.audit_sink.is_some());
    let res = (|| {
        let (verified, thumb) =
            verify_signed_response_without_replay(signed_xml, trust_policy, options)?;
        let replay_hash = if let Some(ref cache) = options.replay_cache {
            let issuer_key = verified
                .response
                .issuer
                .as_ref()
                .map(|i| i.value.as_str())
                .unwrap_or("");
            let scoped_key = format!("{issuer_key}\x1f{}", verified.response.id);
            let max_exp = clamp_saml2_replay_expiry(
                verified.response.issue_instant_unix.saturating_add(300),
                options,
            );
            cache.check_and_record(&scoped_key, max_exp, options.evaluation_time_unix)?;
            for assertion in &verified.response.assertions {
                let replay_expiry = compute_assertion_replay_expiry(assertion, options);
                let a_key = format!("{}\x1f{}", assertion.issuer.value, assertion.id);
                cache.check_and_record(&a_key, replay_expiry, options.evaluation_time_unix)?;
            }
            Some(crate::models::saml2_replay_key_hash_hex(
                issuer_key,
                &verified.response.id,
            ))
        } else {
            None
        };
        Ok((verified, thumb, replay_hash))
    })();
    match res {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "verify-response",
                Some(options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                options.audit_sink.as_deref(),
                Some(options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("verify-response", None, &err, started, options);
            Err(err)
        }
    }
}

fn verify_signed_response_without_replay(
    signed_xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
) -> Result<(Saml2VerifiedResponse, Option<String>), Saml2Error> {
    options.limits.validate()?;
    let inspection = inspect_wire_safety(signed_xml, &options.limits)?;
    if inspection.root_namespace_uri != SAML2_PROTOCOL_NS_URI
        || inspection.root_local_name != "Response"
        || inspection.total_assertion_count != inspection.direct_assertion_count
        || inspection.signature_count != 1
        || !inspection.root_has_direct_signature
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_XSW_SLOT_VIOLATION",
        ));
    }
    let mut profile = options.signature_profile.clone();
    profile.limits = options.limits.to_xml_security_limits();
    profile.id_attribute_rules = vec![XmlIdAttributeRule::SAML_ID];
    profile.allow_whole_document_reference = false;
    profile.allow_same_document_id_reference = true;
    profile.allow_multiple_references = false;

    let verified = verify_xml_signature(signed_xml, &profile, trust_policy, None, None)?;
    let thumb = verified
        .signing_key_info
        .x509_certificates_der
        .first()
        .map(|der| sha256_hex_upper(der));
    let verified_bytes = verified.primary_target_xml_utf8().ok_or_else(|| {
        Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_MISSING_VERIFIED_TARGET",
        )
    })?;
    let response = parse_response(verified_bytes, &options.limits)?;
    if options.require_success_status && response.status.status_code.value != STATUS_SUCCESS {
        return Err(Saml2Error::new(
            Saml2FailureKind::ClaimMismatch,
            "CXML_SAML2_STATUS_NOT_SUCCESS",
        ));
    }
    if let Some(ref exp_issuer) = options.expected_issuer
        && response.issuer.as_ref().map(|i| i.value.as_str()) != Some(exp_issuer.as_str())
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::ClaimMismatch,
            "CXML_SAML2_ISSUER_MISMATCH",
        ));
    }
    if let Some(ref exp_irt) = options.expected_in_response_to
        && response.in_response_to.as_deref() != Some(exp_irt.as_str())
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::ClaimMismatch,
            "CXML_SAML2_IN_RESPONSE_TO_MISMATCH",
        ));
    }
    for assertion in &response.assertions {
        validate_assertion_claims(assertion, options, false)?;
    }
    Ok((
        Saml2VerifiedResponse {
            signature_algorithm: verified.signature_algorithm,
            security_tier: verified.signature_algorithm.security_tier(),
            response,
        },
        thumb,
    ))
}

/// Async counterpart of [`verify_signed_assertion`] accepting a runtime-agnostic
/// [`corexml_crypto::XmlAsyncReplayCache`] (e.g., Redis/PostgreSQL or [`corexml_crypto::BoundedXmlReplayCache`]).
pub async fn verify_signed_assertion_async(
    xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
    async_replay_cache: Option<&dyn corexml_crypto::XmlAsyncReplayCache>,
) -> Result<Saml2VerifiedAssertion, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(options.audit_sink.is_some());
    let res = async {
        let (verified, thumb) = verify_signed_assertion_without_replay(xml, trust_policy, options)?;
        let expiry = compute_assertion_replay_expiry(&verified.assertion, options);
        let mut replay_hash = None;
        if let Some(cache) = async_replay_cache {
            let key = crate::models::saml2_replay_key_sha256(
                &verified.assertion.issuer.value,
                &verified.assertion.id,
            );
            match cache
                .check_and_record_async(key, expiry, options.evaluation_time_unix)
                .await
                .map_err(Saml2Error::from)?
            {
                corexml_crypto::XmlReplayCheckOutcome::Accepted => {
                    replay_hash = Some(crate::models::saml2_replay_key_hash_hex(
                        &verified.assertion.issuer.value,
                        &verified.assertion.id,
                    ));
                }
                corexml_crypto::XmlReplayCheckOutcome::Replayed => {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::ReplayDetected,
                        "CXML_SAML2_REPLAY_DETECTED",
                    ));
                }
            }
        } else if let Some(ref cache) = options.replay_cache {
            let scoped_key = format!(
                "{}\x1f{}",
                verified.assertion.issuer.value, verified.assertion.id
            );
            cache.check_and_record(&scoped_key, expiry, options.evaluation_time_unix)?;
            replay_hash = Some(crate::models::saml2_replay_key_hash_hex(
                &verified.assertion.issuer.value,
                &verified.assertion.id,
            ));
        }
        Ok((verified, thumb, replay_hash))
    }
    .await;
    match res {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "verify-assertion",
                Some(options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                options.audit_sink.as_deref(),
                Some(options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("verify-assertion", None, &err, started, options);
            Err(err)
        }
    }
}

/// Async counterpart of [`verify_signed_response`] accepting a runtime-agnostic
/// [`corexml_crypto::XmlAsyncReplayCache`].
pub async fn verify_signed_response_async(
    xml: &[u8],
    trust_policy: &dyn XmlTrustPolicy,
    options: &Saml2VerificationOptions,
    async_replay_cache: Option<&dyn corexml_crypto::XmlAsyncReplayCache>,
) -> Result<Saml2VerifiedResponse, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(options.audit_sink.is_some());
    let res = async {
        let (verified, thumb) = verify_signed_response_without_replay(xml, trust_policy, options)?;
        let resp_issuer = verified
            .response
            .issuer
            .as_ref()
            .map(|i| i.value.as_str())
            .unwrap_or("");
        let resp_expiry = clamp_saml2_replay_expiry(
            verified.response.issue_instant_unix.saturating_add(300),
            options,
        );
        let mut replay_hash = None;
        if let Some(cache) = async_replay_cache {
            let resp_key =
                crate::models::saml2_replay_key_sha256(resp_issuer, &verified.response.id);
            match cache
                .check_and_record_async(resp_key, resp_expiry, options.evaluation_time_unix)
                .await
                .map_err(Saml2Error::from)?
            {
                corexml_crypto::XmlReplayCheckOutcome::Accepted => {
                    replay_hash = Some(crate::models::saml2_replay_key_hash_hex(
                        resp_issuer,
                        &verified.response.id,
                    ));
                }
                corexml_crypto::XmlReplayCheckOutcome::Replayed => {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::ReplayDetected,
                        "CXML_SAML2_REPLAY_DETECTED",
                    ));
                }
            }
            for assertion in &verified.response.assertions {
                let a_exp = compute_assertion_replay_expiry(assertion, options);
                let a_key =
                    crate::models::saml2_replay_key_sha256(&assertion.issuer.value, &assertion.id);
                match cache
                    .check_and_record_async(a_key, a_exp, options.evaluation_time_unix)
                    .await
                    .map_err(Saml2Error::from)?
                {
                    corexml_crypto::XmlReplayCheckOutcome::Accepted => {}
                    corexml_crypto::XmlReplayCheckOutcome::Replayed => {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::ReplayDetected,
                            "CXML_SAML2_REPLAY_DETECTED",
                        ));
                    }
                }
            }
        } else if let Some(ref cache) = options.replay_cache {
            let scoped_resp = format!("{resp_issuer}\x1f{}", verified.response.id);
            cache.check_and_record(&scoped_resp, resp_expiry, options.evaluation_time_unix)?;
            for assertion in &verified.response.assertions {
                let a_exp = compute_assertion_replay_expiry(assertion, options);
                let scoped_a = format!("{}\x1f{}", assertion.issuer.value, assertion.id);
                cache.check_and_record(&scoped_a, a_exp, options.evaluation_time_unix)?;
            }
            replay_hash = Some(crate::models::saml2_replay_key_hash_hex(
                resp_issuer,
                &verified.response.id,
            ));
        }
        Ok((verified, thumb, replay_hash))
    }
    .await;
    match res {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "verify-response",
                Some(options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                options.audit_sink.as_deref(),
                Some(options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("verify-response", None, &err, started, options);
            Err(err)
        }
    }
}

fn clamp_saml2_replay_expiry(raw_expiry: i64, options: &Saml2VerificationOptions) -> i64 {
    let skew = options.clock_skew_secs.max(0);
    let max_lifetime = options.max_assertion_lifetime_secs.max(1);
    let cap = options
        .evaluation_time_unix
        .saturating_add(max_lifetime)
        .saturating_add(skew.saturating_mul(2));
    raw_expiry.min(cap)
}

fn compute_assertion_replay_expiry(
    assertion: &Saml2Assertion,
    options: &Saml2VerificationOptions,
) -> i64 {
    let skew = options.clock_skew_secs.max(0);
    let raw = assertion
        .conditions
        .as_ref()
        .and_then(|c| c.not_on_or_after_unix)
        .map(|noa| noa.saturating_add(skew))
        .unwrap_or_else(|| assertion.issue_instant_unix.saturating_add(300));
    clamp_saml2_replay_expiry(raw, options)
}

fn validate_assertion_claims(
    assertion: &Saml2Assertion,
    options: &Saml2VerificationOptions,
    record_sync_replay: bool,
) -> Result<(), Saml2Error> {
    let now = options.evaluation_time_unix;
    let skew = options.clock_skew_secs.max(0);
    let max_lifetime = options.max_assertion_lifetime_secs;
    if max_lifetime <= 0 {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_LIFETIME_LIMIT",
        ));
    }
    if let Some(ref exp_issuer) = options.expected_issuer
        && assertion.issuer.value != *exp_issuer
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::ClaimMismatch,
            "CXML_SAML2_ISSUER_MISMATCH",
        ));
    }

    if let Some(ref cond) = assertion.conditions {
        if let Some(nb) = cond.not_before_unix
            && now.saturating_add(skew) < nb
        {
            return Err(Saml2Error::new(
                Saml2FailureKind::ValidityWindowFailed,
                "CXML_SAML2_NOT_YET_VALID",
            ));
        }
        if let Some(noa) = cond.not_on_or_after_unix {
            if now.saturating_sub(skew) >= noa {
                return Err(Saml2Error::new(
                    Saml2FailureKind::ValidityWindowFailed,
                    "CXML_SAML2_EXPIRED",
                ));
            }
            let window_start = cond.not_before_unix.unwrap_or(assertion.issue_instant_unix);
            if noa <= window_start || noa.saturating_sub(window_start) > max_lifetime {
                return Err(Saml2Error::new(
                    Saml2FailureKind::ValidityWindowFailed,
                    "CXML_SAML2_LIFETIME_EXCEEDED",
                ));
            }
        }
        if let Some(ref exp_aud) = options.expected_audience {
            let matched = cond
                .audience_restrictions
                .iter()
                .any(|ar| ar.audiences.iter().any(|a| a == exp_aud));
            if !matched {
                return Err(Saml2Error::new(
                    Saml2FailureKind::ClaimMismatch,
                    "CXML_SAML2_AUDIENCE_MISMATCH",
                ));
            }
        }
    } else if options.expected_audience.is_some() {
        return Err(Saml2Error::new(
            Saml2FailureKind::ClaimMismatch,
            "CXML_SAML2_AUDIENCE_MISMATCH",
        ));
    }

    if options.expected_recipient.is_some() || options.expected_in_response_to.is_some() {
        let mut found_conf = false;
        if let Some(ref subj) = assertion.subject {
            for conf in &subj.confirmations {
                if let Some(ref data) = conf.confirmation_data {
                    let rec_ok = options
                        .expected_recipient
                        .as_deref()
                        .is_none_or(|r| data.recipient.as_deref() == Some(r));
                    let irt_ok = options
                        .expected_in_response_to
                        .as_deref()
                        .is_none_or(|i| data.in_response_to.as_deref() == Some(i));
                    if let Some(noa) = data.not_on_or_after_unix
                        && now.saturating_sub(skew) >= noa
                    {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::ValidityWindowFailed,
                            "CXML_SAML2_EXPIRED",
                        ));
                    }
                    if rec_ok && irt_ok {
                        found_conf = true;
                        break;
                    }
                }
            }
        }
        if !found_conf {
            return Err(Saml2Error::new(
                Saml2FailureKind::ClaimMismatch,
                "CXML_SAML2_SUBJECT_CONFIRMATION_MISMATCH",
            ));
        }
    }

    if record_sync_replay && let Some(ref cache) = options.replay_cache {
        let replay_expiry = compute_assertion_replay_expiry(assertion, options);
        let scoped_key = format!("{}\x1f{}", assertion.issuer.value, assertion.id);
        cache.check_and_record(&scoped_key, replay_expiry, now)?;
    }
    Ok(())
}

fn write_assertion_elem(
    w: &mut Utf8XmlWriter,
    a: &Saml2Assertion,
    declare_ns: bool,
    limits: &Saml2Limits,
) -> Result<(), Saml2Error> {
    validate_saml_id(&a.id)?;
    w.write_start_element("saml:Assertion")?;
    if declare_ns {
        w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    }
    w.write_attribute("ID", &a.id)?;
    w.write_attribute("Version", &a.version)?;
    w.write_attribute("IssueInstant", &format_instant(a.issue_instant_unix))?;
    write_issuer(w, &a.issuer)?;
    if let Some(ref subj) = a.subject {
        w.write_start_element("saml:Subject")?;
        if let Some(ref nid) = subj.name_id {
            write_name_id(w, nid)?;
        }
        for c in &subj.confirmations {
            w.write_start_element("saml:SubjectConfirmation")?;
            w.write_attribute("Method", &c.method)?;
            if let Some(ref d) = c.confirmation_data {
                w.write_start_element("saml:SubjectConfirmationData")?;
                if let Some(nb) = d.not_before_unix {
                    w.write_attribute("NotBefore", &format_instant(nb))?;
                }
                if let Some(noa) = d.not_on_or_after_unix {
                    w.write_attribute("NotOnOrAfter", &format_instant(noa))?;
                }
                if let Some(ref r) = d.recipient {
                    w.write_attribute("Recipient", r)?;
                }
                if let Some(ref irt) = d.in_response_to {
                    w.write_attribute("InResponseTo", irt)?;
                }
                if let Some(ref addr) = d.address {
                    w.write_attribute("Address", addr)?;
                }
                if let Some(ref xsi_type) = d.xsi_type {
                    w.write_attribute("xmlns:xsi", XSI_NS_URI)?;
                    w.write_attribute("xsi:type", xsi_type)?;
                }
                if let Some(ref ki_xml) = d.key_info_xml {
                    let ki_limits = XmlSecurityLimits {
                        max_input_bytes: limits.max_xml_bytes,
                        max_depth: limits.max_depth.min(32),
                        max_attributes_per_element: limits.max_attributes_per_element,
                        max_namespace_bindings: limits.max_namespace_bindings,
                        ..XmlSecurityLimits::default()
                    };
                    let _ = XmlKeyInfoMatcher::parse_key_info(ki_xml.as_bytes(), &ki_limits, 2048)?;
                    replay_validated_fragment(w, ki_xml, limits)?;
                }
                w.write_end_element()?;
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    if let Some(ref cond) = a.conditions {
        w.write_start_element("saml:Conditions")?;
        if let Some(nb) = cond.not_before_unix {
            w.write_attribute("NotBefore", &format_instant(nb))?;
        }
        if let Some(noa) = cond.not_on_or_after_unix {
            w.write_attribute("NotOnOrAfter", &format_instant(noa))?;
        }
        for ar in &cond.audience_restrictions {
            w.write_start_element("saml:AudienceRestriction")?;
            for aud in &ar.audiences {
                w.write_start_element("saml:Audience")?;
                w.write_text(aud)?;
                w.write_end_element()?;
            }
            w.write_end_element()?;
        }
        if cond.one_time_use {
            w.write_start_element("saml:OneTimeUse")?;
            w.write_end_element()?;
        }
        if let Some(ref proxy) = cond.proxy_restriction {
            w.write_start_element("saml:ProxyRestriction")?;
            if let Some(cnt) = proxy.count {
                w.write_attribute("Count", &cnt.to_string())?;
            }
            for aud in &proxy.audiences {
                w.write_start_element("saml:Audience")?;
                w.write_text(aud)?;
                w.write_end_element()?;
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    if let Some(ref advice) = a.advice_xml {
        w.write_start_element("saml:Advice")?;
        replay_validated_fragment(w, advice, limits)?;
        w.write_end_element()?;
    }
    for st in &a.authn_statements {
        w.write_start_element("saml:AuthnStatement")?;
        w.write_attribute("AuthnInstant", &format_instant(st.authn_instant_unix))?;
        if let Some(ref si) = st.session_index {
            w.write_attribute("SessionIndex", si)?;
        }
        if let Some(noa) = st.session_not_on_or_after_unix {
            w.write_attribute("SessionNotOnOrAfter", &format_instant(noa))?;
        }
        if let Some(ref loc) = st.subject_locality {
            w.write_start_element("saml:SubjectLocality")?;
            if let Some(ref addr) = loc.address {
                w.write_attribute("Address", addr)?;
            }
            if let Some(ref dns) = loc.dns_name {
                w.write_attribute("DNSName", dns)?;
            }
            w.write_end_element()?;
        }
        w.write_start_element("saml:AuthnContext")?;
        if let Some(ref cr) = st.authn_context.authn_context_class_ref {
            w.write_start_element("saml:AuthnContextClassRef")?;
            w.write_text(cr)?;
            w.write_end_element()?;
        }
        if let Some(ref dr) = st.authn_context.authn_context_decl_ref {
            w.write_start_element("saml:AuthnContextDeclRef")?;
            w.write_text(dr)?;
            w.write_end_element()?;
        }
        for auth in &st.authn_context.authenticating_authorities {
            w.write_start_element("saml:AuthenticatingAuthority")?;
            w.write_text(auth)?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
        w.write_end_element()?;
    }
    for authz in &a.authz_decision_statements {
        w.write_start_element("saml:AuthzDecisionStatement")?;
        w.write_attribute("Resource", &authz.resource)?;
        w.write_attribute("Decision", &authz.decision)?;
        for act in &authz.actions {
            w.write_start_element("saml:Action")?;
            w.write_attribute("Namespace", &act.namespace)?;
            w.write_text(&act.value)?;
            w.write_end_element()?;
        }
        if let Some(ref ev) = authz.evidence_xml {
            w.write_start_element("saml:Evidence")?;
            replay_validated_fragment(w, ev, limits)?;
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    let mut attr_count = 0usize;
    for stmt in &a.attribute_statements {
        w.write_start_element("saml:AttributeStatement")?;
        for attr in &stmt.attributes {
            attr_count = attr_count.saturating_add(1);
            let value_count = if !attr.structured_values.is_empty() {
                attr.structured_values.len()
            } else {
                attr.values.len()
            };
            if attr_count > limits.max_attributes_per_assertion
                || value_count > limits.max_attribute_values_per_attribute
            {
                return Err(Saml2Error::new(
                    Saml2FailureKind::LimitExceeded,
                    "CXML_SAML2_LIMIT_ATTRIBUTES",
                ));
            }
            w.write_start_element("saml:Attribute")?;
            w.write_attribute("Name", &attr.name)?;
            if let Some(ref nf) = attr.name_format {
                w.write_attribute("NameFormat", nf)?;
            }
            if let Some(ref fn_) = attr.friendly_name {
                w.write_attribute("FriendlyName", fn_)?;
            }
            if !attr.structured_values.is_empty() {
                for sv in &attr.structured_values {
                    w.write_start_element("saml:AttributeValue")?;
                    match sv {
                        Saml2AttributeValue::Text(t) => w.write_text(t)?,
                        Saml2AttributeValue::XmlFragment(frag) => {
                            replay_validated_fragment(w, frag, limits)?;
                        }
                    }
                    w.write_end_element()?;
                }
            } else {
                for v in &attr.values {
                    w.write_start_element("saml:AttributeValue")?;
                    w.write_text(v)?;
                    w.write_end_element()?;
                }
            }
            w.write_end_element()?;
        }
        w.write_end_element()?;
    }
    w.write_end_element()?;
    Ok(())
}

fn replay_validated_fragment(
    w: &mut Utf8XmlWriter,
    xml_fragment: &str,
    limits: &Saml2Limits,
) -> Result<(), Saml2Error> {
    if xml_fragment.len() > limits.max_xml_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_XML_BYTES",
        ));
    }
    let wrapped = format!("<_cxml_frag>{xml_fragment}</_cxml_frag>");
    let opts = Utf8XmlReaderOptions {
        max_depth: limits.max_depth.min(32),
        max_document_bytes: wrapped.len().saturating_add(64),
        max_attributes_per_element: limits.max_attributes_per_element,
        max_namespace_declarations: limits.max_namespace_bindings,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::from_str(&wrapped, opts).map_err(Saml2Error::from)?;
    let mut depth = 0usize;
    while let Some(ev) = reader.read_event().map_err(Saml2Error::from)? {
        match ev {
            XmlEvent::XmlDeclaration(_) | XmlEvent::ProcessingInstruction { .. } => {
                return Err(Saml2Error::new(
                    Saml2FailureKind::InvalidInput,
                    "CXML_SAML2_INVALID_FRAGMENT",
                ));
            }
            XmlEvent::Comment(_) => {}
            XmlEvent::StartElement {
                prefix,
                local_name,
                attributes,
                namespaces,
                ..
            } => {
                depth = depth.saturating_add(1);
                if depth == 1 {
                    continue;
                }
                let qname = match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
                    _ => local_name,
                };
                w.write_start_element(&qname)?;
                for ns in &namespaces {
                    w.write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())?;
                }
                for attr in &attributes {
                    let aname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name.clone(),
                    };
                    w.write_attribute(&aname, attr.value.as_str())?;
                }
            }
            XmlEvent::EndElement { .. } => {
                if depth > 1 {
                    w.write_end_element()?;
                }
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Text(t) => {
                if depth > 1 {
                    w.write_text(t.as_str())?;
                }
            }
            XmlEvent::CData(c) => {
                if depth > 1 {
                    w.write_cdata(c.as_str())?;
                }
            }
        }
    }
    Ok(())
}

fn write_issuer(w: &mut Utf8XmlWriter, issuer: &Saml2Issuer) -> Result<(), Saml2Error> {
    w.write_start_element("saml:Issuer")?;
    if let Some(ref f) = issuer.format {
        w.write_attribute("Format", f)?;
    }
    w.write_text(&issuer.value)?;
    w.write_end_element()?;
    Ok(())
}

fn write_name_id(w: &mut Utf8XmlWriter, nid: &Saml2NameId) -> Result<(), Saml2Error> {
    w.write_start_element("saml:NameID")?;
    if let Some(ref f) = nid.format {
        w.write_attribute("Format", f)?;
    }
    if let Some(ref nq) = nid.name_qualifier {
        w.write_attribute("NameQualifier", nq)?;
    }
    if let Some(ref spq) = nid.sp_name_qualifier {
        w.write_attribute("SPNameQualifier", spq)?;
    }
    w.write_text(&nid.value)?;
    w.write_end_element()?;
    Ok(())
}

fn write_status(w: &mut Utf8XmlWriter, status: &Saml2Status) -> Result<(), Saml2Error> {
    w.write_start_element("samlp:Status")?;
    write_status_code(w, &status.status_code)?;
    if let Some(ref msg) = status.status_message {
        w.write_start_element("samlp:StatusMessage")?;
        w.write_text(msg)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    Ok(())
}

fn write_status_code(w: &mut Utf8XmlWriter, sc: &Saml2StatusCode) -> Result<(), Saml2Error> {
    w.write_start_element("samlp:StatusCode")?;
    w.write_attribute("Value", &sc.value)?;
    if let Some(ref sub) = sc.sub_code {
        write_status_code(w, sub)?;
    }
    w.write_end_element()?;
    Ok(())
}

fn extract_inner_xml_slice(el: XmlElementView<'_>) -> Option<String> {
    if el.is_empty_element() {
        return None;
    }
    let raw = el.raw_utf8_slice();
    let mut quote: Option<u8> = None;
    let mut open_end = None;
    for (idx, &b) in raw.iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            open_end = Some(idx.saturating_add(1));
            break;
        }
    }
    let start = open_end?;
    let close_lt = raw.iter().rposition(|&b| b == b'<')?;
    if close_lt <= start {
        return None;
    }
    let inner = raw.get(start..close_lt)?;
    std::str::from_utf8(inner)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_assertion_elem(
    el: XmlElementView<'_>,
    limits: &Saml2Limits,
) -> Result<Saml2Assertion, Saml2Error> {
    let id = req_attr(el, "ID")?;
    validate_saml_id(&id)?;
    let issue_instant_unix = parse_strict_instant(&req_attr(el, "IssueInstant")?)?;

    // Enforce OASIS saml-schema-assertion-2.0.xsd child sequence:
    // Issuer (0) -> ds:Signature? (1) -> Subject? (2) -> Conditions? (3) -> Advice? (4)
    // -> (Statement | AuthnStatement | AuthzDecisionStatement | AttributeStatement)* (5)
    let mut issuer: Option<Saml2Issuer> = None;
    let mut saw_signature = false;
    let mut subject: Option<Saml2Subject> = None;
    let mut conditions: Option<Saml2Conditions> = None;
    let mut advice_xml: Option<String> = None;
    let mut authn_statements = Vec::new();
    let mut authz_decision_statements = Vec::new();
    let mut attribute_statements = Vec::new();
    let mut total_attrs = 0usize;
    let mut max_rank: u8 = 0;

    for ch in el.child_elements() {
        let rank: u8 = if ch.namespace_uri() == SAML2_ASSERTION_NS_URI {
            match ch.local_name() {
                "Issuer" => {
                    if issuer.is_some() || max_rank > 0 {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::InvalidInput,
                            "CXML_SAML2_ASSERTION_ORDER",
                        ));
                    }
                    issuer = Some(parse_issuer(ch)?);
                    0
                }
                "Subject" => {
                    if subject.is_some() || max_rank > 2 {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::InvalidInput,
                            "CXML_SAML2_ASSERTION_ORDER",
                        ));
                    }
                    subject = Some(parse_subject(ch)?);
                    2
                }
                "Conditions" => {
                    if conditions.is_some() || max_rank > 3 {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::InvalidInput,
                            "CXML_SAML2_ASSERTION_ORDER",
                        ));
                    }
                    conditions = Some(parse_conditions(ch)?);
                    3
                }
                "Advice" => {
                    if advice_xml.is_some() || max_rank > 4 {
                        return Err(Saml2Error::new(
                            Saml2FailureKind::InvalidInput,
                            "CXML_SAML2_ASSERTION_ORDER",
                        ));
                    }
                    advice_xml = extract_inner_xml_slice(ch);
                    4
                }
                "AuthnStatement" => {
                    authn_statements.push(parse_authn_stmt(ch)?);
                    5
                }
                "AuthzDecisionStatement" => {
                    authz_decision_statements.push(parse_authz_decision_stmt(ch)?);
                    5
                }
                "AttributeStatement" => {
                    let mut attrs = Vec::new();
                    for a in ch.child_elements() {
                        if a.namespace_uri() == SAML2_ASSERTION_NS_URI
                            && a.local_name() == "Attribute"
                        {
                            total_attrs = total_attrs.saturating_add(1);
                            if total_attrs > limits.max_attributes_per_assertion {
                                return Err(Saml2Error::new(
                                    Saml2FailureKind::LimitExceeded,
                                    "CXML_SAML2_LIMIT_ATTRIBUTES",
                                ));
                            }
                            let mut values = Vec::new();
                            let mut structured_values = Vec::new();
                            for v in a.child_elements() {
                                if v.namespace_uri() == SAML2_ASSERTION_NS_URI
                                    && v.local_name() == "AttributeValue"
                                {
                                    if structured_values.len()
                                        >= limits.max_attribute_values_per_attribute
                                    {
                                        return Err(Saml2Error::new(
                                            Saml2FailureKind::LimitExceeded,
                                            "CXML_SAML2_LIMIT_ATTRIBUTE_VALUES",
                                        ));
                                    }
                                    if v.child_elements().next().is_some() {
                                        if let Some(frag) = extract_inner_xml_slice(v) {
                                            structured_values
                                                .push(Saml2AttributeValue::XmlFragment(frag));
                                        }
                                    } else {
                                        let text = v.inner_text().as_str().to_owned();
                                        values.push(text.clone());
                                        structured_values.push(Saml2AttributeValue::Text(text));
                                    }
                                }
                            }
                            attrs.push(Saml2Attribute {
                                name: req_attr(a, "Name")?,
                                values,
                                structured_values,
                                name_format: a.attribute("NameFormat", "").map(str::to_owned),
                                friendly_name: a.attribute("FriendlyName", "").map(str::to_owned),
                            });
                        }
                    }
                    attribute_statements.push(Saml2AttributeStatement { attributes: attrs });
                    5
                }
                "Statement" => 5,
                _ => {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_ASSERTION_ORDER",
                    ));
                }
            }
        } else if ch.namespace_uri() == XMLDSIG_NS_URI && ch.local_name() == "Signature" {
            if saw_signature || issuer.is_none() || max_rank > 1 {
                return Err(Saml2Error::new(
                    Saml2FailureKind::InvalidInput,
                    "CXML_SAML2_ASSERTION_ORDER",
                ));
            }
            saw_signature = true;
            1
        } else {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_ASSERTION_ORDER",
            ));
        };
        if rank > max_rank {
            max_rank = rank;
        }
    }

    let issuer = issuer.ok_or_else(|| {
        Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_MISSING_ELEMENT")
    })?;

    Ok(Saml2Assertion {
        id,
        issue_instant_unix,
        issuer,
        subject,
        conditions,
        advice_xml,
        authn_statements,
        authz_decision_statements,
        attribute_statements,
        version: el.attribute("Version", "").unwrap_or("2.0").to_owned(),
    })
}

fn parse_authz_decision_stmt(
    el: XmlElementView<'_>,
) -> Result<Saml2AuthzDecisionStatement, Saml2Error> {
    let resource = req_attr(el, "Resource")?;
    let decision = req_attr(el, "Decision")?;
    let mut actions = Vec::new();
    let mut evidence_xml = None;
    for ch in el.child_elements() {
        if ch.namespace_uri() != SAML2_ASSERTION_NS_URI {
            continue;
        }
        match ch.local_name() {
            "Action" => {
                actions.push(Saml2Action {
                    value: ch.inner_text().as_str().to_owned(),
                    namespace: req_attr(ch, "Namespace")?,
                });
            }
            "Evidence" => {
                evidence_xml = extract_inner_xml_slice(ch);
            }
            _ => {}
        }
    }
    Ok(Saml2AuthzDecisionStatement {
        resource,
        decision,
        actions,
        evidence_xml,
    })
}

fn parse_response_elem(
    el: XmlElementView<'_>,
    limits: &Saml2Limits,
) -> Result<Saml2Response, Saml2Error> {
    let id = req_attr(el, "ID")?;
    validate_saml_id(&id)?;
    let issue_instant_unix = parse_strict_instant(&req_attr(el, "IssueInstant")?)?;
    let issuer = match el.first_child_element("Issuer", SAML2_ASSERTION_NS_URI) {
        Some(i) => Some(parse_issuer(i)?),
        None => None,
    };
    let status = parse_status(req_child(el, SAML2_PROTOCOL_NS_URI, "Status")?)?;
    let mut assertions = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() == SAML2_ASSERTION_NS_URI && ch.local_name() == "Assertion" {
            assertions.push(parse_assertion_elem(ch, limits)?);
        }
    }
    Ok(Saml2Response {
        id,
        issue_instant_unix,
        status,
        issuer,
        destination: el.attribute("Destination", "").map(str::to_owned),
        in_response_to: el.attribute("InResponseTo", "").map(str::to_owned),
        assertions,
        version: el.attribute("Version", "").unwrap_or("2.0").to_owned(),
    })
}

fn parse_issuer(el: XmlElementView<'_>) -> Result<Saml2Issuer, Saml2Error> {
    Ok(Saml2Issuer {
        value: el.inner_text().as_str().to_owned(),
        format: el.attribute("Format", "").map(str::to_owned),
    })
}

fn parse_name_id(el: XmlElementView<'_>) -> Result<Saml2NameId, Saml2Error> {
    Ok(Saml2NameId {
        value: el.inner_text().as_str().to_owned(),
        format: el.attribute("Format", "").map(str::to_owned),
        name_qualifier: el.attribute("NameQualifier", "").map(str::to_owned),
        sp_name_qualifier: el.attribute("SPNameQualifier", "").map(str::to_owned),
    })
}

fn parse_subject(el: XmlElementView<'_>) -> Result<Saml2Subject, Saml2Error> {
    let name_id = match el.first_child_element("NameID", SAML2_ASSERTION_NS_URI) {
        Some(n) => Some(parse_name_id(n)?),
        None => None,
    };
    let mut confirmations = Vec::new();
    for ch in el.child_elements() {
        if ch.namespace_uri() == SAML2_ASSERTION_NS_URI && ch.local_name() == "SubjectConfirmation"
        {
            let method = req_attr(ch, "Method")?;
            let confirmation_data =
                match ch.first_child_element("SubjectConfirmationData", SAML2_ASSERTION_NS_URI) {
                    Some(d) => Some(Saml2SubjectConfirmationData {
                        not_before_unix: match d.attribute("NotBefore", "") {
                            Some(v) => Some(parse_strict_instant(v)?),
                            None => None,
                        },
                        not_on_or_after_unix: match d.attribute("NotOnOrAfter", "") {
                            Some(v) => Some(parse_strict_instant(v)?),
                            None => None,
                        },
                        recipient: d.attribute("Recipient", "").map(str::to_owned),
                        in_response_to: d.attribute("InResponseTo", "").map(str::to_owned),
                        address: d.attribute("Address", "").map(str::to_owned),
                        xsi_type: d.attribute("type", XSI_NS_URI).map(str::to_owned),
                        key_info_xml: d.first_child_element("KeyInfo", XMLDSIG_NS_URI).and_then(
                            |ki| {
                                std::str::from_utf8(ki.raw_utf8_slice())
                                    .ok()
                                    .map(str::to_owned)
                            },
                        ),
                    }),
                    None => None,
                };
            confirmations.push(Saml2SubjectConfirmation {
                method,
                confirmation_data,
            });
        }
    }
    Ok(Saml2Subject {
        name_id,
        confirmations,
    })
}

fn parse_conditions(el: XmlElementView<'_>) -> Result<Saml2Conditions, Saml2Error> {
    let mut audience_restrictions = Vec::new();
    let mut one_time_use = false;
    let mut proxy_restriction = None;
    for ch in el.child_elements() {
        if ch.namespace_uri() != SAML2_ASSERTION_NS_URI {
            continue;
        }
        match ch.local_name() {
            "AudienceRestriction" => {
                let audiences = ch
                    .child_elements()
                    .filter(|a| {
                        a.namespace_uri() == SAML2_ASSERTION_NS_URI && a.local_name() == "Audience"
                    })
                    .map(|a| a.inner_text().as_str().to_owned())
                    .collect();
                audience_restrictions.push(Saml2AudienceRestriction { audiences });
            }
            "OneTimeUse" => {
                one_time_use = true;
            }
            "ProxyRestriction" => {
                let count = match ch.attribute("Count", "") {
                    Some(c) => Some(c.parse::<u32>().map_err(|_| {
                        Saml2Error::new(
                            Saml2FailureKind::InvalidInput,
                            "CXML_SAML2_INVALID_PROXY_COUNT",
                        )
                    })?),
                    None => None,
                };
                let audiences = ch
                    .child_elements()
                    .filter(|a| {
                        a.namespace_uri() == SAML2_ASSERTION_NS_URI && a.local_name() == "Audience"
                    })
                    .map(|a| a.inner_text().as_str().to_owned())
                    .collect();
                proxy_restriction = Some(Saml2ProxyRestriction { count, audiences });
            }
            _ => {}
        }
    }
    Ok(Saml2Conditions {
        not_before_unix: match el.attribute("NotBefore", "") {
            Some(v) => Some(parse_strict_instant(v)?),
            None => None,
        },
        not_on_or_after_unix: match el.attribute("NotOnOrAfter", "") {
            Some(v) => Some(parse_strict_instant(v)?),
            None => None,
        },
        audience_restrictions,
        one_time_use,
        proxy_restriction,
    })
}

fn parse_authn_stmt(el: XmlElementView<'_>) -> Result<Saml2AuthnStatement, Saml2Error> {
    let authn_instant_unix = parse_strict_instant(&req_attr(el, "AuthnInstant")?)?;
    let session_not_on_or_after_unix = match el.attribute("SessionNotOnOrAfter", "") {
        Some(v) => Some(parse_strict_instant(v)?),
        None => None,
    };
    let subject_locality = el
        .first_child_element("SubjectLocality", SAML2_ASSERTION_NS_URI)
        .map(|loc| Saml2SubjectLocality {
            address: loc.attribute("Address", "").map(str::to_owned),
            dns_name: loc.attribute("DNSName", "").map(str::to_owned),
        });
    let ac = req_child(el, SAML2_ASSERTION_NS_URI, "AuthnContext")?;
    let authenticating_authorities = ac
        .child_elements()
        .filter(|e| {
            e.namespace_uri() == SAML2_ASSERTION_NS_URI
                && e.local_name() == "AuthenticatingAuthority"
        })
        .map(|e| e.inner_text().as_str().to_owned())
        .collect();
    Ok(Saml2AuthnStatement {
        authn_instant_unix,
        authn_context: Saml2AuthnContext {
            authn_context_class_ref: ac
                .first_child_element("AuthnContextClassRef", SAML2_ASSERTION_NS_URI)
                .map(|e| e.inner_text().as_str().to_owned()),
            authn_context_decl_ref: ac
                .first_child_element("AuthnContextDeclRef", SAML2_ASSERTION_NS_URI)
                .map(|e| e.inner_text().as_str().to_owned()),
            authenticating_authorities,
        },
        session_index: el.attribute("SessionIndex", "").map(str::to_owned),
        session_not_on_or_after_unix,
        subject_locality,
    })
}

fn parse_status(el: XmlElementView<'_>) -> Result<Saml2Status, Saml2Error> {
    let sc_el = req_child(el, SAML2_PROTOCOL_NS_URI, "StatusCode")?;
    let status_code = parse_status_code(sc_el, 0)?;
    let status_message = el
        .first_child_element("StatusMessage", SAML2_PROTOCOL_NS_URI)
        .map(|e| e.inner_text().as_str().to_owned());
    Ok(Saml2Status {
        status_code,
        status_message,
    })
}

fn parse_status_code(el: XmlElementView<'_>, depth: usize) -> Result<Saml2StatusCode, Saml2Error> {
    if depth > 8 {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_DEPTH",
        ));
    }
    let value = req_attr(el, "Value")?;
    let sub_code = match el.first_child_element("StatusCode", SAML2_PROTOCOL_NS_URI) {
        Some(sub) => Some(Box::new(parse_status_code(sub, depth + 1)?)),
        None => None,
    };
    Ok(Saml2StatusCode { value, sub_code })
}

pub(crate) fn parse_strict_doc(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<XmlDocument, Saml2Error> {
    let _ = inspect_wire_safety(utf8_xml, limits)?;
    XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_xml_bytes,
                max_attributes_per_element: limits.max_attributes_per_element,
                max_namespace_declarations: limits.max_namespace_bindings,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_xml_bytes,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(Saml2Error::from)
}

pub(crate) fn expect_elem(el: XmlElementView<'_>, ns: &str, local: &str) -> Result<(), Saml2Error> {
    if el.namespace_uri() != ns || el.local_name() != local {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_UNEXPECTED_ELEMENT",
        ));
    }
    Ok(())
}

pub(crate) fn req_child<'a>(
    parent: XmlElementView<'a>,
    ns: &str,
    local: &str,
) -> Result<XmlElementView<'a>, Saml2Error> {
    parent.first_child_element(local, ns).ok_or_else(|| {
        Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_MISSING_ELEMENT")
    })
}

pub(crate) fn req_attr(el: XmlElementView<'_>, local: &str) -> Result<String, Saml2Error> {
    el.attribute(local, "").map(str::to_owned).ok_or_else(|| {
        Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_MISSING_ATTRIBUTE",
        )
    })
}

pub(crate) fn validate_saml_id(id: &str) -> Result<(), Saml2Error> {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_ID",
        ));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || chars.any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_ID",
        ));
    }
    Ok(())
}

fn parse_opt_bool(s: Option<&str>) -> Result<Option<bool>, Saml2Error> {
    match s {
        None => Ok(None),
        Some("true" | "1") => Ok(Some(true)),
        Some("false" | "0") => Ok(Some(false)),
        _ => Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_BOOL",
        )),
    }
}

pub(crate) fn format_instant(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub(crate) fn parse_strict_instant(s: &str) -> Result<i64, Saml2Error> {
    let bad = || {
        Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_TIMESTAMP",
        )
    };
    let b = s.as_bytes();
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return Err(bad());
    }
    let pd = |start: usize, len: usize| -> Result<i64, Saml2Error> {
        let sl = b.get(start..start + len).ok_or_else(bad)?;
        let mut v = 0i64;
        for &c in sl {
            if !c.is_ascii_digit() {
                return Err(bad());
            }
            v = v.saturating_mul(10).saturating_add(i64::from(c - b'0'));
        }
        Ok(v)
    };
    let year = pd(0, 4)?;
    let month = pd(5, 2)?;
    let day = pd(8, 2)?;
    let hour = pd(11, 2)?;
    let min = pd(14, 2)?;
    let sec = pd(17, 2)?;
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !(1..=9999).contains(&year)
        || !(1..=max_day).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return Err(bad());
    }
    let mut pos = 19usize;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let fs = pos;
        while b.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == fs {
            return Err(bad());
        }
    }
    let tz = match b.get(pos) {
        Some(&b'Z') if pos + 1 == b.len() => 0i64,
        Some(&sign @ (b'+' | b'-')) if pos + 6 == b.len() && b.get(pos + 3) == Some(&b':') => {
            let th = pd(pos + 1, 2)?;
            let tm = pd(pos + 4, 2)?;
            if th > 14 || tm > 59 || (th == 14 && tm > 0) {
                return Err(bad());
            }
            let mag = th * 3600 + tm * 60;
            if sign == b'+' { mag } else { -mag }
        }
        _ => return Err(bad()),
    };
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3600 + min * 60 + sec - tz)
}
