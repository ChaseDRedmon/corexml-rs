//! Authenticated SAML 2.0 `<saml:EncryptedAssertion>` encrypt and decrypt-then-verify built on
//! `corexml-crypto` XML Encryption 1.1 (rejects AES-CBC and unauthenticated ciphertexts).

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    XMLENC_NS_URI, XmlDecryptionKeyResolver, XmlDecryptionOptions, XmlEncryptionMode,
    XmlEncryptionOptions, XmlEncryptionRecipient, XmlSecurityTelemetry, XmlTrustPolicy,
    decrypt_xml_document, encrypt_xml_document,
};

use crate::constants::{SAML2_ASSERTION_NS_URI, SAML2_PROTOCOL_NS_URI};
use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;
use crate::models::{Saml2Issuer, Saml2Status, Saml2VerificationOptions, Saml2VerifiedAssertion};
use crate::protocol::{
    emit_saml2_failure, format_instant, parse_strict_doc, validate_saml_id,
    verify_signed_assertion_core,
};
use crate::scanner::inspect_wire_safety;

/// Encrypts a signed `<saml:Assertion>` into `<saml:EncryptedAssertion>` using XML Encryption 1.1.
pub fn encrypt_assertion(
    signed_assertion_xml: &[u8],
    recipient: &XmlEncryptionRecipient,
    enc_options: &XmlEncryptionOptions,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    let doc = parse_strict_doc(signed_assertion_xml, limits)?;
    if doc.root().namespace_uri() != SAML2_ASSERTION_NS_URI
        || doc.root().local_name() != "Assertion"
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EXPECTED_ASSERTION",
        ));
    }
    let encrypted_data = encrypt_xml_document(
        signed_assertion_xml,
        XmlEncryptionMode::Element,
        recipient,
        enc_options,
    )?;
    let enc_str = std::str::from_utf8(encrypted_data.as_slice())
        .map_err(|_| Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_UTF8"))?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("saml:EncryptedAssertion")?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    // corexml-lint: allow(CXML8020) -- embeds XML Encryption output from `encrypt_xml_document`
    w.write_raw_xml(enc_str)?;
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Wraps a `<saml:EncryptedAssertion>` element inside a `<samlp:Response>` envelope.
#[allow(clippy::too_many_arguments)]
pub fn wrap_encrypted_assertion_in_response(
    response_id: &str,
    issue_instant_unix: i64,
    issuer: &Saml2Issuer,
    status: &Saml2Status,
    encrypted_assertion_xml: &[u8],
    destination: Option<&str>,
    in_response_to: Option<&str>,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    validate_saml_id(response_id)?;
    let _ = parse_strict_doc(encrypted_assertion_xml, limits)?;
    let ea_str = std::str::from_utf8(encrypted_assertion_xml)
        .map_err(|_| Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_UTF8"))?;
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("samlp:Response")?;
    w.write_attribute("xmlns:samlp", SAML2_PROTOCOL_NS_URI)?;
    w.write_attribute("xmlns:saml", SAML2_ASSERTION_NS_URI)?;
    w.write_attribute("ID", response_id)?;
    w.write_attribute("Version", "2.0")?;
    w.write_attribute("IssueInstant", &format_instant(issue_instant_unix))?;
    if let Some(d) = destination {
        w.write_attribute("Destination", d)?;
    }
    if let Some(irt) = in_response_to {
        w.write_attribute("InResponseTo", irt)?;
    }
    w.write_start_element("saml:Issuer")?;
    if let Some(ref fmt) = issuer.format {
        w.write_attribute("Format", fmt)?;
    }
    w.write_text(&issuer.value)?;
    w.write_end_element()?;
    w.write_start_element("samlp:Status")?;
    w.write_start_element("samlp:StatusCode")?;
    w.write_attribute("Value", &status.status_code.value)?;
    w.write_end_element()?;
    if let Some(ref msg) = status.status_message {
        w.write_start_element("samlp:StatusMessage")?;
        w.write_text(msg)?;
        w.write_end_element()?;
    }
    w.write_end_element()?;
    // corexml-lint: allow(CXML8020) -- embeds pre-parsed `<saml:EncryptedAssertion>` XML validated above
    w.write_raw_xml(ea_str)?;
    w.write_end_element()?;
    w.finish().map_err(Saml2Error::from)
}

/// Validates unique `<samlp:Response>/<saml:EncryptedAssertion>/<xenc:EncryptedData>` structure,
/// decrypts with authenticated XML Encryption 1.1 (rejecting AES-CBC/RSA-1.5), and verifies the
/// inner signed `<saml:Assertion>` strictly from the authenticated plaintext bytes.
pub fn decrypt_and_verify_assertion(
    response_xml: &[u8],
    decryption_resolver: &dyn XmlDecryptionKeyResolver,
    trust_policy: &dyn XmlTrustPolicy,
    decrypt_options: &XmlDecryptionOptions,
    verify_options: &Saml2VerificationOptions,
) -> Result<Saml2VerifiedAssertion, Saml2Error> {
    let started = XmlSecurityTelemetry::start_timer(verify_options.audit_sink.is_some());
    let decrypted = match decrypt_assertion_stage(
        response_xml,
        decryption_resolver,
        decrypt_options,
        verify_options,
    ) {
        Ok(dec) => dec,
        Err(err) => {
            emit_saml2_failure(
                "decrypt-assertion",
                Some("decrypt"),
                &err,
                started,
                verify_options,
            );
            return Err(err);
        }
    };
    match verify_signed_assertion_core(decrypted.as_bytes(), trust_policy, verify_options) {
        Ok((verified, thumb, replay_hash)) => {
            XmlSecurityTelemetry::record_success(
                "saml2",
                "decrypt-assertion",
                Some(verify_options.signature_profile.name),
                Some(verified.signature_algorithm.uri()),
                Some(verified.security_tier),
                thumb,
                replay_hash,
                started,
                verify_options.audit_sink.as_deref(),
                Some(verify_options.evaluation_time_unix),
            );
            Ok(verified)
        }
        Err(err) => {
            emit_saml2_failure("decrypt-assertion", None, &err, started, verify_options);
            Err(err)
        }
    }
}

fn decrypt_assertion_stage(
    response_xml: &[u8],
    decryption_resolver: &dyn XmlDecryptionKeyResolver,
    decrypt_options: &XmlDecryptionOptions,
    verify_options: &Saml2VerificationOptions,
) -> Result<corexml_crypto::DecryptedXmlResult, Saml2Error> {
    let inspection = inspect_wire_safety(response_xml, &verify_options.limits)?;
    if inspection.any_cipher_reference {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_CIPHER_REFERENCE_FORBIDDEN",
        ));
    }
    let doc = parse_strict_doc(response_xml, &verify_options.limits)?;
    if doc.root().namespace_uri() != SAML2_PROTOCOL_NS_URI || doc.root().local_name() != "Response"
    {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_EXPECTED_RESPONSE",
        ));
    }
    let ea_nodes: Vec<_> = doc
        .root()
        .child_elements()
        .filter(|e| {
            e.namespace_uri() == SAML2_ASSERTION_NS_URI && e.local_name() == "EncryptedAssertion"
        })
        .collect();
    if ea_nodes.len() != 1 {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_AMBIGUOUS_ENCRYPTED_ASSERTION",
        ));
    }
    let Some(ea) = ea_nodes.first().copied() else {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_AMBIGUOUS_ENCRYPTED_ASSERTION",
        ));
    };
    let ed_count = ea
        .child_elements()
        .filter(|e| e.namespace_uri() == XMLENC_NS_URI && e.local_name() == "EncryptedData")
        .count();
    if ed_count != 1 {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_AMBIGUOUS_ENCRYPTED_DATA",
        ));
    }

    let decrypted = decrypt_xml_document(response_xml, decryption_resolver, decrypt_options)?;
    let dec_doc = parse_strict_doc(decrypted.as_bytes(), &verify_options.limits)?;
    let assertion_nodes: Vec<_> = dec_doc
        .root()
        .descendants(false)
        .filter(|e| e.namespace_uri() == SAML2_ASSERTION_NS_URI && e.local_name() == "Assertion")
        .collect();
    if assertion_nodes.len() != 1 {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_EXPECTED_ASSERTION",
        ));
    }
    Ok(decrypted)
}
