//! Comprehensive integration & adversarial tests for Issue #38 (`[M21]`):
//! - Wire-level OASIS SwA 1.1.1 (`SwaContentOnly`, `SwaComplete`) and W3C MTOM/XOP
//!   (`MtomXopBinaryOptimized`) signed and sign-then-encrypt attachment protection
//!   (`SoapAttachmentProcessor`), Base64 CTE, and anti-smuggling/tampering guards.
//! - Multi-reference `WsSecuritySoapProtector` (Body + Timestamp + WSA + `#STR-Transform`
//!   over `BinarySecurityToken` & `#SAMLID`, `Sign-then-Encrypt`, canonical dispatch envelope
//!   reconstruction with `strip_verified_security_header`, XSW & BSP 1.1 guards).
//! - Privacy-safe `SoapSecurityAuditEvent` telemetry across `WsSecurityLayer`,
//!   `SecurityEnforcementLayer`, `WsSecuritySoapProtector`, `SoapAttachmentProcessor`, and
//!   `XuaSamlAssertionValidator`.
//! - Standalone generic IHE XUA SAML 2.0 assertion validation (`XuaSamlAssertionValidator`)
//!   covering `Bearer`, `Holder-of-Key` (mTLS DER / SHA-256 & SOAP signature), and
//!   `Sender-Vouches` (`#STR-Transform` attestation + separate attesting trust policy).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_element,
};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, PinnedCertificateTrustPolicy, StaticDecryptionKeyResolver,
    XmlDigestAlgorithm, XmlDigestSigner, XmlEncryptionOptions, XmlEncryptionRecipient,
    XmlKeyInfoMatchMode, XmlKeyManagementAlgorithm, XmlSignatureAlgorithm, XmlSigningInput,
    XmlTrustPolicy, sign_enveloped_xml,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_http::{
    MimeMultipartPart, MimeTransferEncoding, MtomLimits, MultipartRelatedPackage,
    parse_multipart_related_package, write_multipart_related_package,
};
use corexml_soap::pipeline::{
    AuthVerification, AuthenticatedSoapRequest, BoxFuture, ParsedSoapRequest, QName,
    SOAP_1_2_CONTENT_TYPE, SecurityEnforcementLayer, SoapAuthenticator, SoapEnvelopeAndWsaLayer,
    SoapFault, WSSE_NS as PIPE_WSSE_NS, build_soap_envelope,
};
use corexml_soap::{
    AttachmentProtectOptions, AttachmentValidateOptions, CollectingAuditSink,
    IHE_HOME_COMMUNITY_ID, InMemorySoapReplayCache, SoapAttachmentInput, SoapAttachmentProcessor,
    SoapAttachmentSecurityModel, SoapAttachmentSecurityProfile, SoapEnvelopeLimits,
    SoapProtectOptions, SoapSecurityFailureKind, SoapVersion, ValidatedSoapEnvelope,
    WsAddressingEndpointReference, WsAddressingHeaders, WsSecurityLayer, WsSecurityProtectRequest,
    WsSecuritySoapProfile, WsSecuritySoapProtector, WsSecurityValidateRequest, XSPA_ORGANIZATION,
    XSPA_ORGANIZATION_ID, XSPA_PURPOSE_OF_USE, XSPA_ROLE, XSPA_SUBJECT_ID, XuaAllowedConfirmations,
    XuaConfirmedMethod, XuaProofOfPossession, XuaSamlAssertionValidator, XuaSamlValidationOptions,
    protect_soap_envelope,
};
use der::Encode;
use der::asn1::ObjectIdentifier;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use tower::{ServiceBuilder, ServiceExt as _};

const NOW: i64 = 1_760_000_000;

fn sample_wsa(msg_id: &str) -> WsAddressingHeaders {
    WsAddressingHeaders {
        action: Some("urn:ihe:iti:2007:RetrieveDocumentSetResponse".to_owned()),
        to: Some("https://gateway.example.org/xca/retrieve".to_owned()),
        message_id: Some(msg_id.to_owned()),
        relates_to: None,
        reply_to: Some(WsAddressingEndpointReference {
            address: "http://www.w3.org/2005/08/addressing/anonymous".to_owned(),
        }),
        fault_to: None,
        from: None,
    }
}

// --- Pure-Rust synthetic ASN.1 DER X.509 v3 certificate builder for tests ---

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    for p in parts {
        b.extend_from_slice(p);
    }
    der_tlv(0x30, &b)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    for p in parts {
        b.extend_from_slice(p);
    }
    der_tlv(0x31, &b)
}

fn der_oid(s: &str) -> Vec<u8> {
    ObjectIdentifier::new(s).unwrap().to_der().unwrap()
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = bytes.get(idx..).unwrap();
    let mut body = Vec::new();
    if slice.first().is_some_and(|&b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(bytes.len() + 1);
    b.push(0);
    b.extend_from_slice(bytes);
    der_tlv(0x03, &b)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid("2.5.4.3"), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[atv])])
}

fn der_gtime(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400) as u32;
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
    let s = format!(
        "{year:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    der_tlv(0x18, s.as_bytes())
}

fn raw_rs_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let enc = |s: &[u8]| {
        let idx = s
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(s.len().saturating_sub(1));
        let sl = s.get(idx..).unwrap();
        let mut b = Vec::new();
        if sl.first().is_some_and(|&x| x & 0x80 != 0) {
            b.push(0);
        }
        b.extend_from_slice(sl);
        der_tlv(0x02, &b)
    };
    der_seq(&[enc(raw.get(..half).unwrap()), enc(raw.get(half..).unwrap())])
}

fn build_self_signed_p384_cert(cn: &str, serial: u64, signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]);
    let spki = signer.public_key().to_spki_der().unwrap();
    let ku_ext = der_seq(&[
        der_oid("2.5.29.15"),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &der_tlv(0x03, &[0x00, 0x80])),
    ]);
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)), // v3
        der_int_u64(serial),
        sig_alg.clone(),
        der_name_cn(cn),
        der_seq(&[der_gtime(NOW - 86_400), der_gtime(NOW + 86_400 * 365)]),
        der_name_cn(cn),
        spki,
        der_tlv(0xa3, &der_seq(&[ku_ext])),
    ]);
    let dig = XmlDigestAlgorithm::Sha384.digest_bytes(&tbs);
    let raw_sig = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    let sig_der = raw_rs_to_der(&raw_sig);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig_der)])
}

/// Generates an ECDSA P-384 signer with a matching embedded X.509v3 certificate.
fn make_cert_signer(cn: &str, serial: u64) -> (AwsLcEcdsaSigner, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
    let base = AwsLcEcdsaSigner::from_pkcs8_der(
        XmlSignatureAlgorithm::EcdsaP384Sha384,
        pkcs8.as_ref(),
        None,
    )
    .unwrap();
    let cert_der = build_self_signed_p384_cert(cn, serial, &base);
    let signer = AwsLcEcdsaSigner::from_pkcs8_der(
        XmlSignatureAlgorithm::EcdsaP384Sha384,
        pkcs8.as_ref(),
        Some(cert_der.clone()),
    )
    .unwrap();
    (signer, cert_der)
}

fn make_ecdh_p384_recipient(
    kid: &str,
) -> (
    XmlEncryptionRecipient,
    StaticDecryptionKeyResolver,
    XmlEncryptionOptions,
) {
    let ec_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let ec_pub = ec_priv.compute_public_key().unwrap();
    let rec = XmlEncryptionRecipient::from_ecdh_public_key(
        EcCurve::P384,
        ec_pub.as_ref().to_vec(),
        Some(kid.to_owned()),
        None,
    )
    .unwrap();
    let mut resolver = StaticDecryptionKeyResolver::new(true);
    resolver.add_ecdh(kid, EcCurve::P384, ec_priv, None);
    let enc_opts = XmlEncryptionOptions {
        profile: corexml_crypto::XmlEncryptionProfile::classical_strong_v1(),
        key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    (rec, resolver, enc_opts)
}

fn format_utc_rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400) as u32;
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

#[allow(clippy::too_many_arguments)]
fn build_signed_xua_assertion_xml(
    id: &str,
    issuer: &str,
    audience: &str,
    not_before: i64,
    not_on_or_after: i64,
    confirmation_xml: &str,
    include_xspa: bool,
    signer: &dyn XmlDigestSigner,
) -> ScrubbedBuf {
    let issue_instant = format_utc_rfc3339(NOW);
    let nb = format_utc_rfc3339(not_before);
    let noa = format_utc_rfc3339(not_on_or_after);
    let xspa_block = if include_xspa {
        format!(
            r#"<saml:AttributeStatement>
  <saml:Attribute Name="{XSPA_SUBJECT_ID}"><saml:AttributeValue>dr.alice@hospital.example</saml:AttributeValue></saml:Attribute>
  <saml:Attribute Name="{XSPA_ORGANIZATION}"><saml:AttributeValue>Example General Hospital</saml:AttributeValue></saml:Attribute>
  <saml:Attribute Name="{XSPA_ORGANIZATION_ID}"><saml:AttributeValue>urn:oid:2.16.840.1.113883.3.9999.1</saml:AttributeValue></saml:Attribute>
  <saml:Attribute Name="{XSPA_PURPOSE_OF_USE}"><saml:AttributeValue><PurposeOfUse xmlns="urn:hl7-org:v3" code="TREATMENT" codeSystem="2.16.840.1.113883.3.18.7.1" displayName="Treatment"/></saml:AttributeValue></saml:Attribute>
  <saml:Attribute Name="{XSPA_ROLE}"><saml:AttributeValue><Role xmlns="urn:hl7-org:v3" code="112247003" codeSystem="2.16.840.1.113883.6.96" displayName="Medical doctor"/></saml:AttributeValue></saml:Attribute>
  <saml:Attribute Name="{IHE_HOME_COMMUNITY_ID}"><saml:AttributeValue>urn:oid:2.16.840.1.113883.3.9999</saml:AttributeValue></saml:Attribute>
</saml:AttributeStatement>"#
        )
    } else {
        String::new()
    };

    let raw = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" IssueInstant="{issue_instant}" Version="2.0"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">dr.alice@hospital.example</saml:NameID>{confirmation_xml}</saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{noa}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{issue_instant}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:X509</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{xspa_block}</saml:Assertion>"#
    );
    sign_enveloped_xml(
        raw.as_bytes(),
        Some(id),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        signer,
    )
    .unwrap()
}

fn sign_wssec_refs(
    env_xml: &str,
    ref_ids: &[&str],
    signer: &AwsLcEcdsaSigner,
    cert_der: &[u8],
) -> Vec<u8> {
    let doc = XmlDocument::parse(env_xml.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let c14n_opts = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    );
    let dig_uri = XmlDigestAlgorithm::Sha384.uri();
    let mut refs_xml = String::new();
    for ref_id in ref_ids {
        let target = doc
            .root()
            .descendants(true)
            .find(|el| {
                el.attribute(
                    "Id",
                    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
                ) == Some(*ref_id)
            })
            .unwrap();
        let canon_target = canonicalize_element(target, &c14n_opts).unwrap();
        let dig_b64 =
            BASE64_STD.encode(XmlDigestAlgorithm::Sha384.digest_bytes(canon_target.as_slice()));
        refs_xml.push_str(&format!(
            r##"<ds:Reference URI="#{ref_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{dig_uri}"/><ds:DigestValue>{dig_b64}</ds:DigestValue></ds:Reference>"##
        ));
    }
    let cert_b64 = BASE64_STD.encode(cert_der);
    let sig_block = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"/>{refs_xml}</ds:SignedInfo><ds:SignatureValue>SIG_PLACEHOLDER</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"##
    );
    let with_placeholder =
        env_xml.replace("</wsse:Security>", &format!("{sig_block}</wsse:Security>"));
    let doc2 =
        XmlDocument::parse(with_placeholder.as_bytes(), XmlDocumentOptions::default()).unwrap();
    let signed_info_el = doc2
        .root()
        .descendants(true)
        .find(|el| {
            el.namespace_uri() == "http://www.w3.org/2000/09/xmldsig#"
                && el.local_name() == "SignedInfo"
        })
        .unwrap();
    let canon_si = canonicalize_element(signed_info_el, &c14n_opts).unwrap();
    let si_dig = XmlDigestAlgorithm::Sha384.digest_bytes(canon_si.as_slice());
    let sig_bytes = signer
        .sign_signed_info(XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: canon_si.as_slice(),
            digest: &si_dig,
        })
        .unwrap();
    let sig_b64 = BASE64_STD.encode(sig_bytes);
    with_placeholder
        .replacen("SIG_PLACEHOLDER", &sig_b64, 1)
        .into_bytes()
}

// =========================================================================
// 1. Wire-Level SwA 1.1.1 & MTOM/XOP Attachment Protection
// =========================================================================

#[test]
fn swa_content_only_and_complete_signed_and_encrypted_roundtrips() {
    let (signer, cert_der) = make_cert_signer("swa-signer.example", 101);
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der]);
    let (rec, resolver, enc_opts) = make_ecdh_p384_recipient("swa-att-ec");
    let sink = CollectingAuditSink::default();

    let payload_bytes = b"%PDF-1.7\nclinical-summary-payload-bytes\x00\x01\x02\xff";
    let attachment = SoapAttachmentInput {
        content_id: "doc1@gateway.example".to_owned(),
        content_type: "application/pdf".to_owned(),
        headers: vec![
            (
                "Content-Disposition".to_owned(),
                "attachment; filename=\"summary.pdf\"".to_owned(),
            ),
            (
                "Content-Description".to_owned(),
                "Clinical Summary".to_owned(),
            ),
        ],
        transfer_encoding: MimeTransferEncoding::Binary,
        payload: ScrubbedBuf::from_vec(payload_bytes.to_vec()),
    };

    // (a) SwA Content-Only: Signed-Only
    let prof_co_sig = SoapAttachmentSecurityProfile::swa_content_only_signed_strict_classical_v1();
    let wsa1 = sample_wsa("urn:uuid:swa-co-sig-1");
    let protected_co = SoapAttachmentProcessor::protect_multipart(
        r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"><DocumentRef cid="doc1@gateway.example"/></RetrieveDocumentSetResponse>"#,
        std::slice::from_ref(&attachment),
        &prof_co_sig,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa1,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            boundary: Some("swa-co-boundary"),
            start_cid: Some("soap-root@gateway.example"),
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
        },
    )
    .unwrap();
    let validated_co = SoapAttachmentProcessor::validate_multipart(
        &protected_co.content_type_header,
        protected_co.body.as_slice(),
        &prof_co_sig,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: Some(&sink),
            now_unix: NOW,
        },
    )
    .unwrap();
    assert_eq!(validated_co.attachments.len(), 1);
    let att0 = validated_co.attachments.first().unwrap();
    assert_eq!(att0.content_id, "doc1@gateway.example");
    assert_eq!(att0.payload.as_slice(), payload_bytes);
    assert!(!att0.was_encrypted);

    // (b) SwA Content-Only: Sign-then-Encrypt + Base64 CTE
    let mut b64_att = attachment.clone();
    b64_att.transfer_encoding = MimeTransferEncoding::Base64;
    let prof_co_enc =
        SoapAttachmentSecurityProfile::swa_content_only_sign_then_encrypt_strict_classical_v1();
    let wsa2 = sample_wsa("urn:uuid:swa-co-enc-1");
    let protected_co_enc = SoapAttachmentProcessor::protect_multipart(
        r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"/>"#,
        std::slice::from_ref(&b64_att),
        &prof_co_enc,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa2,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            boundary: Some("swa-co-enc-boundary"),
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&rec),
            encrypt_options: Some(&enc_opts),
        },
    )
    .unwrap();
    // Plaintext must NOT appear on the wire when encrypted!
    assert!(
        !protected_co_enc
            .body
            .as_slice()
            .windows(b"clinical-summary".len())
            .any(|w| w == b"clinical-summary")
    );
    let validated_co_enc = SoapAttachmentProcessor::validate_multipart(
        &protected_co_enc.content_type_header,
        protected_co_enc.body.as_slice(),
        &prof_co_enc,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: Some(&sink),
            now_unix: NOW,
        },
    )
    .unwrap();
    let att_enc = validated_co_enc.attachments.first().unwrap();
    assert!(att_enc.was_encrypted);
    assert_eq!(att_enc.payload.as_slice(), payload_bytes);

    // (c) SwA Complete: Signed-Only + tampered MIME header rejected
    let prof_cmp_sig = SoapAttachmentSecurityProfile::swa_complete_signed_strict_classical_v1();
    let wsa3 = sample_wsa("urn:uuid:swa-cmp-sig-1");
    let protected_cmp = SoapAttachmentProcessor::protect_multipart(
        r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"/>"#,
        std::slice::from_ref(&attachment),
        &prof_cmp_sig,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa3,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            boundary: Some("swa-cmp-sig-boundary"),
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
        },
    )
    .unwrap();
    let validated_cmp = SoapAttachmentProcessor::validate_multipart(
        &protected_cmp.content_type_header,
        protected_cmp.body.as_slice(),
        &prof_cmp_sig,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert_eq!(
        validated_cmp
            .attachments
            .first()
            .unwrap()
            .payload
            .as_slice(),
        payload_bytes
    );

    // Tamper protected MIME header (`summary.pdf` -> `evilxxx.pdf`) -> digest mismatch!
    let mut tampered_hdr = protected_cmp.body.as_slice().to_vec();
    let needle = b"summary.pdf";
    let pos = tampered_hdr
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    tampered_hdr
        .get_mut(pos..pos + needle.len())
        .unwrap()
        .copy_from_slice(b"evilxxx.pdf");
    let err_tamper_hdr = SoapAttachmentProcessor::validate_multipart(
        &protected_cmp.content_type_header,
        &tampered_hdr,
        &prof_cmp_sig,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(
        err_tamper_hdr.kind,
        SoapSecurityFailureKind::SecurityViolation
    );

    // (d) SwA Complete: Sign-then-Encrypt restores encrypted Content-Type & Content-Disposition!
    let prof_cmp_enc =
        SoapAttachmentSecurityProfile::swa_complete_sign_then_encrypt_strict_classical_v1();
    let wsa4 = sample_wsa("urn:uuid:swa-cmp-enc-1");
    let protected_cmp_enc = SoapAttachmentProcessor::protect_multipart(
        r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"/>"#,
        std::slice::from_ref(&attachment),
        &prof_cmp_enc,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa4,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            boundary: Some("swa-cmp-enc-boundary"),
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&rec),
            encrypt_options: Some(&enc_opts),
        },
    )
    .unwrap();
    // On the wire, the MIME part's Content-Type is `application/octet-stream` and
    // `summary.pdf` is hidden inside AEAD ciphertext.
    assert!(
        !protected_cmp_enc
            .body
            .as_slice()
            .windows(b"summary.pdf".len())
            .any(|w| w == b"summary.pdf")
    );
    let validated_cmp_enc = SoapAttachmentProcessor::validate_multipart(
        &protected_cmp_enc.content_type_header,
        protected_cmp_enc.body.as_slice(),
        &prof_cmp_enc,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: Some(&sink),
            now_unix: NOW,
        },
    )
    .unwrap();
    let restored = validated_cmp_enc.attachments.first().unwrap();
    assert!(restored.was_encrypted);
    assert_eq!(restored.content_type, "application/pdf");
    assert_eq!(restored.payload.as_slice(), payload_bytes);
    assert!(restored.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Content-Disposition") && v.contains("summary.pdf")
    }));

    // Verify audit events recorded by SoapAttachmentProcessor.
    let events = sink.snapshot();
    assert_eq!(events.len(), 3);
    assert!(
        events.iter().all(|e| e.component == "swa-mtom"
            && e.succeeded
            && e.replay_key_hash_sha256.is_some())
    );
}

#[test]
fn mtom_xop_binary_signed_encrypted_and_adversarial_attachment_guards() {
    let (signer, cert_der) = make_cert_signer("mtom-signer.example", 102);
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der]);
    let (rec, resolver, enc_opts) = make_ecdh_p384_recipient("mtom-att-ec");

    let binary_doc = vec![
        0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    let att = SoapAttachmentInput {
        content_id: "img1@xca.example".to_owned(),
        content_type: "image/png".to_owned(),
        headers: Vec::new(),
        transfer_encoding: MimeTransferEncoding::Binary,
        payload: ScrubbedBuf::from_vec(binary_doc.clone()),
    };
    let xop_body = r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"><DocumentResponse><Document><xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" href="cid:img1@xca.example"/></Document></DocumentResponse></RetrieveDocumentSetResponse>"#;

    // (a) MTOM/XOP Signed-Only round-trip
    let prof_mtom_sig = SoapAttachmentSecurityProfile::mtom_xop_binary_signed_strict_classical_v1();
    assert_eq!(
        prof_mtom_sig.model,
        SoapAttachmentSecurityModel::MtomXopBinaryOptimized
    );
    let wsa1 = sample_wsa("urn:uuid:mtom-sig-1");
    let prot_sig = SoapAttachmentProcessor::protect_multipart(
        xop_body,
        std::slice::from_ref(&att),
        &prof_mtom_sig,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa1,
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            boundary: Some("mtom-sig-boundary"),
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
        },
    )
    .unwrap();
    assert!(prot_sig.content_type_header.contains("application/xop+xml"));
    let val_sig = SoapAttachmentProcessor::validate_multipart(
        &prot_sig.content_type_header,
        prot_sig.body.as_slice(),
        &prof_mtom_sig,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert_eq!(
        val_sig.attachments.first().unwrap().payload.as_slice(),
        binary_doc.as_slice()
    );

    // (b) MTOM/XOP Sign-then-Encrypt + SOAP Body encryption round-trip
    let prof_mtom_enc =
        SoapAttachmentSecurityProfile::mtom_xop_binary_sign_then_encrypt_strict_classical_v1()
            .with_encrypt_soap_body(true);
    let wsa2 = sample_wsa("urn:uuid:mtom-enc-1");
    let prot_enc = SoapAttachmentProcessor::protect_multipart(
        xop_body,
        std::slice::from_ref(&att),
        &prof_mtom_enc,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa2,
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            boundary: Some("mtom-enc-boundary"),
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&rec),
            encrypt_options: Some(&enc_opts),
        },
    )
    .unwrap();
    let val_enc = SoapAttachmentProcessor::validate_multipart(
        &prot_enc.content_type_header,
        prot_enc.body.as_slice(),
        &prof_mtom_enc,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert!(val_enc.attachments.first().unwrap().was_encrypted);
    assert_eq!(
        val_enc.attachments.first().unwrap().payload.as_slice(),
        binary_doc.as_slice()
    );

    // (c) Negative: Unbound <xop:Include href="cid:missing@xca.example"/> rejected on protect
    let unbound_body = r#"<Doc xmlns="urn:ihe"><xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" href="cid:missing@xca.example"/></Doc>"#;
    let err_unbound = SoapAttachmentProcessor::protect_multipart(
        unbound_body,
        std::slice::from_ref(&att),
        &prof_mtom_sig,
        &AttachmentProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa1,
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            boundary: None,
            start_cid: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
        },
    )
    .unwrap_err();
    assert_eq!(err_unbound.code, "CXML_ATT_UNBOUND_XOP_INCLUDE");

    // (d) Negative: Tampered encrypted attachment ciphertext fails AEAD authentication
    let mut pkg_enc = parse_multipart_related_package(
        &prot_enc.content_type_header,
        prot_enc.body.as_slice(),
        &MtomLimits::default(),
        32,
    )
    .unwrap();
    let mut tampered_ct = pkg_enc.parts.first().unwrap().body.as_slice().to_vec();
    if let Some(last) = tampered_ct.last_mut() {
        *last ^= 0xff;
    }
    pkg_enc.parts.first_mut().unwrap().body = ScrubbedBuf::from_vec(tampered_ct);
    let (ct_tamp, body_tamp) =
        write_multipart_related_package(&pkg_enc, &MtomLimits::default()).unwrap();
    let err_tamp_ct = SoapAttachmentProcessor::validate_multipart(
        &ct_tamp,
        body_tamp.as_slice(),
        &prof_mtom_enc,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_tamp_ct.kind, SoapSecurityFailureKind::SecurityViolation);

    // (e) Negative: Smuggled unsigned extra attachment rejected (CXML_ATT_UNSIGNED_PART)
    let mut pkg_smuggle = parse_multipart_related_package(
        &prot_sig.content_type_header,
        prot_sig.body.as_slice(),
        &MtomLimits::default(),
        32,
    )
    .unwrap();
    pkg_smuggle.parts.push(MimeMultipartPart {
        content_id: "smuggled@attacker.example".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        transfer_encoding: MimeTransferEncoding::Binary,
        headers: vec![
            (
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned(),
            ),
            (
                "Content-ID".to_owned(),
                "<smuggled@attacker.example>".to_owned(),
            ),
        ],
        body: ScrubbedBuf::from_vec(b"evil-smuggled-part".to_vec()),
    });
    let (ct_smug, body_smug) =
        write_multipart_related_package(&pkg_smuggle, &MtomLimits::default()).unwrap();
    let err_smug = SoapAttachmentProcessor::validate_multipart(
        &ct_smug,
        body_smug.as_slice(),
        &prof_mtom_sig,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_smug.code, "CXML_ATT_UNSIGNED_PART");

    // (f) Negative: Unencrypted attachment rejected under SignThenEncrypt profile
    let err_unenc = SoapAttachmentProcessor::validate_multipart(
        &prot_sig.content_type_header,
        prot_sig.body.as_slice(),
        &SoapAttachmentSecurityProfile::mtom_xop_binary_sign_then_encrypt_strict_classical_v1(),
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_unenc.code, "CXML_ATT_UNENCRYPTED_PART");

    // (g) Negative: External non-cid: xenc:CipherReference URI rejected (CXML_ATT_EXTERNAL_CIPHER_REF)
    let mut pkg_ext = parse_multipart_related_package(
        &prot_enc.content_type_header,
        prot_enc.body.as_slice(),
        &MtomLimits::default(),
        32,
    )
    .unwrap();
    let root_s = std::str::from_utf8(pkg_ext.root_xml.as_slice())
        .unwrap()
        .replace(
            r#"URI="cid:img1@xca.example""#,
            r#"URI="https://attacker.example/ssrf""#,
        );
    pkg_ext.root_xml = ScrubbedBuf::from_vec(root_s.into_bytes());
    let (ct_ext, body_ext) =
        write_multipart_related_package(&pkg_ext, &MtomLimits::default()).unwrap();
    let err_ext = SoapAttachmentProcessor::validate_multipart(
        &ct_ext,
        body_ext.as_slice(),
        &prof_mtom_enc,
        &AttachmentValidateOptions {
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: None,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_ext.code, "CXML_ATT_EXTERNAL_CIPHER_REF");

    // (h) Negative: Duplicate Content-ID rejected by corexml-http (CXML_HTTP_DUP_CID)
    let dup_wire = "--dup-b\r\nContent-Type: application/soap+xml\r\nContent-ID: <root@ex>\r\n\r\n<s:Envelope/>\r\n\
         --dup-b\r\nContent-Type: application/octet-stream\r\nContent-ID: <same@ex>\r\n\r\naaa\r\n\
         --dup-b\r\nContent-Type: application/octet-stream\r\nContent-ID: <same@ex>\r\n\r\nbbb\r\n\
         --dup-b--\r\n";
    let dup_ct =
        r#"multipart/related; boundary="dup-b"; type="application/soap+xml"; start="<root@ex>""#;
    let err_dup =
        parse_multipart_related_package(dup_ct, dup_wire.as_bytes(), &MtomLimits::default(), 32)
            .unwrap_err();
    assert_eq!(err_dup.code, "CXML_HTTP_DUP_CID");
}

// =========================================================================
// 2. WsSecuritySoapProtector Parity (Multi-Ref, STR-Transform, BSP 1.1, XSW)
// =========================================================================

#[test]
fn ws_security_soap_protector_multiref_str_transform_dispatch_and_guards() {
    let (signer, cert_der) = make_cert_signer("soap-protector.example", 201);
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der.clone()]);
    let (rec, resolver, enc_opts) = make_ecdh_p384_recipient("prot-body-ec");
    let sink = CollectingAuditSink::default();
    let wsa = sample_wsa("urn:uuid:prot-1");

    // (a) Multi-reference protect: Body + Timestamp + WSA Action/To/MessageID + #STR-Transform (BST)
    //     + Sign-then-Encrypt over Body
    let mut prof_enc = WsSecuritySoapProfile::soap12_sign_then_encrypt_v1();
    prof_enc.signature_profile.allow_multiple_references = true;
    let protected_enc = WsSecuritySoapProtector::protect(
        r#"<Echo xmlns="urn:example">classified-payload</Echo>"#,
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa,
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: true,
            embedded_saml_assertion_xml: None,
            sign_embedded_saml_assertion_id: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: Some(&rec),
            encrypt_options: Some(&enc_opts),
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let wire_str = std::str::from_utf8(protected_enc.as_slice()).unwrap();
    assert!(wire_str.contains("STR-Transform"));
    assert!(wire_str.contains("BinarySecurityToken"));
    assert!(wire_str.contains("EncryptedData"));
    assert!(!wire_str.contains("classified-payload"));

    let validated: ValidatedSoapEnvelope = WsSecuritySoapProtector::validate(
        protected_enc.as_slice(),
        &WsSecurityValidateRequest {
            profile: &prof_enc,
            signer_trust_policy: &trust,
            decryption_resolver: Some(&resolver),
            replay_cache: None,
            audit_sink: Some(&sink),
            require_wsa_action_signed: true,
            require_wsa_to_signed: true,
            require_wsa_message_id_signed: true,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert!(validated.verified_reference_uris.len() >= 6);
    assert_eq!(
        validated.signer_certificate_der.as_deref(),
        Some(cert_der.as_slice())
    );
    assert!(validated.signer_thumbprint_sha256.is_some());

    // Canonical dispatch envelope with strip=true removes <wsse:Security>
    let dispatch_stripped = validated.create_dispatch_envelope_utf8(true).unwrap();
    let stripped_s = std::str::from_utf8(dispatch_stripped.as_slice()).unwrap();
    assert!(stripped_s.contains("classified-payload"));
    assert!(stripped_s.contains("Action"));
    assert!(!stripped_s.contains("Security"));

    // Canonical dispatch envelope with strip=false retains canonical <wsse:Security>
    let dispatch_kept = validated.create_dispatch_envelope_utf8(false).unwrap();
    let kept_s = std::str::from_utf8(dispatch_kept.as_slice()).unwrap();
    assert!(kept_s.contains("classified-payload"));
    assert!(kept_s.contains("Security"));

    // (b) Signed-only envelope with #STR-Transform -> tamper BinarySecurityToken caught!
    let mut prof_sig = WsSecuritySoapProfile::soap12_signed_v1();
    prof_sig.signature_profile.allow_multiple_references = true;
    let protected_sig = WsSecuritySoapProtector::protect(
        r#"<Echo xmlns="urn:example">hello</Echo>"#,
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:prot-2"),
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: true,
            embedded_saml_assertion_xml: None,
            sign_embedded_saml_assertion_id: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let orig_sig_s = std::str::from_utf8(protected_sig.as_slice()).unwrap();
    let (_other_signer, other_cert_der) = make_cert_signer("other.example", 202);
    let orig_b64 = BASE64_STD.encode(&cert_der);
    let other_b64 = BASE64_STD.encode(&other_cert_der);
    let tampered_bst = orig_sig_s.replacen(&orig_b64, &other_b64, 1);
    let err_bst = WsSecuritySoapProtector::validate(
        tampered_bst.as_bytes(),
        &WsSecurityValidateRequest {
            profile: &prof_sig,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: Some(&sink),
            require_wsa_action_signed: true,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_bst.kind, SoapSecurityFailureKind::SecurityViolation);

    // (c) Partial-signature XSW: envelope with unsigned <s:Body> rejected (CXML_WSSEC_BODY_NOT_SIGNED)
    let ts_created = format_utc_rfc3339(NOW - 5);
    let ts_expires = format_utc_rfc3339(NOW + 300);
    let partial_env = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><a:Action wsu:Id="_a1">urn:example:Act</a:Action><wsse:Security s:mustUnderstand="true"><wsu:Timestamp wsu:Id="_ts1"><wsu:Created>{ts_created}</wsu:Created><wsu:Expires>{ts_expires}</wsu:Expires></wsu:Timestamp></wsse:Security></s:Header><s:Body wsu:Id="_b1"><Evil/></s:Body></s:Envelope>"#
    );
    // Sign ONLY `_ts1` directly inside `<wsse:Security>` (leaving `<s:Body>` unsigned).
    let partial_ts_only = sign_wssec_refs(&partial_env, &["_ts1"], &signer, &cert_der);
    let err_no_body = WsSecuritySoapProtector::validate(
        &partial_ts_only,
        &WsSecurityValidateRequest {
            profile: &prof_sig,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: false,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_no_body.code, "CXML_WSSEC_BODY_NOT_SIGNED");

    // Sign ONLY `_b1` directly inside `<wsse:Security>` (leaving `<wsu:Timestamp>` unsigned).
    let partial_body_only = sign_wssec_refs(&partial_env, &["_b1"], &signer, &cert_der);
    let err_no_ts = WsSecuritySoapProtector::validate(
        &partial_body_only,
        &WsSecurityValidateRequest {
            profile: &prof_sig,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: false,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_no_ts.code, "CXML_WSSEC_TIMESTAMP_NOT_SIGNED");

    let mut prof_bsp = prof_sig.clone();
    prof_bsp.bsp11_compliance = true;

    // (d) BSP 1.1: Expires before Created -> CXML_BSP11_TIMESTAMP_ORDER
    let bsp_order_env = sign_wssec_refs(
        &format!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><wsse:Security s:mustUnderstand="1"><wsu:Timestamp wsu:Id="_ts1"><wsu:Expires>{ts_expires}</wsu:Expires><wsu:Created>{ts_created}</wsu:Created></wsu:Timestamp></wsse:Security></s:Header><s:Body wsu:Id="_b1"><Ok/></s:Body></s:Envelope>"#
        ),
        &["_ts1", "_b1"],
        &signer,
        &cert_der,
    );
    let err_order = WsSecuritySoapProtector::validate(
        &bsp_order_env,
        &WsSecurityValidateRequest {
            profile: &prof_bsp,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: false,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_order.code, "CXML_BSP11_TIMESTAMP_ORDER");

    // (e) BSP 1.1: Non-UTC timestamp -> CXML_BSP11_NON_UTC_TIMESTAMP
    let bsp_non_utc = sign_wssec_refs(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><wsse:Security s:mustUnderstand="1"><wsu:Timestamp wsu:Id="_ts1"><wsu:Created>2025-10-09T10:00:00+02:00</wsu:Created><wsu:Expires>2025-10-09T10:05:00Z</wsu:Expires></wsu:Timestamp></wsse:Security></s:Header><s:Body wsu:Id="_b1"><Ok/></s:Body></s:Envelope>"#,
        &["_ts1", "_b1"],
        &signer,
        &cert_der,
    );
    let err_non_utc = WsSecuritySoapProtector::validate(
        &bsp_non_utc,
        &WsSecurityValidateRequest {
            profile: &prof_bsp,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: false,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_non_utc.code, "CXML_BSP11_NON_UTC_TIMESTAMP");

    // (f) BSP 1.1: BinarySecurityToken missing EncodingType -> CXML_BSP11_BST_ATTRS
    let bsp_bst_missing = sign_wssec_refs(
        &format!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><wsse:Security s:mustUnderstand="1"><wsu:Timestamp wsu:Id="_ts1"><wsu:Created>{ts_created}</wsu:Created><wsu:Expires>{ts_expires}</wsu:Expires></wsu:Timestamp><wsse:BinarySecurityToken wsu:Id="_bst1" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3">AAAA</wsse:BinarySecurityToken></wsse:Security></s:Header><s:Body wsu:Id="_b1"><Ok/></s:Body></s:Envelope>"#
        ),
        &["_ts1", "_b1"],
        &signer,
        &cert_der,
    );
    let err_bst_attr = WsSecuritySoapProtector::validate(
        &bsp_bst_missing,
        &WsSecurityValidateRequest {
            profile: &prof_bsp,
            signer_trust_policy: &trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: false,
            require_wsa_to_signed: false,
            require_wsa_message_id_signed: false,
            now_unix: NOW,
        },
    )
    .unwrap_err();
    assert_eq!(err_bst_attr.code, "CXML_BSP11_BST_ATTRS");

    // Audit events check: 1 accepted + 1 rejected (tampered BST)
    let events = sink.snapshot();
    assert_eq!(events.len(), 2);
    assert!(events.first().unwrap().succeeded);
    assert!(events.first().unwrap().replay_key_hash_sha256.is_some());
    assert!(events.first().unwrap().signer_thumbprint_sha256.is_some());
    assert!(!events.get(1).unwrap().succeeded);
}

// =========================================================================
// 3. Audit Telemetry & Header Stripping on WsSecurityLayer & Pipeline Layer 4
// =========================================================================

#[tokio::test]
async fn audit_telemetry_and_security_header_stripping_across_layers() {
    let (signer, cert_der) = make_cert_signer("mw-audit.example", 301);
    let trust: Arc<dyn XmlTrustPolicy> =
        Arc::new(PinnedCertificateTrustPolicy::new(vec![cert_der]));
    let sink = Arc::new(CollectingAuditSink::default());

    // (a) WsSecurityLayer with .with_strip_verified_security_header(true) & .with_audit_sink(...)
    let layer = WsSecurityLayer::new(WsSecuritySoapProfile::soap12_signed_v1(), trust)
        .with_replay_cache(Arc::new(InMemorySoapReplayCache::default()))
        .with_audit_sink(Arc::clone(&sink) as Arc<dyn corexml_soap::SoapSecurityAuditSink>)
        .with_strip_verified_security_header(true)
        .with_clock(|| NOW);

    let captured_body = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_body_svc = Arc::clone(&captured_body);
    let inner = tower::service_fn(move |req: Request<Full<Bytes>>| {
        let cap = Arc::clone(&captured_body_svc);
        async move {
            use http_body_util::BodyExt as _;
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            *cap.lock().unwrap() = std::str::from_utf8(&bytes).unwrap().to_owned();
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"<ok/>")))
                    .unwrap(),
            )
        }
    });
    let svc = ServiceBuilder::new().layer(layer).service(inner);

    let env = protect_soap_envelope(
        "<Ping xmlns=\"urn:example\">ok</Ping>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:mw-audit-1"),
            created_unix: NOW - 5,
            expires_unix: NOW + 120,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();

    // Include a fake PHI query string to prove `endpoint_path` strips query params!
    let req_ok = Request::builder()
        .method("POST")
        .uri("/xca/query?patient_ssn=123-45-6789")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(env.as_slice())))
        .unwrap();
    let resp_ok = svc.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    // Downstream service must receive stripped envelope (no <wsse:Security>)!
    let downstream_xml = captured_body.lock().unwrap().clone();
    assert!(downstream_xml.contains("<Ping"));
    assert!(!downstream_xml.contains("Security"));

    // Replay the same message -> rejected + audited with stripped endpoint path
    let req_replay = Request::builder()
        .method("POST")
        .uri("/xca/query?patient_ssn=123-45-6789")
        .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
        .body(Full::new(Bytes::copy_from_slice(env.as_slice())))
        .unwrap();
    let resp_replay = svc.oneshot(req_replay).await.unwrap();
    assert_eq!(resp_replay.status(), StatusCode::FORBIDDEN);

    let events = sink.snapshot();
    assert_eq!(events.len(), 2);
    let ev0 = events.first().unwrap();
    assert!(ev0.succeeded);
    assert_eq!(ev0.endpoint_path.as_deref(), Some("/xca/query"));
    assert!(ev0.replay_key_hash_sha256.is_some());
    assert!(
        !ev0.replay_key_hash_sha256
            .as_deref()
            .unwrap()
            .contains("mw-audit-1")
    );
    let ev1 = events.get(1).unwrap();
    assert!(!ev1.succeeded);
    assert_eq!(ev1.stage, "replay");
    assert_eq!(ev1.endpoint_path.as_deref(), Some("/xca/query"));

    // (b) Pipeline Layer 4 SecurityEnforcementLayer audit sink (accept + reject)
    #[derive(Debug, Clone)]
    struct TestPeer;
    #[derive(Debug, Clone)]
    struct TestAuth;
    #[derive(Debug)]
    struct TestAuthenticator {
        allow: bool,
    }
    impl SoapAuthenticator<TestPeer, TestAuth> for TestAuthenticator {
        fn authenticate<'a>(
            &'a self,
            _peer: &'a TestPeer,
            _req: &'a ParsedSoapRequest,
        ) -> BoxFuture<'a, Result<AuthVerification<TestAuth>, SoapFault>> {
            let allow = self.allow;
            Box::pin(async move {
                if allow {
                    Ok(AuthVerification {
                        context: TestAuth,
                        understood_headers: vec![QName::new(PIPE_WSSE_NS, "Security")],
                    })
                } else {
                    Err(SoapFault::sender(None, "auth denied"))
                }
            })
        }
    }

    let pipe_sink = Arc::new(CollectingAuditSink::default());
    let pipe_svc =
        ServiceBuilder::new()
            .layer(SoapEnvelopeAndWsaLayer::with_defaults())
            .layer(
                SecurityEnforcementLayer::<TestPeer, TestAuth, TestAuthenticator>::new(Arc::new(
                    TestAuthenticator { allow: true },
                ))
                .with_audit_sink(
                    Arc::clone(&pipe_sink) as Arc<dyn corexml_soap::SoapSecurityAuditSink>
                ),
            )
            .service(tower::service_fn(|req: Request<()>| async move {
                assert!(
                    req.extensions()
                        .get::<AuthenticatedSoapRequest<TestPeer, TestAuth>>()
                        .is_some()
                );
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Bytes::from_static(b"<ok/>"))
                        .unwrap(),
                )
            }));

    let pipe_wsa = corexml_soap::pipeline::WsAddressingHeaders {
        action: "urn:ihe:iti:2007:CrossGatewayQuery".to_owned(),
        message_id: "urn:uuid:550e8400-e29b-41d4-a716-446655440000".to_owned(),
        to: None,
        reply_to: None,
        relates_to: Vec::new(),
        fault_to: None,
    };
    let soap_bytes = build_soap_envelope(&pipe_wsa, br#"<Query xmlns="urn:ihe"/>"#);
    let framed = corexml_http::streaming_mtom::FramedSoapMessage {
        root_xml: soap_bytes,
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    };
    let mut preq = Request::builder()
        .method("POST")
        .uri("/iti38?token=secret-value")
        .body(())
        .unwrap();
    preq.extensions_mut().insert(TestPeer);
    preq.extensions_mut().insert(framed.clone());
    let presp = pipe_svc.oneshot(preq).await.unwrap();
    assert_eq!(presp.status(), StatusCode::OK);

    // Reject path (authenticator denies)
    let pipe_reject_svc =
        ServiceBuilder::new()
            .layer(SoapEnvelopeAndWsaLayer::with_defaults())
            .layer(
                SecurityEnforcementLayer::<TestPeer, TestAuth, TestAuthenticator>::new(Arc::new(
                    TestAuthenticator { allow: false },
                ))
                .with_audit_sink(
                    Arc::clone(&pipe_sink) as Arc<dyn corexml_soap::SoapSecurityAuditSink>
                ),
            )
            .service(tower::service_fn(|_req: Request<()>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Bytes::from_static(b"<ok/>"))
                        .unwrap(),
                )
            }));
    let mut preq_rej = Request::builder()
        .method("POST")
        .uri("/iti38?token=secret-value")
        .body(())
        .unwrap();
    preq_rej.extensions_mut().insert(TestPeer);
    preq_rej.extensions_mut().insert(framed);
    let presp_rej = pipe_reject_svc.oneshot(preq_rej).await.unwrap();
    assert_eq!(presp_rej.status(), StatusCode::BAD_REQUEST);

    let pevents = pipe_sink.snapshot();
    assert_eq!(pevents.len(), 2);
    assert!(pevents.first().unwrap().succeeded);
    assert_eq!(pevents.first().unwrap().component, "soap-pipeline");
    assert_eq!(
        pevents.first().unwrap().endpoint_path.as_deref(),
        Some("/iti38")
    );
    assert!(!pevents.get(1).unwrap().succeeded);
    assert_eq!(
        pevents.get(1).unwrap().endpoint_path.as_deref(),
        Some("/iti38")
    );
}

// =========================================================================
// 4. Standalone XuaSamlAssertionValidator (Bearer, HoK, Sender-Vouches)
// =========================================================================

#[test]
fn xua_saml_validator_bearer_hok_and_sender_vouches() {
    let (idp_signer, idp_cert_der) = make_cert_signer("idp.example.org", 401);
    let idp_trust = PinnedCertificateTrustPolicy::new(vec![idp_cert_der]);

    let (client_signer, client_cert_der) = make_cert_signer("client-gw.example.org", 402);
    let client_trust = PinnedCertificateTrustPolicy::new(vec![client_cert_der.clone()]);
    let (_wrong_signer, wrong_cert_der) = make_cert_signer("wrong-gw.example.org", 403);

    let sink = CollectingAuditSink::default();
    let replay = InMemorySoapReplayCache::default();

    // (a) Bearer + XSPA <CodedValue/@code> extraction + replay + lifetime + issuer/audience guards
    let bearer_cm = r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2025-10-09T10:15:00Z"/></saml:SubjectConfirmation>"#;
    let bearer_xml = build_signed_xua_assertion_xml(
        "_xua-bearer-1",
        "https://idp.example.org",
        "https://rp.example.org/xca",
        NOW - 30,
        NOW + 300,
        bearer_cm,
        true,
        &idp_signer,
    );
    let bearer_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://rp.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        max_assertion_lifetime_secs: 600,
        required_xspa_attributes: vec![
            XSPA_SUBJECT_ID.to_owned(),
            XSPA_PURPOSE_OF_USE.to_owned(),
            IHE_HOME_COMMUNITY_ID.to_owned(),
        ],
        ..XuaSamlValidationOptions::default()
    };
    let val_bearer = XuaSamlAssertionValidator::validate(
        bearer_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession::default(),
        Some(&replay),
        Some(&sink),
        &bearer_opts,
    )
    .unwrap();
    assert_eq!(val_bearer.confirmation_method, XuaConfirmedMethod::Bearer);
    assert_eq!(
        val_bearer.subject_id.as_deref(),
        Some("dr.alice@hospital.example")
    );
    assert_eq!(val_bearer.purpose_of_use.as_deref(), Some("TREATMENT"));
    assert_eq!(val_bearer.role.as_deref(), Some("112247003"));
    assert_eq!(
        val_bearer.home_community_id.as_deref(),
        Some("urn:oid:2.16.840.1.113883.3.9999")
    );

    // Replay rejected
    let err_replay = XuaSamlAssertionValidator::validate(
        bearer_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession::default(),
        Some(&replay),
        Some(&sink),
        &bearer_opts,
    )
    .unwrap_err();
    assert_eq!(err_replay.kind, SoapSecurityFailureKind::ReplayDetected);

    // Lifetime exceeded rejected (CXML_XUA_LIFETIME_EXCEEDED)
    let long_lived = build_signed_xua_assertion_xml(
        "_xua-long-1",
        "https://idp.example.org",
        "https://rp.example.org/xca",
        NOW - 30,
        NOW + 7200,
        bearer_cm,
        true,
        &idp_signer,
    );
    let err_life = XuaSamlAssertionValidator::validate(
        long_lived.as_slice(),
        &idp_trust,
        &XuaProofOfPossession::default(),
        None,
        None,
        &bearer_opts,
    )
    .unwrap_err();
    assert_eq!(err_life.code, "CXML_XUA_LIFETIME_EXCEEDED");

    // Wrong issuer rejected
    let mut bad_issuer_opts = bearer_opts.clone_for_test();
    bad_issuer_opts.valid_issuers = vec!["https://other-idp.example.org".to_owned()];
    assert!(
        XuaSamlAssertionValidator::validate(
            bearer_xml.as_slice(),
            &idp_trust,
            &XuaProofOfPossession::default(),
            None,
            None,
            &bad_issuer_opts,
        )
        .is_err()
    );

    // (b) Holder-of-Key bound to mTLS client cert DER and SHA-256 thumbprint
    let client_cert_b64 = BASE64_STD.encode(&client_cert_der);
    let hok_cm = format!(
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{client_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></saml:SubjectConfirmationData></saml:SubjectConfirmation>"#
    );
    let hok_xml = build_signed_xua_assertion_xml(
        "_xua-hok-1",
        "https://idp.example.org",
        "https://rp.example.org/xca",
        NOW - 30,
        NOW + 300,
        &hok_cm,
        true,
        &idp_signer,
    );
    let hok_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://rp.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations {
            allow_bearer: false,
            allow_holder_of_key: true,
            allow_sender_vouches: false,
        },
        hok_match_mode: XmlKeyInfoMatchMode::CertificateThumbprint,
        ..XuaSamlValidationOptions::default()
    };

    // Match via TLS client cert DER
    let val_hok_der = XuaSamlAssertionValidator::validate(
        hok_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession {
            tls_client_cert_der: Some(&client_cert_der),
            ..XuaProofOfPossession::default()
        },
        None,
        None,
        &hok_opts,
    )
    .unwrap();
    assert_eq!(
        val_hok_der.confirmation_method,
        XuaConfirmedMethod::HolderOfKeyTls
    );

    // Match via TLS client cert SHA-256 thumbprint
    let tls_sha256 = digest(&SHA256, &client_cert_der);
    let val_hok_sha = XuaSamlAssertionValidator::validate(
        hok_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession {
            tls_client_cert_sha256: Some(tls_sha256.as_ref()),
            ..XuaProofOfPossession::default()
        },
        None,
        None,
        &hok_opts,
    )
    .unwrap();
    assert_eq!(
        val_hok_sha.confirmation_method,
        XuaConfirmedMethod::HolderOfKeyTls
    );

    // Wrong TLS client cert rejected fail-closed (CXML_XUA_HOK_PROOF_FAILED)
    let err_hok_wrong = XuaSamlAssertionValidator::validate(
        hok_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession {
            tls_client_cert_der: Some(&wrong_cert_der),
            ..XuaProofOfPossession::default()
        },
        None,
        None,
        &hok_opts,
    )
    .unwrap_err();
    assert_eq!(err_hok_wrong.code, "CXML_XUA_HOK_PROOF_FAILED");

    // (c) Sender-Vouches bound to outer SOAP #STR-Transform (#SAMLID) signature
    let sv_cm =
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"/>"#;
    let sv_xml = build_signed_xua_assertion_xml(
        "_xua-sv-1",
        "https://idp.example.org",
        "https://rp.example.org/xca",
        NOW - 30,
        NOW + 300,
        sv_cm,
        true,
        &idp_signer,
    );
    let sv_xml_str = std::str::from_utf8(sv_xml.as_slice()).unwrap();

    // Protect an outer SOAP envelope with the embedded SAML assertion covered by #STR-Transform (#SAMLID)
    let mut soap_prof = WsSecuritySoapProfile::soap12_signed_v1();
    soap_prof.signature_profile.allow_multiple_references = true;
    let outer_soap = WsSecuritySoapProtector::protect(
        r#"<Query xmlns="urn:ihe:iti:xds-b:2007"/>"#,
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &sample_wsa("urn:uuid:sv-outer-1"),
            created_unix: NOW - 10,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: true,
            embedded_saml_assertion_xml: Some(sv_xml_str),
            sign_embedded_saml_assertion_id: Some("_xua-sv-1"),
            signer: &client_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let val_outer = WsSecuritySoapProtector::validate(
        outer_soap.as_slice(),
        &WsSecurityValidateRequest {
            profile: &soap_prof,
            signer_trust_policy: &client_trust,
            decryption_resolver: None,
            replay_cache: None,
            audit_sink: None,
            require_wsa_action_signed: true,
            require_wsa_to_signed: true,
            require_wsa_message_id_signed: true,
            now_unix: NOW,
        },
    )
    .unwrap();
    assert!(
        val_outer
            .signed_saml_assertion_ids
            .iter()
            .any(|id| id == "_xua-sv-1")
    );

    let sv_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://rp.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations {
            allow_bearer: false,
            allow_holder_of_key: false,
            allow_sender_vouches: true,
        },
        sender_vouches_attesting_trust_policy: Some(&client_trust),
        ..XuaSamlValidationOptions::default()
    };

    // Pass when attested by outer SOAP signature & trusted attesting entity
    let val_sv = XuaSamlAssertionValidator::validate(
        sv_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession {
            soap_message_signer_cert_der: val_outer.signer_certificate_der.as_deref(),
            signed_assertion_ids: val_outer.signed_saml_assertion_ids.clone(),
            ..XuaProofOfPossession::default()
        },
        None,
        Some(&sink),
        &sv_opts,
    )
    .unwrap();
    assert_eq!(
        val_sv.confirmation_method,
        XuaConfirmedMethod::SenderVouches
    );

    // Fail closed when unattested (empty signed_assertion_ids -> CXML_XUA_SV_NOT_ATTESTED)
    let err_unattested = XuaSamlAssertionValidator::validate(
        sv_xml.as_slice(),
        &idp_trust,
        &XuaProofOfPossession {
            soap_message_signer_cert_der: Some(&client_cert_der),
            signed_assertion_ids: Vec::new(),
            ..XuaProofOfPossession::default()
        },
        None,
        None,
        &sv_opts,
    )
    .unwrap_err();
    assert_eq!(err_unattested.code, "CXML_XUA_SV_NOT_ATTESTED");

    // Verify audit trail from XUA validator (accepted + replay reject + SV accepted)
    let xua_events = sink.snapshot();
    assert_eq!(xua_events.len(), 3);
    assert!(xua_events.first().unwrap().succeeded);
    assert!(!xua_events.get(1).unwrap().succeeded);
    assert_eq!(xua_events.get(1).unwrap().stage, "replay");
    assert!(xua_events.get(2).unwrap().succeeded);
}

trait CloneXuaOptsExt<'a> {
    fn clone_for_test(&self) -> XuaSamlValidationOptions<'a>;
}

impl<'a> CloneXuaOptsExt<'a> for XuaSamlValidationOptions<'a> {
    fn clone_for_test(&self) -> XuaSamlValidationOptions<'a> {
        XuaSamlValidationOptions {
            valid_issuers: self.valid_issuers.clone(),
            valid_audiences: self.valid_audiences.clone(),
            evaluation_time_unix: self.evaluation_time_unix,
            clock_skew_secs: self.clock_skew_secs,
            max_assertion_lifetime_secs: self.max_assertion_lifetime_secs,
            allowed_confirmations: self.allowed_confirmations,
            hok_match_mode: self.hok_match_mode,
            allow_hok_via_tls_client_cert: self.allow_hok_via_tls_client_cert,
            allow_hok_via_soap_signature: self.allow_hok_via_soap_signature,
            sender_vouches_attesting_trust_policy: self.sender_vouches_attesting_trust_policy,
            expected_recipient: self.expected_recipient.clone(),
            expected_in_response_to: self.expected_in_response_to.clone(),
            required_xspa_attributes: self.required_xspa_attributes.clone(),
            signature_profile: self.signature_profile.clone(),
            limits: self.limits.clone(),
        }
    }
}

// Keep unused-import-free verification of MultipartRelatedPackage direct re-export.
#[test]
fn http_multipart_related_base64_and_header_folding_roundtrip() {
    let raw_payload = b"hello-base64-folded-mime-attachment-0123456789";
    let pkg = MultipartRelatedPackage {
        boundary: "b-fold-1".to_owned(),
        root_part_content_type: "application/soap+xml".to_owned(),
        start_cid: "root@ex".to_owned(),
        start_info: "application/soap+xml".to_owned(),
        root_xml: ScrubbedBuf::from_vec(b"<s:Envelope/>".to_vec()),
        parts: vec![MimeMultipartPart {
            content_id: "att1@ex".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            transfer_encoding: MimeTransferEncoding::Base64,
            headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/octet-stream".to_owned(),
                ),
                ("Content-ID".to_owned(), "<att1@ex>".to_owned()),
                (
                    "Content-Disposition".to_owned(),
                    "attachment; filename=\"test.bin\"".to_owned(),
                ),
            ],
            body: ScrubbedBuf::from_vec(raw_payload.to_vec()),
        }],
    };
    let (ct, wire) = write_multipart_related_package(&pkg, &MtomLimits::default()).unwrap();
    let parsed =
        parse_multipart_related_package(&ct, wire.as_slice(), &MtomLimits::default(), 32).unwrap();
    assert_eq!(parsed.root_xml.as_slice(), b"<s:Envelope/>");
    assert_eq!(parsed.parts.first().unwrap().body.as_slice(), raw_payload);
}
