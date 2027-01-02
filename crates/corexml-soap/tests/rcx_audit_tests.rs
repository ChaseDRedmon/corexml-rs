//! Targeted positive & negative regression tests for RCX-01 (outbound STR), RCX-05
//! (`protect_soap_envelope` SOAP 1.2 placement, multi-sig with embedded SAML, XUA-only mode,
//! role-scoped `<wsse:Security>`, async protect/validate), RCX-06 (`parse_soap_fault`, Fault WSA
//! rules, `envelope.rs` hardening), RCX-07 (`wsa:From`, EPR refparams/metadata, `wsa:To`
//! `mustUnderstand`, HTTP `action` cross-check), RCX-08 (`strip_xml_decl`), and RCX-11 (multi-value
//! coded XSPA attributes + async XUA validation).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use corexml_crypto::{
    AwsLcEcdsaSigner, BoundedXmlReplayCache, PinnedCertificateTrustPolicy,
    StaticPublicKeyTrustPolicy, XmlAsyncReplayCache, XmlDigestAlgorithm, XmlDigestSigner,
    XmlPublicKey, XmlReplayCache, XmlReplayCheckOutcome, XmlSecurityError, XmlSignatureAlgorithm,
    XmlSigningInput,
};
use corexml_http::streaming_mtom::FramedSoapMessage;
use corexml_saml2::{
    Saml2Assertion, Saml2Attribute, Saml2AttributeStatement, Saml2AttributeValue,
    Saml2AudienceRestriction, Saml2Conditions, Saml2Issuer, Saml2Limits, Saml2NameId, Saml2Subject,
    Saml2SubjectConfirmation, Saml2VerificationOptions, sign_assertion,
};
use corexml_soap::pipeline::{
    EndpointReference, FaultCode, QName, SOAP_1_2_CONTENT_TYPE, SOAP_1_2_ENV_NS,
    SOAP_1_2_ROLE_NONE, SoapEnvelopeAndWsaLayer, SoapEnvelopeConfig, SoapFault, SoapQuotas,
    Subcode, WSA_NS, WsAddressingHeaders as PipelineWsa, build_soap_envelope,
    parse_soap_envelope as parse_pipeline_envelope, parse_soap_fault, parse_soap_fault_from_body,
    strip_xml_decl, strip_xml_decl_str,
};
use corexml_soap::{
    SoapEnvelopeLimits, SoapProtectOptions, SoapSecurityFailureKind, SoapValidationOptions,
    SoapVersion, WsAddressingHeaders, WsSecurityAsyncProtectRequest, WsSecurityProtectRequest,
    WsSecuritySoapProfile, WsSecuritySoapProtector, WsSecurityValidateRequest, XSPA_PURPOSE_OF_USE,
    XSPA_ROLE, XuaAllowedConfirmations, XuaProofOfPossession, XuaSamlAssertionValidator,
    XuaSamlValidationOptions, parse_soap_envelope, protect_soap_envelope, validate_soap_envelope,
};
use der::Encode;
use der::asn1::ObjectIdentifier;
use http::{Request, Response, StatusCode};
use tower::{ServiceBuilder, ServiceExt as _};

const NOW: i64 = 1_760_000_000;
const NOT_BEFORE: i64 = NOW - 86_400;
const NOT_AFTER: i64 = NOW + 86_400 * 30;

// --- Minimal DER cert helper ---

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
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
    ObjectIdentifier::new_unwrap(s).to_der().unwrap()
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut slice = bytes[start..].to_vec();
    if slice[0] & 0x80 != 0 {
        slice.insert(0, 0x00);
    }
    der_tlv(0x02, &slice)
}

fn der_cn(cn: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.3"),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}

fn der_utc(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    let txt = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, mo, d, h, m, s);
    der_tlv(0x17, txt.as_bytes())
}

fn raw_rs_to_der(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let enc = |b: &[u8]| {
        let start = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
        let mut v = b[start..].to_vec();
        if v[0] & 0x80 != 0 {
            v.insert(0, 0x00);
        }
        der_tlv(0x02, &v)
    };
    der_seq(&[enc(&raw[..half]), enc(&raw[half..])])
}

fn make_cert_signer(cn: &str, serial: u64) -> (AwsLcEcdsaSigner, Vec<u8>) {
    let raw = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let pub_key: XmlPublicKey = raw.public_key();
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.3")]);
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)),
        der_int_u64(serial),
        sig_alg.clone(),
        der_cn(cn),
        der_seq(&[der_utc(NOT_BEFORE), der_utc(NOT_AFTER)]),
        der_cn(cn),
        pub_key.to_spki_der().unwrap(),
    ]);
    let dig = raw.algorithm().digest_algorithm().digest_bytes(&tbs);
    let sig = raw
        .sign_signed_info(XmlSigningInput {
            algorithm: raw.algorithm(),
            canonical_signed_info: &tbs,
            digest: &dig,
        })
        .unwrap();
    let mut bs = vec![0x00];
    bs.extend_from_slice(&raw_rs_to_der(&sig));
    let cert_der = der_seq(&[tbs, sig_alg, der_tlv(0x03, &bs)]);
    let signer = raw.with_x509_certificate_chain_der(vec![cert_der.clone()]);
    (signer, cert_der)
}

#[derive(Debug)]
struct AsyncReplayAdapter(BoundedXmlReplayCache);
impl XmlAsyncReplayCache for AsyncReplayAdapter {
    fn check_and_record_async<'a>(
        &'a self,
        key_sha256: [u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Pin<Box<dyn Future<Output = Result<XmlReplayCheckOutcome, XmlSecurityError>> + Send + 'a>>
    {
        let res = self
            .0
            .check_and_record(key_sha256, expires_at_unix, now_unix);
        Box::pin(async move { res })
    }
}

fn build_signed_xua_assertion(
    id: &str,
    idp_signer: &AwsLcEcdsaSigner,
) -> corexml_core::ScrubbedBuf {
    let assertion = Saml2Assertion {
        id: id.to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW - 10,
        issuer: Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: "dr.alice@hospital.example".to_owned(),
                format: None,
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: "urn:oasis:names:tc:SAML:2.0:cm:bearer".to_owned(),
                confirmation_data: None,
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 30),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["https://qhin-b.example.org/xca".to_owned()],
            }],
            one_time_use: false,
            proxy_restriction: None,
        }),
        advice_xml: None,
        authn_statements: Vec::new(),
        authz_decision_statements: Vec::new(),
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![
                Saml2Attribute::new_structured(
                    XSPA_PURPOSE_OF_USE,
                    vec![
                        Saml2AttributeValue::XmlFragment(
                            r#"<PurposeOfUse xmlns="urn:hl7-org:v3" code="T-GOVDTRM-SSD" codeSystem="2.16.840.1.113883.3.7204.1" codeSystemName="TEFCA" displayName="Social Security Determination"/>"#.to_owned(),
                        ),
                        Saml2AttributeValue::XmlFragment(
                            r#"<PurposeOfUse xmlns="urn:hl7-org:v3" code="T-GOVDTRM-ACP" codeSystem="2.16.840.1.113883.3.7204.1" codeSystemName="TEFCA" displayName="Benefits Determination"/>"#.to_owned(),
                        ),
                    ],
                ),
                Saml2Attribute::new_structured(
                    XSPA_ROLE,
                    vec![Saml2AttributeValue::XmlFragment(
                        r#"<Role xmlns="urn:hl7-org:v3" code="221111" codeSystem="2.16.840.1.113883.6.96" codeSystemName="SNOMED CT" displayName="Physician"/>"#.to_owned(),
                    )],
                ),
            ],
        }],
    };
    sign_assertion(
        &assertion,
        idp_signer,
        XmlDigestAlgorithm::Sha384,
        &Saml2Limits::default(),
    )
    .unwrap()
}

#[test]
fn rcx01_outbound_str_emits_security_token_reference_not_x509data() {
    let (signer, cert_der) = make_cert_signer("str-outbound.example", 401);
    let trust = PinnedCertificateTrustPolicy::new(vec![cert_der.clone()]);
    let wsa = WsAddressingHeaders {
        action: Some("urn:example:Ping".to_owned()),
        to: Some("https://peer.example.org/soap".to_owned()),
        message_id: Some("urn:uuid:11111111-1111-4111-8111-111111111111".to_owned()),
        ..WsAddressingHeaders::default()
    };

    let protected = WsSecuritySoapProtector::protect(
        "<Ping xmlns=\"urn:example\"/>",
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa,
            created_unix: NOW - 5,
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
    let wire = std::str::from_utf8(protected.as_slice()).unwrap();
    assert!(wire.contains("<ds:KeyInfo><wsse:SecurityTokenReference"));
    assert!(wire.contains("URI=\"#_bst-1\""));
    assert!(!wire.contains("<ds:X509Data>"));

    let validated = WsSecuritySoapProtector::validate(
        protected.as_slice(),
        &WsSecurityValidateRequest::new(&WsSecuritySoapProfile::soap12_signed_v1(), &trust, NOW),
    )
    .unwrap();
    assert_eq!(
        validated.signer_certificate_der.as_deref(),
        Some(cert_der.as_slice())
    );
}

#[tokio::test]
async fn rcx05_soap12_signature_placement_multisig_xua_only_roles_and_async() {
    let (soap_signer, soap_cert) = make_cert_signer("soap.example", 501);
    let (idp_signer, idp_cert) = make_cert_signer("idp.example", 502);
    let soap_trust = PinnedCertificateTrustPolicy::new(vec![soap_cert]);
    let idp_trust = PinnedCertificateTrustPolicy::new(vec![idp_cert]);

    let saml_buf = build_signed_xua_assertion("_rcx05_asrt_1", &idp_signer);
    let saml_str = std::str::from_utf8(saml_buf.as_slice()).unwrap();

    // 1. protect_soap_envelope places <ds:Signature> INSIDE <wsse:Security> (before </wsse:Security>
    //    and BEFORE <s:Body>), and validate_soap_envelope validates BOTH outer sig + embedded SAML!
    let wsa = WsAddressingHeaders {
        action: Some("urn:ihe:iti:2007:CrossGatewayQuery".to_owned()),
        to: Some("https://qhin-b.example.org/xca".to_owned()),
        message_id: Some("urn:uuid:22222222-2222-4222-8222-222222222222".to_owned()),
        ..WsAddressingHeaders::default()
    };
    let protected = protect_soap_envelope(
        "<AdhocQueryRequest xmlns=\"urn:oasis:names:tc:ebxml-regrep:xsd:query:3.0\"/>",
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa,
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            embedded_saml_assertion_xml: Some(saml_str),
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let wire = std::str::from_utf8(protected.as_slice()).unwrap();
    let pos_sec_end = wire.find("</wsse:Security>").unwrap();
    let pos_body = wire.find("<s:Body").unwrap();
    assert!(wire[..pos_sec_end].contains("<ds:Signature"));
    assert!(pos_sec_end < pos_body);
    assert!(!wire[pos_body..].contains("<ds:Signature"));

    let ctx = validate_soap_envelope(
        protected.as_slice(),
        &SoapValidationOptions {
            profile: &WsSecuritySoapProfile::soap12_signed_v1(),
            signer_trust_policy: &soap_trust,
            decryption_resolver: None,
            replay_cache: None,
            xua_trust_policy: Some(&idp_trust),
            xua_options: Some(&Saml2VerificationOptions {
                evaluation_time_unix: NOW,
                ..Saml2VerificationOptions::default()
            }),
            now_unix: NOW,
        },
    )
    .unwrap();
    assert_eq!(
        ctx.verified_xua_assertion_id.as_deref(),
        Some("_rcx05_asrt_1")
    );

    // 2. XUA-only mode (mTLS + signed <saml:Assertion>, NO outer SOAP signature) + multi-role headers
    let xua_only_env = format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:a="{WSA_NS}" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
  <s:Header>
    <a:Action s:mustUnderstand="1">urn:ihe:iti:2007:CrossGatewayQuery</a:Action>
    <a:MessageID>urn:uuid:33333333-3333-4333-8333-333333333333</a:MessageID>
    <wsse:Security s:role="urn:example:intermediary"><wsse:UsernameToken/></wsse:Security>
    <wsse:Security s:mustUnderstand="1">{saml_str}</wsse:Security>
  </s:Header>
  <s:Body><Query xmlns="urn:ihe"/></s:Body>
</s:Envelope>"#
    );
    let xua_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://qhin-b.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations::default(),
        ..XuaSamlValidationOptions::default()
    };
    let prof = WsSecuritySoapProfile::soap12_signed_v1();
    let mut xua_req = WsSecurityValidateRequest::new(&prof, &soap_trust, NOW);
    xua_req.require_message_signature = false;
    xua_req.require_timestamp = false;
    xua_req.require_wsa_action_signed = false;
    xua_req.xua_trust_policy = Some(&idp_trust);
    xua_req.xua_options = Some(&xua_opts);

    let xua_val = WsSecuritySoapProtector::validate(xua_only_env.as_bytes(), &xua_req).unwrap();
    assert!(xua_val.signature_algorithm.is_none());
    assert!(!xua_val.context.soap_body_is_protected);
    assert_eq!(
        xua_val.context.verified_xua_assertion_id.as_deref(),
        Some("_rcx05_asrt_1")
    );
    assert!(xua_val.validated_xua.is_some());

    // Negative: XUA-only mode WITHOUT xua_trust_policy configured MUST fail closed!
    let mut bad_unsigned = WsSecurityValidateRequest::new(&prof, &soap_trust, NOW);
    bad_unsigned.require_message_signature = false;
    bad_unsigned.require_timestamp = false;
    assert_eq!(
        WsSecuritySoapProtector::validate(xua_only_env.as_bytes(), &bad_unsigned)
            .unwrap_err()
            .code,
        "CXML_WSSEC_XUA_REQUIRED_WHEN_UNSIGNED"
    );

    // Negative: duplicate same-role <wsse:Security> header rejected
    let dup_role_env = format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:a="{WSA_NS}" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
  <s:Header>
    <a:Action>urn:test:A</a:Action>
    <wsse:Security>{saml_str}</wsse:Security>
    <wsse:Security/>
  </s:Header>
  <s:Body><Query/></s:Body>
</s:Envelope>"#
    );
    assert_eq!(
        WsSecuritySoapProtector::validate(dup_role_env.as_bytes(), &xua_req)
            .unwrap_err()
            .code,
        "CXML_WSSEC_DUPLICATE_SECURITY_HEADER"
    );

    // 3. Async protect_async + validate_async with XmlAsyncReplayCache
    let async_env = WsSecuritySoapProtector::protect_async(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Ping xmlns=\"urn:example\"/>",
        &WsSecurityAsyncProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &WsAddressingHeaders {
                action: Some("urn:example:Async".to_owned()),
                message_id: Some("urn:uuid:44444444-4444-4444-8444-444444444444".to_owned()),
                ..WsAddressingHeaders::default()
            },
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: true,
            embedded_saml_assertion_xml: None,
            sign_embedded_saml_assertion_id: None,
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .await
    .unwrap();
    let async_cache = AsyncReplayAdapter(BoundedXmlReplayCache::new(64));
    let vreq = WsSecurityValidateRequest::new(&prof, &soap_trust, NOW);
    let ok_async =
        WsSecuritySoapProtector::validate_async(async_env.as_slice(), &vreq, Some(&async_cache))
            .await
            .unwrap();
    assert!(ok_async.signature_algorithm.is_some());
    // Second attempt is rejected as replay
    assert_eq!(
        WsSecuritySoapProtector::validate_async(async_env.as_slice(), &vreq, Some(&async_cache))
            .await
            .unwrap_err()
            .kind,
        SoapSecurityFailureKind::ReplayDetected
    );
}

#[tokio::test]
async fn rcx06_rcx07_rcx08_fault_parser_wsa_from_http_action_and_strip_xml_decl() {
    // 1. RCX-06: SoapFault serialize -> parse_soap_fault & parse_soap_fault_from_body round-trip
    let original = SoapFault::message_addressing_header_required(
        QName::new(WSA_NS, "Action"),
        "missing required Action",
    )
    .with_reason_lang("en-US")
    .with_node("https://qhin.example.org/node")
    .with_role("http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver")
    .with_detail("extra detail text")
    .with_not_understood(vec![QName::new("urn:custom", "HeaderX")]);

    let xml = original.to_xml();
    let parsed = parse_soap_fault(&xml, &SoapQuotas::default()).unwrap();
    assert_eq!(parsed.code, FaultCode::Sender);
    assert_eq!(
        parsed.subcode,
        Some(Subcode::new(WSA_NS, "MessageAddressingHeaderRequired"))
    );
    assert_eq!(parsed.reason, "missing required Action");
    assert_eq!(parsed.reason_lang(), "en-US");
    assert_eq!(parsed.node(), Some("https://qhin.example.org/node"));
    assert_eq!(
        parsed.problem_header_qname(),
        Some(&QName::new(WSA_NS, "Action"))
    );
    assert_eq!(parsed.detail(), Some("extra detail text"));
    assert_eq!(
        parsed.not_understood,
        vec![QName::new("urn:custom", "HeaderX")]
    );

    let action_fault = SoapFault::action_not_supported("urn:missing:Act");
    let parsed_action = parse_soap_fault(&action_fault.to_xml(), &SoapQuotas::default()).unwrap();
    assert_eq!(parsed_action.problem_action(), Some("urn:missing:Act"));

    // Fault body parsed directly
    let body_only = br#"<s:Fault xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en">boom</s:Text></s:Reason></s:Fault>"#;
    let from_body = parse_soap_fault_from_body(body_only, &SoapQuotas::default()).unwrap();
    assert_eq!(from_body.code, FaultCode::Receiver);
    assert_eq!(from_body.reason, "boom");

    // 2. RCX-06: SOAP 1.2 Fault response omitting wsa:Action & wsa:MessageID accepted by default
    let fault_env_no_wsa = original.to_xml();
    let parsed_env =
        parse_pipeline_envelope(&fault_env_no_wsa, &SoapEnvelopeConfig::default()).unwrap();
    assert!(parsed_env.is_fault());
    assert!(parsed_env.wsa.action.is_empty());
    assert!(parsed_env.wsa.message_id.is_empty());
    // And rejected when allow_missing_wsa_on_fault is false
    let strict_cfg = SoapEnvelopeConfig {
        allow_missing_wsa_on_fault: false,
        ..SoapEnvelopeConfig::default()
    };
    assert!(parse_pipeline_envelope(&fault_env_no_wsa, &strict_cfg).is_err());

    // 3. RCX-07: wsa:From, ReferenceParameters, Metadata, wsa:To s:mustUnderstand="1"
    let wsa = PipelineWsa::new(
        "urn:ihe:iti:2007:CrossGatewayQuery",
        "urn:uuid:55555555-5555-4555-8555-555555555555",
    )
    .with_to("https://qhin-b.example.org/iti38")
    .with_to_must_understand(true)
    .with_from(
        EndpointReference::new("https://qhin-a.example.org")
            .with_reference_parameters(r#"<c:Ref xmlns:c="urn:c">99</c:Ref>"#)
            .with_metadata(r#"<m:Meta xmlns:m="urn:m">v1</m:Meta>"#),
    );
    // RCX-08: Leading BOM + <?xml ...?> stripped inside build_soap_envelope
    let body_with_bom_and_decl =
        "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Query xmlns=\"urn:ihe\"/>";
    let built = build_soap_envelope(&wsa, body_with_bom_and_decl.as_bytes());
    let built_str = std::str::from_utf8(&built).unwrap();
    assert_eq!(built_str.matches("<?xml").count(), 1);
    assert!(built_str.contains("<wsa:To s:mustUnderstand=\"1\">"));
    assert!(built_str.contains("<wsa:From>"));
    assert!(built_str.contains("<wsa:ReferenceParameters>"));
    assert!(built_str.contains("<wsa:Metadata>"));

    let reparsed = parse_pipeline_envelope(&built, &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(reparsed.wsa, wsa);
    assert_eq!(reparsed.body_xml.as_ref(), b"<Query xmlns=\"urn:ihe\"/>");

    // strip_xml_decl utility checks
    assert_eq!(
        strip_xml_decl(b"\xEF\xBB\xBF<?xml version=\"1.0\"?><A/>"),
        b"<A/>"
    );
    assert_eq!(strip_xml_decl_str("  <A/>"), "  <A/>");

    // 4. RCX-07: HTTP Content-Type action mismatch rejected by SoapEnvelopeAndWsaLayer
    let svc = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults())
        .service(tower::service_fn(|_req: Request<()>| async move {
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Bytes::from_static(b"<ok/>"))
                    .unwrap(),
            )
        }));
    let mut mismatch_req = Request::new(());
    mismatch_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built.clone(),
        attachments: Vec::new(),
        content_type: format!("{SOAP_1_2_CONTENT_TYPE}; action=\"urn:wrong:Action\""),
    });
    let mismatch_resp = svc.clone().oneshot(mismatch_req).await.unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);
    let mismatch_fault = parse_soap_fault(mismatch_resp.body(), &SoapQuotas::default()).unwrap();
    assert_eq!(
        mismatch_fault.subcode,
        Some(Subcode::new(WSA_NS, "InvalidAddressingHeader"))
    );

    // Matching MTOM start-info action passes
    let mut match_req = Request::new(());
    match_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built.clone(),
        attachments: Vec::new(),
        content_type: "multipart/related; type=\"application/xop+xml\"; boundary=\"b\"; start=\"<r>\"; start-info=\"application/soap+xml; action=\\\"urn:ihe:iti:2007:CrossGatewayQuery\\\"\"".to_owned(),
    });
    let match_resp = svc.clone().oneshot(match_req).await.unwrap();
    assert_eq!(match_resp.status(), StatusCode::OK);

    // Matching top-level multipart/related action (no start-info action) passes
    let mut top_action_req = Request::new(());
    top_action_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built.clone(),
        attachments: Vec::new(),
        content_type: "multipart/related; type=\"application/xop+xml\"; boundary=\"b\"; start=\"<r>\"; start-info=\"application/soap+xml\"; action=\"urn:ihe:iti:2007:CrossGatewayQuery\"".to_owned(),
    });
    let top_action_resp = svc.clone().oneshot(top_action_req).await.unwrap();
    assert_eq!(top_action_resp.status(), StatusCode::OK);

    // Matching top-level AND start-info action passes
    let mut both_match_req = Request::new(());
    both_match_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built.clone(),
        attachments: Vec::new(),
        content_type: "multipart/related; type=\"application/xop+xml\"; boundary=\"b\"; start=\"<r>\"; action=\"urn:ihe:iti:2007:CrossGatewayQuery\"; start-info=\"application/soap+xml; action=\\\"urn:ihe:iti:2007:CrossGatewayQuery\\\"\"".to_owned(),
    });
    let both_match_resp = svc.clone().oneshot(both_match_req).await.unwrap();
    assert_eq!(both_match_resp.status(), StatusCode::OK);

    // Mismatched top-level multipart/related action fails with InvalidAddressingHeader
    let mut top_mismatch_req = Request::new(());
    top_mismatch_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built.clone(),
        attachments: Vec::new(),
        content_type: "multipart/related; type=\"application/xop+xml\"; boundary=\"b\"; start=\"<r>\"; start-info=\"application/soap+xml\"; action=\"urn:wrong:TopAction\"".to_owned(),
    });
    let top_mismatch_resp = svc.clone().oneshot(top_mismatch_req).await.unwrap();
    assert_eq!(top_mismatch_resp.status(), StatusCode::BAD_REQUEST);
    let top_mismatch_fault =
        parse_soap_fault(top_mismatch_resp.body(), &SoapQuotas::default()).unwrap();
    assert_eq!(
        top_mismatch_fault.subcode,
        Some(Subcode::new(WSA_NS, "InvalidAddressingHeader"))
    );

    // Conflicting top-level action vs start-info action fails closed even when one matches wsa:Action
    let mut conflict_req = Request::new(());
    conflict_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: built,
        attachments: Vec::new(),
        content_type: "multipart/related; type=\"application/xop+xml\"; boundary=\"b\"; start=\"<r>\"; action=\"urn:ihe:iti:2007:CrossGatewayQuery\"; start-info=\"application/soap+xml; action=\\\"urn:attacker:OtherAction\\\"\"".to_owned(),
    });
    let conflict_resp = svc.oneshot(conflict_req).await.unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::BAD_REQUEST);
    let conflict_fault = parse_soap_fault(conflict_resp.body(), &SoapQuotas::default()).unwrap();
    assert_eq!(conflict_fault.code, FaultCode::Sender);
    assert_eq!(
        conflict_fault.subcode,
        Some(Subcode::new(WSA_NS, "InvalidAddressingHeader"))
    );

    // 5. RCX-06: Top-level envelope.rs honors s:role=".../none" and rejects duplicate wsa:Action
    let role_none_xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}"><s:Header><wsa:Action>urn:a</wsa:Action><x:Unknown xmlns:x="urn:x" s:mustUnderstand="1" s:role="{SOAP_1_2_ROLE_NONE}"/></s:Header><s:Body/></s:Envelope>"#
    );
    assert!(
        parse_soap_envelope(
            role_none_xml.as_bytes(),
            false,
            false,
            &[],
            &SoapEnvelopeLimits::default()
        )
        .is_ok()
    );
    let dup_wsa_xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}"><s:Header><wsa:Action>urn:a</wsa:Action><wsa:Action>urn:b</wsa:Action></s:Header><s:Body/></s:Envelope>"#
    );
    assert_eq!(
        parse_soap_envelope(
            dup_wsa_xml.as_bytes(),
            false,
            false,
            &[],
            &SoapEnvelopeLimits::default()
        )
        .unwrap_err()
        .code,
        "CXML_WSA_DUPLICATE_HEADER"
    );
}

#[tokio::test]
async fn rcx11_xua_preserves_multi_value_coded_attributes_and_supports_async_replay() {
    let (idp_signer, _) = make_cert_signer("xua-idp.example", 601);
    let trust = StaticPublicKeyTrustPolicy::new(vec![idp_signer.public_key()]);
    let saml_buf = build_signed_xua_assertion("_rcx11_asrt_1", &idp_signer);

    let opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://qhin-b.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations::default(),
        ..XuaSamlValidationOptions::default()
    };
    let async_cache = AsyncReplayAdapter(BoundedXmlReplayCache::new(64));
    let val = XuaSamlAssertionValidator::validate_async(
        saml_buf.as_slice(),
        &trust,
        &XuaProofOfPossession::default(),
        Some(&async_cache),
        None,
        &opts,
    )
    .await
    .unwrap();

    // Multi-value PurposeOfUse preserved with full codeSystem/codeSystemName/displayName
    let pous = val.purposes_of_use();
    assert_eq!(pous.len(), 2);
    assert_eq!(pous[0].code, "T-GOVDTRM-SSD");
    assert_eq!(
        pous[0].code_system.as_deref(),
        Some("2.16.840.1.113883.3.7204.1")
    );
    assert_eq!(pous[0].code_system_name.as_deref(), Some("TEFCA"));
    assert_eq!(
        pous[0].display_name.as_deref(),
        Some("Social Security Determination")
    );
    assert_eq!(pous[1].code, "T-GOVDTRM-ACP");

    let roles = val.roles();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].code, "221111");
    assert_eq!(roles[0].code_system_name.as_deref(), Some("SNOMED CT"));
    assert_eq!(roles[0].display_name.as_deref(), Some("Physician"));

    // Replay rejected via async cache
    assert_eq!(
        XuaSamlAssertionValidator::validate_async(
            saml_buf.as_slice(),
            &trust,
            &XuaProofOfPossession::default(),
            Some(&async_cache),
            None,
            &opts,
        )
        .await
        .unwrap_err()
        .kind,
        SoapSecurityFailureKind::ReplayDetected
    );
}

#[derive(Debug)]
struct PanickingSoapAuditSink;

impl corexml_soap::SoapSecurityAuditSink for PanickingSoapAuditSink {
    #[allow(clippy::panic)]
    fn record(&self, _event: &corexml_soap::SoapSecurityAuditEvent) {
        panic!("simulated audit sink panic must be isolated");
    }
}

#[tokio::test]
async fn parity_1523_and_1522_combined_soap_xua_replay_ordering_and_audit_isolation() {
    let (soap_signer, soap_cert) = make_cert_signer("soap-1523.example", 701);
    let (idp_signer, _) = make_cert_signer("idp-1523.example", 702);
    let (rogue_idp, _) = make_cert_signer("rogue-idp-1523.example", 703);

    let soap_trust = PinnedCertificateTrustPolicy::new(vec![soap_cert]);
    let idp_trust = StaticPublicKeyTrustPolicy::new(vec![idp_signer.public_key()]);
    let profile = WsSecuritySoapProfile::soap12_signed_v1();

    let wsa_msg1 = WsAddressingHeaders {
        action: Some("urn:parity:1523".to_owned()),
        to: Some("https://peer.example/soap".to_owned()),
        message_id: Some("urn:uuid:parity-1523-msg-1".to_owned()),
        ..WsAddressingHeaders::default()
    };
    let bad_saml = build_signed_xua_assertion("_p1523_bad_asrt", &rogue_idp);
    let good_saml = build_signed_xua_assertion("_p1523_good_asrt", &idp_signer);

    let env_bad_xua = WsSecuritySoapProtector::protect(
        "<Ping/>",
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa_msg1,
            created_unix: NOW,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: false,
            embedded_saml_assertion_xml: Some(std::str::from_utf8(bad_saml.as_slice()).unwrap()),
            sign_embedded_saml_assertion_id: None,
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();

    let env_good_same_mid = WsSecuritySoapProtector::protect(
        "<Ping/>",
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa_msg1,
            created_unix: NOW,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: false,
            embedded_saml_assertion_xml: Some(std::str::from_utf8(good_saml.as_slice()).unwrap()),
            sign_embedded_saml_assertion_id: None,
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();

    let xua_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://qhin-b.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations::default(),
        ..XuaSamlValidationOptions::default()
    };

    // 1. Valid outer SOAP + untrusted XUA fails AND must NOT burn SOAP MessageID (sync & async).
    let sync_cache = corexml_soap::InMemorySoapReplayCache::new(64);
    let panic_sink = PanickingSoapAuditSink;
    let mut vreq = WsSecurityValidateRequest::new(&profile, &soap_trust, NOW);
    vreq.replay_cache = Some(&sync_cache);
    vreq.audit_sink = Some(&panic_sink);
    vreq.xua_trust_policy = Some(&idp_trust);
    vreq.xua_options = Some(&xua_opts);

    assert!(WsSecuritySoapProtector::validate(env_bad_xua.as_slice(), &vreq).is_err());
    // Retry with the exact same SOAP MessageID + valid XUA must SUCCEED (and panicking sink isolated)!
    let ok = WsSecuritySoapProtector::validate(env_good_same_mid.as_slice(), &vreq).unwrap();
    assert_eq!(
        ok.context.verified_xua_assertion_id.as_deref(),
        Some("_p1523_good_asrt")
    );

    // 2. Replayed outer SOAP MessageID + FRESH valid XUA fails with ReplayDetected AND must NOT
    //    burn the fresh XUA Assertion/@ID!
    let fresh_saml = build_signed_xua_assertion("_p1523_fresh_asrt", &idp_signer);
    let env_replayed_mid_fresh_xua = WsSecuritySoapProtector::protect(
        "<Ping/>",
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa_msg1, // already burned above!
            created_unix: NOW,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: false,
            embedded_saml_assertion_xml: Some(std::str::from_utf8(fresh_saml.as_slice()).unwrap()),
            sign_embedded_saml_assertion_id: None,
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    assert_eq!(
        WsSecuritySoapProtector::validate(env_replayed_mid_fresh_xua.as_slice(), &vreq)
            .unwrap_err()
            .kind,
        SoapSecurityFailureKind::ReplayDetected
    );

    // Now send that SAME fresh XUA assertion inside a fresh SOAP MessageID -> MUST SUCCEED!
    let wsa_msg2 = WsAddressingHeaders {
        message_id: Some("urn:uuid:parity-1523-msg-2".to_owned()),
        ..wsa_msg1.clone()
    };
    let env_fresh_mid_same_fresh_xua = WsSecuritySoapProtector::protect(
        "<Ping/>",
        &WsSecurityProtectRequest {
            version: SoapVersion::Soap12,
            addressing: &wsa_msg2,
            created_unix: NOW,
            expires_unix: NOW + 300,
            sign_wsa_headers: true,
            sign_str_token_reference: false,
            embedded_saml_assertion_xml: Some(std::str::from_utf8(fresh_saml.as_slice()).unwrap()),
            sign_embedded_saml_assertion_id: None,
            signer: &soap_signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )
    .unwrap();
    let ok2 =
        WsSecuritySoapProtector::validate(env_fresh_mid_same_fresh_xua.as_slice(), &vreq).unwrap();
    assert_eq!(
        ok2.context.verified_xua_assertion_id.as_deref(),
        Some("_p1523_fresh_asrt")
    );

    // 3. Same guarantee on validate_async with XmlAsyncReplayCache.
    let async_cache = AsyncReplayAdapter(BoundedXmlReplayCache::new(64));
    let mut async_req = WsSecurityValidateRequest::new(&profile, &soap_trust, NOW);
    async_req.audit_sink = Some(&panic_sink);
    async_req.xua_trust_policy = Some(&idp_trust);
    async_req.xua_options = Some(&xua_opts);
    assert!(
        WsSecuritySoapProtector::validate_async(
            env_bad_xua.as_slice(),
            &async_req,
            Some(&async_cache)
        )
        .await
        .is_err()
    );
    assert!(
        WsSecuritySoapProtector::validate_async(
            env_good_same_mid.as_slice(),
            &async_req,
            Some(&async_cache)
        )
        .await
        .is_ok()
    );
    assert_eq!(
        WsSecuritySoapProtector::validate_async(
            env_replayed_mid_fresh_xua.as_slice(),
            &async_req,
            Some(&async_cache)
        )
        .await
        .unwrap_err()
        .kind,
        SoapSecurityFailureKind::ReplayDetected
    );
    assert!(
        WsSecuritySoapProtector::validate_async(
            env_fresh_mid_same_fresh_xua.as_slice(),
            &async_req,
            Some(&async_cache)
        )
        .await
        .is_ok()
    );

    // 4. Standalone XUA required-attribute failure must NOT burn Assertion/@ID!
    let strict_xua_opts = XuaSamlValidationOptions {
        valid_issuers: vec!["https://idp.example.org".to_owned()],
        valid_audiences: vec!["https://qhin-b.example.org/xca".to_owned()],
        evaluation_time_unix: NOW,
        allowed_confirmations: XuaAllowedConfirmations::default(),
        required_xspa_attributes: vec!["urn:missing:attr".to_owned()],
        ..XuaSamlValidationOptions::default()
    };
    let standalone_cache = corexml_soap::InMemorySoapReplayCache::new(64);
    assert_eq!(
        XuaSamlAssertionValidator::validate(
            good_saml.as_slice(),
            &idp_trust,
            &XuaProofOfPossession::default(),
            Some(&standalone_cache),
            Some(&panic_sink),
            &strict_xua_opts,
        )
        .unwrap_err()
        .code,
        "CXML_XUA_MISSING_REQUIRED_ATTR"
    );
    // Retrying with matching options succeeds because the assertion ID was NOT burned!
    assert!(
        XuaSamlAssertionValidator::validate(
            good_saml.as_slice(),
            &idp_trust,
            &XuaProofOfPossession::default(),
            Some(&standalone_cache),
            Some(&panic_sink),
            &xua_opts,
        )
        .is_ok()
    );
}

#[test]
fn validate_request_with_replay_cache_binds_cache_and_strict_defaults() {
    let profile = WsSecuritySoapProfile::soap12_signed_v1();
    let trust = PinnedCertificateTrustPolicy::new(vec![]);
    let cache = corexml_soap::InMemorySoapReplayCache::new(32);
    let req = WsSecurityValidateRequest::with_replay_cache(&profile, &trust, &cache, 1_750_000_000);
    assert!(req.replay_cache.is_some());
    assert!(req.require_message_signature);
    assert!(req.require_timestamp);
    assert!(req.require_wsa_action_signed);
    assert_eq!(req.now_unix, 1_750_000_000);
}
