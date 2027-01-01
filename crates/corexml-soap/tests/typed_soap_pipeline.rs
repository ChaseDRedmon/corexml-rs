//! Integration tests for SOAP 1.2 envelope codec, WS-Addressing 1.0, and the Layer 3–5 pipeline.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use corexml_http::streaming_mtom::{
    AttachmentHandle, FramedSoapMessage, InMemoryAttachmentStore, MtomQuotas, OutboundPart,
    OutboundPartSource, parse_mtom_body,
};
use corexml_soap::pipeline::{
    AuthVerification, BoxFuture, EndpointReference, ExchangeMode, FaultCode, ParsedSoapRequest,
    QName, RelatesTo, SOAP_1_1_ENV_NS, SOAP_1_2_CONTENT_TYPE, SOAP_1_2_ENV_NS, SOAP_1_2_ROLE_NEXT,
    SOAP_1_2_ROLE_NONE, SecurityEnforcementLayer, SoapAuthenticator, SoapEnvelopeAndWsaLayer,
    SoapEnvelopeConfig, SoapFault, SoapQuotas, SoapResponse, SoapResponseBody, Subcode,
    WSA_ANONYMOUS_URI, WSA_DEFAULT_REPLY_RELATIONSHIP, WSA_NONE_URI, WSA_NS, WSSE_NS,
    WsAddressingHeaders, WsaActionRouter, build_soap_envelope, parse_soap_envelope,
};
use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::{ServiceBuilder, ServiceExt};

const ACTION_ITI55: &str = "urn:ihe:iti:2009:CrossGatewayPatientDiscovery";
const ACTION_ITI55_RESP: &str = "urn:ihe:iti:2009:CrossGatewayPatientDiscoveryResponse";
const MSG_ID_1: &str = "urn:uuid:550e8400-e29b-41d4-a716-446655440000";
const MSG_ID_2: &str = "urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8";

fn sample_envelope(extra_headers: &str, body_inner: &str) -> Bytes {
    Bytes::from(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header>
    <wsa:Action s:mustUnderstand="1">{ACTION_ITI55}</wsa:Action>
    <wsa:MessageID>{MSG_ID_1}</wsa:MessageID>
    <wsa:To>https://qhin-b.example.org/iti55</wsa:To>
    {extra_headers}
  </s:Header>
  <s:Body>{body_inner}</s:Body>
</s:Envelope>"#
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FakePeer {
    hcid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FakeAuth {
    subject: String,
}

#[derive(Debug)]
struct StaticAuthenticator {
    understood: Vec<QName>,
    reject_with: Option<SoapFault>,
}

impl SoapAuthenticator<FakePeer, FakeAuth> for StaticAuthenticator {
    fn authenticate<'a>(
        &'a self,
        peer: &'a FakePeer,
        _parsed: &'a ParsedSoapRequest,
    ) -> BoxFuture<'a, Result<AuthVerification<FakeAuth>, SoapFault>> {
        let understood = self.understood.clone();
        let reject = self.reject_with.clone();
        let subject = format!("peer:{}", peer.hcid);
        Box::pin(async move {
            if let Some(fault) = reject {
                return Err(fault);
            }
            Ok(AuthVerification {
                context: FakeAuth { subject },
                understood_headers: understood,
            })
        })
    }
}

async fn collect_body_bytes(body: SoapResponseBody) -> Bytes {
    body.collect().await.unwrap().to_bytes()
}

#[test]
fn parses_valid_soap_1_2_with_various_prefixes_and_default_ns() {
    let xml_env_prefix = format!(
        r#"<env:Envelope xmlns:env="{SOAP_1_2_ENV_NS}" xmlns:a="{WSA_NS}">
  <env:Header>
    <a:Action env:mustUnderstand="true">{ACTION_ITI55}</a:Action>
    <a:MessageID>{MSG_ID_1}</a:MessageID>
  </env:Header>
  <env:Body><Ping/></env:Body>
</env:Envelope>"#
    );
    let parsed =
        parse_soap_envelope(&Bytes::from(xml_env_prefix), &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(parsed.wsa.action, ACTION_ITI55);
    assert_eq!(parsed.wsa.message_id, MSG_ID_1);
    assert_eq!(parsed.body_xml.as_ref(), b"<Ping/>");
    assert_eq!(parsed.header_blocks.len(), 2);
    assert!(parsed.header_blocks[0].must_understand);
    assert!(!parsed.header_blocks[1].must_understand);

    let xml_default_ns = format!(
        r#"<Envelope xmlns="{SOAP_1_2_ENV_NS}" xmlns:soap="{SOAP_1_2_ENV_NS}">
  <Header>
    <Action xmlns="{WSA_NS}" soap:mustUnderstand="1">{ACTION_ITI55}</Action>
    <MessageID xmlns="{WSA_NS}">{MSG_ID_2}</MessageID>
  </Header>
  <Body/>
</Envelope>"#
    );
    let parsed2 =
        parse_soap_envelope(&Bytes::from(xml_default_ns), &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(parsed2.wsa.action, ACTION_ITI55);
    assert_eq!(parsed2.wsa.message_id, MSG_ID_2);
    assert!(parsed2.body_xml.is_empty());
}

#[test]
fn preserves_raw_header_and_body_bytes_including_entities() {
    let body_inner =
        "\n    <ns:Payload xmlns:ns=\"urn:test\">&lt;ok&amp;&#x31;&gt;</ns:Payload>\n  ";
    let custom_hdr = r#"<c:Trace xmlns:c="urn:example:trace" attr="v"/>"#;
    let env = sample_envelope(custom_hdr, body_inner);
    let parsed = parse_soap_envelope(&env, &SoapEnvelopeConfig::default()).unwrap();

    assert_eq!(parsed.body_xml.as_ref(), body_inner.as_bytes());
    let trace = parsed
        .header_blocks
        .iter()
        .find(|h| h.local_name == "Trace")
        .unwrap();
    assert_eq!(trace.namespace, "urn:example:trace");
    assert_eq!(trace.raw_xml.as_ref(), custom_hdr.as_bytes());
    assert!(!trace.must_understand);
}

#[test]
fn rejects_soap_1_1_and_wrong_namespace_with_version_mismatch() {
    let soap_11 = Bytes::from(format!(
        r#"<soap:Envelope xmlns:soap="{SOAP_1_1_ENV_NS}">
  <soap:Body><Foo/></soap:Body>
</soap:Envelope>"#
    ));
    let fault = parse_soap_envelope(&soap_11, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(fault.code, FaultCode::VersionMismatch);
    assert_eq!(fault.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
    let fault_xml = fault.to_xml_string();
    assert!(fault_xml.contains("<s:Upgrade>"));
    assert!(fault_xml.contains("s:SupportedEnvelope"));

    let wrong_ns = Bytes::from(r#"<s:Envelope xmlns:s="urn:bogus"><s:Body/></s:Envelope>"#);
    let fault2 = parse_soap_envelope(&wrong_ns, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(fault2.code, FaultCode::VersionMismatch);

    let wrong_local = Bytes::from(format!(
        r#"<s:NotEnvelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:NotEnvelope>"#
    ));
    let fault3 = parse_soap_envelope(&wrong_local, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(fault3.code, FaultCode::Sender);
}

#[test]
fn rejects_dtd_entities_pis_and_non_utf8_encoding() {
    let cases = vec![
        format!(
            r#"<!DOCTYPE s:Envelope><s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:Envelope>"#
        ),
        format!(
            r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body>&xxe;</s:Body></s:Envelope>"#
        ),
        format!(
            r#"<?target instruction?><s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Header><?evil pi?></s:Header><s:Body/></s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body><?evil pi?></s:Body></s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body>&custom;</s:Body></s:Envelope>"#
        ),
    ];

    for xml in cases {
        let err = parse_soap_envelope(&Bytes::from(xml.clone()), &SoapEnvelopeConfig::default())
            .unwrap_err();
        assert_eq!(err.code, FaultCode::Sender, "unexpected fault for {xml}");
    }

    let latin1 = Bytes::from(format!(
        r#"<?xml version="1.0" encoding="ISO-8859-1"?><s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:Envelope>"#
    ));
    let enc_err = parse_soap_envelope(&latin1, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(enc_err.code, FaultCode::DataEncodingUnknown);
}

#[test]
fn enforces_soap_quotas() {
    let env = sample_envelope("", "<A><B><C/></B></A>");

    let small_size = SoapEnvelopeConfig {
        quotas: SoapQuotas {
            max_envelope_bytes: 32,
            ..SoapQuotas::default()
        },
        ..SoapEnvelopeConfig::default()
    };
    assert_eq!(
        parse_soap_envelope(&env, &small_size).unwrap_err().code,
        FaultCode::Sender
    );

    let shallow_depth = SoapEnvelopeConfig {
        quotas: SoapQuotas {
            max_xml_depth: 4,
            ..SoapQuotas::default()
        },
        ..SoapEnvelopeConfig::default()
    };
    assert_eq!(
        parse_soap_envelope(&env, &shallow_depth).unwrap_err().code,
        FaultCode::Sender
    );

    let tight_attrs = SoapEnvelopeConfig {
        quotas: SoapQuotas {
            max_attributes_per_element: 1,
            ..SoapQuotas::default()
        },
        ..SoapEnvelopeConfig::default()
    };
    assert_eq!(
        parse_soap_envelope(&env, &tight_attrs).unwrap_err().code,
        FaultCode::Sender
    );

    let tight_headers = SoapEnvelopeConfig {
        quotas: SoapQuotas {
            max_header_blocks: 2,
            ..SoapQuotas::default()
        },
        ..SoapEnvelopeConfig::default()
    };
    assert_eq!(
        parse_soap_envelope(&env, &tight_headers).unwrap_err().code,
        FaultCode::Sender
    );
}

#[test]
fn enforces_structural_rules() {
    let cases = vec![
        format!(r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"/>"#),
        format!(r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/><s:Header/></s:Envelope>"#),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Header/><s:Header/><s:Body/></s:Envelope>"#
        ),
        format!(r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/><s:Body/></s:Envelope>"#),
        format!(r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Extra/><s:Body/></s:Envelope>"#),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Header><Unqualified/></s:Header><s:Body/></s:Envelope>"#
        ),
        format!(r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:Envelope><Extra/>"#),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Header><h:X xmlns:h="urn:h" s:mustUnderstand="yes"/></s:Header><s:Body/></s:Envelope>"#
        ),
    ];

    for xml in cases {
        let err = parse_soap_envelope(&Bytes::from(xml.clone()), &SoapEnvelopeConfig::default())
            .unwrap_err();
        assert_eq!(err.code, FaultCode::Sender, "case failed: {xml}");
    }

    let invalid_utf8 = Bytes::from_static(&[0xff, 0xfe, 0x00]);
    assert_eq!(
        parse_soap_envelope(&invalid_utf8, &SoapEnvelopeConfig::default())
            .unwrap_err()
            .code,
        FaultCode::Sender
    );
}

#[test]
fn enforces_must_understand_and_defers_wsse_security() {
    let wsse_hdr = format!(
        r#"<wsse:Security xmlns:wsse="{WSSE_NS}" s:mustUnderstand="1"><Token/></wsse:Security>"#
    );
    let parsed = parse_soap_envelope(
        &sample_envelope(&wsse_hdr, "<Ok/>"),
        &SoapEnvelopeConfig::default(),
    )
    .unwrap();
    assert_eq!(
        parsed.deferred_must_understand,
        vec![QName::wsse_security()]
    );

    let unknown_hdr = r#"<u:Custom xmlns:u="urn:example:unknown" s:mustUnderstand="1"/>"#;
    let fault = parse_soap_envelope(
        &sample_envelope(unknown_hdr, "<Ok/>"),
        &SoapEnvelopeConfig::default(),
    )
    .unwrap_err();
    assert_eq!(fault.code, FaultCode::MustUnderstand);
    assert_eq!(fault.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        fault.not_understood,
        vec![QName::new("urn:example:unknown", "Custom")]
    );
    let xml = fault.to_xml_string();
    assert!(xml.contains("s:NotUnderstood"));
    assert!(xml.contains("xmlns:ns0=\"urn:example:unknown\""));
    assert!(xml.contains("qname=\"ns0:Custom\""));

    // role=none and unhandled custom role are not enforced by this node.
    let role_none = format!(
        r#"<u:Custom xmlns:u="urn:example:unknown" s:mustUnderstand="1" s:role="{SOAP_1_2_ROLE_NONE}"/>"#
    );
    assert!(
        parse_soap_envelope(
            &sample_envelope(&role_none, "<Ok/>"),
            &SoapEnvelopeConfig::default()
        )
        .is_ok()
    );
    let role_custom = r#"<u:Custom xmlns:u="urn:example:unknown" s:mustUnderstand="1" s:role="urn:example:other-node"/>"#;
    assert!(
        parse_soap_envelope(
            &sample_envelope(role_custom, "<Ok/>"),
            &SoapEnvelopeConfig::default()
        )
        .is_ok()
    );

    // role=next IS targeted at this node.
    let role_next = format!(
        r#"<u:Custom xmlns:u="urn:example:unknown" s:mustUnderstand="true" s:role="{SOAP_1_2_ROLE_NEXT}"/>"#
    );
    let next_fault = parse_soap_envelope(
        &sample_envelope(&role_next, "<Ok/>"),
        &SoapEnvelopeConfig::default(),
    )
    .unwrap_err();
    assert_eq!(next_fault.code, FaultCode::MustUnderstand);
}

#[test]
fn parses_wsa_headers_exchange_mode_and_correlation_round_trip() {
    let extra = format!(
        r#"<wsa:ReplyTo>
             <wsa:Address>https://qhin-a.example.org/async-callback</wsa:Address>
             <wsa:ReferenceParameters><p:Id xmlns:p="urn:p">42</p:Id></wsa:ReferenceParameters>
           </wsa:ReplyTo>
           <wsa:FaultTo><wsa:Address>https://qhin-a.example.org/faults</wsa:Address></wsa:FaultTo>
           <wsa:RelatesTo>{MSG_ID_2}</wsa:RelatesTo>
           <wsa:RelatesTo RelationshipType="urn:example:rel">urn:uuid:11111111-1111-4111-8111-111111111111</wsa:RelatesTo>"#
    );
    let parsed = parse_soap_envelope(
        &sample_envelope(&extra, "<Query/>"),
        &SoapEnvelopeConfig::default(),
    )
    .unwrap();

    assert_eq!(
        parsed.wsa.exchange_mode(),
        ExchangeMode::Asynchronous {
            reply_to: EndpointReference::new("https://qhin-a.example.org/async-callback")
                .with_reference_parameters(r#"<p:Id xmlns:p="urn:p">42</p:Id>"#),
        }
    );
    assert_eq!(
        parsed.wsa.fault_to,
        Some(EndpointReference::new("https://qhin-a.example.org/faults"))
    );
    assert_eq!(parsed.wsa.relates_to.len(), 2);
    assert_eq!(
        parsed.wsa.relates_to[0].effective_relationship_type(),
        WSA_DEFAULT_REPLY_RELATIONSHIP
    );
    assert_eq!(
        parsed.wsa.relates_to[1].effective_relationship_type(),
        "urn:example:rel"
    );

    let reply_wsa = parsed.wsa.in_reply_to(ACTION_ITI55_RESP, MSG_ID_2);
    assert_eq!(reply_wsa.action, ACTION_ITI55_RESP);
    assert_eq!(reply_wsa.message_id, MSG_ID_2);
    assert_eq!(
        reply_wsa.to.as_deref(),
        Some("https://qhin-a.example.org/async-callback")
    );
    assert_eq!(reply_wsa.relates_to, vec![RelatesTo::reply(MSG_ID_1)]);

    let rebuilt = build_soap_envelope(&reply_wsa, b"<Resp/>");
    let reparsed = parse_soap_envelope(&rebuilt, &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(reparsed.wsa, reply_wsa);
    assert_eq!(reparsed.body_xml.as_ref(), b"<Resp/>");

    // Standalone WsAddressingHeaders::to_xml() round-trip inside an envelope.
    let standalone_wsa = parsed.wsa.to_xml();
    let wrapped = corexml_soap::pipeline::build_soap_envelope_with_headers(
        None,
        &[standalone_wsa.as_ref()],
        b"<Wrapped/>",
    );
    let reparsed_wrapped = parse_soap_envelope(&wrapped, &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(reparsed_wrapped.wsa, parsed.wsa);
    assert_eq!(reparsed_wrapped.body_xml.as_ref(), b"<Wrapped/>");

    // Anonymous and none EPR helpers.
    let anon = EndpointReference::anonymous();
    assert!(anon.is_anonymous());
    assert!(!anon.is_none());
    assert!(EndpointReference::new(WSA_NONE_URI).is_none());

    let sync_wsa = WsAddressingHeaders {
        action: ACTION_ITI55.to_owned(),
        message_id: MSG_ID_1.to_owned(),
        to: None,
        to_must_understand: true,
        from: None,
        reply_to: Some(EndpointReference::new(WSA_ANONYMOUS_URI)),
        relates_to: Vec::new(),
        fault_to: None,
    };
    assert_eq!(sync_wsa.exchange_mode(), ExchangeMode::Synchronous);
}

#[test]
fn emits_spec_compliant_wsa_faults() {
    let missing_action = Bytes::from(format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:MessageID>{MSG_ID_1}</wsa:MessageID></s:Header>
  <s:Body/>
</s:Envelope>"#
    ));
    let f1 = parse_soap_envelope(&missing_action, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(f1.code, FaultCode::Sender);
    assert_eq!(f1.http_status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        f1.subcode,
        Some(Subcode::new(WSA_NS, "MessageAddressingHeaderRequired"))
    );
    assert!(f1.to_xml_string().contains("wsa:ProblemHeaderQName"));

    let missing_mid = Bytes::from(format!(
        r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action></s:Header>
  <s:Body/>
</s:Envelope>"#
    ));
    let f2 = parse_soap_envelope(&missing_mid, &SoapEnvelopeConfig::default()).unwrap_err();
    assert_eq!(
        f2.subcode,
        Some(Subcode::new(WSA_NS, "MessageAddressingHeaderRequired"))
    );

    let invalid_cases = vec![
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:MessageID>not-a-uri</wsa:MessageID></s:Header>
  <s:Body/>
</s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:MessageID>urn:uuid:not-a-uuid</wsa:MessageID></s:Header>
  <s:Body/>
</s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:MessageID>{MSG_ID_1}</wsa:MessageID></s:Header>
  <s:Body/>
</s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:MessageID>{MSG_ID_1}</wsa:MessageID><wsa:ReplyTo/></s:Header>
  <s:Body/>
</s:Envelope>"#
        ),
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header><wsa:Action>{ACTION_ITI55}</wsa:Action><wsa:MessageID>{MSG_ID_1}</wsa:MessageID><wsa:ReplyTo><wsa:Address>https://a</wsa:Address><wsa:Address>https://b</wsa:Address></wsa:ReplyTo></s:Header>
  <s:Body/>
</s:Envelope>"#
        ),
    ];

    for xml in invalid_cases {
        let f = parse_soap_envelope(&Bytes::from(xml.clone()), &SoapEnvelopeConfig::default())
            .unwrap_err();
        assert_eq!(
            f.subcode,
            Some(Subcode::new(WSA_NS, "InvalidAddressingHeader")),
            "expected InvalidAddressingHeader for {xml}"
        );
    }

    let action_fault = SoapFault::action_not_supported("urn:unknown")
        .with_node("https://qhin.example.org")
        .with_role("urn:role")
        .with_reason_lang("en-US")
        .with_detail("details <escaped> & ok");
    assert_eq!(action_fault.node(), Some("https://qhin.example.org"));
    assert_eq!(action_fault.role(), Some("urn:role"));
    assert_eq!(action_fault.reason_lang(), "en-US");
    assert_eq!(action_fault.detail(), Some("details <escaped> & ok"));
    assert_eq!(action_fault.problem_action(), Some("urn:unknown"));
    let resp: http::Response<Bytes> = action_fault.into_http_response();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers()[CONTENT_TYPE], SOAP_1_2_CONTENT_TYPE);
    let body = String::from_utf8(resp.into_body().to_vec()).unwrap();
    assert!(body.contains("ActionNotSupported"));
    assert!(body.contains("wsa:ProblemAction"));
    assert!(body.contains("&lt;escaped&gt; &amp; ok"));

    // Multiple NotUnderstood QNames use distinct namespace prefixes.
    let multi_mu = SoapFault::must_understand(
        vec![
            QName::new("urn:one", "Alpha"),
            QName::new("urn:two", "Beta"),
        ],
        "unrecognized headers",
    );
    let mu_xml = multi_mu.to_xml_string();
    assert!(mu_xml.contains("xmlns:ns0=\"urn:one\""));
    assert!(mu_xml.contains("qname=\"ns0:Alpha\""));
    assert!(mu_xml.contains("xmlns:ns1=\"urn:two\""));
    assert!(mu_xml.contains("qname=\"ns1:Beta\""));
    assert_eq!(
        SoapFault::message_addressing_header_required(QName::new(WSA_NS, "Action"), "missing")
            .problem_header_qname(),
        Some(&QName::new(WSA_NS, "Action"))
    );
}

#[tokio::test]
async fn pipeline_happy_path_sync_and_async_and_mtom_response() {
    let auth = Arc::new(StaticAuthenticator {
        understood: vec![QName::wsse_security()],
        reject_with: None,
    });
    let router = WsaActionRouter::<FakePeer, FakeAuth>::new()
        .register(ACTION_ITI55, |req| async move {
            assert_eq!(req.peer().hcid, "urn:oid:2.16.840.1.113883.3.7204.1");
            assert_eq!(
                req.auth().subject,
                "peer:urn:oid:2.16.840.1.113883.3.7204.1"
            );
            assert_eq!(req.body_xml().as_ref(), b"<PatientDiscovery/>");
            let parts = req.into_parts();
            let reply_wsa = parts.wsa.in_reply_to(ACTION_ITI55_RESP, MSG_ID_2);
            match parts.wsa.exchange_mode() {
                ExchangeMode::Synchronous => {
                    assert_eq!(parts.attachments.len(), 1);
                    Ok(SoapResponse::envelope(build_soap_envelope(
                        &reply_wsa, b"<Ack/>",
                    )))
                }
                ExchangeMode::Asynchronous { .. } => Ok(SoapResponse::accepted()),
            }
        })
        .register("urn:example:mtom-download", |req| async move {
            let reply_wsa = req.wsa().in_reply_to("urn:example:mtom-resp", MSG_ID_2);
            let envelope_xml = build_soap_envelope(&reply_wsa, b"<Doc/>");
            let payload = Bytes::from_static(b"clinical-pdf-bytes");
            let reader = Box::new(std::io::Cursor::new(payload));
            let part = OutboundPart {
                content_id: "doc-1@tefca".to_owned(),
                content_type: "application/pdf".to_owned(),
                source: OutboundPartSource::Direct(reader),
            };
            SoapResponse::mtom(
                "boundary-tefca-1",
                "root@tefca",
                envelope_xml,
                vec![part],
                None,
            )
            .map_err(|e| SoapFault::receiver(None, e.to_string()))
        });

    let svc = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults())
        .layer(SecurityEnforcementLayer::new(auth))
        .service(router);

    let wsse_hdr = format!(r#"<wsse:Security xmlns:wsse="{WSSE_NS}" s:mustUnderstand="1"/>"#);
    let attachment = AttachmentHandle {
        content_id: "att1@tefca".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        byte_len: 3,
        sha256: [0u8; 32],
        sha1: [0u8; 20],
        storage_key: "k1".to_owned(),
    };

    // 1. Synchronous XML response
    let mut req = Request::new(Bytes::new());
    req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:2.16.840.1.113883.3.7204.1".to_owned(),
    });
    req.extensions_mut().insert(FramedSoapMessage {
        root_xml: sample_envelope(&wsse_hdr, "<PatientDiscovery/>"),
        attachments: vec![attachment],
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let resp = svc.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], SOAP_1_2_CONTENT_TYPE);
    let resp_bytes = collect_body_bytes(resp.into_body()).await;
    let resp_parsed = parse_soap_envelope(&resp_bytes, &SoapEnvelopeConfig::default()).unwrap();
    assert_eq!(resp_parsed.wsa.action, ACTION_ITI55_RESP);
    assert_eq!(resp_parsed.body_xml.as_ref(), b"<Ack/>");

    // 2. Asynchronous 202 Accepted
    let async_hdr = format!(
        r#"{wsse_hdr}<wsa:ReplyTo><wsa:Address>https://qhin-a.example.org/cb</wsa:Address></wsa:ReplyTo>"#
    );
    let mut async_req = Request::new(Bytes::new());
    async_req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:2.16.840.1.113883.3.7204.1".to_owned(),
    });
    async_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: sample_envelope(&async_hdr, "<PatientDiscovery/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let async_resp = svc.clone().oneshot(async_req).await.unwrap();
    assert_eq!(async_resp.status(), StatusCode::ACCEPTED);
    assert!(collect_body_bytes(async_resp.into_body()).await.is_empty());

    // 3. Outbound MTOM round-trip
    let mtom_wsa = WsAddressingHeaders::new("urn:example:mtom-download", MSG_ID_1);
    let mut mtom_req = Request::new(Bytes::new());
    mtom_req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:2.16.840.1.113883.3.7204.1".to_owned(),
    });
    mtom_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: build_soap_envelope(&mtom_wsa, b"<GetDoc/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let mtom_resp = svc.oneshot(mtom_req).await.unwrap();
    assert_eq!(mtom_resp.status(), StatusCode::OK);
    let ct = mtom_resp.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(ct.starts_with("multipart/related;"));
    let store = InMemoryAttachmentStore::new();
    let framed_back = parse_mtom_body(&ct, mtom_resp.into_body(), &store, &MtomQuotas::default())
        .await
        .unwrap();
    assert_eq!(framed_back.attachments.len(), 1);
    assert_eq!(framed_back.attachments[0].content_id, "doc-1@tefca");
    assert_eq!(framed_back.attachments[0].byte_len, 18);
}

#[tokio::test]
async fn pipeline_enforces_layer_ordering_deferred_headers_and_action_dispatch() {
    let handler_called = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&handler_called);

    let router = WsaActionRouter::<FakePeer, FakeAuth>::new().register(ACTION_ITI55, move |_| {
        flag.store(true, Ordering::SeqCst);
        async move { Ok(SoapResponse::accepted()) }
    });

    // 1. Direct call to WsaActionRouter without Layer 4 fails.
    let direct_resp = router
        .clone()
        .oneshot(Request::new(Bytes::new()))
        .await
        .unwrap();
    assert_eq!(direct_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!handler_called.load(Ordering::SeqCst));

    // 2. Layer 4 rejects when deferred mustUnderstand header is NOT listed in understood_headers.
    let incomplete_auth = Arc::new(StaticAuthenticator {
        understood: Vec::new(),
        reject_with: None,
    });
    let svc_incomplete = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults())
        .layer(SecurityEnforcementLayer::new(incomplete_auth))
        .service(router.clone());

    let wsse_hdr = format!(r#"<wsse:Security xmlns:wsse="{WSSE_NS}" s:mustUnderstand="1"/>"#);
    let mut req = Request::new(Bytes::new());
    req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:1.2.3".to_owned(),
    });
    req.extensions_mut().insert(FramedSoapMessage {
        root_xml: sample_envelope(&wsse_hdr, "<Body/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let resp = svc_incomplete.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = String::from_utf8(collect_body_bytes(resp.into_body()).await.to_vec()).unwrap();
    assert!(body.contains("MustUnderstand"));
    assert!(body.contains("NotUnderstood"));
    assert!(!handler_called.load(Ordering::SeqCst));

    // 3. Layer 4 rejects when peer context is missing.
    let ok_auth = Arc::new(StaticAuthenticator {
        understood: vec![QName::wsse_security()],
        reject_with: None,
    });
    let svc_ok = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults())
        .layer(SecurityEnforcementLayer::new(ok_auth))
        .service(router.clone());

    let mut no_peer = Request::new(Bytes::new());
    no_peer.extensions_mut().insert(FramedSoapMessage {
        root_xml: sample_envelope(&wsse_hdr, "<Body/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    assert_eq!(
        svc_ok.clone().oneshot(no_peer).await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // 4. Layer 3 rejects when FramedSoapMessage is missing.
    assert_eq!(
        svc_ok
            .clone()
            .oneshot(Request::new(Bytes::new()))
            .await
            .unwrap()
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // 5. Unregistered wsa:Action returns wsa:ActionNotSupported (400).
    let unknown_wsa = WsAddressingHeaders::new("urn:example:does-not-exist", MSG_ID_1);
    let mut unknown_req = Request::new(Bytes::new());
    unknown_req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:1.2.3".to_owned(),
    });
    unknown_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: build_soap_envelope(&unknown_wsa, b"<Body/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let unknown_resp = svc_ok.oneshot(unknown_req).await.unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::BAD_REQUEST);
    let unknown_body =
        String::from_utf8(collect_body_bytes(unknown_resp.into_body()).await.to_vec()).unwrap();
    assert!(unknown_body.contains("ActionNotSupported"));
    assert!(!handler_called.load(Ordering::SeqCst));

    // 6. Custom deferred header config + authenticator returning Err(fault).
    let custom_qname = QName::new("urn:example:custom-sec", "Sig");
    let reject_auth = Arc::new(StaticAuthenticator {
        understood: vec![custom_qname.clone()],
        reject_with: Some(SoapFault::sender(None, "signature invalid")),
    });
    let svc_reject = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults().with_deferred_headers(vec![custom_qname]))
        .layer(SecurityEnforcementLayer::new(reject_auth))
        .service(router);
    let custom_hdr = r#"<cs:Sig xmlns:cs="urn:example:custom-sec" s:mustUnderstand="1"/>"#;
    let mut reject_req = Request::new(Bytes::new());
    reject_req.extensions_mut().insert(FakePeer {
        hcid: "urn:oid:1.2.3".to_owned(),
    });
    reject_req.extensions_mut().insert(FramedSoapMessage {
        root_xml: sample_envelope(custom_hdr, "<Body/>"),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    });
    let reject_resp = svc_reject.oneshot(reject_req).await.unwrap();
    assert_eq!(reject_resp.status(), StatusCode::BAD_REQUEST);
    let reject_body =
        String::from_utf8(collect_body_bytes(reject_resp.into_body()).await.to_vec()).unwrap();
    assert!(reject_body.contains("signature invalid"));
    assert!(!handler_called.load(Ordering::SeqCst));
}

#[cfg(feature = "test-utils")]
#[test]
fn parsed_soap_request_for_testing_constructor_available_under_feature() {
    let wsa = WsAddressingHeaders::new(ACTION_ITI55, MSG_ID_1);
    let req = ParsedSoapRequest::for_testing(
        wsa.clone(),
        Vec::new(),
        vec![QName::wsse_security()],
        Bytes::from_static(b"<env/>"),
        Bytes::from_static(b"<body/>"),
        Vec::new(),
        SOAP_1_2_CONTENT_TYPE.to_owned(),
    );
    assert_eq!(req.wsa(), &wsa);
    assert_eq!(req.body_xml().as_ref(), b"<body/>");
    assert_eq!(req.root_xml().as_ref(), b"<env/>");
    assert_eq!(req.content_type(), SOAP_1_2_CONTENT_TYPE);
}

#[test]
fn rejects_xml10_c0_nul_overlong_ncr_and_expanded_duplicate_attrs() {
    let cfg = SoapEnvelopeConfig::default();
    let header = format!(
        r#"<wsa:Action xmlns:wsa="{WSA_NS}">{ACTION_ITI55}</wsa:Action><wsa:MessageID xmlns:wsa="{WSA_NS}">{MSG_ID_1}</wsa:MessageID>"#
    );

    let raw_c0 = sample_envelope(&header, "<Body>\x07</Body>");
    assert!(parse_soap_envelope(&raw_c0, &cfg).is_err());

    let raw_nul = sample_envelope(&header, "<Body>\x00</Body>");
    assert!(parse_soap_envelope(&raw_nul, &cfg).is_err());

    let ncr_c0_text = sample_envelope(&header, "<Body>&#x07;</Body>");
    assert!(parse_soap_envelope(&ncr_c0_text, &cfg).is_err());

    let ncr_c0_attr = sample_envelope(&header, r#"<Body a="&#x07;"/>"#);
    assert!(parse_soap_envelope(&ncr_c0_attr, &cfg).is_err());

    let overlong_ncr = sample_envelope(&header, "<Body>&#00000000000065;</Body>");
    assert!(parse_soap_envelope(&overlong_ncr, &cfg).is_err());

    let overlong_ncr_attr = sample_envelope(&header, r#"<Body a="&#00000000000065;"/>"#);
    assert!(parse_soap_envelope(&overlong_ncr_attr, &cfg).is_err());

    let dup_expanded = sample_envelope(
        &header,
        r#"<Body xmlns:p="urn:dup" xmlns:q="urn:dup" p:id="1" q:id="2"/>"#,
    );
    assert!(parse_soap_envelope(&dup_expanded, &cfg).is_err());
}

#[tokio::test]
async fn wsa_action_router_enforces_strict_transaction_path_bindings() {
    let action_38 = "urn:ihe:iti:2007:CrossGatewayQuery";
    let action_39 = "urn:ihe:iti:2007:CrossGatewayRetrieve";
    let router = WsaActionRouter::<FakePeer, FakeAuth>::new()
        .register(action_38, move |_req| async move {
            Ok(SoapResponse::envelope_with_action(
                Bytes::from_static(b"<ok38/>"),
                action_38,
            ))
        })
        .register(action_39, move |_req| async move {
            Ok(SoapResponse::envelope_with_action(
                Bytes::from_static(b"<ok39/>"),
                action_39,
            ))
        })
        .bind_path_actions("/tefca/document-query", [action_38])
        .bind_path_actions("/tefca/document-retrieve", [action_39])
        .with_strict_paths(true);

    let svc = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::new(SoapQuotas::default()))
        .layer(SecurityEnforcementLayer::new(Arc::new(
            StaticAuthenticator {
                understood: vec![],
                reject_with: None,
            },
        )))
        .service(router);

    let build_req = |path: &str, action: &str| {
        let env = Bytes::from(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:wsa="{WSA_NS}">
  <s:Header>
    <wsa:Action s:mustUnderstand="1">{action}</wsa:Action>
    <wsa:MessageID>{MSG_ID_1}</wsa:MessageID>
  </s:Header>
  <s:Body><Ping/></s:Body>
</s:Envelope>"#
        ));
        let framed = FramedSoapMessage {
            root_xml: env,
            attachments: vec![],
            content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
        };
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
            .body(Bytes::new())
            .unwrap();
        req.extensions_mut().insert(FakePeer {
            hcid: "2.16.840.1.113883.3.7204.1.1".to_owned(),
        });
        req.extensions_mut().insert(framed);
        req
    };

    // Matching path & action succeeds.
    let ok = svc
        .clone()
        .oneshot(build_req("/tefca/document-query", action_38))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Trailing slash normalizes cleanly.
    let ok_slash = svc
        .clone()
        .oneshot(build_req("/tefca/document-retrieve/", action_39))
        .await
        .unwrap();
    assert_eq!(ok_slash.status(), StatusCode::OK);

    // ITI-39 posted to ITI-38 URL -> HTTP 400 wsa:ActionNotSupported.
    let mismatch = svc
        .clone()
        .oneshot(build_req("/tefca/document-query", action_39))
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(collect_body_bytes(mismatch.into_body()).await.to_vec()).unwrap();
    assert!(body.contains("ActionNotSupported"), "body={body}");

    // Unmapped legacy /tefca/soap -> HTTP 404.
    let not_found = svc
        .oneshot(build_req("/tefca/soap", action_38))
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn parity_1561_soap_pipeline_telemetry_tracks_ok_and_faults() {
    use corexml_soap::SoapPipelineTelemetry;
    use tower::Service;

    let before = SoapPipelineTelemetry::snapshot();
    let mut svc = ServiceBuilder::new()
        .layer(SoapEnvelopeAndWsaLayer::with_defaults())
        .service_fn(|_req: Request<Bytes>| async move {
            Ok::<_, std::convert::Infallible>(
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Bytes::from_static(b"ok"))
                    .unwrap(),
            )
        });

    // Request missing FramedSoapMessage triggers Receiver fault and increments requests_fault.
    let bad_req = Request::builder()
        .method("POST")
        .uri("/soap")
        .body(Bytes::new())
        .unwrap();
    let bad_resp = svc.ready().await.unwrap().call(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Valid framed SOAP 1.2 envelope increments requests_ok.
    let env_xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing"><s:Header><wsa:Action>urn:test:ping</wsa:Action><wsa:MessageID>{MSG_ID_1}</wsa:MessageID></s:Header><s:Body><Ping/></s:Body></s:Envelope>"#
    );
    let framed = FramedSoapMessage {
        root_xml: Bytes::from(env_xml),
        attachments: Vec::new(),
        content_type: SOAP_1_2_CONTENT_TYPE.to_owned(),
    };
    let mut ok_req = Request::builder()
        .method("POST")
        .uri("/soap")
        .body(Bytes::new())
        .unwrap();
    ok_req.extensions_mut().insert(framed);
    let ok_resp = svc.ready().await.unwrap().call(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let after = SoapPipelineTelemetry::snapshot();
    assert!(after.requests_fault > before.requests_fault);
    assert!(after.requests_ok > before.requests_ok);
}
