//! M28 (#50 & #51) regression tests for `corexml-soap`:
//! - Untrusted wire-value error scrubbing across SOAP 1.2 envelope parsing and `SoapFault`.
//! - `XmlSecurityAuditSinkAdapter` forwarding `SoapSecurityAuditEvent` into unified
//!   `corexml_crypto::XmlSecurityAuditSink`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bytes::Bytes;
use corexml_crypto::{
    CollectingXmlSecurityAuditSink, XmlAlgorithmSecurityTier, XmlSecurityFailureKind,
};
use corexml_soap::pipeline::{SOAP_1_2_ENV_NS, SoapEnvelopeConfig, SoapFault, parse_soap_envelope};
use corexml_soap::{
    SoapSecurityAuditEvent, SoapSecurityAuditSink, SoapSecurityFailureKind,
    XmlSecurityAuditSinkAdapter,
};

const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

#[test]
fn soap_envelope_parser_and_fault_never_echo_untrusted_wire_sentinels_in_reason() {
    let cfg = SoapEnvelopeConfig::default();

    let bad_envelopes = [
        // 1. Unsupported XML encoding name
        format!(
            r#"<?xml version="1.0" encoding="{SENTINEL}"?><s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:Envelope>"#
        ),
        // 2. Unsupported SOAP envelope namespace
        format!(r#"<s:Envelope xmlns:s="urn:{SENTINEL}"><s:Body/></s:Envelope>"#),
        // 3. Wrong root element local name
        format!(r#"<s:{SENTINEL} xmlns:s="{SOAP_1_2_ENV_NS}"><s:Body/></s:{SENTINEL}>"#),
        // 4. Unexpected direct child inside Envelope
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:x="urn:x"><x:{SENTINEL}/><s:Body/></s:Envelope>"#
        ),
        // 5. Unqualified SOAP header block
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}"><s:Header><{SENTINEL}/></s:Header><s:Body/></s:Envelope>"#
        ),
        // 6. Invalid s:mustUnderstand value
        format!(
            r#"<s:Envelope xmlns:s="{SOAP_1_2_ENV_NS}" xmlns:x="urn:x"><s:Header><x:H s:mustUnderstand="{SENTINEL}"/></s:Header><s:Body/></s:Envelope>"#
        ),
    ];

    for raw in &bad_envelopes {
        let fault = parse_soap_envelope(&Bytes::from(raw.clone()), &cfg).unwrap_err();
        assert!(
            !fault.reason.contains(SENTINEL),
            "SoapFault reason leaked sentinel: {}",
            fault.reason
        );
        let xml_str = fault.to_xml_string();
        assert!(
            !xml_str.contains(SENTINEL),
            "Serialized SoapFault XML leaked sentinel: {xml_str}"
        );
    }

    // 7. SoapFault::action_not_supported never echoes untrusted action into <s:Reason>.
    let action_fault = SoapFault::action_not_supported(format!("urn:{SENTINEL}"));
    assert!(!action_fault.reason.contains(SENTINEL));
    assert_eq!(
        action_fault.reason,
        "The requested WS-Addressing action cannot be processed at the receiver."
    );
}

#[test]
fn xml_security_audit_sink_adapter_forwards_soap_events_to_unified_sink() {
    let unified_sink = Arc::new(CollectingXmlSecurityAuditSink::default());
    let adapter = XmlSecurityAuditSinkAdapter(Arc::clone(&unified_sink) as _);

    let ok_ev = SoapSecurityAuditEvent {
        component: "ws-security",
        operation: "validate",
        succeeded: true,
        stage: "accepted",
        failure_kind: None,
        failure_code: None,
        endpoint_path: Some("/iti38".to_owned()),
        algorithm_uri: Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"),
        security_tier: Some(XmlAlgorithmSecurityTier::ClassicalStrong),
        signer_thumbprint_sha256: Some("A".repeat(64)),
        replay_key_hash_sha256: Some("B".repeat(64)),
        trace_id: Some("trace-1".to_owned()),
        elapsed_micros: 420,
        timestamp_unix: 1_760_000_000,
    };
    let err_ev = SoapSecurityAuditEvent {
        component: "xua-saml2",
        operation: "validate-xua",
        succeeded: false,
        stage: "replay",
        failure_kind: Some(SoapSecurityFailureKind::ReplayDetected),
        failure_code: Some("CXML_XUA_REPLAY_DETECTED"),
        endpoint_path: Some("/iti38".to_owned()),
        algorithm_uri: None,
        security_tier: None,
        signer_thumbprint_sha256: None,
        replay_key_hash_sha256: None,
        trace_id: None,
        elapsed_micros: 115,
        timestamp_unix: 1_760_000_001,
    };

    adapter.record(&ok_ev);
    adapter.record(&err_ev);

    let collected = unified_sink.snapshot();
    assert_eq!(collected.len(), 2);

    let u0 = collected.first().unwrap();
    assert_eq!(u0.component, "ws-security");
    assert_eq!(u0.operation, "validate");
    assert!(u0.succeeded);
    assert_eq!(
        u0.signer_thumbprint_sha256.as_deref().map(str::len),
        Some(64)
    );
    assert_eq!(u0.replay_key_hash_sha256.as_deref().map(str::len), Some(64));

    let u1 = collected.get(1).unwrap();
    assert_eq!(u1.component, "xua-saml2");
    assert!(!u1.succeeded);
    assert_eq!(u1.stage, "replay");
    assert_eq!(
        u1.failure_kind,
        Some(XmlSecurityFailureKind::AuthenticationFailed)
    );
    assert_eq!(u1.failure_code, Some("CXML_XUA_REPLAY_DETECTED"));
}
