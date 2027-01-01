//! M28 (#50 & #51) regression tests for `corexml-axum`:
//! - `FhirDirectoryBridge` structured `FhirDirectoryAuditEvent` capture with query-stripped
//!   `endpoint_path`, zero PHI sentinel leakage, and zero dependency on `corexml-crypto`.
//! - `CoreXmlConfig::include_detailed_error_messages` (`false` default vs opt-in `true`)
//!   scrubbing raw request bodies & PHI sentinels from `ProblemXml` rejections.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::routing::post;
use corexml_axum::{
    CollectingFhirDirectoryAuditSink, CoreXml, CoreXmlConfig, FhirBridgeOptions,
    FhirDirectoryBridge, PROBLEM_XML_MEDIA_TYPE,
};
use corexml_serialization::{XmlDeserialize, XmlSerialize};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "PatientRecord")]
struct PatientRecord {
    id: String,
    name: String,
}

#[tokio::test]
async fn fhir_directory_bridge_emits_query_stripped_privacy_safe_audit_events() {
    let sink = Arc::new(CollectingFhirDirectoryAuditSink::default());
    let bridge = FhirDirectoryBridge::new(FhirBridgeOptions {
        audit_sink: Some(Arc::clone(&sink) as _),
        ..FhirBridgeOptions::default()
    });
    let app = Router::new().route(
        "/fhir/convert",
        post(move |req: Request| {
            let b = bridge.clone();
            async move { b.transcode(req).await }
        }),
    );

    let fhir_xml = format!(
        r#"<Organization xmlns="http://hl7.org/fhir"><id value="org-m28"/><name value="{SENTINEL}"/></Organization>"#
    );
    // 1. XML -> JSON with sensitive query parameter (must be stripped from endpoint_path!).
    let req1 = Request::builder()
        .method("POST")
        .uri(format!("/fhir/convert?patient={SENTINEL}&token=secret"))
        .header(
            CONTENT_TYPE,
            "application/fhir+xml; charset=utf-8; fhirVersion=4.0",
        )
        .header(ACCEPT, "application/fhir+json")
        .body(Body::from(fhir_xml))
        .unwrap();
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let json_bytes = resp1.into_body().collect().await.unwrap().to_bytes();

    // 2. JSON -> XML round-trip.
    let req2 = Request::builder()
        .method("POST")
        .uri("/fhir/convert?debug=1")
        .header(CONTENT_TYPE, "application/fhir+json")
        .body(Body::from(json_bytes.to_vec()))
        .unwrap();
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);

    // 3. Rejected unsupported media type.
    let req3 = Request::builder()
        .method("POST")
        .uri(format!("/fhir/convert?ssn={SENTINEL}"))
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from(SENTINEL))
        .unwrap();
    let resp3 = app.clone().oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 4. Rejected Accept: q=0 (406).
    let req4 = Request::builder()
        .method("POST")
        .uri("/fhir/convert")
        .header(CONTENT_TYPE, "application/fhir+xml")
        .header(ACCEPT, "application/fhir+json; q=0")
        .body(Body::from(r#"<Organization xmlns="http://hl7.org/fhir"/>"#))
        .unwrap();
    let resp4 = app.oneshot(req4).await.unwrap();
    assert_eq!(resp4.status(), StatusCode::NOT_ACCEPTABLE);

    let events = sink.snapshot();
    assert_eq!(events.len(), 4);
    let dumped = format!("{events:?}");
    assert!(!dumped.contains(SENTINEL));
    assert!(!dumped.contains("token=secret"));

    let e0 = events.first().unwrap();
    assert!(e0.succeeded);
    assert_eq!(e0.direction, "xml-to-json");
    assert_eq!(e0.status_code, 200);
    assert_eq!(e0.endpoint_path, "/fhir/convert");
    assert!(e0.failure_code.is_none());

    let e1 = events.get(1).unwrap();
    assert!(e1.succeeded);
    assert_eq!(e1.direction, "json-to-xml");
    assert_eq!(e1.status_code, 200);
    assert_eq!(e1.endpoint_path, "/fhir/convert");

    let e2 = events.get(2).unwrap();
    assert!(!e2.succeeded);
    assert_eq!(e2.direction, "rejected");
    assert_eq!(e2.status_code, 415);
    assert_eq!(e2.endpoint_path, "/fhir/convert");
    assert_eq!(e2.failure_code, Some("CXML_FHIR_UNSUPPORTED_MEDIA_TYPE"));

    let e3 = events.get(3).unwrap();
    assert!(!e3.succeeded);
    assert_eq!(e3.direction, "xml-to-json");
    assert_eq!(e3.status_code, 406);
    assert_eq!(e3.failure_code, Some("CXML_FHIR_NOT_ACCEPTABLE"));
}

#[tokio::test]
async fn core_xml_config_scrubs_errors_by_default_and_supports_opt_in_diagnostic_details() {
    let app = Router::new().route(
        "/patients",
        post(|CoreXml(rec): CoreXml<PatientRecord>| async move { CoreXml(rec) }),
    );

    let malformed = format!("<PatientRecord><id>{SENTINEL}</id><name>unclosed");

    // 1. Default (include_detailed_error_messages == false): constant privacy-safe detail,
    //    zero internal CXML_HTTP_* code and zero PHI sentinel.
    let req_default = Request::builder()
        .method("POST")
        .uri("/patients")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(malformed.clone()))
        .unwrap();
    let resp_default = app.clone().oneshot(req_default).await.unwrap();
    assert_eq!(resp_default.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp_default.headers().get(CONTENT_TYPE).unwrap(),
        PROBLEM_XML_MEDIA_TYPE
    );
    let body_default = resp_default.into_body().collect().await.unwrap().to_bytes();
    let text_default = std::str::from_utf8(&body_default).unwrap();
    assert!(text_default.contains("XML payload is malformed or failed validation."));
    assert!(!text_default.contains("CXML_HTTP_"));
    assert!(!text_default.contains(SENTINEL));

    // 2. Opt-in (include_detailed_error_messages == true): surfaces diagnostic code,
    //    still never echoes raw PHI sentinel.
    let mut req_detailed = Request::builder()
        .method("POST")
        .uri("/patients")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(malformed))
        .unwrap();
    req_detailed.extensions_mut().insert(CoreXmlConfig {
        include_detailed_error_messages: true,
        ..CoreXmlConfig::default()
    });
    let resp_detailed = app.clone().oneshot(req_detailed).await.unwrap();
    assert_eq!(resp_detailed.status(), StatusCode::BAD_REQUEST);
    let body_detailed = resp_detailed
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let text_detailed = std::str::from_utf8(&body_detailed).unwrap();
    assert!(text_detailed.contains("CXML_HTTP_"));
    assert!(!text_detailed.contains(SENTINEL));

    // 3. DTD payload with PHI sentinel -> constant DTD-prohibited message, zero sentinel leakage.
    let dtd_payload = format!("<!DOCTYPE {SENTINEL}><PatientRecord/>");
    let req_dtd = Request::builder()
        .method("POST")
        .uri("/patients")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(dtd_payload))
        .unwrap();
    let resp_dtd = app.oneshot(req_dtd).await.unwrap();
    assert_eq!(resp_dtd.status(), StatusCode::BAD_REQUEST);
    let body_dtd = resp_dtd.into_body().collect().await.unwrap().to_bytes();
    let text_dtd = std::str::from_utf8(&body_dtd).unwrap();
    assert!(text_dtd.contains("XML DTD declarations are prohibited."));
    assert!(!text_dtd.contains(SENTINEL));
}

#[derive(Debug)]
struct PanickingFhirSink;

impl corexml_axum::FhirDirectoryAuditSink for PanickingFhirSink {
    #[allow(clippy::panic)]
    fn record(&self, _event: &corexml_axum::FhirDirectoryAuditEvent) {
        panic!("simulated FHIR audit sink panic must be isolated");
    }
}

#[tokio::test]
async fn parity_1561_1522_axum_telemetry_and_panicking_fhir_audit_sink() {
    use corexml_axum::{AxumXmlTelemetry, FhirBridgeOptions, FhirDirectoryBridge};

    let before = AxumXmlTelemetry::snapshot();
    let app = Router::new().route(
        "/echo",
        post(|CoreXml(rec): CoreXml<PatientRecord>| async move { CoreXml(rec) }),
    );

    // Valid extract + respond increments extract_ok and respond_ok.
    let ok_req = Request::builder()
        .method("POST")
        .uri("/echo")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(
            "<PatientRecord><id>p1</id><name>Alice</name></PatientRecord>",
        ))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // Invalid extract increments extract_err.
    let err_req = Request::builder()
        .method("POST")
        .uri("/echo")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("not xml"))
        .unwrap();
    let err_resp = app.oneshot(err_req).await.unwrap();
    assert_eq!(err_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let after = AxumXmlTelemetry::snapshot();
    assert!(after.extract_ok > before.extract_ok);
    assert!(after.respond_ok > before.respond_ok);
    assert!(after.extract_err > before.extract_err);

    // Panicking FhirDirectoryAuditSink must not abort the HTTP response (#1522/#1528).
    let bridge = FhirDirectoryBridge::new(FhirBridgeOptions {
        audit_sink: Some(Arc::new(PanickingFhirSink)),
        ..FhirBridgeOptions::default()
    });
    let fhir_req = Request::builder()
        .method("POST")
        .uri("/fhir/transcode")
        .header(CONTENT_TYPE, "application/fhir+xml; charset=utf-8")
        .body(Body::from(
            r#"<Organization xmlns="http://hl7.org/fhir"><id value="org-1"/></Organization>"#,
        ))
        .unwrap();
    let fhir_resp = bridge.transcode(fhir_req).await;
    assert_eq!(fhir_resp.status(), StatusCode::OK);
}
