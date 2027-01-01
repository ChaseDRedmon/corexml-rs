//! M25 adversarial and HTTP boundary tests for `corexml-axum`.

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use axum::routing::post;
use corexml_axum::{
    CoreXml, CoreXmlConfig, FhirBridgeOptions, FhirDirectoryBridge, PROBLEM_XML_MEDIA_TYPE,
};
use corexml_http::HttpXmlOptions;
use corexml_serialization::{XmlDeserialize, XmlSerialize};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "OrderPayload")]
struct OrderPayload {
    id: String,
}

#[tokio::test]
async fn rejects_streaming_oversize_body_without_content_length_and_malformed_xml() {
    let app = Router::new().route(
        "/orders",
        post(|CoreXml(o): CoreXml<OrderPayload>| async move { CoreXml(o) }),
    );

    // Oversize body with NO Content-Length header still triggers 413.
    let big = format!("<OrderPayload><id>{}</id></OrderPayload>", "x".repeat(256));
    let Ok(mut req) = Request::builder()
        .method("POST")
        .uri("/orders")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(big))
    else {
        return;
    };
    req.extensions_mut().insert(CoreXmlConfig {
        options: HttpXmlOptions {
            max_body_bytes: 64,
            ..HttpXmlOptions::default()
        },
        ..CoreXmlConfig::default()
    });
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_XML_MEDIA_TYPE)
    );

    // Malformed XML -> 400 ProblemXml without echoing raw input.
    let Ok(bad_req) = Request::builder()
        .method("POST")
        .uri("/orders")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from("<OrderPayload><id>SECRET_UNCLOSED"))
    else {
        return;
    };
    let Ok(resp2) = app.oneshot(bad_req).await;
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
    if let Ok(collected) = resp2.into_body().collect().await {
        let bytes = collected.to_bytes();
        let txt = std::str::from_utf8(&bytes).unwrap_or("");
        assert!(!txt.contains("SECRET_UNCLOSED"), "{txt}");
    }
}

#[tokio::test]
async fn fhir_bridge_rejects_dtd_unsupported_media_and_oversized_payloads() {
    let bridge = FhirDirectoryBridge::new(FhirBridgeOptions {
        max_body_bytes: 128,
        ..FhirBridgeOptions::default()
    });
    let app = Router::new().route(
        "/fhir",
        post(move |req: Request| {
            let b = bridge.clone();
            async move { b.transcode(req).await }
        }),
    );

    // DTD inside FHIR XML rejected with 400.
    let Ok(dtd) = Request::builder()
        .method("POST")
        .uri("/fhir")
        .header(CONTENT_TYPE, "application/fhir+xml")
        .header(ACCEPT, "application/fhir+json")
        .body(Body::from(
            r#"<!DOCTYPE Bundle><Bundle xmlns="http://hl7.org/fhir"/>"#,
        ))
    else {
        return;
    };
    let Ok(resp) = app.clone().oneshot(dtd).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Unsupported Content-Type rejected with 415.
    let Ok(bad_ct) = Request::builder()
        .method("POST")
        .uri("/fhir")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("hello"))
    else {
        return;
    };
    let Ok(resp) = app.clone().oneshot(bad_ct).await;
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Oversized FHIR payload rejected with 413.
    let huge = format!(
        r#"<Organization xmlns="http://hl7.org/fhir"><name value="{}"/></Organization>"#,
        "A".repeat(256)
    );
    let Ok(big_req) = Request::builder()
        .method("POST")
        .uri("/fhir")
        .header(CONTENT_TYPE, "application/fhir+xml")
        .body(Body::from(huge))
    else {
        return;
    };
    let Ok(resp) = app.oneshot(big_req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn rejects_truncated_and_malformed_content_length_headers() {
    let app = Router::new().route(
        "/orders",
        post(|CoreXml(o): CoreXml<OrderPayload>| async move { CoreXml(o) }),
    );

    // 1. Valid-quota Content-Length (4096 <= default 16 MiB) with only 4 bytes received -> 400.
    let Ok(truncated) = Request::builder()
        .method("POST")
        .uri("/orders")
        .header(CONTENT_TYPE, "application/xml")
        .header(CONTENT_LENGTH, "4096")
        .body(Body::from("ABCD"))
    else {
        return;
    };
    let Ok(resp) = app.clone().oneshot(truncated).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_XML_MEDIA_TYPE)
    );

    // 2. Valid-quota Content-Length exceeding an otherwise well-formed 39-byte XML body -> 400.
    let Ok(mismatch) = Request::builder()
        .method("POST")
        .uri("/orders")
        .header(CONTENT_TYPE, "application/xml")
        .header(CONTENT_LENGTH, "4096")
        .body(Body::from("<OrderPayload><id>ok</id></OrderPayload>"))
    else {
        return;
    };
    let Ok(resp2) = app.clone().oneshot(mismatch).await;
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);

    // 3. Non-numeric / malformed Content-Length header -> 400.
    let Ok(malformed_cl) = Request::builder()
        .method("POST")
        .uri("/orders")
        .header(CONTENT_TYPE, "application/xml")
        .header(CONTENT_LENGTH, "not-a-number")
        .body(Body::from("<OrderPayload><id>ok</id></OrderPayload>"))
    else {
        return;
    };
    let Ok(resp3) = app.oneshot(malformed_cl).await;
    assert_eq!(resp3.status(), StatusCode::BAD_REQUEST);
}
