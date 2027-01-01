//! Integration tests for `corexml-axum`: `CoreXml<T>`/`SerdeXml<T>` extractors,
//! RFC 9457 `ProblemXml`, and `FhirDirectoryBridge` XML↔JSON + RFC 9110 `Accept` negotiation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, VARY};
use axum::routing::post;
use corexml_axum::{
    CoreXml, CoreXmlConfig, FhirBridgeOptions, FhirDirectoryBridge, PROBLEM_XML_MEDIA_TYPE,
    ProblemValidationError, ProblemXml, negotiate_fhir_accept,
};
use corexml_http::{HttpXmlOptions, OutputXmlCharset, encode_http_xml_bytes};
use corexml_serialization::{XmlDeserialize, XmlSerialize};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "PatientNote")]
struct PatientNote {
    id: String,
    text: String,
}

#[tokio::test]
async fn core_xml_extractor_roundtrip_utf16be_and_problem_xml_errors() {
    let app = Router::new().route(
        "/notes",
        post(|CoreXml(note): CoreXml<PatientNote>| async move { CoreXml(note) }),
    );

    let raw = b"<PatientNote><id>P1</id><text>caf\xc3\xa9</text></PatientNote>";
    let be = encode_http_xml_bytes(raw, OutputXmlCharset::Utf16BeNoBom).unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/xml; charset=utf-16be")
        .body(Body::from(be.as_slice().to_vec()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("café"));

    // Wrong Content-Type -> 415 application/problem+xml.
    let bad_ct = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.clone().oneshot(bad_ct).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        PROBLEM_XML_MEDIA_TYPE
    );

    // Oversize Content-Length -> 413.
    let mut cfg_req = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/xml")
        .header(CONTENT_LENGTH, "1024")
        .body(Body::empty())
        .unwrap();
    cfg_req.extensions_mut().insert(CoreXmlConfig {
        options: HttpXmlOptions {
            max_body_bytes: 32,
            ..HttpXmlOptions::default()
        },
        ..CoreXmlConfig::default()
    });
    let resp = app.clone().oneshot(cfg_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // DTD -> 400 ProblemXml without echoing raw XML.
    let dtd_req = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from("<!DOCTYPE PatientNote><PatientNote/>"))
        .unwrap();
    let resp = app.oneshot(dtd_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let pbody = resp.into_body().collect().await.unwrap().to_bytes();
    let ptext = std::str::from_utf8(&pbody).unwrap();
    assert!(ptext.contains("urn:ietf:rfc:7807"));
    assert!(!ptext.contains("DOCTYPE"));
}

#[test]
fn problem_xml_validation_errors_and_reserved_extension_rejection() {
    let mut p = ProblemXml::new(StatusCode::UNPROCESSABLE_ENTITY, "Validation", "Bad field")
        .with_extension("correlationId", "req-99")
        .unwrap();
    p.errors.push(ProblemValidationError {
        field: "patient[0].id".to_owned(),
        detail: "must be non-empty".to_owned(),
    });
    let xml = p.to_xml_bytes().unwrap();
    let s = std::str::from_utf8(xml.as_slice()).unwrap();
    assert!(s.contains("<field>patient[0].id</field>"));
    assert!(s.contains("<correlationId>req-99</correlationId>"));

    assert!(
        ProblemXml::new(StatusCode::BAD_REQUEST, "t", "d")
            .with_extension("status", "override")
            .is_err()
    );
    assert!(
        ProblemXml::new(StatusCode::BAD_REQUEST, "t", "d")
            .with_extension("1bad", "x")
            .is_err()
    );
}

#[tokio::test]
async fn fhir_directory_bridge_roundtrip_and_accept_negotiation() {
    assert!(negotiate_fhir_accept("application/fhir+json; q=0.9", "application/fhir+json").is_ok());
    assert_eq!(
        negotiate_fhir_accept(
            "application/fhir+json; q=0, */*; q=1",
            "application/fhir+json"
        ),
        Err(StatusCode::NOT_ACCEPTABLE)
    );
    assert_eq!(
        negotiate_fhir_accept("application/fhir+json; q=1.5", "application/fhir+json"),
        Err(StatusCode::BAD_REQUEST)
    );

    let bridge = FhirDirectoryBridge::new(FhirBridgeOptions {
        max_body_bytes: 16 * 1024,
        ..FhirBridgeOptions::default()
    });
    let app = Router::new().route(
        "/convert",
        post(move |req: Request| {
            let b = bridge.clone();
            async move { b.transcode(req).await }
        }),
    );

    let fhir_xml = r#"<Organization xmlns="http://hl7.org/fhir"><id value="org-1"/><name value="Acme Health"/></Organization>"#;
    let req = Request::builder()
        .method("POST")
        .uri("/convert")
        .header(
            CONTENT_TYPE,
            "application/fhir+xml; charset=utf-8; fhirVersion=4.0",
        )
        .header(ACCEPT, "application/fhir+json")
        .body(Body::from(fhir_xml))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(VARY).unwrap(), "Accept");
    let json_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&json_bytes)
            .unwrap()
            .contains("Acme Health")
    );

    // Convert back JSON -> XML.
    let req2 = Request::builder()
        .method("POST")
        .uri("/convert")
        .header(CONTENT_TYPE, "application/fhir+json")
        .body(Body::from(json_bytes.to_vec()))
        .unwrap();
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let xml_back = resp2.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&xml_back)
            .unwrap()
            .contains("Acme Health")
    );

    // Excluded Accept -> 406.
    let req_406 = Request::builder()
        .method("POST")
        .uri("/convert")
        .header(CONTENT_TYPE, "application/fhir+xml")
        .header(ACCEPT, "application/fhir+json; q=0")
        .body(Body::from(fhir_xml))
        .unwrap();
    assert_eq!(
        app.oneshot(req_406).await.unwrap().status(),
        StatusCode::NOT_ACCEPTABLE
    );
}

#[cfg(feature = "serde")]
#[tokio::test]
async fn serde_xml_extractor_opt_in_roundtrip_and_dtd_rejection() {
    use corexml_axum::SerdeXml;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SerdeNote {
        id: String,
        text: String,
    }

    let app = Router::new().route(
        "/notes",
        post(|SerdeXml(note): SerdeXml<SerdeNote>| async move { SerdeXml(note) }),
    );

    let req = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(
            "<SerdeNote><id>S1</id><text>ok</text></SerdeNote>",
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("S1"));

    let dtd = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from("<!DOCTYPE SerdeNote><SerdeNote/>"))
        .unwrap();
    let dtd_resp = app.oneshot(dtd).await.unwrap();
    assert_eq!(dtd_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        dtd_resp.headers().get(CONTENT_TYPE).unwrap(),
        PROBLEM_XML_MEDIA_TYPE
    );
}
