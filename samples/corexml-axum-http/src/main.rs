#![forbid(unsafe_code)]

use std::error::Error;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::routing::post;
use corexml_axum::{CoreXml, FhirBridgeOptions, FhirDirectoryBridge, PROBLEM_XML_MEDIA_TYPE};
use corexml_serialization::{XmlDeserialize, XmlSerialize};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "PatientEcho")]
struct PatientEcho {
    #[xml(rename = "Id")]
    id: String,
    #[xml(rename = "Display")]
    display: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let bridge = FhirDirectoryBridge::new(FhirBridgeOptions::default());
    let app = Router::new()
        .route(
            "/echo",
            post(|CoreXml(payload): CoreXml<PatientEcho>| async move { CoreXml(payload) }),
        )
        .route(
            "/fhir/Organization",
            post(move |req: Request| {
                let bridge = bridge.clone();
                async move { bridge.transcode(req).await }
            }),
        );

    // 1. Valid XML round-trip through CoreXml<T> extractor/responder
    let req = Request::builder()
        .method("POST")
        .uri("/echo")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from(
            "<PatientEcho><Id>PAT-100</Id><Display>Jane Doe</Display></PatientEcho>",
        ))?;
    let resp = app.clone().oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    println!("[axum-http] Echo XML: {}", std::str::from_utf8(&body)?);

    // 2. DTD rejected fail-closed as RFC 9457 application/problem+xml without echoing payload
    let dtd_req = Request::builder()
        .method("POST")
        .uri("/echo")
        .header(CONTENT_TYPE, "application/xml")
        .body(Body::from("<!DOCTYPE PatientEcho><PatientEcho/>"))?;
    let dtd_resp = app.clone().oneshot(dtd_req).await?;
    assert_eq!(dtd_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        dtd_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_XML_MEDIA_TYPE)
    );

    // 3. Stateless FHIR R4 Directory XML -> JSON negotiation
    let fhir_req = Request::builder()
        .method("POST")
        .uri("/fhir/Organization")
        .header(CONTENT_TYPE, "application/fhir+xml")
        .header(ACCEPT, "application/fhir+json")
        .body(Body::from(
            r#"<Organization xmlns="http://hl7.org/fhir"><id value="org-1"/><active value="true"/><name value="Sample Health"/></Organization>"#,
        ))?;
    let fhir_resp = app.oneshot(fhir_req).await?;
    assert_eq!(fhir_resp.status(), StatusCode::OK);
    let fhir_body = fhir_resp.into_body().collect().await?.to_bytes();
    println!(
        "[axum-http] FHIR JSON: {}",
        std::str::from_utf8(&fhir_body)?
    );
    println!("PASS corexml-axum-http");
    Ok(())
}
