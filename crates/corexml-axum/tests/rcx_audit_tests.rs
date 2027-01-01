//! Targeted end-to-end tests for RCX-10 (`corexml-axum` `soap` feature: `FramedSoap`,
//! `ParsedSoap`, `AuthenticatedSoap`, `SoapXmlResponse`, `SoapMtomResponse`, and
//! `SoapFault: IntoResponse` preserving W3C SOAP 1.2 HTTP status codes).

#![cfg(feature = "soap")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Cursor;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::response::IntoResponse;
use axum::routing::post;
use bytes::Bytes;
use corexml_axum::{
    AuthenticatedSoap, FramedSoap, ParsedSoap, SoapFault, SoapMtomResponse, SoapXmlResponse,
};
use corexml_http::streaming_mtom::{
    AttachmentStore, InMemoryAttachmentStore, MtomErrorFormat, MtomFramingLayer, MtomQuotas,
    OutboundPart, OutboundPartSource, parse_mtom_body,
};
use corexml_soap::pipeline::{
    AuthVerification, BoxFuture, ParsedSoapRequest, QName, SOAP_1_2_CONTENT_TYPE,
    SecurityEnforcementLayer, SoapAuthenticator, SoapEnvelopeAndWsaLayer, SoapQuotas,
    WsAddressingHeaders, build_soap_envelope, parse_soap_fault,
};
use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use tower::{ServiceBuilder, ServiceExt as _};

#[derive(Debug, Clone)]
struct TestPeer {
    id: String,
}

#[derive(Debug, Clone)]
struct TestAuth {
    subject: String,
}

#[derive(Debug)]
struct AllowAuth;

impl SoapAuthenticator<TestPeer, TestAuth> for AllowAuth {
    fn authenticate<'a>(
        &'a self,
        peer: &'a TestPeer,
        _parsed: &'a ParsedSoapRequest,
    ) -> BoxFuture<'a, Result<AuthVerification<TestAuth>, SoapFault>> {
        let subject = format!("verified:{}", peer.id);
        Box::pin(async move {
            Ok(AuthVerification {
                context: TestAuth { subject },
                understood_headers: vec![QName::wsse_security()],
            })
        })
    }
}

#[tokio::test]
async fn rcx10_axum_soap_extractors_responders_and_fault_status_mapping() {
    // 1. SoapFault IntoResponse preserves SOAP 1.2 Part 2 §7.5.1.1 status codes
    let vm_resp = SoapFault::version_mismatch("SOAP 1.1 unsupported").into_response();
    assert_eq!(vm_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(vm_resp.headers()[CONTENT_TYPE], SOAP_1_2_CONTENT_TYPE);
    let vm_bytes = vm_resp.into_body().collect().await.unwrap().to_bytes();
    let vm_parsed = parse_soap_fault(&vm_bytes, &SoapQuotas::default()).unwrap();
    assert_eq!(
        vm_parsed.code,
        corexml_soap::pipeline::FaultCode::VersionMismatch
    );

    let sender_resp = SoapFault::sender(None, "bad input").into_response();
    assert_eq!(sender_resp.status(), StatusCode::BAD_REQUEST);

    // 2. Full Axum Router with MtomFramingLayer + SoapEnvelopeAndWsaLayer + SecurityEnforcementLayer
    let store: Arc<dyn AttachmentStore> = Arc::new(InMemoryAttachmentStore::new());
    let app = Router::new()
        .route(
            "/soap/xml",
            post(
                |AuthenticatedSoap(req): AuthenticatedSoap<TestPeer, TestAuth>| async move {
                    assert_eq!(req.auth().subject, "verified:peer-1");
                    let reply = req.wsa().in_reply_to(
                        "urn:test:Resp",
                        "urn:uuid:77777777-7777-4777-8777-777777777777",
                    );
                    SoapXmlResponse::new(build_soap_envelope(&reply, b"<Ack/>"))
                },
            ),
        )
        .route(
            "/soap/mtom",
            post(
                |AuthenticatedSoap(req): AuthenticatedSoap<TestPeer, TestAuth>| async move {
                    let reply = req.wsa().in_reply_to(
                        "urn:test:MtomResp",
                        "urn:uuid:88888888-8888-4888-8888-888888888888",
                    );
                    let part = OutboundPart {
                        content_id: "doc@test".to_owned(),
                        content_type: "application/pdf".to_owned(),
                        source: OutboundPartSource::Direct(Box::new(Cursor::new(
                            Bytes::from_static(b"%PDF-axum-mtom"),
                        ))),
                    };
                    SoapMtomResponse::new(
                        "corexml-mtom-axum-test",
                        "root@test",
                        build_soap_envelope(&reply, b"<Doc/>"),
                        vec![part],
                        Some("urn:test:MtomResp"),
                    )
                    .map_err(|e| SoapFault::receiver(None, e.to_string()))
                },
            ),
        )
        .layer(
            ServiceBuilder::new()
                .layer(
                    MtomFramingLayer::new(Arc::clone(&store), MtomQuotas::default())
                        .with_error_format(MtomErrorFormat::Soap12Fault),
                )
                .layer(SoapEnvelopeAndWsaLayer::with_defaults())
                .layer(SecurityEnforcementLayer::new(Arc::new(AllowAuth))),
        );

    let req_wsa = WsAddressingHeaders::new(
        "urn:test:Req",
        "urn:uuid:66666666-6666-4666-8666-666666666666",
    );
    let env = build_soap_envelope(&req_wsa, b"<Ping/>");

    // XML route
    let mut http_req = Request::builder()
        .method("POST")
        .uri("/soap/xml")
        .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
        .body(Body::from(env.clone()))
        .unwrap();
    http_req.extensions_mut().insert(TestPeer {
        id: "peer-1".to_owned(),
    });
    let resp = app.clone().oneshot(http_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], SOAP_1_2_CONTENT_TYPE);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&resp_bytes).unwrap().contains("<Ack/>"));

    // MTOM streaming route
    let mut mtom_req = Request::builder()
        .method("POST")
        .uri("/soap/mtom")
        .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
        .body(Body::from(env))
        .unwrap();
    mtom_req.extensions_mut().insert(TestPeer {
        id: "peer-1".to_owned(),
    });
    let mtom_resp = app.oneshot(mtom_req).await.unwrap();
    assert_eq!(mtom_resp.status(), StatusCode::OK);
    let mtom_ct = mtom_resp.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(mtom_ct.starts_with("multipart/related;"));
    let parsed_mtom = parse_mtom_body(
        &mtom_ct,
        mtom_resp.into_body(),
        store.as_ref(),
        &MtomQuotas::default(),
    )
    .await
    .unwrap();
    assert_eq!(parsed_mtom.attachments.len(), 1);
    assert_eq!(parsed_mtom.attachments[0].byte_len, 14);

    // 3. Missing middleware extensions fail closed with SOAP 1.2 Fault (HTTP 500)
    let bare = Router::new()
        .route(
            "/framed",
            post(|FramedSoap(_): FramedSoap| async { SoapXmlResponse::accepted() }),
        )
        .route(
            "/parsed",
            post(|ParsedSoap(_): ParsedSoap| async { SoapXmlResponse::accepted() }),
        )
        .route(
            "/auth",
            post(
                |AuthenticatedSoap(_): AuthenticatedSoap<TestPeer, TestAuth>| async {
                    SoapXmlResponse::accepted()
                },
            ),
        );
    for path in ["/framed", "/parsed", "/auth"] {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let r = bare.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(r.headers()[CONTENT_TYPE], SOAP_1_2_CONTENT_TYPE);
    }
}
