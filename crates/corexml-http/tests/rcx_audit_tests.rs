//! Targeted positive & negative regression tests for RCX-09 (streaming base64 CTE, SOAP 1.2
//! Fault error format on `MtomFramingLayer`, XOP `<xop:Include>` inlining/extraction, neutral
//! `corexml-mtom-` boundary) and RCX-10 (`reqwest_ext` streaming MTOM + fault-preserving reads).

#![cfg(all(feature = "reqwest", feature = "streaming-mtom"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Cursor;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use corexml_core::ScrubbedBuf;
use corexml_http::streaming_mtom::{
    AttachmentHandle, AttachmentStore, InMemoryAttachmentStore, MtomBody, MtomErrorFormat,
    MtomFramingLayer, MtomQuotas, OutboundPart, OutboundPartSource, build_mtom_content_type,
    extract_xop_base64_elements, generate_boundary, inline_xop_includes, parse_mtom_body,
};
use corexml_http::{ReqwestXmlClientExt, ensure_aws_lc_rustls_provider};
use http::StatusCode;
use http::header::CONTENT_TYPE;
use http_body_util::Full;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

#[tokio::test]
async fn rcx09_streaming_mtom_base64_decode_boundary_prefix_and_soap12_fault_layer() {
    // 1. Neutral boundary prefix (no domain leakage)
    let boundary = generate_boundary();
    assert!(
        boundary.starts_with("corexml-mtom-"),
        "expected neutral corexml-mtom- prefix, got {boundary}"
    );
    assert!(!boundary.contains("tefca"));

    // 2. Streaming Content-Transfer-Encoding: base64 with CRLF wrapping & padding
    let raw_payload = b"Hello streaming MTOM base64 attachment payload! 0123456789";
    let b64_full = BASE64_STD.encode(raw_payload);
    // Split with CRLF every 16 chars to verify whitespace/line-wrapping tolerance.
    let wrapped_b64: String = b64_full
        .as_bytes()
        .chunks(16)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n");

    let wire = format!(
        "--b64-bound\r\n\
         Content-Type: application/xop+xml; charset=utf-8; type=\"application/soap+xml\"\r\n\
         Content-ID: <root@corexml.invalid>\r\n\r\n\
         <s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><Doc><xop:Include xmlns:xop=\"http://www.w3.org/2004/08/xop/include\" href=\"cid:att1@corexml.invalid\"/></Doc></s:Body></s:Envelope>\r\n\
         --b64-bound\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-ID: <att1@corexml.invalid>\r\n\r\n\
         {wrapped_b64}\r\n\
         --b64-bound--\r\n"
    );
    let ct = "multipart/related; type=\"application/xop+xml\"; boundary=\"b64-bound\"; start=\"<root@corexml.invalid>\"";
    let store = InMemoryAttachmentStore::new();
    let framed = parse_mtom_body(
        ct,
        Full::new(Bytes::from(wire)),
        &store,
        &MtomQuotas::default(),
    )
    .await
    .unwrap();
    assert_eq!(framed.attachments.len(), 1);
    assert_eq!(framed.attachments[0].content_id, "att1@corexml.invalid");
    assert_eq!(framed.attachments[0].byte_len as usize, raw_payload.len());

    // Read back decoded bytes from attachment store
    let mut src = store
        .open_source(&framed.attachments[0].storage_key)
        .await
        .unwrap();
    let mut recovered = Vec::new();
    let mut buf = [0u8; 32];
    loop {
        let n = src.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        recovered.extend_from_slice(&buf[..n]);
    }
    assert_eq!(recovered.as_slice(), raw_payload);

    // 3. MtomFramingLayer with Soap12Fault error format returns application/soap+xml Fault
    ensure_aws_lc_rustls_provider();
    let layer_store: Arc<dyn AttachmentStore> = Arc::new(InMemoryAttachmentStore::new());
    let layer = MtomFramingLayer::new(layer_store, MtomQuotas::default())
        .with_error_format(MtomErrorFormat::Soap12Fault);
    let fault_app = Router::new()
        .route("/soap", post(|| async { "<ok/>" }))
        .layer(layer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, fault_app).await.unwrap();
    });
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/soap"))
        .header(CONTENT_TYPE, "text/plain")
        .body("not soap")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        resp.headers()[CONTENT_TYPE].to_str().unwrap(),
        "application/soap+xml; charset=utf-8"
    );
    let fault_str = resp.text().await.unwrap();
    assert!(fault_str.contains("<s:Fault>"));
    assert!(fault_str.contains("<s:Reason>"));
    server.abort();
}

#[tokio::test]
async fn rcx09_xop_include_inlining_and_base64_extraction_roundtrip_and_guards() {
    let store = InMemoryAttachmentStore::new();
    let payload = b"Binary clinical PDF content 0123456789abcdef";
    let b64 = BASE64_STD.encode(payload);
    let inline_xml = format!(
        r#"<RetrieveDocumentSetResponse xmlns="urn:ihe:iti:xds-b:2007"><DocumentResponse><Document>{b64}</Document></DocumentResponse></RetrieveDocumentSetResponse>"#
    );

    // 1. Extract <Document> Base64 into XOP attachment part + <xop:Include>
    let (xop_xml, parts) = extract_xop_base64_elements(inline_xml.as_bytes(), 16, |local, ns| {
        local == "Document" && ns == Some("urn:ihe:iti:xds-b:2007")
    })
    .unwrap();
    let xop_str = std::str::from_utf8(xop_xml.as_slice()).unwrap();
    assert!(xop_str.contains("xop:Include"));
    assert_eq!(parts.len(), 1);
    let (cid, extracted_bytes) = &parts[0];
    assert_eq!(extracted_bytes.as_slice(), payload);

    // Spool the extracted part and inline <xop:Include> back into Base64 XML
    let (storage_key, mut sink) = store
        .create_sink(cid, "application/octet-stream")
        .await
        .unwrap();
    sink.write_all(extracted_bytes.as_slice()).await.unwrap();
    sink.shutdown().await.unwrap();
    let handle = AttachmentHandle {
        content_id: cid.clone(),
        content_type: "application/octet-stream".to_owned(),
        byte_len: extracted_bytes.len() as u64,
        sha256: [0u8; 32],
        sha1: [0u8; 20],
        storage_key,
    };

    let inlined = inline_xop_includes(
        xop_xml.as_slice(),
        std::slice::from_ref(&handle),
        &store,
        64 * 1024,
    )
    .await
    .unwrap();
    let inlined_str = std::str::from_utf8(inlined.as_slice()).unwrap();
    assert!(inlined_str.contains(&b64));
    assert!(!inlined_str.contains("xop:Include"));

    // Negative: missing attachment CID fails closed
    assert!(
        inline_xop_includes(xop_xml.as_slice(), &[], &store, 64 * 1024)
            .await
            .is_err()
    );

    // Negative: quota exceeded on inlining fails closed
    assert!(
        inline_xop_includes(xop_xml.as_slice(), &[handle], &store, 16)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rcx10_reqwest_ext_preserves_fault_status_and_streams_mtom_roundtrip() {
    ensure_aws_lc_rustls_provider();

    let app = Router::new()
        .route(
            "/fault",
            post(|| async {
                Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8")
                    .body(Body::from(
                        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang="en">bad request</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
                    ))
                    .unwrap()
            }),
        )
        .route(
            "/mtom",
            post(|req: Request| async move {
                let ct = req
                    .headers()
                    .get(CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                let store = InMemoryAttachmentStore::new();
                let parsed = parse_mtom_body(&ct, req.into_body(), &store, &MtomQuotas::default())
                    .await
                    .unwrap();
                assert_eq!(parsed.attachments.len(), 1);

                let boundary = generate_boundary();
                let resp_ct = build_mtom_content_type(&boundary, "resp-root@test", None).unwrap();
                let out_part = OutboundPart {
                    content_id: "resp-att@test".to_owned(),
                    content_type: "application/pdf".to_owned(),
                    source: OutboundPartSource::Direct(Box::new(Cursor::new(Bytes::from_static(
                        b"%PDF-resp-bytes",
                    )))),
                };
                let body = MtomBody::new(
                    boundary,
                    "resp-root@test",
                    Bytes::from_static(b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><Resp/></s:Body></s:Envelope>"),
                    vec![out_part],
                )
                .unwrap();
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, resp_ct)
                    .body(Body::new(body))
                    .unwrap()
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. post_soap_xml + read_response_raw preserves HTTP 400 SOAP Fault body
    let mut soap_buf = ScrubbedBuf::new();
    soap_buf.extend_from_slice(
        br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Ping/></s:Body></s:Envelope>"#,
    );
    let resp = client
        .post_soap_xml(
            &format!("http://{addr}/fault"),
            soap_buf,
            Some("urn:test:Ping"),
        )
        .await
        .unwrap();
    let raw = reqwest::Client::read_response_raw(resp, 64 * 1024)
        .await
        .unwrap();
    assert_eq!(raw.status, StatusCode::BAD_REQUEST);
    assert!(
        std::str::from_utf8(raw.body.as_slice())
            .unwrap()
            .contains("bad request")
    );

    // 2. post_streaming_mtom + read_response_streaming_mtom round-trip
    let part = OutboundPart {
        content_id: "req-att@test".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        source: OutboundPartSource::Direct(Box::new(Cursor::new(Bytes::from_static(
            b"request-attachment-bytes",
        )))),
    };
    let mtom_resp = client
        .post_streaming_mtom(
            &format!("http://{addr}/mtom"),
            Bytes::from_static(b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><Send/></s:Body></s:Envelope>"),
            vec![part],
            Some("urn:test:Send"),
        )
        .await
        .unwrap();
    let client_store = InMemoryAttachmentStore::new();
    let framed_resp = reqwest::Client::read_response_streaming_mtom(
        mtom_resp,
        &client_store,
        &MtomQuotas::default(),
    )
    .await
    .unwrap();
    assert_eq!(framed_resp.status, StatusCode::OK);
    assert_eq!(framed_resp.message.attachments.len(), 1);
    assert_eq!(
        framed_resp.message.attachments[0].content_id,
        "resp-att@test"
    );
    assert_eq!(framed_resp.message.attachments[0].byte_len, 15);

    server.abort();
}
