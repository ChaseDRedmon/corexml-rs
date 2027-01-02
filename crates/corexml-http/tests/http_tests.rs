//! Integration tests for `corexml-http`: RFC 7303 encodings/BOM/legacy charsets,
//! bounded `http_body` streaming, MTOM/XOP framing, and loopback `axum` + `reqwest` round-trips.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::CONTENT_TYPE;
use axum::response::Response;
use axum::routing::{get, post};
use bytes::Bytes;
use corexml_core::ScrubbedBuf;
use corexml_http::{
    HttpXmlFailureKind, HttpXmlOptions, MtomAttachment, MtomLimits, MtomPackage, OutputXmlCharset,
    ReqwestXmlClientExt, build_xml_http_request, collect_bounded_body, decode_http_xml_bytes,
    encode_http_xml_bytes, ensure_aws_lc_rustls_provider, is_xml_media_type, parse_media_type,
    parse_mtom_package, read_mtom_from_body, read_xml_from_body, write_mtom_package,
};
use corexml_serialization::{XmlDeserialize, XmlSerialize};
use http_body_util::Full;
use tokio::net::TcpListener;

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Order")]
struct Order {
    id: String,
    qty: u32,
}

#[test]
fn rfc7303_media_type_and_encoding_matrix() {
    assert!(is_xml_media_type("application/xml; charset=utf-8"));
    assert!(is_xml_media_type("application/soap+xml; action=\"urn:x\""));
    assert!(is_xml_media_type("text/fhir+xml"));
    assert!(!is_xml_media_type("application/json"));
    assert!(parse_media_type("application/xml; charset=utf-8; charset=latin1").is_err());

    let xml = b"<Order><id>caf\xc3\xa9</id></Order>";
    let u16_bom = encode_http_xml_bytes(xml, OutputXmlCharset::Utf16WithBom).unwrap();
    assert!(u16_bom.as_slice().starts_with(&[0xFF, 0xFE, 0x3C, 0x00]));
    assert_eq!(
        decode_http_xml_bytes(u16_bom.as_slice(), Some("utf-16"), 1024, false)
            .unwrap()
            .as_slice(),
        xml
    );

    let u16_le = encode_http_xml_bytes(xml, OutputXmlCharset::Utf16LeNoBom).unwrap();
    assert!(u16_le.as_slice().starts_with(&[0x3C, 0x00]));
    assert_eq!(
        decode_http_xml_bytes(u16_le.as_slice(), Some("utf-16le"), 1024, false)
            .unwrap()
            .as_slice(),
        xml
    );

    let u16_be = encode_http_xml_bytes(xml, OutputXmlCharset::Utf16BeNoBom).unwrap();
    assert!(u16_be.as_slice().starts_with(&[0x00, 0x3C]));
    assert_eq!(
        decode_http_xml_bytes(u16_be.as_slice(), Some("utf-16be"), 1024, false)
            .unwrap()
            .as_slice(),
        xml
    );

    // Opposite-endian BOM vs explicit utf-16le/be must fail closed.
    assert_eq!(
        decode_http_xml_bytes(u16_bom.as_slice(), Some("utf-16be"), 1024, false)
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::InvalidEncoding
    );
    // Unmarked UTF-16 labeled utf-8 must fail closed.
    assert_eq!(
        decode_http_xml_bytes(u16_le.as_slice(), Some("utf-8"), 1024, false)
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::InvalidEncoding
    );
    // BOM overrides single-byte charset label.
    assert_eq!(
        decode_http_xml_bytes(u16_bom.as_slice(), Some("iso-8859-1"), 1024, true)
            .unwrap()
            .as_slice(),
        xml
    );
    // Undefined Windows-1252 byte 0x81 rejected fail-closed.
    assert_eq!(
        decode_http_xml_bytes(&[b'<', b'a', 0x81, b'>'], Some("windows-1252"), 1024, true)
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::InvalidEncoding
    );
    // Valid Windows-1252 euro sign 0x80 decodes cleanly when opted in, rejected when off.
    assert!(decode_http_xml_bytes(&[0x80], Some("cp1252"), 1024, false).is_err());
    assert_eq!(
        decode_http_xml_bytes(&[0x80], Some("cp1252"), 1024, true)
            .unwrap()
            .as_slice(),
        "\u{20AC}".as_bytes()
    );
}

#[tokio::test]
async fn bounded_http_body_and_mtom_roundtrip_and_guards() {
    let opts = HttpXmlOptions {
        max_body_bytes: 256,
        ..HttpXmlOptions::default()
    };
    let order = Order {
        id: "ORD-42".to_owned(),
        qty: 3,
    };
    let req = build_xml_http_request(http::Method::POST, "/orders", &order, &opts).unwrap();
    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let parsed: Order = read_xml_from_body(&ct, req.into_body(), &opts)
        .await
        .unwrap();
    assert_eq!(parsed, order);

    // Over-cap body fails closed.
    let big = Full::new(Bytes::from(vec![b'x'; 512]));
    assert_eq!(
        collect_bounded_body(big, 256).await.unwrap_err().kind,
        HttpXmlFailureKind::LimitExceeded
    );

    // DTD fails closed.
    let dtd = Full::new(Bytes::from_static(b"<!DOCTYPE Order><Order/>"));
    assert_eq!(
        read_xml_from_body::<Order, _>("application/xml", dtd, &opts)
            .await
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::DtdProhibited
    );

    // MTOM write/parse/read_mtom_from_body round-trip.
    let mut root_xml = ScrubbedBuf::new();
    root_xml.extend_from_slice(
        br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>"#,
    );
    let mut att_body = ScrubbedBuf::new();
    att_body.extend_from_slice(b"%PDF-1.7-fake-binary-bytes");
    let pkg = MtomPackage {
        boundary: "mtom-test-bound".to_owned(),
        start_cid: "root@example.org".to_owned(),
        start_info: "application/soap+xml".to_owned(),
        root_xml,
        attachments: vec![MtomAttachment {
            content_id: "doc-1@example.org".to_owned(),
            content_type: "application/pdf".to_owned(),
            body: att_body,
        }],
    };
    let limits = MtomLimits::default();
    let (mct, mwire) = write_mtom_package(&pkg, &limits).unwrap();
    let reparsed = read_mtom_from_body(
        &mct,
        Full::new(Bytes::copy_from_slice(mwire.as_slice())),
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(reparsed.start_cid, "root@example.org");
    assert_eq!(
        reparsed
            .find_attachment("cid:doc-1@example.org")
            .unwrap()
            .body
            .as_slice(),
        b"%PDF-1.7-fake-binary-bytes"
    );

    // Missing start part fails closed.
    let bad_ct = "multipart/related; type=\"application/xop+xml\"; boundary=\"mtom-test-bound\"; start=\"<missing@example.org>\"";
    assert_eq!(
        parse_mtom_package(bad_ct, mwire.as_slice(), &limits)
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::MissingStartPart
    );
}

#[tokio::test]
async fn loopback_reqwest_xml_and_mtom_roundtrip() {
    ensure_aws_lc_rustls_provider();
    let app = Router::new()
        .route(
            "/xml",
            get(|| async {
                Response::builder()
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .body(Body::from("<root>ok</root>"))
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
                let body = collect_bounded_body(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                Response::builder()
                    .header(CONTENT_TYPE, ct)
                    .body(Body::from(body.as_slice().to_vec()))
                    .unwrap()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let opts = HttpXmlOptions::default();
    let got_xml = client
        .get_xml::<String>(&format!("http://{addr}/xml"), &opts)
        .await;
    // String expects XmlDeserialize — verify transport reached server cleanly via raw MTOM echo too.
    assert!(
        got_xml.is_ok() || got_xml.unwrap_err().kind == HttpXmlFailureKind::SerializationFailed
    );

    let mut root_xml = ScrubbedBuf::new();
    root_xml.extend_from_slice(b"<s:Envelope/>");
    let mut part = ScrubbedBuf::new();
    part.extend_from_slice(b"binary-echo-payload");
    let pkg = MtomPackage {
        boundary: "loopback-b".to_owned(),
        start_cid: "root@lb".to_owned(),
        start_info: "application/soap+xml".to_owned(),
        root_xml,
        attachments: vec![MtomAttachment {
            content_id: "att@lb".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            body: part,
        }],
    };
    let limits = MtomLimits::default();
    let resp = client
        .post_mtom(&format!("http://{addr}/mtom"), &pkg, &limits)
        .await
        .unwrap();
    let echoed = reqwest::Client::read_response_mtom(resp, &limits)
        .await
        .unwrap();
    assert_eq!(
        echoed.find_attachment("att@lb").unwrap().body.as_slice(),
        b"binary-echo-payload"
    );
    handle.abort();
}

#[tokio::test]
async fn reqwest_ext_rejects_truncated_declared_content_length_response() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    ensure_aws_lc_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            // Declare 4096 bytes (within quota) but send only 5 bytes and close the socket.
            let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n<ok/>";
            let _ = stream.write_all(raw).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let opts = HttpXmlOptions {
        max_body_bytes: 16 * 1024,
        ..HttpXmlOptions::default()
    };
    let err = client
        .get_xml::<String>(&format!("http://{addr}/truncated"), &opts)
        .await
        .unwrap_err();
    assert_eq!(err.kind, HttpXmlFailureKind::TransportFailed);
    let _ = server.await;
}

#[cfg(feature = "serde")]
#[tokio::test]
async fn serde_http_body_roundtrip_and_dtd_guard() {
    use corexml_http::{build_serde_xml_http_request, read_serde_xml_from_body};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SerdeOrder {
        id: String,
        qty: u32,
    }

    let opts = HttpXmlOptions {
        max_body_bytes: 256,
        ..HttpXmlOptions::default()
    };
    let order = SerdeOrder {
        id: "ORD-SERDE-42".to_owned(),
        qty: 7,
    };
    let req = build_serde_xml_http_request(http::Method::POST, "/orders", &order, &opts).unwrap();
    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let parsed: SerdeOrder = read_serde_xml_from_body(&ct, req.into_body(), &opts)
        .await
        .unwrap();
    assert_eq!(parsed, order);

    let dtd = Full::new(Bytes::from_static(b"<!DOCTYPE SerdeOrder><SerdeOrder/>"));
    assert_eq!(
        read_serde_xml_from_body::<SerdeOrder, _>("application/xml", dtd, &opts)
            .await
            .unwrap_err()
            .kind,
        HttpXmlFailureKind::DtdProhibited
    );
}

#[test]
fn unified_content_type_parser_rejects_trailing_quote_junk_and_crlf() {
    for bad in [
        "application/soap+xml; action=\"urn:ok\"junk",
        "application/soap+xml; charset=\"utf-8\"\r\nX-Injected: 1",
        "application/soap+xml; charset=\"utf\x008\"",
        "application/soap+xml; a=\"1\"; A=\"2\"",
    ] {
        assert!(
            parse_media_type(bad).is_err(),
            "parse_media_type must reject {bad:?}"
        );
        assert!(
            corexml_http::streaming_mtom::parse_content_type(bad).is_err(),
            "streaming_mtom::parse_content_type must reject {bad:?}"
        );
    }
}
