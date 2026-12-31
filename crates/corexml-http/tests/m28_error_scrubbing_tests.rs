//! M28 (#51) error-scrubbing regression tests for `corexml-http` streaming MTOM parser &
//! `Content-Type` header validation: ensures untrusted wire sentinels never echo into `MtomError`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use corexml_http::streaming_mtom::{
    InMemoryAttachmentStore, MtomQuotas, parse_content_type, parse_inbound_media_type,
    parse_mtom_body,
};
use http_body_util::Full;

const SENTINEL: &str = "SENTINEL_PHI_SSN_999_00_1234";

#[test]
fn content_type_parser_never_echoes_untrusted_sentinels() {
    let cases = [
        // Missing '/'
        SENTINEL.to_owned(),
        // Invalid token chars in media type
        format!("{SENTINEL} /xml"),
        // Parameter missing '='
        format!("application/soap+xml; {SENTINEL}"),
        // Invalid parameter name
        format!("application/soap+xml; \"{SENTINEL}\"=1"),
        // Duplicate parameter
        format!("application/soap+xml; {SENTINEL}=1; {SENTINEL}=2"),
        // Quoted parameter missing ';' before trailing text
        format!("application/soap+xml; p=\"v\" {SENTINEL}"),
        // Invalid unquoted parameter value
        format!("application/soap+xml; p={SENTINEL}/bad"),
    ];

    for raw in &cases {
        let err = parse_content_type(raw).unwrap_err();
        assert!(
            !err.to_string().contains(SENTINEL),
            "parse_content_type leaked sentinel for `{raw}`: {err}"
        );
    }

    let media_cases = [
        // Unsupported media type
        format!("application/{SENTINEL}"),
        // Wrong multipart/related type
        format!(r#"multipart/related; type="application/{SENTINEL}"; boundary="b1""#),
        // Wrong multipart/related start-info
        format!(
            r#"multipart/related; type="application/xop+xml"; start-info="application/{SENTINEL}"; boundary="b1""#
        ),
    ];

    for raw in &media_cases {
        let err = parse_inbound_media_type(raw).unwrap_err();
        assert!(
            !err.to_string().contains(SENTINEL),
            "parse_inbound_media_type leaked sentinel for `{raw}`: {err}"
        );
    }
}

#[tokio::test]
async fn streaming_mtom_parser_never_echoes_untrusted_header_sentinels() {
    let ct = r#"multipart/related; type="application/xop+xml"; start="<root@m28>"; start-info="application/soap+xml"; boundary="b-m28""#;
    let store = InMemoryAttachmentStore::default();
    let quotas = MtomQuotas::default();

    let bad_bodies = [
        // Invalid MIME part header name
        format!("--b-m28\r\nBad {SENTINEL}: val\r\n\r\n<s:Envelope/>\r\n--b-m28--\r\n"),
        // Control char in header value
        format!(
            "--b-m28\r\nContent-Type: application/xop+xml\r\nX-{SENTINEL}: val\x07\r\n\r\n<s:Envelope/>\r\n--b-m28--\r\n"
        ),
        // Wrong root part Content-Type
        format!(
            "--b-m28\r\nContent-ID: <root@m28>\r\nContent-Type: application/{SENTINEL}\r\n\r\n<s:Envelope/>\r\n--b-m28--\r\n"
        ),
        // Wrong root part inner type parameter
        format!(
            "--b-m28\r\nContent-ID: <root@m28>\r\nContent-Type: application/xop+xml; type=\"application/{SENTINEL}\"\r\n\r\n<s:Envelope/>\r\n--b-m28--\r\n"
        ),
    ];

    for body in &bad_bodies {
        let err = parse_mtom_body(ct, Full::new(Bytes::from(body.clone())), &store, &quotas)
            .await
            .unwrap_err();
        assert!(
            !err.to_string().contains(SENTINEL),
            "parse_mtom_body leaked sentinel: {err}"
        );
    }
}
