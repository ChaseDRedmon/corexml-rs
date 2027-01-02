//! Integration tests for `corexml_http::streaming_mtom` parser and quota enforcement.
#![cfg(feature = "streaming-mtom")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aws_lc_rs::digest;
use bytes::Bytes;
use corexml_http::streaming_mtom::{
    AttachmentStore, InMemoryAttachmentStore, MtomError, MtomQuotas, QuotaKind,
    format_content_id_header, format_xop_cid_href, normalize_content_id, parse_content_type,
    parse_inbound_media_type, parse_mtom_body, parse_xop_cid_href,
};
use http_body::{Body, Frame};
use http_body_util::Full;
use proptest::prelude::*;
use tokio::io::AsyncReadExt;

/// Test `http_body::Body` yielding chunks in a caller-chosen schedule while counting bytes polled.
struct ChunkedBody {
    chunks: Vec<Bytes>,
    index: usize,
    bytes_polled: Arc<AtomicUsize>,
}

impl ChunkedBody {
    fn from_slices(data: &[u8], chunk_sizes: &[usize]) -> (Self, Arc<AtomicUsize>) {
        let mut chunks = Vec::new();
        let mut offset = 0;
        let mut idx = 0;
        while offset < data.len() {
            let size = chunk_sizes.get(idx).copied().unwrap_or(1).max(1);
            let end = (offset + size).min(data.len());
            chunks.push(Bytes::copy_from_slice(&data[offset..end]));
            offset = end;
            idx = (idx + 1) % chunk_sizes.len().max(1);
        }
        let counter = Arc::new(AtomicUsize::new(0));
        (
            Self {
                chunks,
                index: 0,
                bytes_polled: Arc::clone(&counter),
            },
            counter,
        )
    }

    fn fixed_size(data: &[u8], size: usize) -> (Self, Arc<AtomicUsize>) {
        Self::from_slices(data, &[size])
    }
}

impl Body for ChunkedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(chunk) = self.chunks.get(self.index).cloned() {
            self.index += 1;
            self.bytes_polled.fetch_add(chunk.len(), Ordering::SeqCst);
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        } else {
            Poll::Ready(None)
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}

fn build_raw_mtom(
    boundary: &str,
    root_cid: &str,
    root_xml: &[u8],
    attachments: &[(String, String, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        b"Content-Type: application/xop+xml; charset=utf-8; type=\"application/soap+xml\"\r\n",
    );
    out.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n");
    out.extend_from_slice(format!("Content-ID: <{root_cid}>\r\n\r\n").as_bytes());
    out.extend_from_slice(root_xml);

    for (cid, ct, bytes) in attachments {
        out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        out.extend_from_slice(b"Content-Transfer-Encoding: binary\r\n");
        out.extend_from_slice(format!("Content-ID: <{cid}>\r\n\r\n").as_bytes());
        out.extend_from_slice(bytes);
    }

    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

async fn read_all(store: &dyn AttachmentStore, key: &str) -> Vec<u8> {
    let mut src = store.open_source(key).await.expect("open_source");
    let mut buf = Vec::new();
    src.read_to_end(&mut buf).await.expect("read_to_end");
    buf
}

#[test]
fn content_type_parsing_handles_quoted_unquoted_and_case_insensitivity() {
    let raw = "MULTIPART/RELATED ; BOUNDARY=AbC_123 ; TYPE=\"Application/XOP+XML\" ; \
               START=\"<Root@QHIN.org>\" ; \
               START-INFO=\"Application/SOAP+XML; action=\\\"urn:ihe:iti:2007:RetrieveDocumentSet\\\"\"";

    let parsed = parse_inbound_media_type(raw).expect("valid inbound media type");
    match parsed {
        corexml_http::streaming_mtom::InboundMediaType::MultipartRelated {
            boundary,
            start,
            start_info,
            ..
        } => {
            // boundary and start preserve case
            assert_eq!(boundary, "AbC_123");
            assert_eq!(start.as_deref(), Some("Root@QHIN.org"));
            let si = start_info.expect("start-info");
            let si_ct = parse_content_type(&si).expect("parse start-info");
            assert!(si_ct.is_essence("application/soap+xml"));
            assert_eq!(
                si_ct.param("action"),
                Some("urn:ihe:iti:2007:RetrieveDocumentSet")
            );
        }
        other => panic!("expected MultipartRelated, got {other:?}"),
    }

    // Reject duplicate boundary smuggling
    assert!(matches!(
        parse_content_type("multipart/related; boundary=a; boundary=b"),
        Err(MtomError::MalformedContentType(_))
    ));
    // Reject missing type parameter on multipart/related
    assert!(matches!(
        parse_inbound_media_type("multipart/related; boundary=abc"),
        Err(MtomError::UnsupportedMediaType(_))
    ));
    // Reject non-XOP multipart/related
    assert!(matches!(
        parse_inbound_media_type("multipart/related; boundary=abc; type=\"text/html\""),
        Err(MtomError::UnsupportedMediaType(_))
    ));
    // Reject missing boundary
    assert!(matches!(
        parse_inbound_media_type("multipart/related; type=\"application/xop+xml\""),
        Err(MtomError::MissingBoundary)
    ));
    // Reject invalid boundary (> 70 chars)
    let long_b = "a".repeat(71);
    assert!(matches!(
        parse_inbound_media_type(&format!(
            "multipart/related; type=\"application/xop+xml\"; boundary=\"{long_b}\""
        )),
        Err(MtomError::InvalidBoundary(_))
    ));
    // Reject unsupported media type
    assert!(matches!(
        parse_inbound_media_type("application/json"),
        Err(MtomError::UnsupportedMediaType(_))
    ));
}

#[test]
fn content_id_normalization_and_xop_cid_href() {
    assert_eq!(
        normalize_content_id(" <doc-1@qhin.org> ").unwrap(),
        "doc-1@qhin.org"
    );
    assert_eq!(
        normalize_content_id("cid:doc%201%40qhin.org").unwrap(),
        "doc 1@qhin.org"
    );
    assert_eq!(
        normalize_content_id("<CID:doc%2B1@qhin.org>").unwrap(),
        "doc+1@qhin.org"
    );
    // Single-pass decoding only (no double-decoding)
    assert_eq!(
        parse_xop_cid_href("cid:doc%2540qhin.org").unwrap(),
        "doc%40qhin.org"
    );
    assert_eq!(
        parse_xop_cid_href("CID:doc%201%40qhin.org").unwrap(),
        "doc 1@qhin.org"
    );
    assert_eq!(
        format_content_id_header("doc@qhin.org").unwrap(),
        "<doc@qhin.org>"
    );
    assert_eq!(
        format_xop_cid_href("doc 1+a@qhin.org").unwrap(),
        "cid:doc%201%2Ba@qhin.org"
    );

    assert!(normalize_content_id("<unclosed").is_err());
    assert!(normalize_content_id("unopened>").is_err());
    assert!(normalize_content_id("<>").is_err());
    assert!(normalize_content_id("bad\r\nid").is_err());
    assert!(parse_xop_cid_href("http://example.org/doc").is_err());
    assert!(parse_xop_cid_href("cid:").is_err());
    assert!(parse_xop_cid_href("cid:%3Cbad%3E").is_err());
}

#[tokio::test]
async fn parses_plain_soap_and_resolves_xop_hrefs_in_mtom() {
    let store = InMemoryAttachmentStore::new();
    let quotas = MtomQuotas::default();

    let xml = b"<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"/>";
    let msg = parse_mtom_body(
        "application/soap+xml; charset=utf-8",
        Full::new(Bytes::from_static(xml)),
        &store,
        &quotas,
    )
    .await
    .expect("plain soap");
    assert_eq!(msg.root_xml.as_ref(), xml);
    assert!(msg.attachments.is_empty());

    let boundary = "tefca-test-boundary";
    let root_cid = "root@qhin.example.org";
    let att_cid = "doc 1+pdf@qhin.example.org";
    let att_bytes = b"%PDF-1.7\r\n--tefca-test-boundaryXYZ\r\n--tefca-test-boundary--nope\r\n";
    let root_xml = b"<env><xop:Include href=\"cid:doc%201%2Bpdf%40qhin.example.org\"/></env>";
    let raw = build_raw_mtom(
        boundary,
        root_cid,
        root_xml,
        &[(
            att_cid.to_owned(),
            "application/pdf".to_owned(),
            att_bytes.to_vec(),
        )],
    );
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; \
         start=\"<{root_cid}>\"; start-info=\"application/soap+xml\""
    );

    let (body, _) = ChunkedBody::fixed_size(&raw, 1);
    let msg = parse_mtom_body(&ct, body, &store, &quotas)
        .await
        .expect("mtom parse");
    assert_eq!(msg.root_xml.as_ref(), root_xml);
    let resolved = msg
        .resolve_xop_href("cid:doc%201%2Bpdf%40qhin.example.org")
        .expect("resolve href");
    assert_eq!(resolved.content_id, att_cid);
    assert_eq!(resolved.byte_len, att_bytes.len() as u64);
    assert_eq!(resolved.sha256, sha256_bytes(att_bytes));
    assert_eq!(resolved.sha1, sha1_bytes(att_bytes));
    assert_eq!(read_all(&store, &resolved.storage_key).await, att_bytes);
}

#[tokio::test]
async fn supports_preamble_lwsp_obs_fold_non_first_root_and_empty_attachment() {
    let store = InMemoryAttachmentStore::new();
    let boundary = "b42";
    let payload = concat!(
        "This is a MIME preamble\r\n",
        "ignored before the first boundary\r\n",
        "--b42  \t\r\n",
        "Content-ID: <empty@qhin>\r\n",
        "Content-Type: application/octet-stream\r\n",
        "\r\n",
        "\r\n",
        "--b42\r\n",
        "Content-Type: application/xop+xml;\r\n",
        " charset=utf-8;\r\n",
        "\ttype=\"application/soap+xml\"\r\n",
        "Content-ID: <root@qhin>\r\n",
        "\r\n",
        "<root/>\r\n",
        "--b42-- \t\r\n",
        "trailing epilogue ignored"
    );
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; \
         start=\"<root@qhin>\"; start-info=\"application/soap+xml\""
    );

    let (body, _) = ChunkedBody::fixed_size(payload.as_bytes(), 3);
    let msg = parse_mtom_body(&ct, body, &store, &MtomQuotas::default())
        .await
        .expect("parse");
    assert_eq!(msg.root_xml.as_ref(), b"<root/>");
    assert_eq!(msg.attachments.len(), 1);
    assert_eq!(msg.attachments[0].content_id, "empty@qhin");
    assert_eq!(msg.attachments[0].byte_len, 0);
    assert_eq!(msg.attachments[0].sha256, sha256_bytes(&[]));
    assert_eq!(msg.attachments[0].sha1, sha1_bytes(&[]));
    assert!(
        read_all(&store, &msg.attachments[0].storage_key)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn rejects_malformed_mime_and_cleans_up_partial_attachments() {
    let store = InMemoryAttachmentStore::new();
    let boundary = "clean-b";
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; start=\"<r>\""
    );

    // Valid first attachment, then duplicate Content-ID on second part -> must clean up store
    let dup = concat!(
        "--clean-b\r\n",
        "Content-Type: application/xop+xml\r\n",
        "Content-ID: <r>\r\n\r\n",
        "<r/>\r\n",
        "--clean-b\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-ID: <a1>\r\n\r\n",
        "data1\r\n",
        "--clean-b\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-ID: <a1>\r\n\r\n",
        "data2\r\n",
        "--clean-b--\r\n"
    );
    let err = parse_mtom_body(
        &ct,
        Full::new(Bytes::from(dup)),
        &store,
        &MtomQuotas::default(),
    )
    .await
    .expect_err("duplicate cid");
    assert!(matches!(err, MtomError::DuplicateContentId(_)));
    assert!(
        store.is_empty(),
        "partial attachments must be deleted on error"
    );

    // Unsupported Content-Transfer-Encoding: quoted-printable
    let qp = concat!(
        "--clean-b\r\n",
        "Content-Type: application/xop+xml\r\n",
        "Content-ID: <r>\r\n\r\n",
        "<r/>\r\n",
        "--clean-b\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "Content-ID: <a1>\r\n\r\n",
        "AAAA\r\n",
        "--clean-b--\r\n"
    );
    let err = parse_mtom_body(
        &ct,
        Full::new(Bytes::from(qp)),
        &store,
        &MtomQuotas::default(),
    )
    .await
    .expect_err("quoted-printable rejected");
    assert!(matches!(
        err,
        MtomError::ContentTransferEncodingUnsupported(_)
    ));
    assert!(
        store.is_empty(),
        "partial attachments must be deleted on unsupported CTE"
    );

    // Malformed base64 Content-Transfer-Encoding fails closed and cleans up store
    let bad_b64 = concat!(
        "--clean-b\r\n",
        "Content-Type: application/xop+xml\r\n",
        "Content-ID: <r>\r\n\r\n",
        "<r/>\r\n",
        "--clean-b\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "Content-ID: <a1>\r\n\r\n",
        "!!!not-base64!!!\r\n",
        "--clean-b--\r\n"
    );
    let err = parse_mtom_body(
        &ct,
        Full::new(Bytes::from(bad_b64)),
        &store,
        &MtomQuotas::default(),
    )
    .await
    .expect_err("malformed base64 rejected");
    assert!(matches!(err, MtomError::MalformedMime(_)));
    assert!(
        store.is_empty(),
        "partial attachments must be deleted on malformed base64"
    );

    // Missing closing boundary
    let eof = "--clean-b\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\n\r\n<r/>";
    let err = parse_mtom_body(
        &ct,
        Full::new(Bytes::from(eof)),
        &store,
        &MtomQuotas::default(),
    )
    .await
    .expect_err("missing closing boundary");
    assert!(matches!(err, MtomError::UnexpectedEof(_)));
}

#[tokio::test]
async fn enforces_all_six_quotas_and_aborts_early() {
    let store = InMemoryAttachmentStore::new();
    let boundary = "q";
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; start=\"<r>\""
    );

    // 1. max_header_line_bytes (no newline runaway header)
    let mut runaway = b"--q\r\nX-Big: ".to_vec();
    runaway.extend_from_slice(&vec![b'A'; 4096]);
    let (body, polled) = ChunkedBody::fixed_size(&runaway, 16);
    let q = MtomQuotas {
        max_header_line_bytes: 64,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, body, &store, &q)
        .await
        .expect_err("header line quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::HeaderLineBytes,
            ..
        }
    ));
    assert!(
        polled.load(Ordering::SeqCst) < 256,
        "must abort without reading rest of stream"
    );

    // 2. max_headers_per_part
    let mut many_headers =
        b"--q\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\n".to_vec();
    for i in 0..10 {
        many_headers.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    many_headers.extend_from_slice(b"\r\n<r/>\r\n--q--\r\n");
    let q = MtomQuotas {
        max_headers_per_part: 4,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, Full::new(Bytes::from(many_headers)), &store, &q)
        .await
        .expect_err("headers per part quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::HeadersPerPart,
            ..
        }
    ));

    // 3. max_parts
    let mut parts_msg =
        b"--q\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\n\r\n<r/>".to_vec();
    for i in 0..5 {
        parts_msg.extend_from_slice(
            format!(
                "\r\n--q\r\nContent-Type: application/octet-stream\r\nContent-ID: <a{i}>\r\n\r\nx"
            )
            .as_bytes(),
        );
    }
    parts_msg.extend_from_slice(b"\r\n--q--\r\n");
    let q = MtomQuotas {
        max_parts: 3,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, Full::new(Bytes::from(parts_msg)), &store, &q)
        .await
        .expect_err("parts quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::Parts,
            ..
        }
    ));
    assert!(store.is_empty(), "aborted parse must clean up attachments");

    // 4. max_root_xml_bytes (aborts early on large stream)
    let mut big_root =
        b"--q\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\n\r\n".to_vec();
    big_root.extend_from_slice(&vec![b'x'; 8192]);
    big_root.extend_from_slice(b"\r\n--q--\r\n");
    let (body, polled) = ChunkedBody::fixed_size(&big_root, 32);
    let q = MtomQuotas {
        max_root_xml_bytes: 128,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, body, &store, &q)
        .await
        .expect_err("root xml quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::RootXmlBytes,
            ..
        }
    ));
    assert!(
        polled.load(Ordering::SeqCst) < 512,
        "must abort without buffering full root"
    );

    // 5. max_attachment_bytes (aborts early and deletes partial attachment)
    let mut big_att = b"--q\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\n\r\n<r/>\
                        \r\n--q\r\nContent-Type: application/octet-stream\r\nContent-ID: <a>\r\n\r\n"
        .to_vec();
    big_att.extend_from_slice(&vec![0xAB; 8192]);
    big_att.extend_from_slice(b"\r\n--q--\r\n");
    let (body, polled) = ChunkedBody::fixed_size(&big_att, 32);
    let q = MtomQuotas {
        max_attachment_bytes: 256,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, body, &store, &q)
        .await
        .expect_err("attachment quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::AttachmentBytes,
            ..
        }
    ));
    assert!(
        polled.load(Ordering::SeqCst) < 1024,
        "must abort without buffering full attachment"
    );
    assert!(store.is_empty(), "aborted attachment must be deleted");

    // 6. max_total_bytes
    let huge = vec![b'P'; 4096];
    let (body, polled) = ChunkedBody::fixed_size(&huge, 64);
    let q = MtomQuotas {
        max_total_bytes: 200,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, body, &store, &q)
        .await
        .expect_err("total quota");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            ..
        }
    ));
    assert!(
        polled.load(Ordering::SeqCst) <= 256,
        "must stop right at total quota"
    );
}

#[tokio::test]
async fn header_line_obs_fold_cannot_bypass_quota() {
    let store = InMemoryAttachmentStore::new();
    let boundary = "fold";
    let ct = format!(
        "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; start=\"<r>\""
    );
    let mut msg =
        b"--fold\r\nContent-Type: application/xop+xml\r\nContent-ID: <r>\r\nX-Fold: ".to_vec();
    msg.extend_from_slice(&[b'a'; 40]);
    msg.extend_from_slice(b"\r\n ");
    msg.extend_from_slice(&[b'b'; 40]);
    msg.extend_from_slice(b"\r\n\r\n<r/>\r\n--fold--\r\n");

    let q = MtomQuotas {
        max_header_line_bytes: 60,
        ..MtomQuotas::default()
    };
    let err = parse_mtom_body(&ct, Full::new(Bytes::from(msg)), &store, &q)
        .await
        .expect_err("obs-fold must enforce combined line limit");
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::HeaderLineBytes,
            ..
        }
    ));
}

#[test]
fn proptest_arbitrary_chunk_splits_produce_identical_messages() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let att_data_strat = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..256),
        // Inject tricky boundary-prefix and CRLF sequences directly into binary data
        Just(b"\r\n--pt-bndXYZ\r\n--pt-bnd--not\r\n\r\n--pt-b\r\n".to_vec()),
        Just(Vec::new()),
        Just(b"ends-with-crlf\r\n".to_vec()),
    ];

    proptest!(ProptestConfig::with_cases(48), |(
        root_xml in prop::collection::vec(any::<u8>(), 0..200),
        attachments in prop::collection::vec(att_data_strat, 0..4),
        chunk_sizes in prop::collection::vec(1usize..19, 1..12),
    )| {
        let boundary = "pt-bnd";
        let root_cid = "root@pt.example.org";
        let att_parts: Vec<(String, String, Vec<u8>)> = attachments
            .into_iter()
            .enumerate()
            .map(|(i, data)| (format!("att-{i}@pt.example.org"), "application/octet-stream".to_owned(), data))
            .collect();
        let raw = build_raw_mtom(boundary, root_cid, &root_xml, &att_parts);
        let ct = format!(
            "multipart/related; type=\"application/xop+xml\"; boundary=\"{boundary}\"; \
             start=\"<{root_cid}>\"; start-info=\"application/soap+xml\""
        );

        rt.block_on(async {
            let store = InMemoryAttachmentStore::new();
            let quotas = MtomQuotas::default();

            let baseline = parse_mtom_body(&ct, Full::new(Bytes::from(raw.clone())), &store, &quotas)
                .await
                .expect("baseline parse");

            for schedule in [&[1usize][..], &[2][..], &[7][..], &chunk_sizes[..]] {
                let (body, _) = ChunkedBody::from_slices(&raw, schedule);
                let parsed = parse_mtom_body(&ct, body, &store, &quotas)
                    .await
                    .expect("chunked parse");

                prop_assert_eq!(&parsed.root_xml, &baseline.root_xml);
                prop_assert_eq!(parsed.attachments.len(), baseline.attachments.len());
                for (got, exp) in parsed.attachments.iter().zip(baseline.attachments.iter()) {
                    prop_assert_eq!(&got.content_id, &exp.content_id);
                    prop_assert_eq!(&got.content_type, &exp.content_type);
                    prop_assert_eq!(got.byte_len, exp.byte_len);
                    prop_assert_eq!(got.sha256, exp.sha256);
                    prop_assert_eq!(got.sha1, exp.sha1);
                    let got_bytes = read_all(&store, &got.storage_key).await;
                    let exp_bytes = read_all(&store, &exp.storage_key).await;
                    prop_assert_eq!(got_bytes, exp_bytes);
                }
            }
            Ok(())
        })?;
    });
}
