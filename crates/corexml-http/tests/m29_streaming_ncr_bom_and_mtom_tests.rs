//! M29 (#53) conformance & boundary tests for `corexml-http` / `corexml-core`:
//! - Chunked streaming NCR & BOM parity across 1, 2, 3, 5, 7, 13, and 64-byte HTTP body frames
//!   (UTF-8 with/without BOM, UTF-16LE/BE with/without BOM, multi-byte UTF-8, CRLF, NCRs,
//!   and adversarial encoding/BOM/DTD rejections).
//! - Large-header streaming MTOM (`max_header_line_bytes = 96 KiB > 64 KiB FEED_SLICE_LEN`)
//!   with 72 KiB headers, 96 KiB + 1 quota enforcement, RFC 2046 1024-byte LWSP boundary padding
//!   across chunk boundaries, and non-streaming `parse_mtom_package` 72 KiB / 96 KiB + 1 checks.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, Xml10Edition, XmlEvent};
use corexml_http::streaming_mtom::{
    InMemoryAttachmentStore, MtomError, MtomQuotas, QuotaKind, parse_mtom_body,
};
use corexml_http::{
    HttpXmlFailureKind, HttpXmlOptions, MtomLimits, OutputXmlCharset, collect_bounded_body,
    encode_http_xml_bytes, parse_mtom_package, read_raw_xml_from_body,
};
use http_body::{Body, Frame, SizeHint};
use proptest::prelude::*;

struct ChunkedBody {
    data: Vec<u8>,
    chunk_size: usize,
    pos: usize,
}

impl ChunkedBody {
    fn new(data: Vec<u8>, chunk_size: usize) -> Self {
        Self {
            data,
            chunk_size: chunk_size.max(1),
            pos: 0,
        }
    }
}

impl Body for ChunkedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.pos >= this.data.len() {
            return Poll::Ready(None);
        }
        let end = this
            .pos
            .saturating_add(this.chunk_size)
            .min(this.data.len());
        let slice = this.data.get(this.pos..end).unwrap_or(&[]);
        this.pos = end;
        Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(slice)))))
    }
}

fn collect_events(utf8: &[u8]) -> Result<Vec<String>, String> {
    let mut reader = Utf8XmlReader::new(utf8, Utf8XmlReaderOptions::default())
        .map_err(|e| format!("{:?}", e.kind))?;
    let mut out = Vec::new();
    while let Some(ev) = reader.read_event().map_err(|e| format!("{:?}", e.kind))? {
        match ev {
            XmlEvent::StartElement {
                local_name,
                attributes,
                ..
            } => {
                let attrs: Vec<String> = attributes
                    .iter()
                    .map(|a| format!("{}={}", a.local_name, a.value.as_str()))
                    .collect();
                out.push(format!("S:{local_name}:{}", attrs.join(",")));
            }
            XmlEvent::Text(t) => out.push(format!("T:{}", t.as_str())),
            XmlEvent::EndElement { local_name, .. } => out.push(format!("E:{local_name}")),
            _ => {}
        }
    }
    Ok(out)
}

#[tokio::test]
async fn chunked_streaming_ncr_and_bom_parity_across_all_chunk_sizes() {
    let raw_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<Doc a=\"&#65;&#000066;&#xFF21;&#x1F600;\">",
        "caf\u{00E9} \u{20AC} \u{1F600}\r\n",
        "line2 &#xD;&#xA; &#65;&amp;&lt;&gt;",
        "</Doc>"
    );
    let raw_bytes = raw_xml.as_bytes();
    let utf8_bom = [b"\xEF\xBB\xBF".as_slice(), raw_bytes].concat();

    let raw_no_decl = concat!(
        "<Doc a=\"&#65;&#000066;&#xFF21;&#x1F600;\">",
        "caf\u{00E9} \u{20AC} \u{1F600}\r\n",
        "line2 &#xD;&#xA; &#65;&amp;&lt;&gt;",
        "</Doc>"
    );
    let utf16le_nobom =
        encode_http_xml_bytes(raw_no_decl.as_bytes(), OutputXmlCharset::Utf16LeNoBom).unwrap();
    let utf16be_nobom =
        encode_http_xml_bytes(raw_no_decl.as_bytes(), OutputXmlCharset::Utf16BeNoBom).unwrap();
    let utf16le_bom = [b"\xFF\xFE".as_slice(), utf16le_nobom.as_slice()].concat();
    let utf16be_bom = [b"\xFE\xFF".as_slice(), utf16be_nobom.as_slice()].concat();

    let cases: [(&str, &[u8]); 6] = [
        ("application/xml; charset=utf-8", raw_bytes),
        ("application/xml", &utf8_bom),
        ("application/xml", &utf16le_bom),
        ("application/xml", &utf16be_bom),
        (
            "application/xml; charset=utf-16le",
            utf16le_nobom.as_slice(),
        ),
        (
            "application/xml; charset=utf-16be",
            utf16be_nobom.as_slice(),
        ),
    ];

    let opts = HttpXmlOptions::default();
    let chunk_sizes = [1usize, 2, 3, 5, 7, 13, 64];

    for (ct, payload) in cases {
        let baseline = read_raw_xml_from_body(
            ct,
            ChunkedBody::new(payload.to_vec(), payload.len().max(1)),
            &opts,
        )
        .await
        .unwrap();
        let baseline_events = collect_events(baseline.as_slice()).unwrap();
        assert!(
            baseline_events
                .iter()
                .any(|e| e.contains("AB\u{FF21}\u{1F600}"))
        );

        for &cs in &chunk_sizes {
            let decoded = read_raw_xml_from_body(ct, ChunkedBody::new(payload.to_vec(), cs), &opts)
                .await
                .unwrap();
            assert_eq!(
                decoded.as_slice(),
                baseline.as_slice(),
                "UTF-8 bytes diverged for ct={ct} chunk_size={cs}"
            );
            assert_eq!(
                collect_events(decoded.as_slice()).unwrap(),
                baseline_events,
                "XML events diverged for ct={ct} chunk_size={cs}"
            );
        }
    }

    // Adversarial inputs MUST fail identically across chunk sizes [1, 2, 3, 5, 7].
    let dup_bom = b"\xEF\xBB\xBF\xEF\xBB\xBF<Root/>".to_vec();
    let bom_mismatch = [
        b"\xFF\xFE".as_slice(),
        encode_http_xml_bytes(
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?><Root/>",
            OutputXmlCharset::Utf16LeNoBom,
        )
        .unwrap()
        .as_slice(),
    ]
    .concat();
    let unpaired_surrogate_le = vec![0xFF, 0xFE, 0x3C, 0x00, 0x00, 0xD8, 0x3E, 0x00];
    let ncr_overflow = b"<Root>&#x110000;</Root>".to_vec();
    let dtd_doc = b"<!DOCTYPE Root><Root/>".to_vec();

    let bad_cases: [(&str, Vec<u8>); 5] = [
        ("dup_bom", dup_bom),
        ("bom_mismatch", bom_mismatch),
        ("unpaired_surrogate_le", unpaired_surrogate_le),
        ("ncr_overflow", ncr_overflow),
        ("dtd_doc", dtd_doc),
    ];
    for (label, payload) in &bad_cases {
        for &cs in &[1usize, 2, 3, 5, 7] {
            let full_res = match read_raw_xml_from_body(
                "application/xml",
                ChunkedBody::new(payload.clone(), cs),
                &opts,
            )
            .await
            {
                Ok(decoded) => collect_events(decoded.as_slice()).map(|_| ()),
                Err(e) => Err(e.to_string()),
            };
            assert!(
                full_res.is_err(),
                "expected failure for case={label} chunk_size={cs}"
            );
        }
    }
}

#[tokio::test]
async fn large_header_streaming_and_buffered_mtom_and_boundary_padding() {
    let boundary = "m29-mtom-boundary";
    let ct = format!(
        r#"multipart/related; type="application/xop+xml"; start="<root@m29>"; start-info="application/soap+xml"; boundary="{boundary}""#
    );
    let root_xml = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Ok/></s:Body></s:Envelope>"#;

    let quotas = MtomQuotas {
        max_header_line_bytes: 96 * 1024,
        max_root_xml_bytes: 256 * 1024,
        max_total_bytes: 512 * 1024,
        ..MtomQuotas::default()
    };

    // 1. Valid 72 KiB MIME part header line (> 64 KiB FEED_SLICE_LEN) across 4 KiB, 17 KiB, 64 KiB chunks.
    let big_header_val = "A".repeat(72 * 1024);
    let body_72k = format!(
        "--{boundary}\r\nContent-Type: application/xop+xml; type=\"application/soap+xml\"\r\nContent-ID: <root@m29>\r\nX-Large-Header: {big_header_val}\r\n\r\n{}\r\n--{boundary}--\r\n",
        std::str::from_utf8(root_xml).unwrap()
    )
    .into_bytes();

    for &cs in &[4 * 1024usize, 17 * 1024, 64 * 1024] {
        let store = InMemoryAttachmentStore::default();
        let framed = parse_mtom_body(&ct, ChunkedBody::new(body_72k.clone(), cs), &store, &quotas)
            .await
            .unwrap();
        assert_eq!(framed.root_xml.as_ref(), root_xml);
    }

    // 2. Oversized 96 KiB + 1 byte header line MUST fail closed with HeaderLineBytes quota error.
    let oversized_header = "B".repeat(96 * 1024 + 1);
    let body_over = format!(
        "--{boundary}\r\nContent-Type: application/xop+xml\r\nContent-ID: <root@m29>\r\nX-Too-Big: {oversized_header}\r\n\r\n{}\r\n--{boundary}--\r\n",
        std::str::from_utf8(root_xml).unwrap()
    )
    .into_bytes();
    let store = InMemoryAttachmentStore::default();
    let err = parse_mtom_body(&ct, ChunkedBody::new(body_over, 16 * 1024), &store, &quotas)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        MtomError::QuotaExceeded {
            kind: QuotaKind::HeaderLineBytes,
            ..
        }
    ));

    // 3. RFC 2046 transport padding: 1024 LWSP succeeds across 1/7/64-byte chunks; 1025 fails closed.
    let ok_pad = " \t".repeat(512); // 1024 bytes
    let body_ok_pad = format!(
        "--{boundary}{ok_pad}\r\nContent-Type: application/xop+xml\r\nContent-ID: <root@m29>\r\n\r\n{}\r\n--{boundary}--{ok_pad}\r\n",
        std::str::from_utf8(root_xml).unwrap()
    )
    .into_bytes();
    for &cs in &[1usize, 7, 64] {
        let store = InMemoryAttachmentStore::default();
        let framed = parse_mtom_body(
            &ct,
            ChunkedBody::new(body_ok_pad.clone(), cs),
            &store,
            &quotas,
        )
        .await
        .unwrap();
        assert_eq!(framed.root_xml.as_ref(), root_xml);
    }

    let bad_pad = " ".repeat(1025);
    let body_bad_pad = format!(
        "--{boundary}{bad_pad}\r\nContent-Type: application/xop+xml\r\nContent-ID: <root@m29>\r\n\r\n{}\r\n--{boundary}--\r\n",
        std::str::from_utf8(root_xml).unwrap()
    )
    .into_bytes();
    let store = InMemoryAttachmentStore::default();
    assert!(
        parse_mtom_body(&ct, ChunkedBody::new(body_bad_pad, 17), &store, &quotas)
            .await
            .is_err()
    );

    // 4. Non-streaming `parse_mtom_package` with 96 KiB max_header_bytes accepts 72 KiB & rejects >96 KiB.
    let limits = MtomLimits {
        max_header_bytes: 96 * 1024,
        max_total_bytes: 512 * 1024,
        ..MtomLimits::default()
    };
    let pkg = parse_mtom_package(&ct, &body_72k, &limits).unwrap();
    assert_eq!(pkg.root_xml.as_slice(), root_xml);

    let body_over_hdr_block = format!(
        "--{boundary}\r\nContent-Type: application/xop+xml\r\nContent-ID: <root@m29>\r\nX-Big: {}\r\n\r\n{}\r\n--{boundary}--\r\n",
        "C".repeat(96 * 1024 + 1),
        std::str::from_utf8(root_xml).unwrap()
    )
    .into_bytes();
    let err = parse_mtom_package(&ct, &body_over_hdr_block, &limits).unwrap_err();
    assert_eq!(err.kind, HttpXmlFailureKind::LimitExceeded);
}

struct OverclaimedBody {
    actual: Vec<u8>,
    declared_len: u64,
    sent: bool,
}

impl Body for OverclaimedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.sent {
            return Poll::Ready(None);
        }
        this.sent = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(&this.actual)))))
    }

    fn size_hint(&self) -> SizeHint {
        if self.sent {
            SizeHint::with_exact(0)
        } else {
            SizeHint::with_exact(self.declared_len)
        }
    }
}

#[tokio::test]
async fn rejects_declared_length_exceeding_quota_or_received_wire_bytes() {
    // 1. Heartbleed-style over-claim exceeding quota (`65_535 > 16_384`) fails closed immediately.
    let over_quota = OverclaimedBody {
        actual: b"ABCD".to_vec(),
        declared_len: 65_535,
        sent: false,
    };
    let err_quota = collect_bounded_body(over_quota, 16 * 1024)
        .await
        .unwrap_err();
    assert_eq!(err_quota.kind, HttpXmlFailureKind::LimitExceeded);

    // 2. Valid-quota declared length (`4096 <= 16_384`) with truncated 4-byte wire body fails closed.
    let truncated = OverclaimedBody {
        actual: b"ABCD".to_vec(),
        declared_len: 4096,
        sent: false,
    };
    let err_trunc = collect_bounded_body(truncated, 16 * 1024)
        .await
        .unwrap_err();
    assert_eq!(err_trunc.kind, HttpXmlFailureKind::TransportFailed);
    assert_eq!(err_trunc.code, "CXML_HTTP_TRUNCATED_BODY");

    // 3. Same truncated body through `read_raw_xml_from_body` also fails closed.
    let truncated_xml = OverclaimedBody {
        actual: b"<ok/>".to_vec(),
        declared_len: 4096,
        sent: false,
    };
    let opts = HttpXmlOptions {
        max_body_bytes: 16 * 1024,
        ..HttpXmlOptions::default()
    };
    let err_read = read_raw_xml_from_body("application/xml", truncated_xml, &opts)
        .await
        .unwrap_err();
    assert_eq!(err_read.kind, HttpXmlFailureKind::TransportFailed);
    assert_eq!(err_read.code, "CXML_HTTP_TRUNCATED_BODY");
}

struct ScheduledChunkBody {
    data: Vec<u8>,
    schedule: Vec<usize>,
    pos: usize,
    idx: usize,
}

impl Body for ScheduledChunkBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.pos >= this.data.len() {
            return Poll::Ready(None);
        }
        let step = this.schedule.get(this.idx).copied().unwrap_or(1).max(1);
        this.idx = this.idx.saturating_add(1);
        let end = this.pos.saturating_add(step).min(this.data.len());
        let slice = this.data.get(this.pos..end).unwrap_or(&[]);
        this.pos = end;
        Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(slice)))))
    }
}

#[test]
fn proptest_irregular_chunk_splits_match_contiguous_for_bom_and_multibyte_utf8() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let xml = "\u{FEFF}<Patient><Name>José 中 🧬</Name><Note>αβγ &#65;&#x1F600;</Note></Patient>"
        .as_bytes()
        .to_vec();
    let opts = HttpXmlOptions::default();

    let baseline = rt
        .block_on(read_raw_xml_from_body(
            "application/xml",
            ChunkedBody::new(xml.clone(), xml.len()),
            &opts,
        ))
        .expect("contiguous baseline must decode");
    let baseline_events = collect_events(baseline.as_slice()).expect("baseline events");

    proptest!(ProptestConfig::with_cases(64), |(
        chunks in prop::collection::vec(1usize..=8, 1..64)
    )| {
        let body = ScheduledChunkBody {
            data: xml.clone(),
            schedule: chunks,
            pos: 0,
            idx: 0,
        };
        let decoded = rt
            .block_on(read_raw_xml_from_body("application/xml", body, &opts))
            .expect("irregular chunked decode must succeed");
        prop_assert_eq!(decoded.as_slice(), baseline.as_slice());
        let events = collect_events(decoded.as_slice()).expect("chunked events");
        prop_assert_eq!(events, baseline_events.clone());
    });
}

#[tokio::test]
async fn chunked_raw_invalid_utf8_and_interior_bom_vectors_fail_closed() {
    let opts = HttpXmlOptions::default();
    let vectors: &[(&str, &[u8])] = &[
        ("overlong_lt", b"\xC0\xBCa/>"),
        ("overlong_nul", b"<a>\xC0\x80</a>"),
        ("utf8_surrogate_half", b"<a>\xED\xA0\x80</a>"),
        ("above_u10ffff", b"<a>\xF4\x90\x80\x80</a>"),
        ("invalid_continuation", b"<a>\x80</a>"),
        ("double_utf8_bom", b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>"),
    ];

    for (label, bytes) in vectors {
        for &cs in &[1usize, 2, 3] {
            let res = match read_raw_xml_from_body(
                "application/xml",
                ChunkedBody::new(bytes.to_vec(), cs),
                &opts,
            )
            .await
            {
                Ok(decoded) => {
                    assert!(
                        !std::str::from_utf8(decoded.as_slice())
                            .unwrap_or("")
                            .contains('\u{FFFD}'),
                        "case {label} chunk={cs}: unexpectedly produced U+FFFD"
                    );
                    collect_events(decoded.as_slice()).map(|_| ())
                }
                Err(e) => Err(e.to_string()),
            };
            assert!(
                res.is_err(),
                "case {label} chunk={cs} must fail closed without lossy substitution"
            );
        }
    }

    // Interior `U+FEFF` inside an element name fails closed under XML 1.0 Fourth Edition
    // across 1-, 2-, and 3-byte chunk boundaries.
    let fourth_opts = Utf8XmlReaderOptions {
        edition: Xml10Edition::Fourth,
        ..Utf8XmlReaderOptions::default()
    };
    for &cs in &[1usize, 2, 3] {
        let decoded = read_raw_xml_from_body(
            "application/xml",
            ChunkedBody::new(b"<a\xEF\xBB\xBFb/>".to_vec(), cs),
            &opts,
        )
        .await
        .expect("raw UTF-8 bytes decode before edition-specific name validation");
        let mut reader = Utf8XmlReader::new(decoded.as_slice(), fourth_opts)
            .expect("reader constructs before scanning element name");
        let mut saw_err = false;
        while let Some(res) = reader.read_event().transpose() {
            if res.is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(
            saw_err,
            "XML 1.0 4e must reject U+FEFF inside element name for chunk={cs}"
        );
    }
}
