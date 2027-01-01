//! Integration tests for `corexml_http::streaming_mtom` encrypted disk spooling, encoder, and Tower layer.
#![cfg(feature = "streaming-mtom")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aws_lc_rs::digest;
use bytes::Bytes;
use corexml_http::streaming_mtom::{
    AttachmentStore, DEFAULT_STREAM_CHUNK_SIZE, EncryptedTempFileStore, FramedSoapMessage,
    InMemoryAttachmentStore, MtomBody, MtomFramingLayer, MtomQuotas, OutboundPart,
    OutboundPartSource, generate_boundary, parse_mtom_body,
};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower_layer::Layer;
use tower_service::Service;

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

#[tokio::test]
async fn encrypted_temp_file_store_encrypts_at_rest_and_unlinks_deterministically() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let store = EncryptedTempFileStore::with_dir(dir.path()).expect("create store");
    let secret = b"TOP-SECRET-CLINICAL-CCDA-MARKER-PATIENT-1234567890-";
    let mut plaintext = Vec::new();
    for _ in 0..3000 {
        plaintext.extend_from_slice(secret);
    }

    let (key, mut sink) = store
        .create_sink("doc@qhin", "application/xml")
        .await
        .expect("create sink");
    let path = dir.path().join(format!("{key}.mtom.enc"));
    assert!(path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "temp file must be owner-only readable/writable"
        );
    }

    // Write in uneven chunks spanning multiple 64 KiB AEAD frames
    for chunk in plaintext.chunks(10_000) {
        sink.write_all(chunk).await.expect("write chunk");
    }
    sink.shutdown().await.expect("shutdown sink");
    drop(sink);

    let on_disk = std::fs::read(&path).expect("read ciphertext");
    assert!(
        !on_disk.windows(secret.len()).any(|w| w == secret),
        "plaintext sentinel MUST NOT appear anywhere on disk"
    );

    // Round-trip decrypt matches exactly
    let mut src = store.open_source(&key).await.expect("open source");
    let mut decrypted = Vec::new();
    src.read_to_end(&mut decrypted).await.expect("decrypt all");
    drop(src);
    assert_eq!(decrypted, plaintext);

    // Delete unlinks immediately
    store.delete(&key).await.expect("delete");
    assert!(!path.exists(), "temp file must be unlinked on delete");

    // Store drop unlinks remaining files
    let (key2, mut sink2) = store
        .create_sink("doc2@qhin", "application/octet-stream")
        .await
        .expect("create sink2");
    let path2 = dir.path().join(format!("{key2}.mtom.enc"));
    sink2.write_all(b"ephemeral payload").await.expect("write2");
    sink2.shutdown().await.expect("shutdown2");
    drop(sink2);
    assert!(path2.exists());
    drop(store);
    assert!(
        !path2.exists(),
        "temp file must be unlinked when store drops"
    );
}

#[tokio::test]
async fn encrypted_temp_file_store_rejects_unfinalized_drop_unlinks_immediately() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let store = EncryptedTempFileStore::with_dir(dir.path()).expect("store");
    let (key, mut sink) = store
        .create_sink("cancel@qhin", "application/octet-stream")
        .await
        .unwrap();
    let path = dir.path().join(format!("{key}.mtom.enc"));
    sink.write_all(b"partial upload").await.unwrap();
    assert!(
        store.open_source(&key).await.is_err(),
        "unfinalized sink must not be readable"
    );
    drop(sink);
    assert!(
        !path.exists(),
        "dropping unfinalized sink must unlink immediately"
    );
}

#[tokio::test]
async fn encrypted_temp_file_store_rejects_tamper_truncation_trailing_and_reorder() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let store = EncryptedTempFileStore::with_dir(dir.path()).expect("store");
    // Exact 2 full chunks (128 KiB) so final chunk is an authenticated 0-byte sentinel
    let exact_two_chunks = vec![0x42u8; DEFAULT_STREAM_CHUNK_SIZE * 2];

    let write_object = |data: Vec<u8>| {
        let store = store.clone();
        let base_dir = dir.path().to_path_buf();
        async move {
            let (key, mut sink) = store
                .create_sink("t@qhin", "application/octet-stream")
                .await
                .unwrap();
            let path = base_dir.join(format!("{key}.mtom.enc"));
            sink.write_all(&data).await.unwrap();
            sink.shutdown().await.unwrap();
            (key, path)
        }
    };

    // 1. Flip a byte inside ciphertext/tag
    let (key, path) = write_object(exact_two_chunks.clone()).await;
    let orig = std::fs::read(&path).unwrap();
    let mut flipped = orig.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    std::fs::write(&path, &flipped).unwrap();
    let mut buf = Vec::new();
    let err = store
        .open_source(&key)
        .await
        .unwrap()
        .read_to_end(&mut buf)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 2. Flip header magic byte
    let mut bad_magic = orig.clone();
    bad_magic[0] ^= 0xFF;
    std::fs::write(&path, &bad_magic).unwrap();
    let mut buf = Vec::new();
    assert!(
        store
            .open_source(&key)
            .await
            .unwrap()
            .read_to_end(&mut buf)
            .await
            .is_err()
    );

    // 3. Truncate final 0-byte sentinel chunk (exact chunk-boundary truncation)
    // Header (18) + tag (16) = 34 bytes for final empty sentinel chunk
    let truncated_at_boundary = &orig[..orig.len() - 34];
    std::fs::write(&path, truncated_at_boundary).unwrap();
    let mut buf = Vec::new();
    let err = store
        .open_source(&key)
        .await
        .unwrap()
        .read_to_end(&mut buf)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 4. Truncate 1 byte
    std::fs::write(&path, &orig[..orig.len() - 1]).unwrap();
    let mut buf = Vec::new();
    assert!(
        store
            .open_source(&key)
            .await
            .unwrap()
            .read_to_end(&mut buf)
            .await
            .is_err()
    );

    // 5. Append 1 trailing byte after final chunk
    let mut trailing = orig.clone();
    trailing.push(0x00);
    std::fs::write(&path, &trailing).unwrap();
    let mut buf = Vec::new();
    assert!(
        store
            .open_source(&key)
            .await
            .unwrap()
            .read_to_end(&mut buf)
            .await
            .is_err()
    );

    // 6. Swap chunk 0 and chunk 1
    let record_len = 18 + DEFAULT_STREAM_CHUNK_SIZE + 16;
    let mut swapped = Vec::with_capacity(orig.len());
    swapped.extend_from_slice(&orig[record_len..record_len * 2]);
    swapped.extend_from_slice(&orig[..record_len]);
    swapped.extend_from_slice(&orig[record_len * 2..]);
    std::fs::write(&path, &swapped).unwrap();
    let mut buf = Vec::new();
    assert!(
        store
            .open_source(&key)
            .await
            .unwrap()
            .read_to_end(&mut buf)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn encrypted_temp_file_store_handles_zero_byte_attachment() {
    let store = EncryptedTempFileStore::new().expect("store");
    let (key, mut sink) = store
        .create_sink("zero@qhin", "application/octet-stream")
        .await
        .unwrap();
    sink.shutdown().await.unwrap();
    let mut src = store.open_source(&key).await.unwrap();
    let mut out = Vec::new();
    src.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty());
}

#[tokio::test]
async fn multi_mib_streaming_round_trip_uses_bounded_64kib_chunks() {
    let store: Arc<dyn AttachmentStore> = Arc::new(EncryptedTempFileStore::new().expect("store"));
    let size = 5 * 1024 * 1024 + 137;
    let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let expected_sha256 = sha256_bytes(&payload);
    let expected_sha1 = sha1_bytes(&payload);

    let root_xml = Bytes::from_static(
        b"<soap:Envelope><soap:Body><xop:Include href=\"cid:large-doc%40qhin.org\"/></soap:Body></soap:Envelope>",
    );
    let boundary = generate_boundary();
    let outbound = MtomBody::new(
        boundary.clone(),
        "root@qhin.org",
        root_xml.clone(),
        vec![OutboundPart {
            content_id: "large-doc@qhin.org".to_owned(),
            content_type: "application/pdf".to_owned(),
            source: OutboundPartSource::Direct(Box::new(std::io::Cursor::new(payload.clone()))),
        }],
    )
    .expect("outbound body");
    let ct = outbound
        .content_type_header(Some("urn:ihe:iti:2007:RetrieveDocumentSet"))
        .expect("content type")
        .to_str()
        .expect("utf8")
        .to_owned();

    // Verify outbound frame sizes never exceed 64 KiB for streamed chunks
    let mut collected = Vec::with_capacity(size + 4096);
    let mut body = outbound;
    while let Some(frame) = body.frame().await {
        let data = frame.expect("frame ok").into_data().expect("data frame");
        assert!(
            data.len() <= DEFAULT_STREAM_CHUNK_SIZE,
            "outbound frame {} exceeded 64 KiB",
            data.len()
        );
        collected.extend_from_slice(&data);
    }

    // Parse inbound into EncryptedTempFileStore
    let parsed = parse_mtom_body(
        &ct,
        Full::new(Bytes::from(collected)),
        store.as_ref(),
        &MtomQuotas::default(),
    )
    .await
    .expect("inbound parse");
    assert_eq!(parsed.root_xml, root_xml);
    assert_eq!(parsed.attachments.len(), 1);
    let handle = &parsed.attachments[0];
    assert_eq!(handle.byte_len, size as u64);
    assert_eq!(handle.sha256, expected_sha256);
    assert_eq!(handle.sha1, expected_sha1);

    // Re-encode straight from EncryptedTempFileStore and re-parse into InMemoryAttachmentStore
    let re_boundary = generate_boundary();
    let re_body =
        MtomBody::from_framed_message(re_boundary, "root2@qhin.org", &parsed, Arc::clone(&store))
            .expect("re-encode");
    let re_ct = re_body
        .content_type_header(None)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let verify_store = InMemoryAttachmentStore::new();
    let reparsed = parse_mtom_body(&re_ct, re_body, &verify_store, &MtomQuotas::default())
        .await
        .expect("re-parse");
    assert_eq!(reparsed.root_xml, root_xml);
    assert_eq!(reparsed.attachments.len(), 1);
    assert_eq!(reparsed.attachments[0].sha256, expected_sha256);
    assert_eq!(reparsed.attachments[0].sha1, expected_sha1);
    let round_tripped = verify_store
        .get_bytes(&reparsed.attachments[0].storage_key)
        .unwrap();
    assert_eq!(round_tripped, payload);
}

#[derive(Clone)]
struct RecordingService {
    calls: Arc<AtomicUsize>,
}

impl Service<Request<Full<Bytes>>> for RecordingService {
    type Response = Response<Full<Bytes>>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let framed = req.extensions().get::<FramedSoapMessage>().cloned();
            match framed {
                Some(msg) => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(format!(
                        "root={} atts={}",
                        msg.root_xml.len(),
                        msg.attachments.len()
                    ))))
                    .expect("resp")),
                None => Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"missing extension")))
                    .expect("resp")),
            }
        })
    }
}

#[tokio::test]
async fn tower_layer_inserts_framed_message_and_maps_errors_to_http_statuses() {
    let store: Arc<dyn AttachmentStore> = Arc::new(InMemoryAttachmentStore::new());
    let quotas = MtomQuotas {
        max_root_xml_bytes: 64,
        ..MtomQuotas::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let mut svc = MtomFramingLayer::new(Arc::clone(&store), quotas).layer(RecordingService {
        calls: Arc::clone(&calls),
    });

    // 1. Missing Content-Type -> 415
    let req = Request::builder()
        .body(Full::new(Bytes::from_static(b"<a/>")))
        .unwrap();
    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Unsupported media type -> 415
    let req = Request::builder()
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Malformed MIME -> 400
    let req = Request::builder()
        .header(
            CONTENT_TYPE,
            "multipart/related; type=\"application/xop+xml\"",
        )
        .body(Full::new(Bytes::from_static(b"broken")))
        .unwrap();
    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 4. Quota exceeded -> 413
    let req = Request::builder()
        .header(CONTENT_TYPE, "application/soap+xml")
        .body(Full::new(Bytes::from(vec![b'x'; 128])))
        .unwrap();
    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 5. Valid MTOM request -> 200 with extension populated
    let body = MtomBody::new(
        "layer-bnd",
        "root@layer",
        Bytes::from_static(b"<env/>"),
        vec![OutboundPart {
            content_id: "att@layer".to_owned(),
            content_type: "application/pdf".to_owned(),
            source: OutboundPartSource::Direct(Box::new(std::io::Cursor::new(b"%PDF".to_vec()))),
        }],
    )
    .unwrap();
    let ct = body.content_type_header(None).unwrap();
    let bytes = body.collect().await.unwrap().to_bytes();
    let req = Request::builder()
        .header(CONTENT_TYPE, ct)
        .body(Full::new(bytes))
        .unwrap();
    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(resp_bytes.as_ref(), b"root=6 atts=1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn sweep_expired_staging_blobs_removes_only_expired_regular_enc_files() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let expired_path = dir.path().join("expired-blob.mtom.enc");
    let fresh_path = dir.path().join("fresh-blob.mtom.enc");
    let unrelated_path = dir.path().join("keep.txt");
    let subdir_path = dir.path().join("nested.mtom.enc");

    std::fs::write(&expired_path, b"old-ciphertext").unwrap();
    std::fs::write(&fresh_path, b"new-ciphertext").unwrap();
    std::fs::write(&unrelated_path, b"not-a-blob").unwrap();
    std::fs::create_dir(&subdir_path).unwrap();

    #[cfg(unix)]
    let symlink_target = {
        let outside = dir.path().join("outside.secret");
        std::fs::write(&outside, b"do-not-delete").unwrap();
        let link = dir.path().join("link.mtom.enc");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        (outside, link)
    };

    // Backdate expired_path by 60s deterministically so VM fsync latency during
    // zero-overwrite cannot push fresh_path past max_age.
    let backdated = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(60))
        .expect("system clock after epoch");
    std::fs::File::options()
        .write(true)
        .open(&expired_path)
        .expect("open expired")
        .set_modified(backdated)
        .expect("set_modified");

    let report = corexml_http::streaming_mtom::sweep_expired_staging_blobs(
        dir.path(),
        std::time::Duration::from_secs(30),
    )
    .expect("sweep ok");
    assert_eq!(report.removed, 1);
    assert_eq!(report.bytes_reclaimed, b"old-ciphertext".len() as u64);
    assert!(!expired_path.exists());
    assert!(fresh_path.exists());
    assert!(unrelated_path.exists());
    assert!(subdir_path.is_dir());

    #[cfg(unix)]
    {
        assert!(symlink_target.0.exists());
        assert!(symlink_target.1.symlink_metadata().is_ok());
    }

    // Missing directory returns empty report rather than failing.
    let missing = dir.path().join("does-not-exist");
    let empty = corexml_http::streaming_mtom::sweep_expired_staging_blobs(
        &missing,
        std::time::Duration::from_secs(1),
    )
    .expect("missing dir ok");
    assert_eq!(
        empty,
        corexml_http::streaming_mtom::StagingSweepReport::default()
    );
}

#[tokio::test]
async fn mtom_body_multi_part_streaming_and_uncommitted_in_memory_sink_drop() {
    use http_body_util::BodyExt as _;
    use tokio::io::AsyncWriteExt as _;

    // 1. Long PHI attachment followed by short attachment streamed through small chunk_buf
    //    (verifies per-chunk scrub + `with_chunk_size` + transition between parts).
    let long_phi = b"PATIENT_A_SSN_999-00-1234_LONG_ATTACHMENT_PAYLOAD_".repeat(8);
    let short_b = b"short-b".to_vec();

    let body = MtomBody::new(
        "m33-boundary",
        "<root@m33.test>",
        Bytes::from_static(b"<s:Envelope/>"),
        vec![
            OutboundPart {
                content_id: "<att-a@m33.test>".to_owned(),
                content_type: "application/octet-stream".to_owned(),
                source: OutboundPartSource::Direct(Box::new(std::io::Cursor::new(
                    long_phi.clone(),
                ))),
            },
            OutboundPart {
                content_id: "<att-b@m33.test>".to_owned(),
                content_type: "application/octet-stream".to_owned(),
                source: OutboundPartSource::Direct(Box::new(std::io::Cursor::new(short_b.clone()))),
            },
        ],
    )
    .expect("mtom body")
    .with_chunk_size(64);

    let ct = body
        .content_type_header(None)
        .expect("ct")
        .to_str()
        .expect("utf8")
        .to_owned();
    let collected = body.collect().await.expect("collect").to_bytes();

    let verify_store = InMemoryAttachmentStore::new();
    let parsed = parse_mtom_body(
        &ct,
        Full::new(collected),
        &verify_store,
        &MtomQuotas::default(),
    )
    .await
    .expect("re-parse");
    assert_eq!(parsed.attachments.len(), 2);
    assert_eq!(
        verify_store
            .get_bytes(&parsed.attachments[0].storage_key)
            .expect("att-a"),
        long_phi
    );
    assert_eq!(
        verify_store
            .get_bytes(&parsed.attachments[1].storage_key)
            .expect("att-b"),
        short_b
    );

    // 2. Uncommitted `InMemorySink` drop does not publish partial PHI into the store.
    let (_key, mut sink) = verify_store
        .create_sink("aborted@m33.test", "application/octet-stream")
        .await
        .expect("sink");
    sink.write_all(b"ABORTED_PARTIAL_PHI_999001234")
        .await
        .expect("write");
    drop(sink);
    assert_eq!(verify_store.len(), 2);
}
