#![forbid(unsafe_code)]

use core::mem::DropGuard;
use std::alloc::System;
use std::error::Error;
use std::sync::Arc;

use bytes::Bytes;
use corexml_core::{
    MIN_BACKOFF_BYTES, ScrubbedBuf, ScrubbedBufPool, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent,
    XmlStreamingRetryState, scrub_buf_guard,
};
use corexml_http::streaming_mtom::{
    AttachmentStore, EncryptedTempFileStore, MtomBody, MtomQuotas, OutboundPart,
    OutboundPartSource, generate_boundary, parse_mtom_body,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    // 1. Streaming Utf8XmlReader + exponential retry backoff + zero-on-drop ScrubbedBuf
    let mut retry = XmlStreamingRetryState::new();
    let mut partial = b"<!-- ".to_vec();
    partial.resize(MIN_BACKOFF_BYTES + 32, b'a');
    retry.update_after_pass(&partial, false, false, MIN_BACKOFF_BYTES * 4);
    partial.extend_from_slice(b"bbbb");
    assert!(retry.should_defer(&partial, false));
    partial.extend_from_slice(b"-->");
    assert!(!retry.should_defer(&partial, false));
    retry.reset();

    let mut scratch = ScrubbedBuf::with_capacity_in(64, System);
    {
        let mut guard = scrub_buf_guard(&mut scratch);
        guard.extend_from_slice(
            b"<Batch><Item id=\"1\">Alpha</Item><Item id=\"2\">Beta</Item></Batch>",
        );
        let _ = DropGuard::dismiss(guard);
    }
    let pool = ScrubbedBufPool::new(4, 4096);
    {
        let mut pooled = pool.checkout(64);
        pooled.extend_from_slice(b"ephemeral-request-scratch");
    }
    assert_eq!(pool.pooled_count(), 1);
    let mut reader = Utf8XmlReader::new(scratch.as_slice(), Utf8XmlReaderOptions::default())?;
    let mut items = Vec::new();
    let mut in_item = false;
    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::StartElement { local_name, .. } if local_name == "Item" => in_item = true,
            XmlEvent::Text(t) if in_item => items.push(t.as_str().to_owned()),
            XmlEvent::EndElement { local_name, .. } if local_name == "Item" => in_item = false,
            _ => {}
        }
    }
    assert_eq!(items, vec!["Alpha", "Beta"]);
    scratch.scrub_clear();
    assert!(scratch.is_empty());

    // 2. Streaming disk-spooled AES-256-GCM MTOM/XOP package round-trip
    let tmp = tempfile::TempDir::new()?;
    let store: Arc<dyn AttachmentStore> = Arc::new(EncryptedTempFileStore::with_dir(tmp.path())?);
    let attachment = b"Synthetic C-CDA clinical summary attachment bytes.";
    let (staged_key, mut sink) = store
        .create_sink("doc1@example.org", "application/xml")
        .await?;
    sink.write_all(attachment).await?;
    sink.shutdown().await?;
    drop(sink);

    let boundary = generate_boundary();
    let root_xml = Bytes::from_static(
        br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><RetrieveResponse><Document><xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" href="cid:doc1@example.org"/></Document></RetrieveResponse></s:Body></s:Envelope>"#,
    );
    let part = OutboundPart {
        content_id: "doc1@example.org".to_owned(),
        content_type: "application/xml".to_owned(),
        source: OutboundPartSource::Stored {
            store: Arc::clone(&store),
            storage_key: staged_key.clone(),
        },
    };
    let mtom_body = MtomBody::new(boundary, "root@example.org", root_xml, vec![part])?;
    let content_type = mtom_body.content_type_header(None)?.to_str()?.to_owned();
    let framed = parse_mtom_body(
        &content_type,
        mtom_body,
        store.as_ref(),
        &MtomQuotas::default(),
    )
    .await?;

    assert_eq!(framed.attachments.len(), 1);
    let mut src = store
        .open_source(&framed.attachments[0].storage_key)
        .await?;
    let mut recovered = Vec::new();
    src.read_to_end(&mut recovered).await?;
    assert_eq!(recovered.as_slice(), attachment);
    store.delete(&staged_key).await?;
    store.delete(&framed.attachments[0].storage_key).await?;

    println!(
        "[streaming] Parsed {} items & round-tripped {}B encrypted-spooled MTOM attachment",
        items.len(),
        recovered.len()
    );
    println!("PASS corexml-streaming");
    Ok(())
}
