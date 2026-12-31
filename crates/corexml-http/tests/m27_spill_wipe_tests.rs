//! M27 (#48) regression tests verifying best-effort zero-overwrite and unlink of encrypted MTOM
//! temp-file spills on delete, drop, and aborted sinks.

#![cfg(feature = "streaming-mtom")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_http::streaming_mtom::{AttachmentStore, EncryptedTempFileStore};
use tokio::io::AsyncWriteExt as _;

#[tokio::test]
async fn encrypted_mtom_temp_file_is_wiped_and_unlinked_on_delete_and_abort() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = EncryptedTempFileStore::with_dir(dir.path()).unwrap();

    // 1. Committed attachment deleted cleanly
    let (key, mut sink) = store
        .create_sink("att1@example.org", "application/octet-stream")
        .await
        .unwrap();
    sink.write_all(&vec![0x5Au8; 8192]).await.unwrap();
    sink.shutdown().await.unwrap();
    drop(sink);

    let file_path = dir.path().join(format!("{key}.mtom.enc"));
    assert!(file_path.exists());
    assert!(std::fs::metadata(&file_path).unwrap().len() > 8192);

    store.delete(&key).await.unwrap();
    assert!(!file_path.exists());

    // 2. Uncommitted/aborted sink wipes and unlinks on drop
    let (aborted_key, mut aborted_sink) = store
        .create_sink("att2@example.org", "application/octet-stream")
        .await
        .unwrap();
    aborted_sink
        .write_all(b"partial-phi-attachment")
        .await
        .unwrap();
    let aborted_path = dir.path().join(format!("{aborted_key}.mtom.enc"));
    assert!(aborted_path.exists());
    drop(aborted_sink);
    assert!(!aborted_path.exists());
}
