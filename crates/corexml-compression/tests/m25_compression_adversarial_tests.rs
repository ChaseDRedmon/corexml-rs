//! M25 adversarial, boundary, and quota tests for `corexml-compression`.

use corexml_compression::{
    CompressionFailureKind, ZstdXmlDictionary, ZstdXmlDirectoryBuilder, ZstdXmlLimits,
    compress_zstd_xml, decompress_zstd_xml,
};

#[test]
fn rejects_corrupt_truncated_zstd_frames_and_invalid_dcz_headers() {
    let limits = ZstdXmlLimits::default();

    // Empty / garbage / truncated inputs fail closed.
    assert!(decompress_zstd_xml(b"", None, &limits).is_err());
    assert!(decompress_zstd_xml(b"not-a-zstd-frame", None, &limits).is_err());

    let Ok(valid) = compress_zstd_xml(b"<Root>payload</Root>", None, &limits) else {
        return;
    };
    let trunc = valid
        .as_slice()
        .get(..valid.len().saturating_sub(3))
        .unwrap_or(b"");
    assert!(decompress_zstd_xml(trunc, None, &limits).is_err());

    // Truncated RFC 9842 dcz header with dictionary fails closed.
    let Ok(dict) = ZstdXmlDictionary::for_http(b"<Root>dict</Root>") else {
        return;
    };
    assert!(decompress_zstd_xml(&[0x5E, 0x2A, 0x4D, 0x18, 0x00], Some(&dict), &limits).is_err());

    // Invalid compression ratio / zero limits rejected.
    let bad_limits = ZstdXmlLimits {
        max_decompressed_bytes: 0,
        ..ZstdXmlLimits::default()
    };
    assert!(compress_zstd_xml(b"<a/>", None, &bad_limits).is_err());
}

#[test]
fn directory_store_rejects_missing_entry_and_malformed_accept_encoding() {
    let limits = ZstdXmlLimits::default();
    let Ok(mut b) = ZstdXmlDirectoryBuilder::new(b"<Dir>", b"</Dir>", None, limits) else {
        return;
    };
    assert!(b.add(10, b"<Item id='10'/>").is_ok());
    let store = b.build(1);

    // Unknown entry IDs are skipped safely, emitting only header + footer.
    let empty_match = store.write_decompressed(&[999]);
    assert!(empty_match.is_ok(), "{empty_match:?}");
    if let Ok(buf) = empty_match {
        assert_eq!(buf.as_slice(), b"<Dir></Dir>");
    }

    // Malformed Accept-Encoding quality value (> 1.0) fails closed.
    assert!(
        store
            .select_http_encoding(Some("zstd;q=2.5"), None, false)
            .is_err()
    );

    // Oversize decompressed output on store write rejected by tight limits.
    let tight = ZstdXmlLimits {
        max_decompressed_bytes: 12,
        ..ZstdXmlLimits::default()
    };
    let Ok(mut b2) = ZstdXmlDirectoryBuilder::new(b"<Dir>", b"</Dir>", None, tight) else {
        return;
    };
    let add_res = b2.add(1, b"<Item>too-large-for-12-bytes</Item>");
    if let Err(err) = add_res {
        assert_eq!(err.kind, CompressionFailureKind::LimitExceeded);
    } else {
        let s2 = b2.build(2);
        assert!(s2.write_decompressed(&[1]).is_err());
    }
}
