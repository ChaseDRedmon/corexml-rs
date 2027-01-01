//! M25 adversarial, boundary, and quota tests for `corexml-compression`.

use corexml_compression::{
    CompressionFailureKind, ZstdXmlDictionary, ZstdXmlDirectoryBuilder, ZstdXmlLimits,
    ZstdXmlStreamReader, compress_zstd_xml, decompress_zstd_xml,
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

#[test]
fn stream_reader_enforces_live_bomb_ratio_and_compressed_cap_ignoring_inflated_hint() {
    use std::io::Cursor;

    // 1. Compress a highly repetitive 64 KiB XML payload into a tiny Zstd frame (~few dozen bytes).
    let repetitive = format!("<Root>{}</Root>", "A".repeat(64 * 1024));
    let comp_limits = ZstdXmlLimits {
        max_decompressed_bytes: 256 * 1024,
        max_compression_ratio: 100_000.0,
        ..ZstdXmlLimits::default()
    };
    let Ok(compressed) = compress_zstd_xml(repetitive.as_bytes(), None, &comp_limits) else {
        return;
    };
    assert!(compressed.len() < 256, "expected tiny compressed frame");

    // Pass a massively inflated `compressed_hint` (16 MiB) with a strict 10x ratio limit;
    // CountingReader must still use actual compressed bytes read and reject as DecompressionBomb.
    let strict_ratio = ZstdXmlLimits {
        max_decompressed_bytes: 256 * 1024,
        max_compressed_bytes: 16 * 1024 * 1024,
        max_compression_ratio: 10.0,
        ..ZstdXmlLimits::default()
    };
    let Ok(mut reader) = ZstdXmlStreamReader::new(
        Cursor::new(compressed.as_slice()),
        None,
        16 * 1024 * 1024,
        strict_ratio,
    ) else {
        return;
    };
    let err = reader.read_to_scrubbed_buf();
    assert!(err.is_err());
    if let Err(e) = err {
        assert_eq!(e.kind, CompressionFailureKind::DecompressionBomb);
        assert_eq!(e.code, "CXML_ZSTD_BOMB_RATIO");
    }

    // 2. Streaming input exceeding `max_compressed_bytes` fails closed with LimitExceeded.
    let tight_comp = ZstdXmlLimits {
        max_compressed_bytes: 8,
        max_decompressed_bytes: 256 * 1024,
        max_compression_ratio: 100_000.0,
        ..ZstdXmlLimits::default()
    };
    let Ok(mut reader2) =
        ZstdXmlStreamReader::new(Cursor::new(compressed.as_slice()), None, 0, tight_comp)
    else {
        return;
    };
    let err2 = reader2.read_to_scrubbed_buf();
    assert!(err2.is_err());
    if let Err(e) = err2 {
        assert_eq!(e.kind, CompressionFailureKind::LimitExceeded);
        assert_eq!(e.code, "CXML_ZSTD_LIMIT_COMPRESSED");
    }
}

struct FaultingWriter {
    fail_after: usize,
    written: usize,
}

impl std::io::Write for FaultingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written >= self.fail_after {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected write fault",
            ));
        }
        let room = self.fail_after.saturating_sub(self.written);
        let take = buf.len().min(room);
        self.written = self.written.saturating_add(take);
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "injected flush fault",
        ))
    }
}

struct FaultingReader<'a> {
    data: &'a [u8],
    pos: usize,
    fail_after: usize,
}

impl std::io::Read for FaultingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.fail_after {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "injected read fault",
            ));
        }
        let avail = self
            .fail_after
            .saturating_sub(self.pos)
            .min(self.data.len().saturating_sub(self.pos));
        let take = buf.len().min(avail);
        if take == 0 {
            return Ok(0);
        }
        if let (Some(dst), Some(src)) = (
            buf.get_mut(..take),
            self.data.get(self.pos..self.pos + take),
        ) {
            dst.copy_from_slice(src);
        }
        self.pos = self.pos.saturating_add(take);
        Ok(take)
    }
}

#[test]
fn parity_1527_1536_zstd_writer_fault_latch_reader_fault_and_directory_staging_cap() {
    use corexml_compression::{ZstdXmlDirectoryBuilder, ZstdXmlStreamWriter};
    use std::io::Write as _;

    // 1. ZstdXmlStreamWriter latches faulted state on flush/write error and refuses finish().
    let limits = ZstdXmlLimits::default();
    let mut writer = ZstdXmlStreamWriter::new(
        FaultingWriter {
            fail_after: 4,
            written: 0,
        },
        None,
        &limits,
    )
    .ok();
    if let Some(mut w) = writer.take() {
        let _ = w.write_all(b"<Data>payload</Data>");
        assert!(w.flush().is_err());
        assert!(w.is_faulted());
        assert!(w.write_all(b"<More/>").is_err());
        let fin = w.finish();
        assert!(fin.is_err());
        if let Err(e) = fin {
            assert_eq!(e.code, "CXML_ZSTD_ENC_FINISH");
        }
    }

    // 2. ZstdXmlStreamReader fails closed on mid-stream I/O fault.
    if let Ok(comp) = compress_zstd_xml(b"<Order><Id>42</Id></Order>", None, &limits)
        && let Ok(mut rdr) = ZstdXmlStreamReader::new(
            FaultingReader {
                data: comp.as_slice(),
                pos: 0,
                fail_after: 4,
            },
            None,
            0,
            limits.clone(),
        )
    {
        assert!(rdr.read_to_scrubbed_buf().is_err());
    }

    // 3. ZstdXmlDirectoryBuilder enforces total staged compressed byte cap.
    let tight = ZstdXmlLimits {
        max_compressed_bytes: 80,
        ..ZstdXmlLimits::default()
    };
    if let Ok(mut builder) =
        ZstdXmlDirectoryBuilder::<u32>::new(b"<Dir>", b"</Dir>", None, tight)
    {
        let mut hit_cap = false;
        for idx in 0..32u32 {
            let frag = format!("<Entry id=\"{idx}\">data-{idx:016x}</Entry>");
            if let Err(e) = builder.add(idx, frag.as_bytes()) {
                assert_eq!(e.kind, CompressionFailureKind::LimitExceeded);
                assert_eq!(e.code, "CXML_ZSTD_LIMIT_COMPRESSED");
                hit_cap = true;
                break;
            }
        }
        assert!(hit_cap, "expected directory builder staging cap to trigger");
    }
}
