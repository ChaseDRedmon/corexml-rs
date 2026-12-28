//! Integration tests for `corexml-compression`: single/multi-frame round-trip, bomb caps,
//! RFC 9842 `dcz` HTTP dictionary, trained dictionary, and `ZstdXmlDirectoryStore` negotiation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_compression::{
    CompressionFailureKind, RFC9842_HEADER_LEN, ZstdXmlDictionary, ZstdXmlDirectoryBuilder,
    ZstdXmlLimits, compress_zstd_xml, decompress_zstd_xml,
};

#[test]
fn single_and_concatenated_frames_and_bomb_guards() {
    let limits = ZstdXmlLimits::default();
    let xml = br#"<Directory><Entry id="1">hello-zstd-xml</Entry></Directory>"#;
    let compressed = compress_zstd_xml(xml, None, &limits).unwrap();
    let roundtrip = decompress_zstd_xml(compressed.as_slice(), None, &limits).unwrap();
    assert_eq!(roundtrip.as_slice(), xml);

    // Concatenated RFC 8878 frames join transparently.
    let f1 = compress_zstd_xml(b"<R>", None, &limits).unwrap();
    let f2 = compress_zstd_xml(b"<A/>", None, &limits).unwrap();
    let f3 = compress_zstd_xml(b"</R>", None, &limits).unwrap();
    let mut joined = Vec::new();
    joined.extend_from_slice(f1.as_slice());
    joined.extend_from_slice(f2.as_slice());
    joined.extend_from_slice(f3.as_slice());
    assert_eq!(
        decompress_zstd_xml(&joined, None, &limits)
            .unwrap()
            .as_slice(),
        b"<R><A/></R>"
    );

    // Bomb ratio and size caps fail closed.
    let bomb_in = vec![b'Z'; 64 * 1024];
    let bomb_z = compress_zstd_xml(&bomb_in, None, &limits).unwrap();
    let ratio_limits = ZstdXmlLimits {
        max_compression_ratio: 5.0,
        ..ZstdXmlLimits::default()
    };
    assert_eq!(
        decompress_zstd_xml(bomb_z.as_slice(), None, &ratio_limits)
            .unwrap_err()
            .kind,
        CompressionFailureKind::DecompressionBomb
    );
    let size_limits = ZstdXmlLimits {
        max_decompressed_bytes: 1024,
        max_compression_ratio: 1000.0,
        ..ZstdXmlLimits::default()
    };
    assert_eq!(
        decompress_zstd_xml(bomb_z.as_slice(), None, &size_limits)
            .unwrap_err()
            .kind,
        CompressionFailureKind::DecompressionBomb
    );
}

#[test]
fn http_dcz_dictionary_and_trained_dictionary_round_trip() {
    let limits = ZstdXmlLimits::default();
    let raw_dict =
        b"<Organization xmlns=\"http://hl7.org/fhir\"><name value=\"Sample\"/></Organization>";
    let http_dict = ZstdXmlDictionary::for_http(raw_dict).unwrap();
    assert!(http_dict.available_dictionary().unwrap().starts_with(':'));
    assert!(http_dict.available_dictionary().unwrap().ends_with(':'));

    let msg = b"<Organization xmlns=\"http://hl7.org/fhir\"><id value=\"org-1\"/><name value=\"Sample\"/></Organization>";
    let dcz = compress_zstd_xml(msg, Some(&http_dict), &limits).unwrap();
    assert!(dcz.len() > RFC9842_HEADER_LEN);
    assert_eq!(
        decompress_zstd_xml(dcz.as_slice(), Some(&http_dict), &limits)
            .unwrap()
            .as_slice(),
        msg
    );

    // Wrong dictionary fails RFC 9842 digest check.
    let other = ZstdXmlDictionary::for_http(b"completely-different-dict").unwrap();
    assert_eq!(
        decompress_zstd_xml(dcz.as_slice(), Some(&other), &limits)
            .unwrap_err()
            .kind,
        CompressionFailureKind::DictionaryMismatch
    );

    // Trained dictionary magic rejected for HTTP dcz.
    let mut samples = Vec::new();
    let mut sizes = Vec::new();
    for i in 0..100 {
        let s =
            format!("<Patient id=\"p{i}\"><name>Alice Smith</name><city>Seattle</city></Patient>");
        sizes.push(s.len());
        samples.extend_from_slice(s.as_bytes());
    }
    let trained = ZstdXmlDictionary::train("priv-v1", &samples, &sizes, 32_768).unwrap();
    assert!(ZstdXmlDictionary::for_http(trained.as_bytes()).is_err());
    let tc = compress_zstd_xml(
        b"<Patient id=\"p999\"><name>Alice Smith</name></Patient>",
        Some(&trained),
        &limits,
    )
    .unwrap();
    assert_eq!(
        decompress_zstd_xml(tc.as_slice(), Some(&trained), &limits)
            .unwrap()
            .as_slice(),
        b"<Patient id=\"p999\"><name>Alice Smith</name></Patient>"
    );
}

#[test]
fn directory_store_concatenation_and_http_negotiation() {
    let limits = ZstdXmlLimits::default();
    let mut b = ZstdXmlDirectoryBuilder::new(b"<Dir>", b"</Dir>", None, limits.clone()).unwrap();
    b.set_empty_document(b"<Dir/>").unwrap();
    b.add(1, b"<E>one</E>").unwrap();
    b.add(2, b"<E>two</E>").unwrap();
    let store = b.build(7);
    assert_eq!(store.version(), 7);
    assert_eq!(store.write_decompressed(&[]).unwrap().as_slice(), b"<Dir/>");
    assert_eq!(
        store.write_decompressed(&[2, 1]).unwrap().as_slice(),
        b"<Dir><E>two</E><E>one</E></Dir>"
    );

    let sel_zstd = store
        .select_http_encoding(Some("gzip, zstd;q=0.9, identity;q=0.5"), None, false)
        .unwrap()
        .unwrap();
    assert_eq!(sel_zstd.content_encoding, Some("zstd"));
    assert_eq!(
        store
            .select_http_encoding(Some("zstd;q=0, identity;q=0"), None, false)
            .unwrap(),
        None
    );

    // HTTP dcz dictionary negotiation requires allow_dictionary=true AND matching Available-Dictionary.
    let dict = ZstdXmlDictionary::for_http(b"<Dir><E>shared-prefix</E></Dir>").unwrap();
    let avail = dict.available_dictionary().unwrap().to_owned();
    let mut db = ZstdXmlDirectoryBuilder::new(b"<Dir>", b"</Dir>", Some(dict), limits).unwrap();
    db.add(1, b"<E>shared-prefix-1</E>").unwrap();
    let dstore = db.build(8);
    assert_eq!(
        dstore
            .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&avail), false)
            .unwrap()
            .unwrap()
            .content_encoding,
        None
    );
    let sel_dcz = dstore
        .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&avail), true)
        .unwrap()
        .unwrap();
    assert_eq!(sel_dcz.content_encoding, Some("dcz"));
    assert_eq!(sel_dcz.vary, "Accept-Encoding, Available-Dictionary");
    assert_eq!(
        dstore.write_decompressed(&[1]).unwrap().as_slice(),
        b"<Dir><E>shared-prefix-1</E></Dir>"
    );
}
