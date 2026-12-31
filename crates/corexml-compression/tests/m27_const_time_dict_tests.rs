//! M27 (#47) regression tests for constant-time `Available-Dictionary` negotiation in
//! `ZstdXmlDirectoryStore::select_http_encoding`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_compression::{ZstdXmlDictionary, ZstdXmlDirectoryBuilder, ZstdXmlLimits};

#[test]
fn available_dictionary_negotiation_handles_exact_trimmed_and_mismatched_headers() {
    let limits = ZstdXmlLimits::default();
    let dict = ZstdXmlDictionary::for_http(
        b"<Organization xmlns=\"http://hl7.org/fhir\"><name value=\"Sample\"/></Organization>",
    )
    .unwrap();
    let expected = dict.available_dictionary().unwrap().to_owned();

    let mut builder =
        ZstdXmlDirectoryBuilder::<u32>::new(b"<Bundle>", b"</Bundle>", Some(dict), limits).unwrap();
    builder.add(1, b"<Entry/>").unwrap();
    let store = builder.build(1);

    // 1. Exact match selects dcz
    let sel = store
        .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&expected), true)
        .unwrap()
        .unwrap();
    assert_eq!(sel.content_encoding, Some("dcz"));

    // 2. Whitespace-padded header still matches cleanly
    let padded = format!("   {expected}\t ");
    let sel2 = store
        .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&padded), true)
        .unwrap()
        .unwrap();
    assert_eq!(sel2.content_encoding, Some("dcz"));

    // 3. Same-length single-byte mismatch falls back to identity
    let mut same_len_bad = expected.as_bytes().to_vec();
    let mid = same_len_bad.len() / 2;
    if let Some(slot) = same_len_bad.get_mut(mid) {
        *slot = if *slot == b'A' { b'B' } else { b'A' };
    }
    let same_len_bad_str = String::from_utf8(same_len_bad).unwrap();
    let sel3 = store
        .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&same_len_bad_str), true)
        .unwrap()
        .unwrap();
    assert_eq!(sel3.content_encoding, None);

    // 4. Different-length and oversized headers fall back cleanly without panic
    let oversized = format!(":{}:", "A".repeat(8192));
    let sel4 = store
        .select_http_encoding(Some("dcz, identity;q=0.5"), Some(&oversized), true)
        .unwrap()
        .unwrap();
    assert_eq!(sel4.content_encoding, None);
}
