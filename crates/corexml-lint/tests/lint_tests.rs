//! Integration tests for `corexml-lint` covering every security rule and `#[cfg(test)]` filtering.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_lint::{LintOptions, audit_source};

#[test]
fn detects_all_consumer_security_policy_violations() {
    let bad = r#"
use corexml_crypto_legacy::LegacyCbcAlgorithm;

fn bad_config() {
    let _r = Opts {
        allow_dtd: true,
        zero_buffers_on_drop: false,
        max_depth: 1024,
        max_document_bytes: 128 * 1024 * 1024,
        max_decompressed_bytes: u64::MAX,
        replay_cache: None,
        allow_external_relationships: true,
        allow_data_raster_images: true,
        minimum_rsa_key_size_bits: 1024,
    };
    let _ts = create_synthetic_timestamp_token();
    let _uri = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
}
"#;
    let diags = audit_source("src/app.rs", bad, LintOptions::default()).unwrap();
    let ids: Vec<&str> = diags.iter().map(|d| d.id).collect();
    for expected in [
        "CXML1004", "CXML1013", "CXML1014", "CXML4060", "CXML5013", "CXML8001", "CXML8010",
        "CXML8100", "CXML9002", "CXML9004", "CXML9009",
    ] {
        assert!(
            ids.contains(&expected),
            "missing rule {expected} in {ids:?}"
        );
    }

    // Legacy crate itself suppresses CXML9004 / CXML9009.
    let legacy_diags = audit_source(
        "crates/corexml-crypto-legacy/src/uris.rs",
        r#"const U: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";"#,
        LintOptions::default(),
    )
    .unwrap();
    assert!(legacy_diags.is_empty());
}

#[test]
fn skips_cfg_test_by_default_and_passes_clean_source() {
    let with_test = r#"
fn prod_ok() {
    let _r = Opts {
        allow_dtd: false,
        zero_buffers_on_drop: true,
        max_depth: 64,
        minimum_rsa_key_size_bits: 3072,
    };
}

#[cfg(test)]
mod tests {
    fn helper() {
        let _r = Opts { allow_dtd: true };
        let _ts = create_synthetic_timestamp_token();
    }
}
"#;
    assert!(
        audit_source("src/lib.rs", with_test, LintOptions::default())
            .unwrap()
            .is_empty()
    );
    let with_tests_on = audit_source(
        "src/lib.rs",
        with_test,
        LintOptions {
            include_tests: true,
            ..LintOptions::default()
        },
    )
    .unwrap();
    assert_eq!(with_tests_on.len(), 2);
}
