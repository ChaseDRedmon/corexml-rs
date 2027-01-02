//! Integration tests for `corexml-lint` covering all 40 security policy rules, inline
//! suppression, safe `--fix` autofixes, SARIF 2.1.0 output, and zero-false-positive workspace
//! self-audit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::path::Path;

use corexml_lint::{
    LintOptions, LintSeverity, RULE_CATALOG, apply_fixes_to_source, audit_directory, audit_source,
    format_sarif,
};

#[test]
fn detects_all_40_consumer_security_policy_rules() {
    let bad = r#"
use corexml_crypto_legacy::LegacyCbcAlgorithm;

fn bad_config(mut w: Writer, untrusted: &str) {
    let buf = ScrubbedBuf::new();
    let _leaked = buf.as_slice().to_vec();
    let verified = verify_xml_signature(b"<a/>", &p, &t, None, None).unwrap();
    let _plain = verified.primary_target_xml_utf8().unwrap().to_vec();
    let _p = WsSecuritySoapProfile::soap11_bsp11_signed_v1();
    let _alg = XmlDigestAlgorithm::Sha1;
    let _rsa_pkcs1 = XmlSignatureAlgorithm::RsaSha384;
    let _cbc = LegacyCbcAlgorithm::Aes256Cbc;
    let _dep_legacy = XmlLegacyProfiles::carequality_aes256_cbc_rsa15_encryption();
    let _strict = XmlSignatureProfile::strict_classical_enveloped();
    w.write_raw_xml(untrusted);
    let _soap = SoapCfg {
        allow_soap11: true,
        bsp11_compliance: false,
    };
    let _r = Opts {
        max_depth: 0,
        max_references: 0,
        allow_dtd: true,
        validate_names: false,
        max_document_bytes: 128 * 1024 * 1024,
        zero_buffers_on_drop: false,
        allow_legacy_single_byte_charsets: true,
        reject_duplicate_json_keys: false,
        max_decompressed_bytes: u64::MAX,
        max_window_log2: 30,
        allow_rpc_encoded: true,
        max_clock_skew_seconds: 3600,
        replay_cache: None,
        require_signature: false,
        allow_detached_reference: true,
        validate_id_constraints: false,
        validate_schematron: false,
        query_binding: "xslt3",
        max_active_derivative_states: usize::MAX,
        allow_external_relationships: true,
        allow_data_raster_images: true,
        allow_external_network_links: true,
        require_success_status: false,
        require_nrr_receipt: false,
        require_msg_def_idr_match: false,
        validate_assembly_references: false,
        check_filesystem_symlinks: false,
        minimum_rsa_key_size_bits: 1024,
    };
    let _ts = create_synthetic_timestamp_token();
    let _uri = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    let err = "internal";
    let _msg = format!("bad input: {err}");
}
"#;
    let diags = audit_source(
        "src/app.rs",
        bad,
        LintOptions {
            enable_pq_hints: true,
            ..LintOptions::default()
        },
    )
    .unwrap();
    let ids: HashSet<&str> = diags.iter().map(|d| d.id).collect();
    assert_eq!(RULE_CATALOG.len(), 40);
    for rule in RULE_CATALOG {
        assert!(
            ids.contains(rule.id),
            "missing rule {} in detected set {:?}",
            rule.id,
            ids
        );
    }

    // By default, CXML9008 is disabled (opt-in only).
    let default_diags = audit_source("src/app.rs", bad, LintOptions::default()).unwrap();
    assert!(!default_diags.iter().any(|d| d.id == "CXML9008"));

    // Legacy crate itself suppresses CXML9004 / CXML9006 / CXML9009.
    let legacy_diags = audit_source(
        "crates/corexml-crypto-legacy/src/uris.rs",
        r#"const U: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";"#,
        LintOptions::default(),
    )
    .unwrap();
    assert!(legacy_diags.is_empty());
}

#[test]
fn inline_and_preceding_line_suppressions_and_min_severity_work() {
    let src = r#"
fn suppressed() {
    let _a = Opts {
        // corexml-lint: allow(CXML1004)
        allow_dtd: true,
        zero_buffers_on_drop: false, // corexml-lint: allow(CXML1014)
        max_depth: 512,
    };
}
"#;
    let diags = audit_source("src/sup.rs", src, LintOptions::default()).unwrap();
    assert_eq!(diags.len(), 1);
    assert_eq!(diags.first().map(|d| d.id), Some("CXML1013"));

    // Filtering to Error suppresses Warning diagnostics.
    let errors_only = audit_source(
        "src/sup.rs",
        src,
        LintOptions {
            min_severity: LintSeverity::Error,
            ..LintOptions::default()
        },
    )
    .unwrap();
    assert!(errors_only.is_empty());
}

#[test]
fn autofix_restores_fail_closed_booleans_and_clears_diagnostics() {
    let src = r#"
fn insecure() {
    let _o = Opts {
        allow_dtd: true,
        zero_buffers_on_drop: false,
        validate_names: false,
        reject_duplicate_json_keys: false,
        allow_external_relationships: true,
        check_filesystem_symlinks: false,
    };
}
"#;
    let diags = audit_source("src/app.rs", src, LintOptions::default()).unwrap();
    assert_eq!(diags.len(), 6);

    let (fixed, count) = apply_fixes_to_source(src, &diags);
    assert_eq!(count, 6);
    assert!(fixed.contains("allow_dtd: false"));
    assert!(fixed.contains("zero_buffers_on_drop: true"));
    assert!(fixed.contains("validate_names: true"));
    assert!(fixed.contains("reject_duplicate_json_keys: true"));
    assert!(fixed.contains("allow_external_relationships: false"));
    assert!(fixed.contains("check_filesystem_symlinks: true"));

    let after = audit_source("src/app.rs", &fixed, LintOptions::default()).unwrap();
    assert!(after.is_empty(), "remaining diagnostics: {after:?}");
}

#[test]
fn formats_valid_sarif_2_1_0_report() {
    let src = r#"fn f() { let _o = Opts { allow_dtd: true }; }"#;
    let diags = audit_source("src/demo.rs", src, LintOptions::default()).unwrap();
    let sarif = format_sarif(&diags);
    assert!(sarif.contains("\"version\": \"2.1.0\""), "{sarif}");
    assert!(
        sarif.contains("\"name\": \"cargo-corexml-audit\""),
        "{sarif}"
    );
    assert!(sarif.contains("\"ruleId\": \"CXML1004\""), "{sarif}");
    assert!(sarif.contains("\"uri\": \"src/demo.rs\""), "{sarif}");
    assert!(sarif.contains("\"level\": \"error\""), "{sarif}");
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

#[test]
fn workspace_crates_have_zero_false_positives() {
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory");
    let diags = audit_directory(crates_dir, LintOptions::default()).unwrap();
    assert!(
        diags.is_empty(),
        "unexpected workspace diagnostics: {diags:#?}"
    );
}

#[test]
fn cxml1016_flags_named_and_positional_raw_error_format_and_supports_suppression() {
    let src = r#"
fn bad(e: &str, err: &str, ok_name: &str) {
    let _a = format!("failed: {e}");
    let _b = format!("failed: {err:?}");
    let _c = format!("failed: {}", err);
    let _d = DemoError::Io(e.to_string());
    let _e = DemoError::Body(err.to_string());
    let _ok = format!("safe constant for {ok_name}");
    let _ok2 = DemoError::Io(ok_name.to_string());
    let _ok3 = DemoError::new("CODE", err.to_string());
    // corexml-lint: allow(CXML1016)
    let _sup = format!("suppressed: {e}");
    // corexml-lint: allow(CXML1016)
    let _sup2 = DemoError::Io(e.to_string());
}
"#;
    let diags = audit_source("src/err.rs", src, LintOptions::default()).unwrap();
    assert_eq!(diags.len(), 5, "unexpected diagnostics: {diags:?}");
    assert!(diags.iter().all(|d| d.id == "CXML1016"));
}
