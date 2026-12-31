//! M27 (#49) regression tests for `CXML1015`, `CXML6010`, and expanded `CXML8102`/`CXML9001`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_lint::{LintOptions, LintSeverity, audit_source};

#[test]
fn cxml1015_and_cxml6010_flag_unzeroed_copies_and_allow_scrubbed_wrappers() {
    let bad = r#"
fn leaky(xml: &[u8]) {
    let buf = ScrubbedBuf::with_capacity(64);
    let _raw = buf.as_slice().to_vec();
    let verified = verify_xml_signature(xml, &p, &t, None, None).unwrap();
    let _plain = verified.primary_target_xml_utf8().unwrap().to_vec();
    let dec = decrypt_xml_document(xml, &o, &r).unwrap();
    let _dec_bytes = dec.decrypted_xml_utf8().to_vec();
}
"#;
    let diags = audit_source("src/app.rs", bad, LintOptions::default()).unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d.id == "CXML1015" && d.severity == LintSeverity::Info)
    );
    assert_eq!(
        diags
            .iter()
            .filter(|d| d.id == "CXML6010" && d.severity == LintSeverity::Warning)
            .count(),
        2
    );

    // Wrapping in ScrubbedBuf::from_vec / Zeroizing::new or suppressing inline is accepted cleanly.
    let safe = r#"
fn clean(xml: &[u8]) {
    let buf = ScrubbedBuf::with_capacity(64);
    let _wrapped = ScrubbedBuf::from_vec(buf.as_slice().to_vec());
    let verified = verify_xml_signature(xml, &p, &t, None, None).unwrap();
    let _safe_plain = ScrubbedBuf::from_vec(verified.primary_target_xml_utf8().unwrap().to_vec());
    let _safe_zero = Zeroizing::new(verified.verified_target_xml_utf8.as_slice().to_vec());
    // corexml-lint: allow(CXML6010)
    let _suppressed = verified.primary_target_xml_utf8().unwrap().to_vec();
}
"#;
    let clean_diags = audit_source("src/app.rs", safe, LintOptions::default()).unwrap();
    assert!(
        clean_diags
            .iter()
            .all(|d| d.id != "CXML1015" && d.id != "CXML6010"),
        "unexpected diagnostics on clean code: {clean_diags:?}"
    );
}

#[test]
fn cxml8102_and_cxml9001_catch_omitted_stage2_profiles_and_replay_caches() {
    let bad = r#"
fn default_stage2() {
    let _a = Saml2VerificationOptions::default();
    let _b = XuaSamlValidationOptions::default();
    let _c = Saml2VerificationOptions {
        evaluation_time_unix: 100,
        ..Saml2VerificationOptions::default()
    };
}
"#;
    let diags = audit_source("src/app.rs", bad, LintOptions::default()).unwrap();
    assert!(diags.iter().filter(|d| d.id == "CXML9001").count() >= 3);
    let cxml8102_default: Vec<_> = diags.iter().filter(|d| d.id == "CXML8102").collect();
    assert!(cxml8102_default.len() >= 2);
    assert!(
        cxml8102_default
            .iter()
            .all(|d| d.severity == corexml_lint::LintSeverity::Info),
        "default process-local replay cache should emit Info multi-node advisory: {cxml8102_default:?}"
    );

    // Explicit `replay_cache: None` and `.without_replay_cache()` remain Warnings!
    let disabled = r#"
fn disabled_replay(layer: WsSecurityLayer) {
    let _none = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        replay_cache: None,
        ..Saml2VerificationOptions::default()
    };
    let _opt_out = layer.without_replay_cache();
}
"#;
    let disabled_diags = audit_source("src/app.rs", disabled, LintOptions::default()).unwrap();
    assert!(
        disabled_diags
            .iter()
            .any(|d| d.id == "CXML8102" && d.severity == corexml_lint::LintSeverity::Warning),
        "explicit replay_cache: None must remain a Warning: {disabled_diags:?}"
    );
    assert!(
        disabled_diags
            .iter()
            .any(|d| d.id == "CXML5013" && d.severity == corexml_lint::LintSeverity::Warning),
        "explicit .without_replay_cache() must emit CXML5013 Warning: {disabled_diags:?}"
    );

    // Explicit signature_profile + replay_cache using struct update syntax is clean!
    let good = r#"
fn explicit_stage2() {
    let _ok = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
        ..Saml2VerificationOptions::default()
    };
}
"#;
    let good_diags = audit_source("src/app.rs", good, LintOptions::default()).unwrap();
    assert!(
        good_diags.is_empty(),
        "unexpected diagnostics on explicit Stage-2 options: {good_diags:?}"
    );
}
