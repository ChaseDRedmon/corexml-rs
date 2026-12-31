//! M32 (#58) complete `CXML9001`–`CXML9009` rolling cryptography governance lint suite.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use corexml_lint::{LintOptions, LintSeverity, audit_source};

#[test]
fn exercises_all_nine_cxml9001_through_cxml9009_rules() {
    let src = r#"
use corexml_crypto_legacy::XmlLegacyProfiles;

fn unguarded_consumer() {
    // CXML9001: deprecated Stage-2 core preset
    let _s2 = XmlSignatureProfile::saml2_tefca_enveloped();
    // CXML9002: RSA < 3072 and NIST P-256 curve
    let _rsa = ProfileCfg { minimum_rsa_key_size_bits: 2048 };
    let _curve = EcCurve::P256;
    // CXML9003: Stage-2 deprecated algorithm enum
    let _enc_alg = XmlContentEncryptionAlgorithm::Aes128Gcm;
    let _sig_alg = XmlSignatureAlgorithm::EcdsaP256Sha256;
    // CXML9005: RSASSA-PKCS1-v1_5 -> prefer RSA-PSS
    let _pkcs1 = XmlSignatureAlgorithm::RsaSha384;
    // CXML9006: unauthenticated CBC without outer-signature guard
    let _cbc = XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption();
    // CXML9007: Stage-4 deprecated legacy API
    let _dep = XmlLegacyProfiles::carequality_aes256_cbc_rsa15_encryption();
    // CXML9008: PQ/transition preset available (opt-in only)
    let _strict = XmlSignatureProfile::strict_classical_enveloped();
    // CXML9009: banned legacy URI literal (including rsa-oaep-mgf1p)
    let _uri = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
}
"#;

    // Default options: CXML9001–CXML9007 and CXML9009 fire; CXML9008 stays disabled.
    let default_diags = audit_source("src/consumer.rs", src, LintOptions::default()).unwrap();
    let default_ids: HashSet<&str> = default_diags.iter().map(|d| d.id).collect();
    for expected in [
        "CXML9001", "CXML9002", "CXML9003", "CXML9004", "CXML9005", "CXML9006", "CXML9007",
        "CXML9009",
    ] {
        assert!(
            default_ids.contains(expected),
            "expected {expected} in {default_ids:?}"
        );
    }
    assert!(
        !default_ids.contains("CXML9008"),
        "CXML9008 must be opt-in only"
    );

    // Enabling PQ hints activates CXML9008 at Info severity.
    let pq_diags = audit_source(
        "src/consumer.rs",
        src,
        LintOptions {
            enable_pq_hints: true,
            ..LintOptions::default()
        },
    )
    .unwrap();
    let pq_hint = pq_diags.iter().find(|d| d.id == "CXML9008").unwrap();
    assert_eq!(pq_hint.severity, LintSeverity::Info);
}

#[test]
fn cxml9006_is_satisfied_when_enclosing_scope_calls_outer_signature_guard() {
    let guarded = r#"
// corexml-lint: allow(CXML9004)
use corexml_crypto_legacy::{XmlLegacyEncryptionPolicy, XmlLegacyProfiles};

fn guarded_carequality_decrypt(uri: &str, has_outer_sig: bool) {
    let _ = XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
        uri,
        has_outer_sig,
        true,
    );
    let _profile = XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption();
}
"#;
    let diags = audit_source("src/cq_adapter.rs", guarded, LintOptions::default()).unwrap();
    assert!(
        !diags.iter().any(|d| d.id == "CXML9006"),
        "CXML9006 should be satisfied by outer-signature guard, got: {diags:?}"
    );
}
