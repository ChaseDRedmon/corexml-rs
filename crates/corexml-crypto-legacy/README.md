# corexml-crypto-legacy

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Quarantined opt-in legacy XMLDSig (RSA-SHA1/SHA-1) and XMLEnc (AES-CBC ISO 10126, RSA-1.5, RSA-OAEP-MGF1P) interoperability crate backed by aws-lc-rs

## Overview

Quarantined, opt-in legacy XMLDSig and XML Encryption interoperability crate ported from
`CoreXml.Cryptography.Legacy`.

Nothing in this crate modifies `corexml-crypto`'s strict rejection of SHA-1, AES-CBC,
RSAES-PKCS1-v1_5, or RSA-OAEP-MGF1P, and there is zero global algorithm registry:
callers MUST explicitly opt in by passing a legacy profile or calling a legacy function.

All cryptographic primitives delegate strictly to `aws-lc-rs`. Built-in RSA-SHA1 is
verify-only (matching `aws-lc-rs` policy); external HSM/legacy signers may implement
[`LegacyXmlDigestSigner`].

## Installation

```toml
[dependencies]
corexml-crypto-legacy = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |

## Key Public APIs

- `XmlLegacyProfiles` (Carequality/TEFCA SAML & WS-Security presets, `legacy_aes256_cbc_rsa15_encryption`, all 8 `stage2_classical_mirror_*` presets, and `create_*_provider_set` factories)
- `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated` (`CXML9006` CBC outer-signature guard)
- `with_legacy_rsa_sha1` / `with_legacy_aes_cbc_rsa15` (per-profile zero-global-registry helpers)
- `XmlLegacyRsaSha1SignatureProvider` / `XmlLegacySha1DigestProvider` / `XmlLegacyCbcEncryptionProvider` / `XmlLegacyKeyManagementProvider`
- `XmlStage2ClassicalSignatureProvider` / `XmlStage2Aes128GcmEncryptionProvider`
- `LegacyCbcAlgorithm` / `decrypt_aes_cbc_iso10126` / `encrypt_aes_cbc_iso10126`
- `LegacyDigestAlgorithm` / `LegacyDigestSink`
- `LegacyKeyTransportAlgorithm` / `LegacyOaepWireParams` / `unwrap_key_legacy` / `wrap_key_legacy`
- `LegacySignatureAlgorithm` / `LegacySignatureProfile` / `LegacyXmlEncryptionProfile`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Quarantined legacy interop**: Isolated from `corexml-crypto` so legacy SHA-1 / AES-CBC interop is strictly opt-in and never enables weak algorithms by default.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-crypto-legacy)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-crypto-legacy)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
