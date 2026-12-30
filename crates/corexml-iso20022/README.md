# corexml-iso20022

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe, offline ISO 20022 Business Message envelope validator, dual-reference XMLDSig signer/verifier, HMAC LAU authenticator, and catalog-backed XSD compiler

## Overview

Zero-`unsafe`, offline ISO 20022 Business Message envelope validator, dual-reference XMLDSig
signer and XSW-safe verifier, HMAC Local Authentication (LAU) helper, and catalog-backed XSD
1.0 schema compiler ported from `CoreXml.Iso20022`.

## Installation

```toml
[dependencies]
corexml-iso20022 = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `Iso20022CharacterSet`
- `Iso20022CharsetValidationResult`
- `validate_charset_str`
- `validate_charset_utf8`
- `EXTERNAL_CATEGORY_PURPOSE_1_CODE`
- `EXTERNAL_CHARGE_TYPE_1_CODE`
- `EXTERNAL_CLEARING_SYSTEM_ID_1_CODE`
- `EXTERNAL_PURPOSE_1_CODE`
- `EXTERNAL_RETURN_REASON_1_CODE`
- `Iso20022CodeListBuilder`
- `Iso20022CodeListProvider`
- `Iso20022CurrencyInfo`
- `Iso20022DateTimeUtc`
- `parse_iso20022_datetime_utc`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-iso20022)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-iso20022)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
