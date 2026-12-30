# corexml-xades

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline (B-B, B-T, B-LT, B-LTA) signing and verification backed by aws-lc-rs

## Overview

Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline signing and verification ported from
`CoreXml.Cryptography.XAdES`.

Supports `B-B`, `B-T`, `B-LT` (embedded X.509 CRL & RFC 6960 OCSP DER validation with zero
network calls and strict freshness enforcement), and `B-LTA` (`xades141:ArchiveTimeStamp`
chains and cover ordering) across `Enveloped`, `Enveloping`, and `Detached` packaging modes.

## Installation

```toml
[dependencies]
corexml-xades = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |

## Key Public APIs

- `BASIC_OCSP_RESPONSE_OID`
- `DEFAULT_SYNTHETIC_TSA_POLICY_OID`
- `OCSP_SIGNING_EKU_OID`
- `SHA256_OID`
- `SHA384_OID`
- `SHA512_OID`
- `SIGNED_DATA_OID`
- `SIGNED_PROPERTIES_REFERENCE_TYPE`
- `TIME_STAMPING_EKU_OID`
- `TST_INFO_CONTENT_TYPE_OID`
- `XADES_132_NS_URI`
- `XADES_141_NS_URI`
- `XMLDSIG_NS_URI`
- `XadesArchiveTimestampSpec`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-xades)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-xades)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
