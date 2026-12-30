# corexml-as4

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0) messaging, GZip framing, detached AEAD payloads, and NRR receipt builder/validator

## Overview

Bounded, zero-`unsafe` OASIS ebMS 3.0 / EU eDelivery AS4 (1.15 & 2.0) messaging,
IEEE 802.3 CRC-32, strict single-member streaming GZip compression, spill-backed encrypted
payload storage, `multipart/related` framing, detached XML Encryption 1.1 AEAD payloads,
WS-Security multi-reference message protection, and NRR receipt builder/validator ported from
`CoreXml.As4`.

## Installation

```toml
[dependencies]
corexml-as4 = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `APPLICATION_GZIP`
- `COMPRESSION_TYPE_PROP`
- `DEFAULT_MPC`
- `DEFAULT_ROLE`
- `EBBP_SIGNALS20_NS`
- `EBMS3_NS`
- `MIME_TYPE_PROP`
- `SOAP12_NS`
- `SWA11_ATTACHMENT_CONTENT_ONLY`
- `TEST_ACTION`
- `TEST_SERVICE`
- `WSSE_NS`
- `WSU_NS`
- `XMLDSIG_NS`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-as4)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-as4)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
