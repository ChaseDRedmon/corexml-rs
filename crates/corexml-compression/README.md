# corexml-compression

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe streaming Zstandard XML framing, RFC 9842 HTTP dcz dictionaries, and precompressed XML directory store

## Overview

Bounded, zero-`unsafe` streaming Zstandard (RFC 8878) XML framing, RFC 9842 HTTP `dcz`
dictionaries, trained private dictionaries, and precompressed immutable XML directory stores
ported from `CoreXml.Compression`.

**BREACH / CRIME guidance:** Never compress attacker-controlled text together with secrets,
session tokens, cookies, or sensitive ePHI in the same TLS response or encrypted frame.

## Installation

```toml
[dependencies]
corexml-compression = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |

## Key Public APIs

- `ZstdXmlStreamReader`
- `ZstdXmlStreamWriter`
- `compress_typed_xml`
- `compress_zstd_xml`
- `decompress_typed_xml`
- `decompress_zstd_xml`
- `RFC9842_HEADER_LEN`
- `ZstdXmlDictionary`
- `HttpEncodingSelection`
- `ZstdXmlDirectoryBuilder`
- `ZstdXmlDirectoryStore`
- `CompressionError`
- `CompressionFailureKind`
- `ZstdXmlLimits`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-serialization`](https://docs.rs/corexml-serialization)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-compression)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-compression)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
