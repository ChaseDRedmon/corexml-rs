# corexml-http

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe streaming HTTP/http-body/reqwest XML & MTOM/XOP adapters with RFC 7303 encoding checks, encrypted disk spooling, and ScrubbedBuf

## Overview

Bounded, zero-`unsafe` streaming HTTP / `http-body` / `reqwest` XML and MTOM/XOP adapters
with strict RFC 7303 media-type/charset validation, zero-RAM streaming encrypted attachment
spooling ([`streaming_mtom`]), and `ScrubbedBuf` zero-on-drop buffers.

## Installation

```toml
[dependencies]
corexml-http = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `reqwest` | Enables `reqwest` streaming XML/MTOM client helpers. |
| `serde` | Enables `serde`-backed HTTP body helpers (`build_serde_xml_http_request`, `build_serde_xml_http_response`, `read_serde_xml_from_body`). |
| `streaming-mtom` | Enables streaming disk-spooled AES-256-GCM MTOM/XOP multipart framing (`AttachmentStore`, `EncryptedTempFileStore`, `MtomBody`). |
| `test-utils` | Exposes deterministic test-only key fixtures and helper builders (not for production use). |
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |

## Key Public APIs

- `HttpXmlOptions`
- `ScrubbedBody`
- `build_serde_xml_http_request`
- `build_serde_xml_http_response`
- `build_xml_http_request`
- `build_xml_http_response`
- `collect_bounded_body`
- `read_raw_xml_from_body`
- `read_serde_xml_from_body`
- `read_xml_from_body`
- `HttpXmlError`
- `HttpXmlFailureKind`
- `MtomContentType`
- `MultipartRelatedContentType`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-serialization`](https://docs.rs/corexml-serialization)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-http)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-http)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
