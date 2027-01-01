# corexml-axum

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Zero-unsafe Axum/Tower streaming XML extractors, RFC 9457 ProblemXml responses, and FHIR R4 Directory XML<->JSON bridge

## Overview

Zero-`unsafe` Axum / Tower streaming XML extractors & formatters, RFC 9457 Appendix B
`application/problem+xml` responses, and stateless FHIR R4 Directory XML↔JSON bridge.

## Installation

```toml
[dependencies]
corexml-axum = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `serde` | Enables the `SerdeXml<T>` Axum extractor/responder backed by the `serde` crate. |

## Key Public APIs

- `CoreXml`
- `CoreXmlConfig`
- `SerdeXml` *(requires `feature = "serde"`)*
- `FhirBridgeOptions`
- `FhirDirectoryBridge`
- `negotiate_fhir_accept`
- `PROBLEM_XML_MEDIA_TYPE`
- `PROBLEM_XML_NS`
- `ProblemValidationError`
- `ProblemXml`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-http`](https://docs.rs/corexml-http), [`corexml-json`](https://docs.rs/corexml-json), [`corexml-serialization`](https://docs.rs/corexml-serialization)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-axum)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-axum)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
