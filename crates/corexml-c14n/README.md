# corexml-c14n

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Streaming UTF-8 Exclusive C14N 1.0 and Inclusive C14N 1.0/1.1 canonicalization options and engine

## Overview

Streaming UTF-8 Exclusive and Inclusive XML Canonicalization (`CoreXml.Cryptography` port).

## Installation

```toml
[dependencies]
corexml-c14n = "0.1"
```

## Key Public APIs

- `DEFAULT_MAX_EXPANDED_CANONICAL_BYTES`
- `XmlCanonicalizationAlgorithm`
- `fn`
- `XmlCanonicalizationOptions`
- `new`
- `with_max_expanded_canonical_bytes`
- `with_exclude_enveloped_signature`
- `with_inclusive_namespace_prefixes`
- `inclusive_namespace_prefixes`
- `canonicalization_algorithm_uri`
- `canonicalize_document`
- `canonicalize_document_to_sink`
- `canonicalize_element`
- `canonicalize_element_excluding_to_sink`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-c14n)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-c14n)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
