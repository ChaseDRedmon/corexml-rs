# corexml-xpath2

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron query binding

## Overview

Bounded, zero-`unsafe` W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron binding.

## Installation

```toml
[dependencies]
corexml-xpath2 = "0.1"
```

## Key Public APIs

- `XmlXPath2Error`
- `XmlXPath2FailureKind`
- `InMemoryDocumentResolver`
- `XmlXPath2Context`
- `XmlXPath2DocumentResolver`
- `XmlXPath2Options`
- `XdmAtomic`
- `XdmItem`
- `XdmSequence`
- `atomic_eq`
- `compare_atomic`
- `XmlXPath2Expression`
- `XPath2SchematronQueryBinding`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-schematron`](https://docs.rs/corexml-schematron), [`corexml-xpath`](https://docs.rs/corexml-xpath)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-xpath2)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-xpath2)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
