# corexml-trivia

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Lossless, zero-unsafe trivia-preserving UTF-8 XML syntax tree and minimal-diff span patcher

## Overview

Lossless, trivia-preserving, zero-`unsafe` UTF-8 XML syntax tree and minimal-diff
span patcher ported from `CoreXml.Trivia`.

## Installation

```toml
[dependencies]
corexml-trivia = "0.1"
```

## Key Public APIs

- `TextSpan`
- `XmlTriviaAttr`
- `XmlTriviaDocument`
- `XmlTriviaElement`
- `TriviaError`
- `TriviaFailureKind`
- `XmlTriviaAttrDetail`
- `XmlTriviaDeclaration`
- `XmlTriviaNode`
- `XmlTriviaNodeKind`
- `XmlTriviaOptions`
- `XmlSpanPatcher`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-trivia)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-trivia)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
