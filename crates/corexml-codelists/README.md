# corexml-codelists

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe OASIS genericode 1.0 (.gc) reader and CVA 1.0 compiler/validator over XPath 1.0 and XPath 2.0

## Overview

Zero-`unsafe` OASIS genericode 1.0 (`.gc`) streaming reader and Context/Value Association
(`CVA`) 1.0 compiler/validator built on `corexml-core`, `corexml-dom`, `corexml-xpath`, and
`corexml-xpath2` with zero XSLT dependency.

## Installation

```toml
[dependencies]
corexml-codelists = "0.1"
```

## Key Public APIs

- `CVA_NAMESPACE`
- `CvaCompiledDocument`
- `CvaCompiler`
- `CvaContext`
- `CvaOptions`
- `CvaValidationOptions`
- `CvaValidationResult`
- `CvaValidator`
- `CvaValueList`
- `CvaViolation`
- `CvaXPathVersion`
- `CodeListOptions`
- `CodeListsError`
- `CodeListsFailureKind`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-xpath`](https://docs.rs/corexml-xpath), [`corexml-xpath2`](https://docs.rs/corexml-xpath2)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-codelists)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-codelists)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
