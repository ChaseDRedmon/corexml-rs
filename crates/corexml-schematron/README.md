# corexml-schematron

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe ISO Schematron compiler and SVRL validator with pluggable query bindings

## Overview

Bounded, zero-`unsafe` ISO Schematron compiler and SVRL validator with pluggable query bindings.

## Installation

```toml
[dependencies]
corexml-schematron = "0.1"
```

## Key Public APIs

- `SchematronCompiledExpression`
- `SchematronQueryBinding`
- `SchematronQueryScope`
- `SchematronVariableValue`
- `XPath1QueryBinding`
- `normalize_context_pattern`
- `SchematronError`
- `SchematronFailureKind`
- `CatalogSchematronIncludeResolver`
- `InMemorySchematronIncludeResolver`
- `SchematronCompilationOptions`
- `SchematronIncludeResolver`
- `SchematronValidationOptions`
- `SCHEMATRON_NS_URI`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-xpath`](https://docs.rs/corexml-xpath)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-schematron)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-schematron)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
