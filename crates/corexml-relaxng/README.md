# corexml-relaxng

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Zero-unsafe, streaming ISO/IEC 19757-2 RELAX NG (XML & Compact) validator and Part 4 NVDL dispatcher

## Overview

Zero-`unsafe`, streaming ISO/IEC 19757-2 RELAX NG (`.rng` and `.rnc`) validator and
ISO/IEC 19757-4 NVDL multi-namespace dispatcher.

## Installation

```toml
[dependencies]
corexml-relaxng = "0.1"
```

## Key Public APIs

- `NVDL_NS_URI`
- `RELAXNG_COMPAT_ANNOTATIONS_NS_URI`
- `RELAXNG_NS_URI`
- `XSD_DATATYPES_NS_URI`
- `RelaxNgDefaultAttribute`
- `RelaxNgDiagnostic`
- `RelaxNgError`
- `RelaxNgErrorCode`
- `RelaxNgSeverity`
- `RelaxNgValidationResult`
- `NvdlCompilationOptions`
- `NvdlDiagnostic`
- `NvdlDispatcher`
- `NvdlSchema`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-schematron`](https://docs.rs/corexml-schematron)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-relaxng)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-relaxng)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
