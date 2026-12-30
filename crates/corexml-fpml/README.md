# corexml-fpml

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe FpML 5.13/5.14 derivatives XML messaging reader, bounded id/href reference graph validator, XPath 2.0 rule packs, and offline catalog XSD validation

## Overview

Zero-`unsafe` FpML 5.13/5.14 derivatives XML messaging reader, bounded `id`/`href` reference
graph validator, XPath 2.0 rule packs, and offline catalog-backed XSD validation ported from
`CoreXml.Fpml`.

## Installation

```toml
[dependencies]
corexml-fpml = "0.1"
```

## Key Public APIs

- `FPML_CONFIRMATION_NS`
- `FPML_LEGAL_NS`
- `FPML_MASTER_NS`
- `FPML_PRETRADE_NS`
- `FPML_RECORDKEEPING_NS`
- `FPML_REPORTING_NS`
- `FPML_TRANSPARENCY_NS`
- `FpmlError`
- `FpmlFailureKind`
- `FpmlLimits`
- `FpmlVersion`
- `XML_NS`
- `is_fpml_namespace`
- `is_safe_fragment_href`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-linking`](https://docs.rs/corexml-linking), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-xpath`](https://docs.rs/corexml-xpath), [`corexml-xpath2`](https://docs.rs/corexml-xpath2)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-fpml)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-fpml)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
