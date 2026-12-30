# corexml-geo-metadata

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe ISO 19115-3 (2023 and legacy mdb/1.0, mdb/2.0) and ISO 19139 (gmd) metadata reader and INSPIRE-aligned XPath 2.0 Schematron / offline catalog XSD validator

## Overview

Zero-`unsafe` ISO 19115-3 (2023 and legacy, `mdb/1.0` and `mdb/2.0`) and ISO 19139 (`gmd`)
metadata reader and validator supporting offline catalog XSD 1.0 schemas and INSPIRE-aligned
XPath 2.0 Schematron rules.

## Installation

```toml
[dependencies]
corexml-geo-metadata = "0.1"
```

## Key Public APIs

- `Iso19115Error`
- `Iso19115FailureKind`
- `Iso19115GeographicBoundingBox`
- `Iso19115MetadataRecord`
- `Iso19115ValidationIssue`
- `Iso19115ValidationOptions`
- `Iso19115ValidationResult`
- `CIT_2023`
- `CIT_LEGACY`
- `GCO_2023`
- `GCO_19139`
- `GCO_LEGACY`
- `GEX_2023`
- `GEX_LEGACY`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-schematron`](https://docs.rs/corexml-schematron), [`corexml-xpath2`](https://docs.rs/corexml-xpath2)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-geo-metadata)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-geo-metadata)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
