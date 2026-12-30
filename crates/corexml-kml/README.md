# corexml-kml

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe KML 2.2/2.3 (gx: extensions) and KMZ reader/writer with deny-by-default NetworkLink SSRF policy

## Overview

Zero-`unsafe`, SSRF-hardened KML 2.2/2.3 (with `gx:` extensions) and KMZ reader/writer backed
by `corexml-core`, `corexml-dom`, `corexml-linking`, and `corexml-zip`.

## Installation

```toml
[dependencies]
corexml-kml = "0.1"
```

## Key Public APIs

- `KmlReader`
- `KmlWriter`
- `GX_NAMESPACE`
- `KML_22_NAMESPACE`
- `KmlError`
- `KmlFailureKind`
- `KmlLinkPolicy`
- `KmlOptions`
- `MAIN_KML_ENTRY_PATH`
- `KmzPackageOptions`
- `KmzPackageReader`
- `KmzPackageWriter`
- `KmlCoordinate`
- `KmlDataItem`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-linking`](https://docs.rs/corexml-linking), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-kml)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-kml)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
