# corexml-gpx

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming GPX 1.1 reader and writer with strict coordinate bounds and extension namespace preservation

## Overview

Zero-`unsafe` GPX 1.1 reader and writer with strict latitude/longitude/elevation validation,
DTD refusal, and lossless `<extensions>` subtree preservation.

## Installation

```toml
[dependencies]
corexml-gpx = "0.1"
```

## Key Public APIs

- `GPX_NAMESPACE`
- `GPX_VERSION_11`
- `GpxError`
- `GpxFailureKind`
- `GpxOptions`
- `MAX_LATITUDE`
- `MAX_LONGITUDE`
- `MIN_LATITUDE`
- `MIN_LONGITUDE`
- `validate_coordinate`
- `GpxBounds`
- `GpxDocument`
- `GpxLink`
- `GpxMetadata`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-gpx)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-gpx)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
