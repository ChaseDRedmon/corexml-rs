# corexml-gml

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming GML 3.1/3.2/3.3 coordinate parser, bounded gml:id/xlink:href reference resolver, and CityGML/OWS bindings

## Overview

Zero-`unsafe`, chunked GML 3.1/3.2/3.3 coordinate stream parser, bounded `gml:id` /
`xlink:href` reference resolver (with cycle & diamond-DAG guards), and CityGML / OWS bindings.

## Installation

```toml
[dependencies]
corexml-gml = "0.1"
```

## Key Public APIs

- `CityGmlBuilding`
- `CityGmlModel`
- `CityGmlOwsBindings`
- `OwsBoundingBox`
- `OwsExceptionEntry`
- `OwsExceptionReport`
- `GmlCoordinateOptions`
- `GmlCoordinateStreamReader`
- `GmlPosListChunkDecoder`
- `GmlPosListStream`
- `CITYGML_20_NS`
- `CITYGML_30_NS`
- `GML_31_NS`
- `GML_32_NS`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-gml)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-gml)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
