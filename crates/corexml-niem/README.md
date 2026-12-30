# corexml-niem

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe offline NIEM 5.2 / 6.0 CTAS validator and IEPD ZIP/directory package loader over corexml-zip, corexml-catalogs, and corexml-schema

## Overview

Zero-`unsafe`, offline NIEM 5.2 / 6.0 (`NDR 5.0` / `6.0`) Conformance Target Attribute
Specification (`CTAS`) validator and Information Exchange Package Documentation (`IEPD`)
ZIP/directory loader.

## Installation

```toml
[dependencies]
corexml-niem = "0.1"
```

## Key Public APIs

- `NiemIepdPackage`
- `NiemIepdReader`
- `CTAS_30_NAMESPACE`
- `CTAS_60_NAMESPACE`
- `CTAS_TARGET_EXT_52`
- `CTAS_TARGET_EXT_60`
- `CTAS_TARGET_REF_52`
- `CTAS_TARGET_REF_60`
- `CTAS_TARGET_SUBSET_52`
- `CTAS_TARGET_SUBSET_60`
- `NIEM_52_CORE_NAMESPACE`
- `NIEM_52_STRUCTURES_NAMESPACE`
- `NIEM_60_CORE_NAMESPACE`
- `NIEM_60_STRUCTURES_NAMESPACE`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-niem)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-niem)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
