# corexml-manufacturing

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming STEP-XML AP242 (.stpx/.stpxz spill-backed graph), IPC-2581 Rev B/C, and QIF 3.0 readers with exact 28-digit decimal precision

## Overview

Zero-`unsafe`, bounded-heap streaming manufacturing XML readers for STEP-XML AP242
(`.stpx`/`.stpxz` with spill-backed `id`/`ref` graph index), IPC-2581 Rev B/C, and QIF 3.0
with exact 28-digit base-10 decimal precision.

## Installation

```toml
[dependencies]
corexml-manufacturing = "0.1"
```

## Key Public APIs

- `ManufacturingError`
- `ManufacturingFailureKind`
- `MfgDecimal`
- `Ipc2581BomItem`
- `Ipc2581Callbacks`
- `Ipc2581DfxMeasurement`
- `Ipc2581Net`
- `Ipc2581Reader`
- `Ipc2581ReaderOptions`
- `Ipc2581Revision`
- `Ipc2581StackupLayer`
- `Ipc2581Summary`
- `QifCharacteristic`
- `QifDocumentOptions`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-manufacturing)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-manufacturing)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
