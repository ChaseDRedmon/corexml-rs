# corexml-dash

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe UTF-8 MPEG-DASH MPD reader/writer, exact rational i128 ISO 8601 duration, bounded SegmentTimeline expander, MPD patcher, and SSRF-safe XLink policy

## Overview

Zero-`unsafe` UTF-8 MPEG-DASH MPD reader/writer, exact rational `i128` ISO 8601 duration,
bounded `SegmentTimeline` expander, MPD patcher, and deny-by-default SSRF XLink policy.

## Installation

```toml
[dependencies]
corexml-dash = "0.1"
```

## Key Public APIs

- `DashMpdReader`
- `DashMpdWriter`
- `DashError`
- `DashLimits`
- `MPD_NAMESPACE`
- `PATCH_NAMESPACE`
- `DashAdaptationSet`
- `DashExpandedSegment`
- `DashMpd`
- `DashPatchDocument`
- `DashPatchOperation`
- `DashPatchOperationKind`
- `DashPeriod`
- `DashRepresentation`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-linking`](https://docs.rs/corexml-linking)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-dash)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-dash)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
