# corexml-zip

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe pure-Rust ZIP and ECMA-376 OPC/OOXML/OCF/KMZ reader and writer with span-disjointness and bomb defenses

## Overview

Bounded, zero-`unsafe` pure-Rust ZIP (including ZIP64) and ECMA-376 Open Packaging
Conventions (OPC) XML container reader and writer ported from `CoreXml.Packaging.Zip`.

Enforces span disjointness, path-traversal confinement, duplicate/ASCII case-collision
rejection, Unix symlink rejection, nested-archive guards, stored-first `mimetype` checks,
streaming XML part reading/writing, eager per-part `.rels` validation, and live bomb defenses.

## Installation

```toml
[dependencies]
corexml-zip = "0.1"
```

## Key Public APIs

- `ZipError`
- `ZipFailureKind`
- `OPC_CONTENT_TYPES_NS`
- `OPC_CONTENT_TYPES_PATH`
- `OPC_RELATIONSHIPS_NS`
- `OPC_ROOT_RELS_PATH`
- `OpcContentTypes`
- `OpcPackageOptions`
- `OpcPackageReader`
- `OpcPackageWriter`
- `OpcRelationship`
- `OpcTargetMode`
- `get_relationships_part_path`
- `is_interleaved_piece_part`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-zip)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-zip)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
