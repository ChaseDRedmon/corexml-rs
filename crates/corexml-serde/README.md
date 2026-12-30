# corexml-serde

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe typed XML serialization, derive traits, and serde bridge backed by corexml-core

## Overview

Bounded, zero-`unsafe` typed XML serialization, zero-reflection derive macros, and `serde`
bridge backed by `corexml-core`.

## Installation

```toml
[dependencies]
corexml-serde = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `derive` | Re-exports procedural macros (`XmlSerialize`, `XmlDeserialize`, `XmlType`, `XmlPolymorphic`) from `corexml-derive`. |

## Key Public APIs

- `is_all_xml_whitespace_bytes`
- `parse_i32_str`
- `parse_i64_str`
- `parse_u32_str`
- `parse_u64_str`
- `SCHEMA_PROJECTION_MAX_MEMBERS`
- `SCHEMA_PROJECTION_MAX_NAME_LEN`
- `SCHEMA_PROJECTION_MAX_OUTPUT_BYTES`
- `SCHEMA_PROJECTION_XSD_NS`
- `ScrubbedBuf`
- `ScrubbedString`
- `XmlSchemaProjection`
- `XmlSchemaProjectionContract`
- `XmlSchemaProjectionMember`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-derive`](https://docs.rs/corexml-derive)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-serde)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-serde)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
