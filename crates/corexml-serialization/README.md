# corexml-serialization

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe typed XML serialization, zero-reflection derive traits, and optional serde bridge backed by corexml-core

## Overview

Bounded, zero-`unsafe` typed XML serialization, zero-reflection derive macros, and an opt-in
`serde` bridge (`feature = "serde"`) backed by `corexml-core`.

## Installation

```toml
[dependencies]
corexml-serialization = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `derive` *(default)* | Re-exports procedural macros (`XmlSerialize`, `XmlDeserialize`) from `corexml-derive`. |
| `serde` | Enables the opt-in `serde` crate bridge (`serde_to_xml_bytes`, `serde_from_xml_bytes`, `serde_to_xml_string`, `serde_from_xml_str`). |

## Key Public APIs

- `XmlSerialize`, `XmlDeserialize`, `XmlSerializerOptions`, `XmlSerializerError`
- `to_xml_bytes`, `to_xml_string`, `from_xml_bytes`, `from_xml_str`
- `FastXmlReader`, `FastXmlWriter`, `XmlReadSession`, `XmlWriteSession`
- `XmlAnyElement`, `XmlAnyAttribute`, `XmlNamespaceBag`, `XmlRef`, `CustomXml`
- `serde_to_xml_bytes`, `serde_from_xml_bytes` *(requires `feature = "serde"`)*
- `ScrubbedBuf`, `ScrubbedString`, `XmlSchemaProjection`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-derive`](https://docs.rs/corexml-derive)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-serialization)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-serialization)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
