# corexml-json

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe XML<->JSON transcoder with convention, schema, and FHIR R4 Directory profiles

## Overview

Bounded, zero-`unsafe` XML↔JSON transcoder with convention, schema, and FHIR R4 Directory
profiles backed by `corexml-core`.

## Installation

```toml
[dependencies]
corexml-json = "0.1"
```

## Key Public APIs

- `json_to_xml`
- `xml_to_json`
- `XmlJsonError`
- `XmlJsonErrorKind`
- `FHIR_NAMESPACE`
- `XHTML_NAMESPACE`
- `fhir_json_to_xml`
- `fhir_xml_to_json`
- `JsonValue`
- `is_valid_json_number`
- `parse_json`
- `validate_xml10_text`
- `write_json`
- `JsonScalarKind`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-json)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-json)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
