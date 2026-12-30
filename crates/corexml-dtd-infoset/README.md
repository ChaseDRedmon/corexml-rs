# corexml-dtd-infoset

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Opt-in, catalog-jailed DTD Infoset adapter with MathML/JATS named entities and default attributes

## Overview

Opt-in, catalog-jailed DTD Infoset adapter over `corexml-core`, `corexml-dom`, and
`corexml-catalogs`.

`corexml-core::Utf8XmlReader` keeps `allow_dtd = false` unconditionally by default; callers
that require legacy DITA defaults, `NDATA`/`NOTATION` metadata, or MathML/JATS named character
entities opt into this isolated crate explicitly.

## Installation

```toml
[dependencies]
corexml-dtd-infoset = "0.1"
```

## Key Public APIs

- `DtdNamedEntityTable`
- `is_predefined_xml_entity`
- `resolve_predefined_xml_entity`
- `DtdInfosetError`
- `DtdInfosetFailureKind`
- `DtdAttDef`
- `DtdAttDefault`
- `DtdDefaultedAttribute`
- `DtdInfosetDocument`
- `DtdMetadata`
- `DtdNotation`
- `DtdProcessingInstruction`
- `DtdUnparsedEntity`
- `is_non_cdata_type`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Catalog-jailed opt-in DTDs**: Confines entity resolution to explicitly configured offline OASIS XML Catalog directories with strict expansion budgets.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-dtd-infoset)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-dtd-infoset)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
