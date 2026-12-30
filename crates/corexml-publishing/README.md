# corexml-publishing

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming ONIX 3.0/3.1, DITA 1.3/2.0 map/conref/DITAVAL, DocBook 5.1/5.2 assembly/RELAX NG, and JATS/BITS/Crossref/DataCite profile helpers

## Overview

Zero-`unsafe`, bounded XML publishing companion library covering ONIX 3.0/3.1 (+ Codelist 196
EAA), DITA 1.3 / pre-release 2.0, DocBook 5.1/5.2 assembly + RELAX NG/NVDL, and scholarly
publishing profiles (JATS 1.4, BITS 2.2, Crossref 5.5.0, DataCite 4.6).

## Installation

```toml
[dependencies]
corexml-publishing = "0.1"
```

## Key Public APIs

- `DitaElementClassifier`
- `DitaKeyDefinition`
- `DitaMapOptions`
- `DitaMapResolver`
- `DitaResolvedMap`
- `DitaResolvedTopic`
- `DitavalAction`
- `DitavalFilter`
- `DitavalRule`
- `DOCBOOK_NAMESPACE`
- `DocBookAssemblyProcessor`
- `DocBookProcessOptions`
- `DocBookProcessResult`
- `MINIMAL_DOCBOOK_COMPACT_SCHEMA`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-dtd-infoset`](https://docs.rs/corexml-dtd-infoset), [`corexml-relaxng`](https://docs.rs/corexml-relaxng), [`corexml-schematron`](https://docs.rs/corexml-schematron), [`corexml-xpath2`](https://docs.rs/corexml-xpath2)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-publishing)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-publishing)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
