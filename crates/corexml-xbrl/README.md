# corexml-xbrl

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe XBRL 2.1, Taxonomy Package 1.0, DTS, Dimensions 1.0, Inline XBRL 1.1, OIM 1.0 (xBRL-JSON/xBRL-CSV), Formula 1.0, and Table Linkbase 1.0 helpers

## Overview

Zero-`unsafe` XBRL 2.1, Taxonomy Package 1.0, Discoverable Taxonomy Set (DTS), Dimensions
1.0 (XDT), Inline XBRL 1.1 (iXBRL), Open Information Model 1.0 (xBRL-JSON / xBRL-CSV), Formula
1.0, and Table Linkbase 1.0 processor ported from `CoreXml.Xbrl`.

## Installation

```toml
[dependencies]
corexml-xbrl = "0.1"
```

## Key Public APIs

- `XbrlConceptInfo`
- `XbrlDts`
- `XbrlDtsLoader`
- `XbrlLinkbaseRef`
- `XbrlResolvedDefinitionArc`
- `ARCROLE_ALL`
- `ARCROLE_CONCEPT_LABEL`
- `ARCROLE_CONCEPT_REFERENCE`
- `ARCROLE_DIMENSION_DEFAULT`
- `ARCROLE_DIMENSION_DOMAIN`
- `ARCROLE_DOMAIN_MEMBER`
- `ARCROLE_FACT_FOOTNOTE`
- `ARCROLE_HYPERCUBE_DIMENSION`
- `ARCROLE_NOT_ALL`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-json`](https://docs.rs/corexml-json), [`corexml-linking`](https://docs.rs/corexml-linking), [`corexml-schema`](https://docs.rs/corexml-schema), [`corexml-xpath`](https://docs.rs/corexml-xpath), [`corexml-xpath2`](https://docs.rs/corexml-xpath2), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-xbrl)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-xbrl)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
