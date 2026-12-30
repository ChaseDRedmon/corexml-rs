# corexml-catalogs

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Offline directory-jailed OASIS XML Catalogs 1.1 parser and path-confined resolver

## Overview

Zero-`unsafe`, offline, directory-jailed OASIS XML Catalogs 1.1 parser, resolver, and
restricted XInclude / external-resource adapters ported from `CoreXml.Catalogs`.

## Installation

```toml
[dependencies]
corexml-catalogs = "0.1"
```

## Key Public APIs

- `CatalogExternalResource`
- `CatalogExternalResourceRequest`
- `CatalogExternalResourceResolver`
- `CatalogIncludeResolver`
- `CATALOG_NAMESPACE`
- `XmlCatalog`
- `normalize_public_id`
- `normalize_uri`
- `XmlCatalogError`
- `XmlCatalogFailureKind`
- `XmlCatalogOptions`
- `XmlCatalogPrefer`
- `CatalogResolutionStatus`
- `CatalogRestrictedResolver`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-catalogs)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-catalogs)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
