# corexml-linking

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe W3C XLink 1.0/1.1 graph traversal, XPointer element() fragment resolver, and SSRF-safe external link policy

## Overview

Bounded, zero-`unsafe` W3C XLink 1.0/1.1 graph parsing and traversal, XPointer `element()`
fragment resolution, `xml:id`/custom ID indexing, and deny-by-default SSRF-safe external link
policies ported from `CoreXml.Linking`.

## Installation

```toml
[dependencies]
corexml-linking = "0.1"
```

## Key Public APIs

- `LinkingError`
- `LinkingFailureKind`
- `XmlFragmentIndex`
- `XmlIdAttrSpec`
- `AllowlistedLinkPolicy`
- `AllowlistedLinkResolverPolicy`
- `DenyAllLinkPolicy`
- `ExternalLinkPolicy`
- `IpCidr`
- `XmlIpNetwork`
- `XmlLinkUriDecision`
- `XLINK_NS`
- `XLinkArc`
- `XLinkExtendedArc`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-linking)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-linking)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
