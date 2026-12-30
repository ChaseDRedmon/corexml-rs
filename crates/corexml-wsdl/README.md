# corexml-wsdl

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe offline WSDL 1.1 and WSDL 2.0 parser with catalog-jailed imports, XSD compilation, and Rust stub codegen

## Overview

Bounded, zero-`unsafe`, offline-only WSDL 1.1 (Document/Literal SOAP 1.1 & 1.2) and
WSDL 2.0 parser with catalog-jailed imports, inline XSD 1.0 compilation via `XmlSchemaSet`,
[`WsdlIdentifierSanitizer`], and idiomatic Rust client/server stub generation ported from
`CoreXml.Wsdl`.

## Installation

```toml
[dependencies]
corexml-wsdl = "0.1"
```

## Key Public APIs

- `WsdlCodegenOptions`
- `WsdlGeneratedRust`
- `generate_wsdl11_rust_module`
- `generate_wsdl11_rust_stubs`
- `generate_wsdl20_rust_module`
- `generate_wsdl20_rust_stubs`
- `SOAP_HTTP_TRANSPORT`
- `SOAP11_ENCODING_NS`
- `SOAP11_ENVELOPE_NS`
- `SOAP12_ENVELOPE_NS`
- `WSDL11_NS`
- `WSDL11_SOAP11_NS`
- `WSDL11_SOAP12_NS`
- `WSDL20_NS`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schema`](https://docs.rs/corexml-schema)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-wsdl)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-wsdl)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
