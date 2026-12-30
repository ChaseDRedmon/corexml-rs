# corexml-legaldocml

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe Akoma Ntoso 3.0 / LegalDocML FRBR URI parser, temporal provision model, and minimal-diff redliner over corexml-trivia

## Overview

Zero-`unsafe` OASIS LegalDocML / Akoma Ntoso 3.0 parser, FRBR URI validator, temporal
consolidation helper, and minimal-diff redliner over `corexml-trivia` ported from
`CoreXml.LegalDocML`.

## Installation

```toml
[dependencies]
corexml-legaldocml = "0.1"
```

## Key Public APIs

- `AkomaNtosoDiagnostic`
- `AkomaNtosoDocument`
- `AkomaNtosoInlineSpan`
- `AkomaNtosoOptions`
- `AkomaNtosoProvision`
- `AkomaNtosoTemporalAmendment`
- `LegalDocMlError`
- `TemporalAmendmentKind`
- `AKOMA_NTOSO_NS`
- `AKOMA_NTOSO_ROOT`
- `FrbrLevel`
- `FrbrUri`
- `AkomaNtosoAmendmentEdit`
- `AkomaNtosoRedliner`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-trivia`](https://docs.rs/corexml-trivia)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-legaldocml)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-legaldocml)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
