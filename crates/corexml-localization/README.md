# corexml-localization

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe, fail-closed, minimal-diff localization XML editors for .resx, XLIFF 1.2/2.x, and Android resource XML over corexml-trivia

## Overview

Zero-`unsafe`, fail-closed, minimal-diff localization XML editors for `.resx`, OASIS XLIFF
1.2 / 2.x, and Android resource XML backed by `corexml-trivia`.

## Installation

```toml
[dependencies]
corexml-localization = "0.1"
```

## Key Public APIs

- `ANDROID_NS`
- `AXML_MAGIC_HEADER`
- `AndroidBinaryXmlError`
- `AndroidResourceXmlEditor`
- `AndroidStringEntry`
- `AndroidXliffPlaceholder`
- `RES_AUTO_NS`
- `TOOLS_NS`
- `XLIFF_NS`
- `ResxEntry`
- `ResxEntryKind`
- `ResxFileRef`
- `ResxReaderOptions`
- `ResxSafeReader`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-trivia`](https://docs.rs/corexml-trivia)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-localization)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-localization)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
