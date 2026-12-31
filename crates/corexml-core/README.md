# corexml-core

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Zero-unsafe, zero-on-reuse XML 1.0/1.1 core primitives, scrubbed buffers, options, errors, and strict character validators

## Overview

Zero-`unsafe`, zero-on-reuse XML 1.0/1.1 core primitives ported from `CoreXml`.

## Installation

```toml
[dependencies]
corexml-core = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `legacy-encodings` | Enables opt-in legacy single-byte and CJK encodings (`windows-1252`, `iso-8859-1`, `shift_jis`, etc.) via `encoding_rs`. |

## Key Public APIs

- `ScrubbedBuf` (allocator-aware `ScrubbedBuf<A: Allocator = Global>` with growth-copy scrubbing)
- `ScrubbedString`
- `ScrubbedBufPool` & `PooledScrubbedBuf`
- `scrub_slice_guard`, `scrub_buf_guard`, `scrub_string_guard` (`core::mem::DropGuard` helpers)
- `Utf8TokenReader`, `Utf8XmlReader`, `Utf8XmlWriter`
- `XmlStreamingRetryState`
- `is_name_char`, `is_name_start_char`, `is_ncname`
- `is_valid_xml_10_char`, `is_valid_xml_11_char_ref`, `is_valid_xml_11_raw_char`

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-core)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-core)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
