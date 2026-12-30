# corexml-timedtext

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming TTML parser, exact rational i128 timecode arithmetic, IMSC 1.1/1.2 and EBU-TT-D validators, and bounded SMPTE-TT image reader

## Overview

Zero-`unsafe` streaming TTML parser, exact rational `i128` timecode arithmetic, IMSC 1.1/1.2
Text & Image validator, EBU-TT-D validator, and bounded SMPTE-TT `<smpte:image>` reader.

## Installation

```toml
[dependencies]
corexml-timedtext = "0.1"
```

## Key Public APIs

- `TtmlCue`
- `TtmlDocument`
- `TtmlRegion`
- `TtmlSpan`
- `TtmlStyle`
- `EBU_TTM_NS`
- `EBU_TTS_NS`
- `IMSC_PARAMETER_NS`
- `IMSC_STYLING_NS`
- `LEGACY_TTML_NS`
- `METADATA_NS`
- `PARAMETER_NS`
- `SMPTE_TT_2010_NS`
- `SMPTE_TT_2013_NS`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-timedtext)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-timedtext)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
