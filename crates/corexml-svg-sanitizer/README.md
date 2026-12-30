# corexml-svg-sanitizer

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Fail-closed, zero-unsafe allowlist SVG 1.1/2 sanitizer with XSS, SSRF, CSS, DTD, and <use> DAG expansion bomb guards

## Overview

Fail-closed, zero-`unsafe` allowlist SVG 1.1 (2e) / SVG 2 sanitizer with XSS, SSRF, DTD,
inline & `<style>` CSS filtering, and `<use>` DAG cycle / expansion-bomb protection ported
from `CoreXml.Svg.Sanitizer`.

## Installation

```toml
[dependencies]
corexml-svg-sanitizer = "0.1"
```

## Key Public APIs

- `SvgSanitizationError`
- `SvgSanitizationFailureKind`
- `SvgSanitizationFinding`
- `SvgSanitizationFindingKind`
- `SvgSanitizationReport`
- `SvgSanitizerConfig`
- `SvgSanitizerOptions`
- `SvgSanitizer`
- `sanitize_svg`
- `SvgUseGraphValidator`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-svg-sanitizer)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-svg-sanitizer)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
