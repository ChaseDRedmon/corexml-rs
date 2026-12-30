# corexml-s1000d

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Air-gapped zero-unsafe S1000D (Issues 4.1-6.0) DMC/PMC/ICN parser, applicability evaluator, layered BREX validator, and CSDB ZIP/directory reader

## Overview

Air-gapped, zero-`unsafe` S1000D (Issues 4.1–6.0) companion library covering DMC/PMC/ICN
identifiers, ACT/CCT/PCT applicability evaluation, layered BREX validation (`xpath`/`xpath2` +
optional Schematron), and ZIP/directory CSDB package loading.

## Installation

```toml
[dependencies]
corexml-s1000d = "0.1"
```

## Key Public APIs

- `ActPropertyDefinition`
- `ActTable`
- `ApplicabilityEvaluationOptions`
- `ApplicabilityEvaluationResult`
- `ApplicabilityEvaluator`
- `ApplicabilityNode`
- `ApplicabilityOperator`
- `ApplicabilityPropertyType`
- `CctCondition`
- `CctConditionType`
- `CctTable`
- `PctProduct`
- `PctTable`
- `BrexDocument`

## Workspace Dependencies

[`corexml-catalogs`](https://docs.rs/corexml-catalogs), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-dtd-infoset`](https://docs.rs/corexml-dtd-infoset), [`corexml-linking`](https://docs.rs/corexml-linking), [`corexml-schematron`](https://docs.rs/corexml-schematron), [`corexml-svg-sanitizer`](https://docs.rs/corexml-svg-sanitizer), [`corexml-xpath`](https://docs.rs/corexml-xpath), [`corexml-xpath2`](https://docs.rs/corexml-xpath2), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-s1000d)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-s1000d)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
