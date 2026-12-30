# corexml-taxfiling

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC v2.0, SAF-T 2.0, and IRS MeF envelopes and ZIP packages

## Overview

Zero-`unsafe`, bounded streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC
v2.0, SAF-T 2.0, and IRS MeF manifests and ZIP submissions ported from `CoreXml.TaxFiling`.

## Installation

```toml
[dependencies]
corexml-taxfiling = "0.1"
```

## Key Public APIs

- `CBC_V1_NS`
- `CBC_V2_NS`
- `CRS_V1_NS`
- `CRS_V2_NS`
- `CRS_V3_NS`
- `FATCA_V2_NS`
- `IRS_MEF_NS`
- `SAFT_V2_NS`
- `TaxDecimal`
- `TaxDiagnosticSeverity`
- `TaxFilingDiagnostic`
- `TaxFilingFormat`
- `TaxFilingValidationOptions`
- `TaxFilingValidationResult`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-taxfiling)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-taxfiling)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
