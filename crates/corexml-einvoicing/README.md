# corexml-einvoicing

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B, and FatturaPA v1.2.2 e-invoicing validator over schema, schematron, xpath2, xades, and asic

## Overview

Zero-`unsafe` EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B, and
FatturaPA v1.2.2 e-invoicing validator backed by `corexml-schematron`, `corexml-xpath2`,
`corexml-xades`, and `corexml-asic` ported from `CoreXml.EInvoicing`.

## Installation

```toml
[dependencies]
corexml-einvoicing = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `EInvoicingDecimal`
- `is_valid_currency_code`
- `is_valid_iso_date`
- `CII_QDT_NS`
- `CII_RAM_NS`
- `CII_RSM_NS`
- `CII_UDT_NS`
- `EInvoicingFinding`
- `EInvoicingProfile`
- `EInvoicingSeverity`
- `EInvoicingValidationOptions`
- `EInvoicingValidationResult`
- `EN16931_CUSTOMIZATION_ID`
- `FACTURX_EN16931_GUIDELINE_ID`

## Workspace Dependencies

[`corexml-asic`](https://docs.rs/corexml-asic), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-schematron`](https://docs.rs/corexml-schematron), [`corexml-xades`](https://docs.rs/corexml-xades), [`corexml-xpath2`](https://docs.rs/corexml-xpath2), [`corexml-zip`](https://docs.rs/corexml-zip)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-einvoicing)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-einvoicing)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
