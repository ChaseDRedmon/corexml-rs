# corexml-imf

> **Package Tier:** [Domain Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — industry vertical XML companion crate.

Zero-unsafe SMPTE IMF package reader (VOLINDEX, ASSETMAP, PKL, CPL, OPL), canonical root/symlink confinement, O(1)-heap streaming MXF fixity verifier, and ST 430-2 RSA-SHA256+ trust policy

## Overview

Zero-`unsafe` SMPTE IMF package reader (`VOLINDEX`, `ASSETMAP`, `PKL`, `CPL`, `OPL`),
canonical root/symlink confinement, O(1)-heap streaming MXF fixity verifier, and
SMPTE ST 430-2 RSA-SHA256+ [`corexml_crypto::XmlTrustPolicy`] adapter.

## Installation

```toml
[dependencies]
corexml-imf = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `ImfAssetEntry`
- `ImfAssetMap`
- `ImfAssetVerificationResult`
- `ImfChunk`
- `ImfCompositionPlaylist`
- `ImfDigestResult`
- `ImfError`
- `ImfHashAlgorithm`
- `ImfOplMacro`
- `ImfOptions`
- `ImfOutputProfileList`
- `ImfPackage`
- `ImfPackageVerificationReport`
- `ImfPackingList`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-imf)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-imf)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
