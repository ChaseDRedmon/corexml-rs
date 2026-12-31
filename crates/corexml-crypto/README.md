# corexml-crypto

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Fail-closed XMLDSig 1.1 limits, privacy-safe security errors, algorithm tiers, and aws-lc-rs FIPS support

## Overview

Fail-closed XMLDSig 1.1 verification and signing, 14-limit resource guards, admission gate,
and anti-XSW `VerifiedXmlSelection` ported from `CoreXml.Cryptography`.

## Installation

```toml
[dependencies]
corexml-crypto = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `XmlAlgorithmSecurityTier`
- `XmlCryptoLifecycleStage` / `XmlAlgorithmLifecycleMetadata` / `XmlAlgorithmUri`
- `XmlKeyConstraintPolicy` / `XmlCryptoProviderCapabilities`
- `XmlCryptoProviderSet` / `XmlExtendedSignatureProfile` / `XmlExtendedEncryptionProfile`
- `XmlSignatureProfile::transition_pq_strict_classical_enveloped` / `XmlEncryptionProfile::transition_pq_strict_classical_v1`
- `XmlSecurityTelemetry` / `XmlSecurityAuditEvent` / `XmlSecurityAuditSink`
- `XmlReplayCache` / `XmlAsyncReplayCache` / `BoundedXmlReplayCache`
- `XmlSecurityAdmissionGate` / `XmlSecurityAdmissionPermit`
- `DigestSink` / `ENVELOPED_SIGNATURE_URI` / `XPATH_FILTER2_URI`
- `XmlDigestAlgorithm` / `XmlSignatureAlgorithm` / `XmlTransformAlgorithm`
- `X509ChainTrustPolicy` / `X509OfflineCrlValidator` / `PreParsedOfflineCrl`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-xpath`](https://docs.rs/corexml-xpath)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-crypto)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-crypto)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
