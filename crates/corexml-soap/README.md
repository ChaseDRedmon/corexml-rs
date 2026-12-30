# corexml-soap

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Bounded, zero-unsafe SOAP 1.2 (and opt-in SOAP 1.1/BSP 1.1) WS-Security, WS-Addressing 1.0, WS-Trust 1.3/1.4, streaming MTOM type-state Tower pipeline, and WsaActionRouter

## Overview

Bounded, zero-`unsafe` SOAP 1.2 (and opt-in SOAP 1.1 + WS-I BSP 1.1) envelopes,
WS-Addressing 1.0, WS-Security 1.1.1 message protection, WS-Trust 1.3/1.4 token issuance,
pre-dispatch Tower middleware, and the streaming MTOM-aware type-state SOAP 1.2 pipeline
([`pipeline`]) ported from `CoreXml.CoreWCF*`.

## Installation

```toml
[dependencies]
corexml-soap = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |
| `test-utils` | Exposes deterministic test-only key fixtures and helper builders (not for production use). |

## Key Public APIs

- `AttachmentProtectOptions`
- `AttachmentValidateOptions`
- `DEFAULT_PROTECTED_MIME_HEADERS`
- `ProtectedMultipartSoap`
- `SoapAttachmentInput`
- `SoapAttachmentLimits`
- `SoapAttachmentProcessor`
- `SoapAttachmentSecurityModel`
- `SoapAttachmentSecurityProfile`
- `ValidatedAttachment`
- `ValidatedMultipartSoap`
- `CollectingAuditSink`
- `SoapSecurityAuditEvent`
- `SoapSecurityAuditSink`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom), [`corexml-http`](https://docs.rs/corexml-http), [`corexml-saml2`](https://docs.rs/corexml-saml2)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-soap)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-soap)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
