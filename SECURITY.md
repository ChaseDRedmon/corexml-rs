# Security Policy

## Supported Versions & Terms

`corexml-rs` is a pre-1.0, non-commercial open-source project (`0.1.0`, spanning all 52 publishable crates plus `corexml-fuzz`) licensed under the [MIT License](LICENSE). It is provided **"AS IS"**, without warranty of any kind, guaranteed response SLA, or commercial support obligation.

- Fixes target only the latest release on `main`; earlier `0.x` releases do not receive backports.

## Default XML, Memory & Cryptography Security Posture

`corexml-rs` adopts a fail-closed, `#![forbid(unsafe_code)]`, zero-on-reuse security posture ported from [`CoreXml`](https://github.com/ChaseDRedmon/CoreXml) across core parsing, DOM, serialization, cryptography, and companion protocol crates ([Cryptography & SOAP Security](docs/CRYPTOGRAPHY.md), [Engineering & Fuzzing Runbook](docs/ENGINEERING.md)):

- **Zero `unsafe` code & compile-time banned APIs:** Every crate enforces `#![forbid(unsafe_code)]` and inherits workspace lints denying `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, and `disallowed_types`. [`clippy.toml`](clippy.toml) bans unzeroed `Vec::clear`, `String::clear`, `String::from_utf8_lossy`, `from_utf8_unchecked`, and `mem::transmute`. [`deny.toml`](deny.toml) bans `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, and `bergshamra`.
- **Object-reuse scrubbing (NIST SP 800-53 SC-4):** Scratch, payload, DOM, canonicalization, and cryptographic buffers use `ScrubbedBuf`, `ScrubbedString`, and `zeroize::Zeroizing` for single-pass volatile wiping before reuse and on `Drop`.
- **DTD processing is disabled by default:** `allow_dtd = false` everywhere; external DTDs and external entities are never fetched automatically; DTD Infoset support lives strictly in opt-in, catalog-jailed `corexml-dtd-infoset`.
- **Bounded quotas & strict wire validation:** Conservative default depth, document byte, attribute, namespace, and entity expansion limits prevent DoS and Billion Laughs payloads. Strict UTF-8/UTF-16/UTF-32 validation rejects overlong sequences, unpaired surrogates, illegal XML 1.0 §2.2 C0/NUL characters, and BOM/encoding declaration contradictions with zero silent `U+FFFD` substitution.
- **Hardened XML Cryptography & SOAP defaults:** `corexml-crypto` and `corexml-soap` enforce all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, and anti-XSW `VerifiedXmlSelection`, and permanently reject SHA-1, MD5, unauthenticated AES-CBC, RSA-PKCS1-v1_5, legacy XPath 1.0 transforms, XSLT, external `ds:Reference` URIs, `ds:RetrievalMethod`, and DTDs. Failures return constant, privacy-safe diagnostic codes with zero PHI or key material echoed.
- **Regulated deployments:** See the [Regulated Healthcare & Enterprise Deployment Hardening Guide](docs/REGULATED-HARDENING.md) for Rust/OS SC-4 memory boundaries, required host/platform controls, and explicit non-certification disclaimers.

### Scope Boundaries

Explicit caller opt-ins that relax the default posture—such as enabling `allow_dtd = true`, raising or disabling resource quotas or `XmlSecurityLimits`, enabling legacy single-byte charsets, disabling `zero_buffers_on_drop`, or opting into `corexml-crypto-legacy`—are caller configuration choices outside the default security posture (and are flagged by [`corexml-lint`](docs/analyzers.md)).

## Reporting an Incident

Please **do not** open a public GitHub issue. Report the incident using GitHub Security Advisories (**Security -> Advisories -> [Report a vulnerability](https://github.com/ChaseDRedmon/corexml-rs/security/advisories/new)**) on this repository.

- Include a minimal, synthetic/anonymized reproduction XML snippet or Rust test case, affected crate and version, and expected vs. actual behavior.
- **Do not** include any real PHI, PII, production credentials, or other confidential or privileged information in your report or reproduction payload.
