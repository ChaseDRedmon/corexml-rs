# Regulated Healthcare & Enterprise Deployment Hardening Guide

> **Disclaimer (Non-Certification):** `corexml-rs` is a pre-1.0, open-source library licensed under the [MIT License](../LICENSE) and provided **"AS IS"** without warranty, SLA, or certification. **A software library alone cannot confer HIPAA compliance, HITRUST CSF certification, SOC 2 attestation, or FIPS 140-3 accreditation.** Achieving regulatory compliance depends on your complete system architecture, operational procedures, legal agreements, and host/platform controls.

This guide defines the boundary between **controls enforced by `corexml-rs` in code** and **host, OS, infrastructure, and application controls** required when deploying `corexml-rs` in regulated healthcare or enterprise environments (for example, TEFCA / HIPAA Security Rule / HITRUST CSF / NIST SP 800-53 Rev. 5).

---

## 1. Rust & OS Memory Boundaries (NIST SP 800-53 SC-4)

`corexml-rs` (Rust `1.100.1+`) enforces `#![forbid(unsafe_code)]`, bans raw `Vec::clear` and `String::clear` in [`clippy.toml`](../clippy.toml), and wipes reusable scratch, DOM, canonicalization, and cryptographic buffers via allocator-aware `ScrubbedBuf<A: Allocator = Global>`, `ScrubbedString`, `ScrubbedBufPool`, `core::mem::DropGuard` transactional scrub guards (`scrub_slice_guard`/`scrub_buf_guard`/`scrub_string_guard`), and `zeroize::Zeroizing` (single-pass volatile writes resisting dead-store elimination). Both `ScrubbedBuf` and `ScrubbedString` also scrub previous backing allocations on reallocation growth (`grow_scrubbed`).

However, **operating systems and allocators still impose boundaries** that no pure-Rust library can eliminate on its own:
- **Caller-owned allocations outside scrubbed types:** If caller code clones sensitive strings into plain `String`/`Vec<u8>` outside `ScrubbedBuf`/`ScrubbedString` (or does not pair `ScrubbedBuf::with_capacity_in` with a scrubbing slab allocator), caller-side allocations remain unzeroed until overwritten by the allocator or OS.
- **CPU registers & stack frames:** Intermediate scalar values reside temporarily in registers and thread stacks during execution.
- **OS swap, page cache & core dumps:** Unencrypted swap partitions, hibernation files, or crash dumps (`core.*`) can persist process memory to disk even if buffers are wiped on normal `Drop`.

**Recommended API practices:**
- Prefer zero-copy `Utf8TokenReader` and `ScrubbedBuf`/`ScrubbedString` over copying untrusted or sensitive PHI payloads into plain `String`.
- Consume only `VerifiedXmlSelection::primary_target_xml_utf8()` and `DecryptedXmlResult::as_bytes()`, dropping them promptly once processing completes so `Zeroizing` wipes backing memory deterministically.
- Keep `zero_buffers_on_drop = true` (the default; opting out triggers `corexml-lint` `CXML1014`).

---

## 2. Responsibility Boundary: Library vs. Host / Platform Controls

| Control Area | Enforced by `corexml-rs` | Required Host / OS / Platform Controls |
| --- | --- | --- |
| **Cryptography & FIPS** | Single `aws-lc-rs` root (zero `openssl-sys`/`native-tls`); strict classical (`RSA >= 3072`, `P-384/P-521`, `SHA-384/512`, `AES-256-GCM`) & optional `post-quantum` (`ML-DSA`/`ML-KEM`) and `fips` (`aws-lc-fips-sys`); `corexml-lint` `CXML9001`–`CXML9009` | Build & run inside an accredited FIPS 140-3 boundary; keep private keys in an HSM (PKCS#11) or cloud KMS via `XmlDigestSigner` / `AsyncXmlDigestSigner` traits |
| **Transport & Confidentiality** | XML Encryption 1.1 (`AES-256-GCM` + `RSA-OAEP`/`ECDH-ES`/`ML-KEM`); BREACH/CRIME warnings on `corexml-compression` | Terminate TLS 1.3 (or BCP 195 mTLS via `rustls` + `aws-lc-rs`); never compress attacker-controlled text together with secrets or ePHI |
| **PKI & Revocation** | `X509ChainTrustPolicy` (explicit root trust, no implicit AIA downloads) and `X509OfflineCrlValidator` | Distribute pinned trust anchors and fresh CRL/OCSP bundles securely; monitor CA expiration and certificate rotation |
| **Replay Protection** | `SoapReplayCache` / `Saml2ReplayCache` traits + bounded in-memory caches | For multi-replica / HA deployments, supply a **distributed, atomic** replay cache (e.g., Redis `SET NX EX` or PostgreSQL unique index with TTL >= assertion lifetime + `2 * clock_skew`) |
| **Temporary Staging (SC-4)** | `EncryptedTempFileStore` (`corexml-http`) and AS4 spill storage encrypt spilled parts with ephemeral AES-256-GCM keys, enforce `0o600` permissions on Unix, and unlink on drop | Mount staging directories on a private, ACL'd, encrypted filesystem (or `tmpfs`); alert/sweep orphaned files after hard process crashes (`SIGKILL`) |
| **Crash Dumps & Swap (SC-4)** | Deterministic volatile zeroing on `ScrubbedBuf`/`ScrubbedString`/`Zeroizing` drop; `#![forbid(unsafe_code)]` | Disable unencrypted core dumps (`ulimit -c 0`, `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`); encrypt swap or disable swap on sensitive hosts |
| **Audit Logging & Telemetry (AU-2/AU-3)** | Privacy-safe `SoapSecurityAuditSink` / `TracingAuditSink` without echoing raw PHI or keys | Export structured audit events to an immutable, access-controlled SIEM/WORM store with NTP-synchronized clocks |
| **Error Handling (SI-11)** | Constant failure codes (`CXML_*`) and RFC 9457 `ProblemXml` that never echo raw XML, keys, or PHI | Keep generic HTTP/SOAP fault responses in production; scrub panic hooks and reverse-proxy error pages |

---

## 3. Recommended Production Configuration Checklist

1. **Select strict classical or post-quantum profiles explicitly** (`XmlSignatureProfile::strict_classical_enveloped()`, `XmlEncryptionProfile::classical_strong_v1()`, `WsSecuritySoapProfile::soap12_signed_v1()`, `Saml2SignatureProfiles::strict_classical_v1()`).
2. **Run `corexml-lint --deny-warnings src/` in CI** to fail builds on weakened quotas, DTD opt-ins (`CXML1004`), disabled zeroing (`CXML1014`), or legacy crypto (`CXML9001`–`CXML9009`).
3. **Wire a distributed atomic replay cache** across all replicas for SAML 2.0, WS-Security/XUA, and AS4 endpoints.
4. **Keep private keys off disk / out of process memory** using `XmlDigestSigner` / `AsyncXmlDigestSigner` backed by an HSM or KMS.
5. **Pin conservative decompression & XML quotas** (`ZstdXmlLimits::max_window_log2 <= 27`, bounded `max_decompressed_bytes`, `MtomQuotas`, `XmlSecurityLimits`, `XmlSecurityAdmissionGate`).
6. **Keep `allow_dtd = false`** and isolate any partner-mandated legacy crypto strictly inside `corexml-crypto-legacy`.
7. **Harden the host OS:** disable core dumps (`ulimit -c 0`), encrypt or disable swap, restrict staging directory ACLs (`0o700`), and synchronize NTP clocks within XUA/WS-Security skew bounds.
8. **Audit supply chain on every release:** run `cargo deny check`, `cargo audit`, and `cargo tree --edges normal`.

---

## See Also

- [Security Policy](../SECURITY.md)
- [XML Cryptography & Message Security](CRYPTOGRAPHY.md)
- [Static Security Analyzers (`corexml-lint`)](analyzers.md)
- [Engineering Workflow](ENGINEERING.md)
