# XML Cryptography & Message Security Guide

`corexml-rs` isolates XML security into modular crates consolidated onto a single vetted cryptographic root (**`aws-lc-rs`** — with optional `fips` and `post-quantum` features and **zero `openssl-sys` or `native-tls` dependencies**):

| Crate | Optional Features | Role |
| --- | --- | --- |
| **`corexml-c14n`** | — | Streaming UTF-8 Exclusive C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0 / 1.1 (`canonicalize_utf8`, `XmlCanonicalizationOptions`). |
| **`corexml-crypto`** | `fips`, `post-quantum` | XMLDSig 1.1 (enveloped, enveloping, detached, multi-reference, W3C XPath Filter 2.0, `XmlKeyInfoMatcher`), XML Encryption 1.1 (`AES-256-GCM`, `AES-128-GCM`, `RSA-OAEP`, `ECDH-ES/HKDF`, detached AEAD), per-profile URI-keyed `XmlCryptoProviderSet` (zero global registry), rolling lifecycle metadata (`XmlCryptoLifecycleStage`, `XmlKeyConstraintPolicy`, `XmlCryptoProviderCapabilities`), `X509ChainTrustPolicy` with bounded LRU leaf cache, `X509OfflineCrlValidator`, unified `XmlReplayCache`/`XmlAsyncReplayCache`, listener-gated `XmlSecurityTelemetry`, `XmlHmacLauAuthenticator`, all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, anti-XSW `VerifiedXmlSelection`, and FIPS 203/204 `ML-KEM`/`ML-DSA`. |
| **`corexml-crypto-legacy`** | `fips` | Quarantined, strictly opt-in legacy XMLDSig (`RSA-SHA1`, `SHA-1`), XMLEnc (`AES-256/128-CBC` ISO 10126 with constant-time pad checks & uniform error masking, `RSA-1.5`, `RSA-OAEP-MGF1P`), Carequality/TEFCA presets (`XmlLegacyProfiles`), `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated`, and all 8 pre-mirrored Stage-2 classical signature & encryption profiles (`RSA-2048`, `P-256`, `AES-128-GCM`). Flagged by `corexml-lint` (`CXML9004`, `CXML9006`, `CXML9007`, `CXML9009`). |
| **`corexml-xades`** | `fips` | Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline (`B-B`, `B-T`, `B-LT`, `B-LTA`) with strict classical & PQ-transition presets. |
| **`corexml-saml2`** | `fips`, `post-quantum` | Standalone OASIS SAML 2.0 WebSSO, HTTP-Redirect/POST bindings, metadata, replay cache, `EncryptedAssertion`, and `Saml2SignatureProfiles`/`Saml2EncryptionProfiles` strict classical, PQ, CNSA 2.0 & transition presets. |
| **`corexml-as4`** | `fips`, `post-quantum` | Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0) signing, encryption, GZip framing, zero-wiped encrypted spill storage, NRR receipts & strict classical/PQ/transition `As4PMode` presets. |
| **`corexml-soap`** | `fips`, `post-quantum` | SOAP 1.2 type-state pipeline, WS-Addressing 1.0, WS-Security 1.1.1, WS-Trust 1.3/1.4, XUA SAML 2.0, SwA/MTOM protection & Tower middleware. |
| **`corexml-iso20022`** | `fips`, `post-quantum` | Dual-reference BAH + Document XMLDSig, BAH-Document swap (XSW) rejection, strict classical/PQ/transition presets & HMAC LAU. |

---

## Supported Security Profiles & Explicit Non-Goals

- **Canonicalization:** Exclusive C14N 1.0 (with/without comments, `InclusiveNamespaces PrefixList`), Inclusive C14N 1.0, and Canonical XML 1.1 (`xml:base` path normalization).
- **XMLDSig 1.1:** `RSA-SHA256/384/512`, `RSASSA-PSS-SHA256/384/512`, `ECDSA-P256/P384/P521` (strict ASN.1 DER → IEEE P1363 raw `r || s` conversion), `SHA-256/384/512` digests, W3C XPath Filter 2.0, and bounded `XmlKeyInfoMatcher` (rejecting `<ds:RetrievalMethod>` fail-closed).
- **XML Encryption 1.1:** Authenticated `AES-256-GCM` / `AES-128-GCM` (`#Element`, `#Content`, detached binary AEAD / `<xenc:CipherReference>`) with `RSA-OAEP` (`SHA-256/384/512` + `MGF1`) and `ECDH-ES` (`HKDF-SHA256/384/512` + `AES-128/256-KW`) gated by `XmlKeyConstraintPolicy`.
- **Permanently rejected in `corexml-crypto`:** `SHA-1`, `MD5`, `RSA-SHA1`, `HMAC-SHA1`, unauthenticated `AES-CBC`, `3DES-CBC`, `RSAES-PKCS1-v1_5` (`rsa-1_5`), `RSA-OAEP-MGF1P`, legacy XMLDSig XPath 1.0 transform (`REC-xpath-19991116`), XSLT transforms, external `http://`/`file://` `<ds:Reference>` URIs, `<ds:RetrievalMethod>`, duplicate IDs, and DTDs.
- **URI-Keyed Provider Architecture (Zero Global Registry):** `XmlSignatureProfile::with_crypto_providers(...)` and `XmlEncryptionProfile::with_crypto_providers(...)` attach an immutable, per-profile `XmlCryptoProviderSet` with separate inbound URI allowlists and outbound default URIs for zero-downtime migration windows. Unregistered URIs fail closed with `XmlSecurityFailureKind::UnsupportedAlgorithm`.
- **`Ed25519` / `X25519` Policy:** `ED25519_URI` and `X25519_URI` fail closed by default (`XmlCryptoProviderCapabilities::is_uri_supported(...) == false`) to stay aligned with `CoreXml` core defaults; callers needing Curve25519 attach an explicit per-profile provider via `XmlCryptoProviderSet`.
- **External HSM / KMS Pluggability:** `XmlDigestSigner` and `AsyncXmlDigestSigner` traits let adopters keep private keys inside hardware HSMs (e.g., PKCS#11) or cloud KMS without exposing raw key material to process memory.

---

## Post-Quantum XML Security (`post-quantum` Feature: FIPS 204 `ML-DSA` & FIPS 203 `ML-KEM`)

Enabling `features = ["post-quantum"]` on `corexml-crypto` (and any of the 9 PQ-capable crates: `corexml-as4`, `corexml-asic`, `corexml-crypto`, `corexml-einvoicing`, `corexml-epub`, `corexml-imf`, `corexml-iso20022`, `corexml-saml2`, `corexml-soap`) activates native `aws-lc-rs` **ML-DSA-44/65/87** (FIPS 204) and **ML-KEM-512/768/1024** (FIPS 203) paired with `HKDF-SHA384`/`SHA-512`, `AES-256-KW`, and `AES-256-GCM`.

- **Fail-closed when disabled:** Without `post-quantum`, `XmlCryptoProviderCapabilities::is_ml_dsa_supported()` / `is_ml_kem_supported()` (and `pq_backend_supported()`) return `false`, and every PQ sign, verify, encrypt, or decrypt fails closed with `XmlSecurityFailureKind::UnsupportedProvider` (zero silent downgrade).
- **Zero-downgrade & directional transition presets:**
  - Pure PQ / CNSA 2.0: `XmlSignatureProfile::post_quantum_enveloped()`, `cnsa20_enveloped()`, `XmlEncryptionProfile::post_quantum_v1()`, `cnsa20_v1()`, `WsSecuritySoapProfile::soap12_post_quantum_v1()`, `soap12_cnsa20_v1()`, `As4PMode::post_quantum_v1()`, `cnsa20_v1()`.
  - Directional transition (PQ + strict classical `RSA >= 3072` / `P-384+` / `SHA-384/512` / `AES-256-GCM`, rejecting Stage-2 `P-256` / `RSA-2048` / `SHA-256`): `XmlSignatureProfile::transition_pq_strict_classical_enveloped()`, `XmlEncryptionProfile::transition_pq_strict_classical_v1()`, `Saml2SignatureProfiles::transition_pq_strict_classical_v1()`, `Saml2EncryptionProfiles::transition_pq_strict_classical_v1()`, `WsSecuritySoapProfile::soap12_transition_pq_strict_classical_v1()`, `As4PMode::transition_pq_strict_classical_v1()`, `XadesVerificationOptions::transition_pq_strict_classical_v1()`, `Iso20022SignatureProfile::transition_pq_strict_classical_exc_c14n()`, `EpubValidator::transition_pq_strict_classical_signature_profile()`, and `SmpteSt4302TrustPolicy::transition_pq_strict_classical(...)`.
- **Wire URIs (`draft-eastlake-rfc9231bis`):** `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-{44,65,87}` and `#ml-kem-{512,768,1024}` with FIPS 204 `SignatureContext` (`0..=255` bytes).

### Measured Classical vs. Post-Quantum Microbenchmarks (`aws-lc-rs`)

Measured on AMD Ryzen 9 5900X (Linux x86_64, `rustc 1.101.0`, `-C target-cpu=native`, 1T pinned to CPU 0; raw JSONL in [`benchmarks/results/crypto.jsonl`](../benchmarks/results/crypto.jsonl)):

| Operation | Algorithm | Median (µs) | Min (µs) | P95 (µs) |
| --- | --- | ---: | ---: | ---: |
| Exc-C14N + SHA-256 (`4.1 KiB`) | `clinical-4k` | **`37.29`** | `36.76` | `39.53` |
| Exc-C14N + SHA-256 (`64.0 KiB`) | `clinical-64k` | **`571.24`** | `566.42` | `577.76` |
| Exc-C14N + SHA-256 (`1.0 MiB`) | `clinical-1mb` | **`9,076.79`** | `8,988.65` | `9,124.91` |
| XMLDSig Sign / Verify | `RSA-PSS-3072/SHA-384` | **`1,375.40`** / **`39.50`** | `1,370.30` / `39.05` | `1,404.60` / `40.19` |
| XMLDSig Sign / Verify | `ECDSA-P384/SHA-384` | **`75.83`** / **`162.76`** | `75.28` / `162.43` | `84.44` / `166.73` |
| XMLDSig Sign / Verify | **`ML-DSA-65/SHA-384`** | **`70.72`** / **`46.47`** | `51.25` / `46.16` | `211.76` / `46.98` |
| XMLDSig Sign / Verify | **`ML-DSA-87/SHA-384`** | **`102.23`** / **`67.36`** | `72.59` / `67.19` | `202.58` / `70.76` |
| XMLEnc Encrypt / Decrypt | `RSA-OAEP-3072 + AES-256-GCM` | **`35.31`** / **`1,384.28`** | `35.13` / `1,370.57` | `38.98` / `1,651.75` |
| XMLEnc Encrypt / Decrypt | `ECDH-ES-P384/HKDF-SHA384 + AES-256-GCM` | **`158.74`** / **`118.66`** | `157.70` / `118.31` | `166.72` / `129.36` |
| XMLEnc Encrypt / Decrypt | **`ML-KEM-768/HKDF-SHA384 + AES-256-GCM`** | **`17.48`** / **`21.50`** | `17.07` / `21.08` | `20.17` / `24.35` |
| XMLEnc Encrypt / Decrypt | **`ML-KEM-1024/HKDF-SHA384 + AES-256-GCM`** | **`22.10`** / **`27.19`** | `21.65` / `26.86` | `24.72` / `29.87` |

---

## Rolling Deprecation Architecture & Post-Quantum Trajectory

To transition from classical asymmetric cryptography to a post-quantum-only core without rewriting the XMLDSig / XML Encryption engine, algorithms follow the same 5-stage per-profile lifecycle as C# `CoreXml` across all cryptography-consuming crates (`corexml-crypto`, `corexml-crypto-legacy`, `corexml-xades`, `corexml-asic`, `corexml-saml2`, `corexml-as4`, `corexml-iso20022`, `corexml-soap`, `corexml-epub`, and `corexml-imf`):

| Stage | `XmlCryptoLifecycleStage` | Where It Lives | Core Behavior | `corexml-lint` Signal |
| --- | --- | --- | --- | --- |
| **0. Preview** | `Preview` | Core (`post-quantum` feature) | Opt-in while `draft-eastlake-rfc9231bis` / interop stabilizes | Clean (`0` warnings) |
| **1. Active** | `Active` | **Core** | Built-in provider + recommended strict classical / PQ presets | Clean (`0` warnings); optional `CXML9008` PQ/transition hint via `--enable-pq-hints` |
| **2. Deprecated** | `Deprecated` | **Core** *and* mirrored in **`corexml-crypto-legacy`** | Removed from strict default presets; `.lifecycle()` reports `Deprecated` + `legacy_mirror` | `CXML9001`–`CXML9003` warning (`CXML9005` info for `RSASSA-PKCS1-v1_5`) |
| **3. Evicted** *(next major)* | `Evicted` | **`corexml-crypto-legacy` only** | Core rejects URI fail-closed (`UnsupportedAlgorithm`) unless caller explicitly attaches a legacy provider to that profile | `CXML9004` on `corexml_crypto_legacy` import; `CXML9006` on unguarded legacy AES-CBC; `CXML9009` (Error) on evicted URIs outside `corexml-crypto-legacy` |
| **4. Deprecated in Legacy** | `DeprecatedInLegacy` | **`corexml-crypto-legacy` only** (removal scheduled) | Marked `#[deprecated]` inside `corexml-crypto-legacy` | `CXML9007` warning |

### Major-Version Trajectory (Aligned with NIST IR 8547 & CNSA 2.0)

- **`1.0` (2026–2027):** Algorithm-agnostic per-profile URI provider seam (`XmlCryptoProviderSet`). Active classical baseline: `RSA >= 3072` (`RSA-PSS` preferred), `ECDSA` / `ECDH-ES` `P-384`/`P-521`, `SHA-384`/`SHA-512` (+ `SHA-256`), `AES-256-GCM`. `RSA-2048`, `P-256`, and `AES-128-GCM` enter Stage 2 (`CXML9001`–`CXML9003`, pre-mirrored in `corexml-crypto-legacy`). `ML-DSA` and `ML-KEM` ship under opt-in `post-quantum` feature, and legacy interop (`RSA-SHA1`, `SHA-1`, `AES-CBC` ISO 10126, `RSA-1.5`, `RSA-OAEP-MGF1P`) isolates strictly in `corexml-crypto-legacy`.
- **`2.0` (~2028–2030):** `ML-DSA` + `ML-KEM` (and hybrid) become default presets. `RSA-2048`, `P-256`, `AES-128-GCM`, and `RSA-PKCS1-v1_5` signatures move to Stage 3 (`corexml-crypto-legacy` only). Remaining classical asymmetric (`RSA-3072/4096`, `P-384/P-521`, `Ed25519`/`X25519`) moves to Stage 2 + mirrored in `corexml-crypto-legacy` 2.x.
- **`3.0` (~2030–2035):** Remaining classical asymmetric algorithms move to Stage 3 (`corexml-crypto-legacy` only). Core retains exclusively post-quantum asymmetric (`ML-DSA`, `ML-KEM`, `SLH-DSA`) plus quantum-safe symmetric/hashes (`AES-256-GCM`, `SHA-384`/`SHA-512` / `SHA-3`).

**Non-negotiable invariants:** Per-profile scoping only (zero global mutable algorithm registry), zero weakening of core XML defenses (DTD ban, `VerifiedXmlSelection` XSW binding, strict transforms, bounded quotas, pinned trust policies, `ScrubbedBuf` / `zeroize`), and independent symmetric/hash evolution.

---

## Quarantined Legacy & Carequality / TEFCA Opt-In (`corexml-crypto-legacy`)

Weak and retired algorithms (`RSA-SHA1`, `SHA-1`, `AES-256/128-CBC` with ISO 10126 padding, `RSA-1.5`, and `RSA-OAEP-MGF1P`) are **never** included in `corexml-crypto` or `corexml-soap`. They ship strictly in `corexml-crypto-legacy` with **zero global/ambient registration**.

### Threat-Model Caveats

- **`RSA-SHA1` / `SHA-1`:** Vulnerable to chosen-prefix SHA-1 collisions. Built-in `corexml-crypto-legacy` RSA-SHA1 is verify-only (matching `aws-lc-rs` policy); outbound signing requires an external `LegacyXmlDigestSigner` (HSM/KMS).
- **`AES-256-CBC` / `AES-128-CBC` (ISO 10126):** **Unauthenticated encryption (no MAC).** Vulnerable to ciphertext malleability and padding oracles if decryption errors or timing leak. `corexml-crypto-legacy` uses branchless constant-time pad-length checks, uniform `CXML_SEC_DECRYPTION_FAILED` failures, and `ScrubbedBuf` / `Zeroizing` wiping. Guard every CBC route with `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(...)` to satisfy `CXML9006`.
- **`RSA-1.5` / `RSA-OAEP-MGF1P`:** Vulnerable to Bleichenbacher / Manger adaptive oracle attacks. All unwrap errors return uniform `CXML_SEC_DECRYPTION_FAILED`.

### Carequality & TEFCA Opt-In Recipes (`CXML9004`, `CXML9006`)

Isolate legacy adapters and scope `// corexml-lint: allow(CXML9004)` strictly to the interop boundary so modern and post-quantum routes in the same process never downgrade:

```rust
// corexml-lint: allow(CXML9004) -- Isolated Carequality/TEFCA healthcare interop route.
use corexml_crypto_legacy::{
    LEGACY_AES256_CBC_URI, XmlLegacyEncryptionPolicy, XmlLegacyProfiles,
};

// Carequality: outbound RSA-SHA1/SHA-1; inbound RSA-SHA1 | RSA-SHA256.
let cq_saml_out = XmlLegacyProfiles::carequality_saml_outbound();
let cq_saml_in = XmlLegacyProfiles::carequality_saml_inbound();
let cq_basic256 = XmlLegacyProfiles::carequality_ws_security_basic256();

// TEFCA: outbound RSA-SHA256/SHA-256; inbound SAML fallback RSA-SHA256 | RSA-SHA1.
let tefca_saml_out = XmlLegacyProfiles::tefca_saml_outbound();
let tefca_saml_in = XmlLegacyProfiles::tefca_saml_inbound();
let tefca_basic256_sha256 = XmlLegacyProfiles::tefca_ws_security_basic256_sha256();

// Guard unauthenticated legacy AES-CBC with an enclosing outer-signature check (satisfies CXML9006).
XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
    LEGACY_AES256_CBC_URI,
    has_verified_outer_signature,
    true,
)?;
let legacy_enc = XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption();
```

### Rolling Eviction Migration Guide (`1.0 → 2.0 → 3.0`)

1. **`1.0`:** Audit `CXML9001`–`CXML9009` via `cargo run -p corexml-lint -- --deny-warnings src/` (and opt in to `--enable-pq-hints` for `CXML9008`). Migrate active endpoints to strict classical (`RSA >= 3072`, `P-384/P-521`, `AES-256-GCM`, `SHA-384/512`) or PQ/transition presets. Keep Carequality/TEFCA routes quarantined via `corexml-crypto-legacy`, guarded by `CXML9006` and `CXML9009`. Pre-mirrored `XmlLegacyProfiles::stage2_classical_mirror_*` presets let partner-locked routes validate the eviction seam early.
2. **`2.0`:** Stage-2 classical algorithms are evicted from core and resolved only by attaching `corexml-crypto-legacy` per profile. `RSA-3072`, `P-384/P-521`, and `Ed25519`/`X25519` enter Stage 2 deprecation.
3. **`3.0`:** Remaining classical asymmetric algorithms move to `corexml-crypto-legacy`; core retains post-quantum asymmetric primitives (`ML-DSA`, `ML-KEM`, `SLH-DSA`) plus quantum-safe symmetric/hashes (`AES-256-GCM`, `SHA-384/512`).

---

## Safe Consumption Pattern & FIPS 140-3

1. **Select explicit strict classical or PQ/transition profiles:** Avoid relying on implicit Stage-2 defaults (flagged by `CXML9001`). Prefer `XmlSignatureProfile::strict_classical_enveloped()` / `transition_pq_strict_classical_enveloped()`, `XmlEncryptionProfile::classical_strong_v1()` / `transition_pq_strict_classical_v1()`, `Saml2SignatureProfiles::strict_classical_v1()`, `WsSecuritySoapProfile::soap12_signed_v1()`, and `As4PMode::edelivery_20_strict_classical(...)`.
2. **Consume only verified bytes:** `verify_xml_signature(...)` returns an owned `VerifiedXmlSelection` whose `primary_target_xml_utf8()` contains **only** the authenticated canonical bytes. Never re-parse raw untrusted wire input after verification.
3. **Pin trust explicitly:** Supply `PinnedCertificateTrustPolicy`, `StaticPublicKeyTrustPolicy`, or `X509ChainTrustPolicy` (with `X509OfflineCrlValidator`). Never implicitly trust embedded `<ds:X509Certificate>` elements.
4. **Bound concurrency & resources:** Configure `XmlSecurityLimits` (all 14 bounds), `XmlKeyConstraintPolicy::strict_classical()`, `BoundedXmlReplayCache`, and `XmlSecurityAdmissionGate` on untrusted network boundaries.
5. **FIPS 140-3 builds:** Enable `--features <crate>/fips` across the 13 FIPS-capable crates to route `aws-lc-rs` onto `aws-lc-fips-sys` (requires `cmake` + `go` at build time). Formal FIPS compliance additionally requires operating inside a validated FIPS boundary and managing keys in an HSM/KMS.
6. **Audit dependencies & policies:** Run `cargo deny check`, `cargo audit`, `cargo tree --edges normal`, and `cargo run -p corexml-lint -- --deny-warnings src/` (see [`analyzers.md`](analyzers.md) for all 39 rules including `CXML9001`–`CXML9009`) on every release candidate.
