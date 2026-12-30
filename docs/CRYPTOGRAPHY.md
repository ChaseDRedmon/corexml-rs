# XML Cryptography & Message Security Guide

`corexml-rs` isolates XML security into modular crates consolidated onto a single vetted cryptographic root (**`aws-lc-rs`** — with optional `fips` and `post-quantum` features and **zero `openssl-sys` or `native-tls` dependencies**):

| Crate | Optional Features | Role |
| --- | --- | --- |
| **`corexml-c14n`** | — | Streaming UTF-8 Exclusive C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0 / 1.1 (`canonicalize_utf8`, `XmlCanonicalizationOptions`). |
| **`corexml-crypto`** | `fips`, `post-quantum` | XMLDSig 1.1 (enveloped, enveloping, detached, multi-reference, W3C XPath Filter 2.0, `XmlKeyInfoMatcher`), XML Encryption 1.1 (`AES-256-GCM`, `RSA-OAEP`, `ECDH-ES/HKDF`, detached AEAD), `X509ChainTrustPolicy`, `X509OfflineCrlValidator`, `XmlHmacLauAuthenticator`, all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, anti-XSW `VerifiedXmlSelection`, and FIPS 203/204 `ML-KEM`/`ML-DSA`. |
| **`corexml-crypto-legacy`** | `fips` | Quarantined opt-in legacy XMLDSig (`RSA-SHA1`, `SHA-1`) and XMLEnc (`AES-CBC` ISO 10126 with constant-error padding checks, `RSA-1.5`, `RSA-OAEP-MGF1P`) interop. Flagged by `corexml-lint` (`CXML9004`, `CXML9006`, `CXML9009`). |
| **`corexml-xades`** | `fips` | Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline (`B-B`, `B-T`, `B-LT`, `B-LTA`). |
| **`corexml-saml2`** | `fips`, `post-quantum` | Standalone OASIS SAML 2.0 WebSSO, HTTP-Redirect/POST bindings, metadata, replay cache & `EncryptedAssertion`. |
| **`corexml-as4`** | `fips`, `post-quantum` | Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0) signing, encryption, GZip framing, encrypted spill storage & NRR receipts. |
| **`corexml-soap`** | `fips`, `post-quantum` | SOAP 1.2 type-state pipeline, WS-Addressing 1.0, WS-Security 1.1.1, WS-Trust 1.3/1.4, XUA SAML 2.0, SwA/MTOM protection & Tower middleware. |
| **`corexml-iso20022`** | `fips`, `post-quantum` | Dual-reference BAH + Document XMLDSig, BAH-Document swap (XSW) rejection & HMAC LAU. |

---

## Supported Security Profiles & Permanent Core Bans

- **Canonicalization:** Exclusive C14N 1.0 (with/without comments, `InclusiveNamespaces PrefixList`), Inclusive C14N 1.0, and Canonical XML 1.1 (`xml:base` path normalization).
- **XMLDSig 1.1:** `RSA-SHA256/384/512`, `RSASSA-PSS-SHA256/384/512`, `ECDSA-P256/P384/P521` (strict ASN.1 DER → IEEE P1363 raw `r || s` conversion), `SHA-256/384/512` digests, W3C XPath Filter 2.0, and bounded `XmlKeyInfoMatcher`.
- **XML Encryption 1.1:** Authenticated `AES-256-GCM` / `AES-128-GCM` (`#Element`, `#Content`, detached binary AEAD) with `RSA-OAEP` (`SHA-256/384/512` + `MGF1`) and `ECDH-ES` (`HKDF` + `AES-KW`).
- **Permanently rejected in `corexml-crypto`:** `SHA-1`, `MD5`, unauthenticated `AES-CBC`, `RSAES-PKCS1-v1_5`, legacy XMLDSig XPath 1.0 transform, XSLT transforms, external `http://`/`file://` `<ds:Reference>` URIs, `<ds:RetrievalMethod>`, duplicate IDs, and DTDs.
- **External HSM / KMS Pluggability:** `XmlDigestSigner` and `AsyncXmlDigestSigner` traits let adopters keep private keys inside hardware HSMs (e.g., PKCS#11) or cloud KMS without exposing raw key material to process memory.

---

## Post-Quantum XML Security (`post-quantum` Feature: FIPS 204 `ML-DSA` & FIPS 203 `ML-KEM`)

Enabling `features = ["post-quantum"]` on `corexml-crypto` (and any of the 9 PQ-capable crates: `corexml-as4`, `corexml-asic`, `corexml-crypto`, `corexml-einvoicing`, `corexml-epub`, `corexml-imf`, `corexml-iso20022`, `corexml-saml2`, `corexml-soap`) activates native `aws-lc-rs` **ML-DSA-44/65/87** (FIPS 204) and **ML-KEM-512/768/1024** (FIPS 203) paired with `HKDF-SHA384`/`SHA-512`, `AES-256-KW`, and `AES-256-GCM`.

- **Fail-closed when disabled:** Without `post-quantum`, `pq_backend_supported()` returns `false` and PQ sign/verify/encrypt/decrypt fail closed with `XmlSecurityFailureKind::UnsupportedProvider` (zero silent downgrade).
- **Zero-downgrade profiles:** `XmlSignatureProfile::cnsa20_enveloped()` / `post_quantum_enveloped()` and `XmlEncryptionProfile::cnsa20_v1()` / `post_quantum_v1()` reject classical algorithms fail-closed and report `XmlAlgorithmSecurityTier::PostQuantum`.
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

## Safe Consumption Pattern & FIPS 140-3

1. **Consume only verified bytes:** `verify_xml_signature(...)` returns an owned `VerifiedXmlSelection` whose `primary_target_xml_utf8()` contains **only** the authenticated canonical bytes. Never re-parse raw untrusted wire input after verification.
2. **Pin trust explicitly:** Supply `PinnedCertificateTrustPolicy`, `StaticPublicKeyTrustPolicy`, or `X509ChainTrustPolicy` (with `X509OfflineCrlValidator`). Never implicitly trust embedded `<ds:X509Certificate>` elements.
3. **Bound concurrency & resources:** Configure `XmlSecurityLimits` (all 14 bounds) and `XmlSecurityAdmissionGate` on untrusted network boundaries.
4. **FIPS 140-3 builds:** Enable `--features <crate>/fips` across the 13 FIPS-capable crates to route `aws-lc-rs` onto `aws-lc-fips-sys` (requires `cmake` + `go` at build time). Formal FIPS compliance additionally requires operating inside a validated FIPS boundary and managing keys in an HSM/KMS.
5. **Audit dependencies & policies:** Run `cargo deny check`, `cargo audit`, `cargo tree --edges normal`, and `cargo run -p corexml-lint -- --deny-warnings src/` (`CXML9001`–`CXML9009`) on every release candidate.
