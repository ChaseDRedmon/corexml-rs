# corexml-rs Roadmap (All 52 Projects / 53 Workspace Crates)

Reference implementation: `/home/chase/Coding/CSharp/Personal/Libraries/CoreXml` (~418k C# LoC across 52 `src/*` projects / 51 packable NuGet packages).

**Status:** All **11 phases (M0–M26, Milestones `#1`–`#11`, Issues `#1`–`#44`)** are **Complete** — **53 workspace crates** (52 publishable + `corexml-fuzz` with `publish = false`). Phases 1–2 removed 100% of third-party XML/XMLDSig dependencies (`quick-xml`, `uppsala`, `bergshamra`, `helios-serde` XML) from `corehie-rs`, Phase 3 eliminated the external C-CDA R2.1 ISO Schematron sidecar, Phases 4–7 ported the full ecosystem in dependency-ordered waves, and Phases 8–10 (M19–M26) closed remaining engine, protocol, analyzer, container, industry-vertical, cross-language differential test, live Kani/libFuzzer, and `0.1.0` release-readiness parity gaps relative to C# `CoreXml`.

## Architecture & .NET-to-Rust Mapping

- **44 portable projects** (core XML, DOM, C14N, cryptography, query, schema, containers, and industry verticals) ported 1-to-1 into `#![forbid(unsafe_code)]` Rust crates backed by `ScrubbedBuf` / `ScrubbedString` / `zeroize`.
- **8 .NET-runtime-specific projects** mapped to idiomatic Rust counterparts:
  - `CoreXml.SourceGeneration` (49,697 LoC) → `corexml-derive` (`proc-macro`) + `corexml-serialization` (Tier-1 `FastXmlReader`/`FastXmlWriter`, Tier-2 sessions, Tier-3 `serde` bridge)
  - `CoreXml.Analyzers` (26,935 LoC) + `CoreXml.CodeFixes` (7,684 LoC) → `clippy.toml` banned APIs + `corexml-lint` (`cargo-corexml-audit`)
  - `CoreXml.Http` (2,542 LoC) + `System.Net.Http.Xml` → `corexml-http` (`http`/`http-body`/`reqwest`)
  - `CoreXml.AspNetCore` (911 LoC) + `CoreXml.Json.AspNetCore` (212 LoC) → `corexml-axum` (`axum`/`tower`)
  - `CoreXml.CoreWCF` (4,331 LoC) + `CoreXml.CoreWCF.Security` (12,700 LoC) → `corexml-soap` + `corehie-rs` Tower SOAP pipeline

---

## Phase 0 (M0) — Workspace Foundation & Compile-Time Safety Gates *(Complete)*

| Rust Crate | C# Source | Status |
| --- | --- | --- |
| Workspace gates (`Cargo.toml`, `clippy.toml`, `deny.toml`) | `Directory.Build.props`, `src/BannedSymbols.txt`, `CoreXml.InternalAnalyzers` (`CXMS001–004`) | Complete (`unsafe_code = "forbid"`, `indexing_slicing`/`unwrap_used`/`expect_used`/`panic`/`disallowed_methods`/`disallowed_types = "deny"`) |
| Core skeletons & security types | Core options, `ScrubbedBuf`, `XmlProcessingFailureKind`, all 14 `XmlSecurityLimits`, 10 `XmlSecurityFailureKind` | Complete |

---

## Phase 1 (M1–M5) — Core XML Engine, Row DOM, Exc-C14N, XMLDSig 1.1 & `corehie-rs` Cutover #1 *(Complete)*

*Eliminated `bergshamra`, `uppsala` DOM, and SOAP/SAML/HL7v3/ebXML/XDS/C-CDA-header/ATNA `quick-xml` usage in `corehie-rs`.*

| Milestone | Rust Crate(s) | Status | Verified Highlights |
| --- | --- | --- | --- |
| **M1** | `corexml-core` | Complete | `Utf8TokenReader` (SIMD `scan.rs`), `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, XML 1.0 4e/5e + XML 1.1, strict UTF-8/UTF-16/UTF-32 BOM checks, fail-closed `allow_dtd = false`, `XmlScalar`, `XmlStreamingRetryState`. **W3C 20130923:** `divergences = 0`, `3/3` XML 1.1 OUTPUT, `76/76` chunked streaming & roundtrip. |
| **M2** | `corexml-dom` | Complete | Flat 28-byte preorder `Row` arena `XmlDocument` (`DEFAULT_MAX_ROWS = 1_048_576`), zeroized backing bytes, strict `xml:id` & duplicate-ID enforcement. |
| **M3** | `corexml-c14n` | Complete | Streaming UTF-8 Exc-C14N 1.0 (`PrefixList`, with/without comments) + Inclusive C14N 1.0/1.1 with `max_expanded_canonical_bytes` and `C14N(C14N(x)) == C14N(x)` checks. |
| **M4** | `corexml-crypto` | Complete | XMLDSig 1.1 (`RSA-SHA256/384/512`, `RSA-PSS`, `ECDSA P-256/384/521` via `aws-lc-rs` + `fips`), all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, anti-XSW `VerifiedXmlSelection`, permanent ban on SHA-1/MD5/XPath1/XSLT/external URIs/`ds:RetrievalMethod`/DTDs. |
| **M5** | `corexml-fuzz` + `corehie-rs` Cutover #1 | Complete | 28 libFuzzer targets + 6 Kani proofs; `corehie-rs` cut over from `bergshamra`/`uppsala` DOM/`quick-xml`. |

---

## Phase 2 (M6–M8) — XPath 1.0, XSD 1.0, Catalogs, Serde/Derive & FHIR XML/JSON *(Complete)*

*100% removal of `uppsala` and `quick-xml` (and `helios-serde` XML) from `corehie-rs`.*

| Milestone | Rust Crate(s) | Status | Verified Highlights |
| --- | --- | --- | --- |
| **M6** | `corexml-xpath` | Complete | Bounded W3C XPath 1.0 compiler & evaluator over `XmlDocument` unlocking W3C XPath Filter 2.0 in `corexml-crypto`. |
| **M7** | `corexml-schema`, `corexml-catalogs` | Complete | Bounded W3C XSD 1.0 compiler/validator + offline directory-jailed OASIS XML Catalogs 1.1. Replaced `uppsala::XsdValidator` in `tefca-ccda`. |
| **M8** | `corexml-derive`, `corexml-serialization`, `corexml-json` | Complete | Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]`, Tier-1 `FastXmlReader`/`FastXmlWriter`, Tier-2 sessions, Tier-3 `serde` bridge, and bounded XML<->JSON transcoder with FHIR R4 Directory profile. Replaced `quick-xml` / `helios-serde` XML in `tefca-directory`. |

---

## Phase 3 (M9–M11) — ISO Schematron, XPath 2.0/3.1, RELAX NG & DTD Infoset *(Complete)*

*Eliminated the external JVM/Saxon or .NET sidecar for C-CDA R2.1 ISO Schematron validation.*

| Milestone | Rust Crate(s) | Status | Verified Highlights |
| --- | --- | --- | --- |
| **M9** | `corexml-schematron` | Complete | ISO Schematron rule compiler & SVRL validator with pluggable query bindings. |
| **M10** | `corexml-xpath2` | Complete | Bounded W3C XPath 2.0 (opt-in 3.1 subset) engine + Schematron binding (`xslt2`/`xslt3` fail-closed). Enabled pure-Rust C-CDA R2.1 validation in `tefca-ccda`. |
| **M11** | `corexml-relaxng`, `corexml-dtd-infoset` | Complete | Streaming ISO/IEC 19757-2 RELAX NG (XML & Compact) + Part 4 NVDL dispatcher; isolated opt-in catalog-jailed DTD Infoset adapter (**W3C 20130923 DTD:** `divergences = 0`, `226/227` + `3/3` OUTPUT). |

---

## Phase 4 (M12–M14) — XMLEnc 1.1, Post-Quantum, XAdES, SAML 2.0, Messaging & Web/Axum *(Complete)*

| Milestone | Rust Crate(s) | Status |
| --- | --- | --- |
| **M12** | `corexml-crypto` (XMLEnc 1.1 + PQ), `corexml-crypto-legacy`, `corexml-xades` | Complete |
| **M13** | `corexml-saml2`, `corexml-as4`, `corexml-rm`, `corexml-wsdl` | Complete |
| **M14** | `corexml-http`, `corexml-axum`, `corexml-soap` | Complete |

---

## Phase 5 (M15–M16) — Containers, Compression, Trivia, Linking, SVG Sanitizer & Lint Pack *(Complete)*

| Milestone | Rust Crate(s) | Status |
| --- | --- | --- |
| **M15** | `corexml-zip`, `corexml-asic`, `corexml-compression` | Complete |
| **M16** | `corexml-trivia`, `corexml-linking`, `corexml-svg-sanitizer`, `corexml-lint` (`cargo-corexml-audit`) | Complete |

---

## Phase 6 (M17) — Industry Verticals Wave A *(Complete — 8 Crates)*

`corexml-iso20022`, `corexml-einvoicing`, `corexml-taxfiling`, `corexml-fpml`, `corexml-xbrl`, `corexml-codelists`, `corexml-legaldocml`, `corexml-niem`.

---

## Phase 7 (M18) — Industry Verticals Wave B *(Complete — 14 Crates)*

- **Publishing & Aero/Industrial:** `corexml-epub`, `corexml-publishing`, `corexml-s1000d`, `corexml-manufacturing`
- **Geospatial:** `corexml-gpx`, `corexml-kml`, `corexml-gml`, `corexml-geo-metadata`
- **Media & Broadcast:** `corexml-timedtext`, `corexml-dash`, `corexml-imf`, `corexml-broadcast`
- **Dev & Localization:** `corexml-buildtools`, `corexml-localization`

---

## Phase 8 (M19–M21, Issues `#34`–`#38`) — Core, Serialization, Crypto, SOAP & Lint Parity *(Complete)*

- **M19 (`#34`–`#35`):** Core engine parity (`corexml-core`, `corexml-dom`, `corexml-dtd-infoset`: XInclude 1.0/1.1, mutable DOM, XSD projection, opt-in encodings, DTD/W3C conformance) + `corexml-derive` / `corexml-serialization` parity (`z:Ref`, choice enums, any-element catch-alls, namespace bags, streaming hooks, UI compile-fail & parity tests).
- **M20 (`#36`–`#37`):** `corexml-lint` (`cargo-corexml-audit` CXML1xxx–CXML9xxx rules, SARIF output, autofix support) + `corexml-crypto` trust parity (`X509ChainTrustPolicy`, offline CRL validator, reusable HMAC LAU, detached resource/directory-jailed helpers).
- **M21 (`#38`):** `corexml-http` / `corexml-soap` wire-level encrypted/signed MTOM & SwA protection, SOAP protector, and XUA/audit telemetry (`#33`).

## Phase 9 (M22–M24, Issues `#39`–`#42`) — Query, Schema, Messaging, Containers & Verticals Depth Parity *(Complete)*

- **M22 (`#39`):** `corexml-schema`, `corexml-xpath2`, and `corexml-relaxng` engine depth parity + W3C XSD conformance tests.
- **M23 (`#40`–`#41`):** Regulated messaging & WSDL (`corexml-as4`, `corexml-saml2`, `corexml-xades`, `corexml-wsdl`) + containers, SVG sanitizer, trivia, linking, and catalogs (`corexml-zip`, `corexml-asic`, `corexml-svg-sanitizer`, `corexml-trivia`, `corexml-linking`, `corexml-catalogs`).
- **M24 (`#42`):** Wave A & B industry verticals depth hardening (`corexml-epub`, `corexml-publishing`, `corexml-s1000d`, `corexml-manufacturing`, `corexml-taxfiling`, `corexml-gpx`, `corexml-kml`, `corexml-gml`, `corexml-timedtext`, `corexml-xbrl`, `corexml-iso20022`).

## Phase 10 (M25–M26, Issues `#43`–`#44`) — Adversarial/Differential Parity, Live Fuzz/Kani & 0.1.0 Release Readiness *(Complete)*

- **M25 (`#43`):** 19 new adversarial/boundary/quota integration suites across 8 core crates and 11 thin verticals, all 28 fuzz targets wired into `fuzz_regressions.rs`, and the C# `CoreXml` (.NET 10) <-> Rust `corexml-rs` differential oracle (`tools/diff-oracle/run-diff.sh`: `72/72` matched, `0` divergences).
- **M26 (`#44`):** Live `cargo kani` verification (`4/6` CI-fast proofs `VERIFICATION:- SUCCESSFUL`; 2 deep solver harnesses mirrored in stable tests and fuzzed), live nightly `cargo +nightly fuzz` across all 28 targets (4.1M+ ASan/UBSan runs, 0 crashes), hardened CI + `release.yml` OIDC Trusted Publishing across topological Tiers 0–6, and full 52-crate packaging/FIPS/post-quantum/supply-chain audit.

---

## Performance Optimization Passes 1–4 *(Complete)*

Verified Pass 4 head-to-head medians vs. C# `CoreXml 0.3.0`:
- `PubMed 198.79 MB T1`: `271.96 ms` (`0.89x` C#)
- `PubMed 198.79 MB T2 (Q1/Q2/Q3)`: `230–274 ms` (`0.77–0.91x` C#)
- `PubMed 198.79 MB T3 (24 threads)`: `28.54 ms` (`6.487 GiB/s`, `0.62x` C#)
- `Attr-Heavy T1/T2`: `17.3–19.5 ms` (`0.82–0.91x` C#)
- `Flat` Read / Write: `158.8 / 53.5 ns` (`0.82x / 0.66x` C#)
- `XmlDom` (1 / 128): `780.5 ns / 47.1 us` (`0.69x / 0.86x` C#)

---

## Release 0.1.0 & `corehie-rs` Cutover Checklist

1. **Publish `corexml-rs` 0.1.0 in verified topological dependency order** (automated in `.github/workflows/release.yml`, waiting for crates.io index propagation between tiers):
   - **Tier 0 (3 leaf crates):** `corexml-core`, `corexml-derive`, `corexml-lint`
   - **Tier 1 (7 crates):** `corexml-broadcast`, `corexml-dom`, `corexml-gpx`, `corexml-json`, `corexml-serialization`, `corexml-timedtext`, `corexml-trivia`
   - **Tier 2 (12 crates):** `corexml-buildtools`, `corexml-c14n`, `corexml-catalogs`, `corexml-compression`, `corexml-http`, `corexml-legaldocml`, `corexml-linking`, `corexml-localization`, `corexml-rm`, `corexml-svg-sanitizer`, `corexml-xpath`, `corexml-zip`
   - **Tier 3 (10 crates):** `corexml-axum`, `corexml-crypto`, `corexml-dash`, `corexml-dtd-infoset`, `corexml-gml`, `corexml-kml`, `corexml-manufacturing`, `corexml-schema`, `corexml-schematron`, `corexml-taxfiling`
   - **Tier 4 (11 crates):** `corexml-as4`, `corexml-crypto-legacy`, `corexml-epub`, `corexml-imf`, `corexml-iso20022`, `corexml-niem`, `corexml-relaxng`, `corexml-saml2`, `corexml-wsdl`, `corexml-xades`, `corexml-xpath2`
   - **Tier 5 (8 crates):** `corexml-asic`, `corexml-codelists`, `corexml-fpml`, `corexml-geo-metadata`, `corexml-publishing`, `corexml-s1000d`, `corexml-soap`, `corexml-xbrl`
   - **Tier 6 (1 crate):** `corexml-einvoicing`
2. **Flip `corehie-rs/Cargo.toml`** once Tier 0–5 crates are live on crates.io: remove `path = "../corexml-rs/crates/..."` from the 10 entries (`corexml-core`, `corexml-dom`, `corexml-c14n`, `corexml-crypto`, `corexml-schema`, `corexml-schematron`, `corexml-xpath2`, `corexml-json`, `corexml-http`, `corexml-soap`), keeping `version = "0.1.0"`.
3. **Enable automatic GitHub Actions triggers** in `.github/workflows/ci.yml` and `.github/workflows/fuzz-and-kani.yml` once the repository is made public.

## Universal Verification Gate (Every Milestone M1–M26)

1. **Zero-`unsafe` & banned-API gate:** `cargo clippy --workspace --all-targets -- -D warnings` with `unsafe_code = "forbid"`, `indexing_slicing` / `unwrap_used` / `expect_used` / `panic` / `disallowed_methods` / `disallowed_types = "deny"`, plus `cargo run -p corexml-lint -- --deny-warnings crates/`.
2. **Object-reuse scrubbing (NIST SP 800-53 SC-4):** Scratch, payload, and crypto buffers use `ScrubbedBuf` / `ScrubbedString` / `Zeroizing` with single-pass volatile wipe on reuse and `Drop`.
3. **Conformance & adversarial parity:** W3C 20130923 (`divergences = 0`, corpus never redistributed), `DIV-01`–`DIV-10` divergence proofs, C# <-> Rust differential oracle (`72/72`, `0` divergences), 28 `cargo-fuzz` targets + permanent regression seeds, and 6 Kani bounded model checking proofs.
4. **Clean supply chain:** `cargo tree --edges normal` and `deny.toml` confirm zero `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, or `bergshamra`, and explicit 13-crate `<crate>/fips` and 9-crate `post-quantum` checks remain green.
