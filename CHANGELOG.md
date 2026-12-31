# Changelog

All notable changes to `corexml-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Rust `1.100.1+` (Edition 2024) Upgrade & Memory-Safety Hardening:**
  - Allocator-aware `ScrubbedBuf<A: Allocator = Global>` (`new_in`, `with_capacity_in`, `from_vec_in`, `allocator`, `try_push_within_capacity`, `try_extend_within_capacity`) with zero breaking changes and `#![forbid(unsafe_code)]`.
  - Reallocation-copy PHI scrubbing (`grow_scrubbed`) in both `ScrubbedBuf<A>` and `ScrubbedString`, volatile-zeroizing previous backing allocations before freeing on growth, plus safe `ScrubbedString::scrub_truncate` and PHI-redacted `Debug` output.
  - `core::mem::DropGuard` transactional scrub helpers (`scrub_slice_guard`, `scrub_buf_guard`, `scrub_string_guard`, `scoped_scrub`), bounded thread-safe `ScrubbedBufPool` / `PooledScrubbedBuf` (separating zero-before-reuse from zero-before-OS-return), and transactional error-path rollback scrubbing in `unescape_text_into` / `unescape_attr_into`.
  - Adopted never type (`!`) on `WsaActionRouter` (`corexml-soap`), per-function `#[optimize(size)]` on cold error/Unicode paths and `#[optimize(speed)]` on hot `scan.rs` loops, workspace safety lints (`let_underscore_drop_guard`, `invalid_runtime_symbol_definitions`, `c_void_returns`, `aligned_fields_in_packed`, `cargo::unused_dependencies`), and Cargo supply-chain cooldown (`.cargo/config.toml` `[registries.crates-io] min-publish-age = "7 days"`).
- Full repository parity with C# [`CoreXml`](https://github.com/ChaseDRedmon/CoreXml): root governance & hygiene files (`AGENTS.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `THIRD-PARTY-NOTICES.md`, `TRIBUTES.md`, `.gitattributes`, `.editorconfig`, `rustfmt.toml`, `assets/icon.png`), `.github/` issue/PR templates, Dependabot, cross-platform CI sanity checks, SLSA/OIDC release workflow, standalone `benchmarks/` suite with live PubMed/Attr-Heavy/Crypto+PQ/Companion runs, 6 runnable `samples/` binaries, full `docs/` documentation hub, and dedicated crates.io-ready `README.md` files for all 52 publishable crates.

## [0.1.0] - 2026-12-30

Initial pre-1.0 `0.1.0` baseline of the `corexml-rs` ecosystem (**53 workspace crates**: **52** publishable crates across **13 Core Tier**, **17 Preview Platform & Protocol Companion**, and **22 Preview Domain Vertical Companion** crates, plus `corexml-fuzz` with `publish = false`). Every crate enforces `#![forbid(unsafe_code)]`, Rust 2024 (`rust-version = "1.100.1"`), and zero `openssl`/`native-tls`/`quick-xml`/`uppsala`/`bergshamra` dependencies.

### Security
- **Zero-`unsafe` & Compile-Time Safety Gates:** Enforced `unsafe_code = "forbid"`, `unwrap_used`/`expect_used`/`panic`/`indexing_slicing`/`todo`/`dbg_macro`/`disallowed_methods`/`disallowed_types = "deny"` workspace-wide backed by [`clippy.toml`](clippy.toml) (banning unzeroed `Vec::clear`/`String::clear`, `String::from_utf8_lossy`, `from_utf8_unchecked`, and `mem::transmute`) and [`deny.toml`](deny.toml).
- **Object-Reuse Scrubbing (NIST SP 800-53 SC-4):** Scratch, payload, DOM, canonicalization, and cryptographic buffers use `ScrubbedBuf` / `ScrubbedString` / `zeroize::Zeroizing` for single-pass volatile wipe on clear and `Drop`.
- **Fail-Closed XML & Cryptography Posture:** Disabled DTDs by default (`allow_dtd = false`), enforced strict UTF-8/UTF-16/UTF-32 BOM/encoding checks, XML 1.0 (4e/5e) & XML 1.1 character/NCR rules, expanded-name duplicate-attribute rejection, writer breakout prevention, bounded depth/size/entity/attribute/namespace quotas, all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, and anti-XSW `VerifiedXmlSelection`. Quarantined weak legacy algorithms (`RSA-SHA1`, `SHA-1`, `AES-CBC`, `RSA-1.5`, `RSA-OAEP-MGF1P`) inside opt-in `corexml-crypto-legacy`.
- **Consumer Security Linter (`corexml-lint` / `cargo-corexml-audit`):** 34 AST security policy rules (`CXML1001`–`CXML9009`) plus 4 compile-time derive rules (`CXMLG006`, `CXMLG007`, `CXMLG010`, `CXMLG011`) with `--fix`, `--format sarif`, and inline `// corexml-lint: allow(CXMLxxxx)` suppressions.

### Added
- **Core Engine, Row DOM, Derive & Serde (`corexml-core`, `corexml-dom`, `corexml-derive`, `corexml-serde`):**
  - 3-tier XML engine: zero-copy `Utf8TokenReader` (SIMD-accelerated `scan.rs`), namespace-resolving `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, flat 28-byte preorder row-arena `XmlDocument` + mutable DOM, XInclude 1.0/1.1, XSD projection, Tier-1 `#[derive(XmlSerialize, XmlDeserialize)]` (`FastXmlReader`/`FastXmlWriter`, `z:Ref`, choice enums, any-element catch-alls, namespace bags, streaming hooks), Tier-2 sessions, and Tier-3 `serde` bridge.
- **Canonicalization, XMLDSig 1.1, XMLEnc 1.1, Post-Quantum & Trust (`corexml-c14n`, `corexml-crypto`, `corexml-crypto-legacy`, `corexml-xades`):**
  - Streaming Exc-C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0/1.1; XMLDSig 1.1 (enveloped, enveloping, detached, multi-reference, W3C XPath Filter 2.0, `XmlKeyInfoMatcher`); XML Encryption 1.1 (`AES-256-GCM`, `RSA-OAEP-SHA256`, `ECDH-ES/HKDF`, detached AEAD); `X509ChainTrustPolicy`, offline CRL validator, HMAC LAU; optional `post-quantum` (`ML-DSA-44/65/87`, `ML-KEM-512/768/1024`) and `fips` (`aws-lc-rs/fips`) features; ETSI EN 319 132-1 XAdES Baseline (`B-B`/`B-T`/`B-LT`/`B-LTA`).
- **Query, Schema, Validation & XML/JSON (`corexml-xpath`, `corexml-xpath2`, `corexml-schema`, `corexml-schematron`, `corexml-relaxng`, `corexml-dtd-infoset`, `corexml-catalogs`, `corexml-json`):**
  - Bounded W3C XPath 1.0 & 2.0 (opt-in 3.1 subset), W3C XSD 1.0 compiler/validator, ISO Schematron (SVRL + XPath 2.0 binding for pure-Rust C-CDA R2.1), streaming RELAX NG XML/Compact + NVDL, opt-in catalog-jailed DTD Infoset, directory-jailed OASIS XML Catalogs 1.1, and bounded XML↔JSON transcoder with FHIR R4 Directory profile.
- **Web, HTTP, SOAP, Messaging & Containers (`corexml-http`, `corexml-axum`, `corexml-soap`, `corexml-saml2`, `corexml-as4`, `corexml-rm`, `corexml-wsdl`, `corexml-zip`, `corexml-asic`, `corexml-compression`, `corexml-trivia`, `corexml-linking`, `corexml-svg-sanitizer`):**
  - Streaming disk-spooled MTOM/XOP (`corexml-http`), Axum streaming XML extractors + RFC 9457 `ProblemXml` + FHIR R4 bridge (`corexml-axum`), SOAP 1.2 type-state pipeline + WS-Addressing + WS-Security + WS-Trust + XUA + SwA/MTOM protection (`corexml-soap`), standalone SAML 2.0, eDelivery AS4 1.15/2.0, WS-RM 1.1/1.2, offline WSDL 1.1/2.0 stub generator, ZIP/OPC, ETSI ASiC-S/E, Zstandard framing + RFC 9842 `dcz`, lossless trivia syntax tree/span patcher, SSRF-safe XLink/XPointer, and fail-closed SVG 1.1/2 sanitizer.
- **22 Preview Domain Vertical Companions:**
  - Finance/Gov/Legal/Tax: `corexml-iso20022`, `corexml-xbrl`, `corexml-fpml`, `corexml-einvoicing`, `corexml-taxfiling`, `corexml-legaldocml`, `corexml-niem`, `corexml-codelists`.
  - Publishing/Aero/Industrial: `corexml-epub`, `corexml-publishing`, `corexml-s1000d`, `corexml-manufacturing`.
  - Geospatial/Media/Tooling: `corexml-gpx`, `corexml-kml`, `corexml-gml`, `corexml-geo-metadata`, `corexml-timedtext`, `corexml-dash`, `corexml-imf`, `corexml-broadcast`, `corexml-buildtools`, `corexml-localization`.
- **Verification & Conformance (`corexml-fuzz`, `tools/diff-oracle`):**
  - W3C 20130923 XML 1.0 4e/5e, XML 1.1, and DTD Infoset conformance (`divergences = 0`, corpus never redistributed), 383 workspace tests (`0` failures), C# `CoreXml` (.NET 10) <-> Rust `corexml-rs` differential oracle (`72/72` matched, `0` divergences), 28 live nightly libFuzzer targets (`4.1M+` ASan/UBSan runs, `0` crashes), and 6 Kani bounded model checking harnesses (`4/6` CI-fast proofs `VERIFICATION:- SUCCESSFUL`).
