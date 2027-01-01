# `corexml-rs` Documentation Hub

Welcome to the documentation index for `corexml-rs` (`0.1.0`, Rust `1.100.1+` / Edition 2024, **53** workspace crates — **52** publishable crates + `corexml-fuzz` with `publish = false`, `#![forbid(unsafe_code)]` everywhere).

---

## Core Guides

- [Getting Started](GETTING-STARTED.md) — choosing a crate, `Cargo.toml` setup, Tier-1 `#[derive(XmlSerialize, XmlDeserialize)]`, streaming readers/writers, and `corexml-lint`.
- [Runnable Samples](../samples/README.md) — 6 self-contained Rust binaries covering derive/DOM, streaming & encrypted MTOM/XOP spooling, Axum + FHIR R4, SOAP 1.2 + WS-Security, XMLDSig/XMLEnc/SAML 2.0/ISO 20022, and XSD/XPath 2.0/Schematron/RELAX NG/SVG/Trivia.
- [Migration Guide](MIGRATION.md) — side-by-side Before/After patterns for migrating from `quick-xml`, `roxmltree`/`uppsala`, `serde-xml-rs`, and `bergshamra`/OpenSSL XMLDSig.
- [Crate Catalog & Tiers](PACKAGES.md) — all 52 publishable crates grouped into Core Tier (13), Preview Platform & Protocol Companions (17), and Preview Domain Vertical Companions (22), plus `corexml-fuzz`.
- [Feature Map & Guide](FEATURES.md) — 3-tier engine architecture, capability matrix, UTF-8 token APIs, `ScrubbedBuf`, row-arena `XmlDocument`, mutable `XmlDocumentNode`, derive/serde contracts, and bounds.
- [XML Cryptography & Message Security](CRYPTOGRAPHY.md) — Exc-C14N / C14N 1.0 & 1.1, XPath Filter 2.0, XMLDSig 1.1, XML Encryption 1.1, Post-Quantum ML-DSA/ML-KEM (`post-quantum`), FIPS 140-3 (`fips`), quarantined `corexml-crypto-legacy`, X.509 chain/CRL trust, HMAC LAU, and measured Rust classical vs. PQ microbenchmarks.
- [Conformance & Differential Parity](CONFORMANCE.md) — XML 1.0 (4e/5e) & XML 1.1 profiles, ephemeral W3C 20130923 setup (`divergences = 0`), C# `CoreXml` <-> Rust `corexml-rs` differential oracle (`72/72`), and intentional security divergences (`DIV-01`–`DIV-10`).
- [Benchmarks Overview](BENCHMARKS.md) — live PubMed 198.79 MB (1T–24T), Attribute-Dense 10 MB, 46-workload serializer/DOM microbenchmarks, Crypto/PQ microbenchmarks, and companion benchmarks ([raw suite](../benchmarks/README.md), [summary report](../benchmarks/results/summary.md)).
- [Engineering Workflow](ENGINEERING.md) — Rust 2024 baseline, 5-layer compile-time safety gates, fuzzing & Kani runbook (`28` libFuzzer targets + `6` Kani proofs), differential oracle, and release provenance.
- [Pre-Deployment & Release Checklist](RELEASE-CHECKLIST.md) — 10-stage command-backed verification runbook before publishing `0.1.0`+ to crates.io.
- [Regulated Healthcare & Enterprise Hardening](REGULATED-HARDENING.md) — Rust/OS NIST SP 800-53 SC-4 memory boundaries, library vs. host/platform control matrix, production checklist, and non-certification disclaimer.
- [Static Security Analyzers (`corexml-lint`)](analyzers.md) — complete 156-rule mapping from C# `CoreXml.Analyzers` (`CXMLG001`–`CXML9009`), CLI usage (`cargo-corexml-audit`), `--fix`, and SARIF output.
- [Roadmap & Crate Dependency Tiers](ROADMAP.md) — phase completion log (M0–M26) and topological Tier 0–6 crates.io publish order.

---

## Crate Documentation (All 52 Publishable Crates + `corexml-fuzz`)

### Core Tier (13 Crates)
- [corexml-core](../crates/corexml-core/README.md) — `ScrubbedBuf`/`ScrubbedString`, `Utf8TokenReader`, `Utf8XmlReader`, `Utf8XmlWriter`, XML 1.0/1.1, XInclude, XSD projection
- [corexml-dom](../crates/corexml-dom/README.md) — Flat 28-byte preorder row-arena `XmlDocument` & mutable `XmlDocumentNode`/`XmlElementNode`
- [corexml-derive](../crates/corexml-derive/README.md) — Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` proc macros (`CXMLG006`/`007`/`010`/`011`)
- [corexml-serialization](../crates/corexml-serialization/README.md) — Tier-1 `FastXmlReader`/`FastXmlWriter`, Tier-2 sessions, and Tier-3 `serde` bridge
- [corexml-lint](../crates/corexml-lint/README.md) — `cargo-corexml-audit` AST security linter (`CXML1001`–`CXML9009`), `--fix`, and SARIF
- [corexml-c14n](../crates/corexml-c14n/README.md) — Streaming UTF-8 Exc-C14N 1.0 (`PrefixList`) & Inclusive C14N 1.0/1.1
- [corexml-crypto](../crates/corexml-crypto/README.md) — XMLDSig 1.1, XMLEnc 1.1, XPath Filter 2.0, X.509/CRL/LAU, `post-quantum` (ML-DSA/ML-KEM), and `fips`
- [corexml-http](../crates/corexml-http/README.md) — Streaming `http`/`reqwest` XML adapters and disk-spooled AES-256-GCM MTOM/XOP (`streaming-mtom`)
- [corexml-axum](../crates/corexml-axum/README.md) — Axum streaming `CoreXml<T>`/`SerdeXml<T>` extractors, RFC 9457 `ProblemXml`, and FHIR R4 bridge
- [corexml-soap](../crates/corexml-soap/README.md) — SOAP 1.2 type-state pipeline, WS-Addressing 1.0, WS-Security 1.1.1, WS-Trust 1.3/1.4, XUA, and SwA/MTOM
- [corexml-json](../crates/corexml-json/README.md) — Bounded streaming XML↔JSON transcoder (convention, schema, and FHIR R4 Directory profiles)
- [corexml-schema](../crates/corexml-schema/README.md) — Bounded W3C XSD 1.0 schema compiler and streaming validator
- [corexml-xpath2](../crates/corexml-xpath2/README.md) — Bounded W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron query binding

### Preview Platform & Protocol Companions (17 Crates)
- [corexml-xpath](../crates/corexml-xpath/README.md) — Bounded W3C XPath 1.0 compiler & evaluator
- [corexml-schematron](../crates/corexml-schematron/README.md) — ISO Schematron rule compiler and SVRL validator
- [corexml-relaxng](../crates/corexml-relaxng/README.md) — Streaming RELAX NG (XML & Compact) validator and Part 4 NVDL dispatcher
- [corexml-dtd-infoset](../crates/corexml-dtd-infoset/README.md) — Opt-in catalog-jailed DTD Infoset adapter
- [corexml-catalogs](../crates/corexml-catalogs/README.md) — Offline directory-jailed OASIS XML Catalogs 1.1 resolver
- [corexml-linking](../crates/corexml-linking/README.md) — Bounded SSRF-safe W3C XLink 1.0/1.1 & XPointer resolver
- [corexml-trivia](../crates/corexml-trivia/README.md) — Lossless trivia-preserving UTF-8 XML tree and minimal-diff span patcher
- [corexml-svg-sanitizer](../crates/corexml-svg-sanitizer/README.md) — Fail-closed allowlist SVG 1.1/2 sanitizer with `<use>` DAG & CSS guards
- [corexml-zip](../crates/corexml-zip/README.md) — Pure-Rust ZIP/ZIP64 & ECMA-376 OPC/OOXML/OCF/KMZ container codec
- [corexml-asic](../crates/corexml-asic/README.md) — Offline-first ETSI EN 319 162-1 ASiC-S and ASiC-E signed containers
- [corexml-compression](../crates/corexml-compression/README.md) — Streaming Zstandard XML framing, RFC 9842 `dcz` dictionaries & precompressed stores
- [corexml-crypto-legacy](../crates/corexml-crypto-legacy/README.md) — Quarantined opt-in legacy XMLDSig (`RSA-SHA1`) & XMLEnc (`AES-CBC`, `RSA-1.5`) interop
- [corexml-xades](../crates/corexml-xades/README.md) — Offline-first ETSI EN 319 132-1 XAdES Baseline (`B-B`/`B-T`/`B-LT`/`B-LTA`)
- [corexml-saml2](../crates/corexml-saml2/README.md) — Standalone OASIS SAML 2.0 WebSSO, bindings, metadata & `EncryptedAssertion`
- [corexml-as4](../crates/corexml-as4/README.md) — Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0) messaging & NRR receipts
- [corexml-wsdl](../crates/corexml-wsdl/README.md) — Offline catalog-jailed WSDL 1.1/2.0 parser & Rust stub generator
- [corexml-rm](../crates/corexml-rm/README.md) — OASIS WS-ReliableMessaging 1.1/1.2 header codec & sequence state machine

### Preview Domain Vertical Companions (22 Crates)
- [corexml-iso20022](../crates/corexml-iso20022/README.md) · [corexml-xbrl](../crates/corexml-xbrl/README.md) · [corexml-fpml](../crates/corexml-fpml/README.md) · [corexml-einvoicing](../crates/corexml-einvoicing/README.md) · [corexml-taxfiling](../crates/corexml-taxfiling/README.md) · [corexml-legaldocml](../crates/corexml-legaldocml/README.md) · [corexml-niem](../crates/corexml-niem/README.md) · [corexml-codelists](../crates/corexml-codelists/README.md)
- [corexml-epub](../crates/corexml-epub/README.md) · [corexml-publishing](../crates/corexml-publishing/README.md) · [corexml-s1000d](../crates/corexml-s1000d/README.md) · [corexml-manufacturing](../crates/corexml-manufacturing/README.md)
- [corexml-gpx](../crates/corexml-gpx/README.md) · [corexml-kml](../crates/corexml-kml/README.md) · [corexml-gml](../crates/corexml-gml/README.md) · [corexml-geo-metadata](../crates/corexml-geo-metadata/README.md)
- [corexml-timedtext](../crates/corexml-timedtext/README.md) · [corexml-dash](../crates/corexml-dash/README.md) · [corexml-imf](../crates/corexml-imf/README.md) · [corexml-broadcast](../crates/corexml-broadcast/README.md)
- [corexml-buildtools](../crates/corexml-buildtools/README.md) · [corexml-localization](../crates/corexml-localization/README.md)

### Verification Harness (`publish = false`)
- [corexml-fuzz](../crates/corexml-fuzz/README.md) — 28 nightly libFuzzer targets, deterministic mutation regressions & 6 Kani proofs

---

## Project Links

[Security Policy](../SECURITY.md) · [Contributing](../CONTRIBUTING.md) · [Changelog](../CHANGELOG.md) · [Third-Party Notices](../THIRD-PARTY-NOTICES.md) · [Tributes](../TRIBUTES.md)
