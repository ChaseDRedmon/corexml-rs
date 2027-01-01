# `corexml-rs` Feature Map & Guide

This document summarizes the 3-tier XML engine architecture, shipping capabilities across all 52 publishable crates, memory-safety primitives, and documented specification bounds. Measured performance lives in [BENCHMARKS.md](BENCHMARKS.md), conformance and intentional divergences live in [CONFORMANCE.md](CONFORMANCE.md), and the full crate table lives in [PACKAGES.md](PACKAGES.md).

> **Status:** pre-1.0 (`0.1.0`), independent library. "Implemented" below means code exists and is test-verified within the documented bounded profile — not formal W3C/ISO/HIPAA/FIPS certification.

## 3-Tier Engine Architecture

`corexml-rs` mirrors C# `CoreXml`'s tiered engine design so hot paths avoid DOM materialization and reflection while rare XML constructs fall back cleanly with identical security limits:

1. **Core Streaming Foundation (`corexml-core`):** Zero-copy `Utf8TokenReader` (SIMD-accelerated scanning in `scan.rs`), namespace-resolving `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, strict UTF-8/UTF-16/UTF-32 BOM/encoding checks, fail-closed `allow_dtd = false`, expanded-name duplicate-attribute rejection, and zero-on-drop `ScrubbedBuf`/`ScrubbedString`.
2. **Tier 1 (`corexml-derive` + `corexml-serialization`):** Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` fast paths over `FastXmlReader`/`FastXmlWriter` with fused tag literals, stack-formatted scalars, XML declaration prolog support, and borrowed `&str` parsing.
3. **Tier 2 (`XmlReadSession` / `XmlWriteSession`):** Handles rare constructs declined by Tier 1 (`xml:space`, non-default namespace prefixes, comments, CDATA, allowed processing instructions) under identical quotas and escaping.
4. **Tier 3 (`serde` bridge):** `serde_from_xml_bytes` / `serde_to_xml_bytes` for arbitrary `serde::Serialize` / `serde::Deserialize` types under the same `XmlSerializerOptions` limits.

## Capability Matrix

| Area | `corexml-rs` Crate(s) & Current Support | Status | References |
| --- | --- | --- | --- |
| **Core Streaming UTF-8 I/O & Scrubbing** | `corexml-core`: `ScrubbedBuf`, `ScrubbedString`, `Utf8TokenReader`, `Utf8XmlReader`, `Utf8XmlWriter`, `XmlStreamingRetryState`, strict UTF-8/UTF-16/UTF-32 BOM checks, XML 1.0 (4e/5e) & XML 1.1, `XmlScalar`, opt-in XInclude 1.0/1.1, XSD projection | Implemented | [GETTING-STARTED.md](GETTING-STARTED.md), [CONFORMANCE.md](CONFORMANCE.md) |
| **Read-Only & Mutable DOM** | `corexml-dom`: Flat 28-byte preorder row-arena `XmlDocument` (`DEFAULT_MAX_ROWS = 1_048_576`, zeroized backing bytes, strict `xml:id` & duplicate-ID guards) and mutable `XmlDocumentNode` / `XmlElementNode` | Implemented | [corexml-dom](../crates/corexml-dom/README.md) |
| **Zero-Reflection Derive & Serde** | `corexml-derive` + `corexml-serialization`: `#[derive(XmlSerialize, XmlDeserialize)]`, `z:Ref` object graphs, `#[xml(choice)]` & polymorphic enums, `any_element` / `any_attr` catch-alls, namespace bags, `xsi:nil`, custom streaming hooks, `CXMLG006`/`007`/`010`/`011` compile-fail checks, Tier-3 `serde` bridge | Implemented | [corexml-serialization](../crates/corexml-serialization/README.md) |
| **Static Security Policy Linting** | `corexml-lint` (`cargo-corexml-audit`): 39 AST rules (`CXML1001`–`CXML9009`), `--fix`, `--format sarif`, inline suppressions, plus `clippy.toml` & `deny.toml` gates | Implemented | [analyzers.md](analyzers.md) |
| **Canonicalization & XML Cryptography** | `corexml-c14n`, `corexml-crypto`, `corexml-crypto-legacy`, `corexml-xades`: Exc-C14N 1.0 (`PrefixList`), C14N 1.0/1.1, XMLDSig 1.1, XPath Filter 2.0, XMLEnc 1.1 (`AES-256-GCM`, `RSA-OAEP`, `ECDH-ES/HKDF`, detached AEAD), `X509ChainTrustPolicy`, offline CRL, HMAC LAU, `post-quantum` (`ML-DSA`/`ML-KEM`), `fips`, XAdES `B-B`–`B-LTA` | Implemented | [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) |
| **HTTP, Axum, MTOM/XOP & SOAP 1.2** | `corexml-http`, `corexml-axum`, `corexml-soap`: RFC 7303 HTTP charset handling, AES-256-GCM disk-spooled streaming MTOM/XOP, Axum `CoreXml<T>`/`SerdeXml<T>` + RFC 9457 `ProblemXml` + FHIR R4 bridge, SOAP 1.2 type-state pipeline, WS-Addressing, WS-Security, WS-Trust, XUA, SwA/MTOM | Implemented | [samples/README.md](../samples/README.md) |
| **Query, Schema, Validation & DTD** | `corexml-xpath`, `corexml-xpath2`, `corexml-schema`, `corexml-schematron`, `corexml-relaxng`, `corexml-dtd-infoset`, `corexml-catalogs`: XPath 1.0 & 2.0 (3.1 subset), W3C XSD 1.0, ISO Schematron SVRL, RELAX NG XML/Compact + NVDL, opt-in catalog-jailed DTD Infoset, OASIS XML Catalogs 1.1 | Implemented | [PACKAGES.md](PACKAGES.md) |
| **Containers, Compression, Trivia, Linking, SVG** | `corexml-zip`, `corexml-asic`, `corexml-compression`, `corexml-trivia`, `corexml-linking`, `corexml-svg-sanitizer`: ZIP64/OPC, ETSI ASiC-S/E, Zstandard + RFC 9842 `dcz`, lossless minimal-diff span patcher, SSRF-safe XLink/XPointer, fail-closed SVG 1.1/2 sanitizer | Implemented | [PACKAGES.md](PACKAGES.md) |
| **Regulated Protocols** | `corexml-saml2`, `corexml-as4`, `corexml-wsdl`, `corexml-rm`: SAML 2.0 WebSSO/Redirect/POST/Metadata/`EncryptedAssertion`, eDelivery AS4 1.15/2.0 + NRR receipts, offline WSDL 1.1/2.0 + Rust stub codegen, WS-RM 1.1/1.2 | Implemented | [PACKAGES.md](PACKAGES.md) |
| **22 Industry Verticals** | Finance (`iso20022`, `xbrl`, `fpml`), Gov/Tax/Legal (`einvoicing`, `taxfiling`, `legaldocml`, `niem`, `codelists`), Publishing/Aero (`epub`, `publishing`, `s1000d`, `manufacturing`), Geospatial (`gpx`, `kml`, `gml`, `geo-metadata`), Media (`timedtext`, `dash`, `imf`, `broadcast`), Tooling (`buildtools`, `localization`) | Implemented (synthetic fixtures) | [PACKAGES.md](PACKAGES.md) |
| **Verification & Fuzzing** | `corexml-fuzz`, `tools/diff-oracle`: 28 libFuzzer targets (`4.1M+` live ASan/UBSan runs), 6 Kani bounded proofs, W3C 20130923 (`divergences = 0`), C#↔Rust differential oracle (`72/72`) | Verified | [ENGINEERING.md](ENGINEERING.md), [CONFORMANCE.md](CONFORMANCE.md) |

## Key Memory-Safety & Buffer Primitives

- **`ScrubbedBuf<A: Allocator = Global>` / `ScrubbedString` (`corexml-core`):** Owned, allocator-aware byte/UTF-8 buffers (Rust `1.100.1+`) that volatile-zeroize written bytes on reallocation growth, on `scrub_clear()`/`scrub_truncate()`, and on `Drop`, with PHI-redacted `Debug` output and fixed-capacity `try_*_within_capacity` helpers. Raw `Vec::clear` and `String::clear` are banned at compile time in [`clippy.toml`](../clippy.toml).
- **Transactional `DropGuard` Scrubbing & Bounded `ScrubbedBufPool` (`corexml-core`):** `scrub_slice_guard`, `scrub_buf_guard`, `scrub_string_guard`, and `scoped_scrub` wrap scratch buffers in `core::mem::DropGuard` so early `?` exits deterministically scrub partial writes (disarmed via `DropGuard::dismiss` on commit — used internally by `unescape_text_into` / `unescape_attr_into`). `ScrubbedBufPool` / `PooledScrubbedBuf` separates zero-before-reuse from zero-before-OS-return under explicit buffer count and byte-capacity bounds.
- **Zero-copy `Utf8TokenReader`:** Yields borrowed `XmlToken<'a>` slices directly from the caller's UTF-8 buffer with SIMD byte scanning (`scan.rs`), achieving `0.660 GiB/s` single-threaded and `6.367 GiB/s` at 24T on PubMed `198.79 MB` with `<0.1%` overhead from `zero_buffers_on_drop = true`.
- **Anti-XSW Ownership (`VerifiedXmlSelection`):** `corexml-crypto::verify_xml_signature` returns an owned `VerifiedXmlSelection` holding only the exact authenticated canonical bytes whose digest passed verification—never a bare `bool` over untrusted input.

## Limits & Known Gaps

- **XSD 1.0 only:** `corexml-schema` implements W3C XSD 1.0; XSD 1.1 assertions/overrides are out of scope.
- **No XSLT execution:** ISO Schematron `xslt2`/`xslt3` query bindings fail closed intentionally.
- **External vertical conformance suites unbundled:** All 22 domain vertical crates are verified against synthetic in-repo fixtures without vendoring paid/restricted specifications or external schemas.
- **Non-certification:** See [REGULATED-HARDENING.md](REGULATED-HARDENING.md) for host/OS controls required alongside `corexml-rs` in regulated deployments.
