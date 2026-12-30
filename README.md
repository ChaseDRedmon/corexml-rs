# corexml-rs

Zero-`unsafe`, zero-on-reuse, fail-closed Rust XML engine ported from [`CoreXml`](https://github.com/ChaseDRedmon/CoreXml) for high-trust healthcare and enterprise systems (HIPAA / HITRUST / NIST SP 800-53 SC-4).

All **53 workspace crates** (52 publishable crates + `corexml-fuzz` with `publish = false`) are complete, `#![forbid(unsafe_code)]`, and verified against strict compile-time safety gates and the W3C 20130923 XML Conformance Test Suite.

## 3-Tier Engine Architecture & Benchmarks

`corexml-rs` mirrors `CoreXml`'s tiered engine design so hot paths avoid DOM allocation and reflection while rare XML constructs fall back cleanly without relaxing security checks:

- **Core Streaming Foundation (`corexml-core`):** Zero-copy `Utf8TokenReader` (SIMD-accelerated scanning in `scan.rs`) and namespace-resolving `Utf8XmlReader` with strict UTF-8/BOM validation, fail-closed `allow_dtd = false`, expanded-name duplicate-attribute rejection, and zero-on-drop `ScrubbedBuf`/`ScrubbedString`.
- **Tier 1 (`corexml-derive` + `corexml-serde`):** Zero-reflection `#[derive(XmlDeserialize, XmlSerialize)]` fast paths over `FastXmlReader` / `FastXmlWriter` with fused tag literals, stack-formatted scalars, and borrowed `&str` parsing.
- **Tier 2 (`XmlReadSession` / `XmlWriteSession`):** Handles rare constructs declined by Tier 1 (`xml:space`, non-`xsi` prefixes, comments, CDATA, allowed PIs) with identical quotas and escaping.
- **Tier 3 (`serde` bridge):** `serde_from_xml_bytes` / `serde_to_xml_bytes` for arbitrary `serde` types under the same `XmlSerdeOptions` bounds.

### Verified Pass 4 Head-to-Head Medians vs. C# `CoreXml 0.3.0`

| Workload | `corexml-rs` (Pass 4) | Ratio vs. `CoreXml 0.3.0` |
| --- | --- | --- |
| PubMed 198.79 MB — T1 | `271.96 ms` | `0.89x` C# |
| PubMed 198.79 MB — T2 (Q1/Q2/Q3) | `230–274 ms` | `0.77–0.91x` C# |
| PubMed 198.79 MB — T3 (24 threads) | `28.54 ms` (`6.487 GiB/s`) | `0.62x` C# |
| Attribute-heavy — T1 / T2 | `17.3–19.5 ms` | `0.82–0.91x` C# |
| Flat record — Read / Write | `158.8 / 53.5 ns` | `0.82x / 0.66x` C# |
| `XmlDom` (1 / 128) | `780.5 ns / 47.1 us` | `0.69x / 0.86x` C# |

## Workspace Crates (53 Total — 52 Publishable + `corexml-fuzz`)

### Phase 1 — Core XML, Row DOM, C14N & XMLDSig 1.1

| Crate | Purpose |
| --- | --- |
| `corexml-core` | Scrubbed buffers (`ScrubbedBuf`/`ScrubbedString`), XML 1.0/1.1 options, `Utf8TokenReader`, `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, encoding/BOM and scalar validators. |
| `corexml-dom` | Read-only flat 28-byte preorder row-arena `XmlDocument` with strict `xml:id` and duplicate-ID enforcement. |
| `corexml-c14n` | Streaming UTF-8 Exclusive C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0/1.1 canonicalizer. |
| `corexml-crypto` | XMLDSig 1.1, XMLEnc 1.1, post-quantum (`post-quantum`), all 14 `XmlSecurityLimits`, anti-XSW `VerifiedXmlSelection`, and `aws-lc-rs` FIPS (`fips`). |

### Phase 2 — XPath 1.0, XSD 1.0, Catalogs, Derive/Serde & JSON

| Crate | Purpose |
| --- | --- |
| `corexml-xpath` | Bounded W3C XPath 1.0 compiler and evaluator over `corexml-dom` (unlocks W3C XPath Filter 2.0). |
| `corexml-schema` | Bounded W3C XSD 1.0 schema compiler and streaming validator. |
| `corexml-catalogs` | Offline directory-jailed OASIS XML Catalogs 1.1 parser and path-confined resolver. |
| `corexml-derive` | Zero-reflection proc-macro derives (`XmlSerialize`, `XmlDeserialize`). |
| `corexml-serde` | Tier-1 `FastXmlReader`/`FastXmlWriter`, Tier-2 sessions, derived traits, and bounded `serde` bridge. |
| `corexml-json` | Bounded XML<->JSON transcoder with convention, schema, and FHIR R4 Directory profiles. |

### Phase 3 — ISO Schematron, XPath 2.0/3.1, RELAX NG & Opt-In DTD Infoset

| Crate | Purpose |
| --- | --- |
| `corexml-schematron` | Bounded ISO Schematron compiler and SVRL validator with pluggable query bindings. |
| `corexml-xpath2` | Bounded W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron query binding (pure-Rust C-CDA R2.1). |
| `corexml-relaxng` | Streaming ISO/IEC 19757-2 RELAX NG (XML & Compact) validator and Part 4 NVDL dispatcher. |
| `corexml-dtd-infoset` | Isolated opt-in, catalog-jailed DTD Infoset adapter with MathML/JATS named entities and default attributes. |

### Phase 4 — Legacy Crypto, XAdES, SAML 2.0, Messaging & HTTP/Axum

| Crate | Purpose |
| --- | --- |
| `corexml-crypto-legacy` | Quarantined opt-in legacy XMLDSig (`RSA-SHA1`) and XMLEnc (`AES-CBC` ISO 10126, `RSA-1.5`, `RSA-OAEP-MGF1P`) interop. |
| `corexml-xades` | Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline (`B-B`, `B-T`, `B-LT`, `B-LTA`) over `aws-lc-rs`. |
| `corexml-saml2` | Standalone OASIS SAML 2.0 WebSSO, HTTP-Redirect/POST bindings, metadata, and `EncryptedAssertion`. |
| `corexml-as4` | Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0) messaging, GZip framing, detached AEAD, and NRR receipts. |
| `corexml-rm` | Bounded OASIS WS-ReliableMessaging 1.1/1.2 header codec and coalescing sequence state machine. |
| `corexml-wsdl` | Offline WSDL 1.1 and WSDL 2.0 parser with catalog-jailed imports, XSD compilation, and Rust stub codegen. |
| `corexml-http` | Streaming `http`/`http-body`/`reqwest` XML & MTOM/XOP adapters with RFC 7303 encoding checks. |
| `corexml-axum` | Axum/Tower streaming XML extractors, RFC 9457 `ProblemXml` responses, and FHIR R4 XML<->JSON bridge. |
| `corexml-soap` | SOAP 1.2 (and opt-in SOAP 1.1/BSP 1.1) WS-Security, WS-Addressing 1.0, WS-Trust 1.3/1.4, and Tower middleware. |

### Phase 5 — Containers, Compression, Trivia, Linking, SVG & Security Lint

| Crate | Purpose |
| --- | --- |
| `corexml-zip` | Pure-Rust ZIP and ECMA-376 OPC/OOXML/OCF/KMZ reader/writer with span-disjointness and bomb defenses. |
| `corexml-asic` | Offline-first ETSI EN 319 162-1 ASiC-S and ASiC-E signed container writer and verifier. |
| `corexml-compression` | Streaming Zstandard XML framing, RFC 9842 HTTP `dcz` dictionaries, and precompressed directory store. |
| `corexml-trivia` | Lossless trivia-preserving UTF-8 XML syntax tree and minimal-diff span patcher. |
| `corexml-linking` | Bounded W3C XLink 1.0/1.1 graph traversal, XPointer `element()` resolver, and SSRF-safe link policy. |
| `corexml-svg-sanitizer` | Fail-closed allowlist SVG 1.1/2 sanitizer with XSS, SSRF, CSS, DTD, and `<use>` DAG expansion guards. |
| `corexml-lint` | Consumer security policy AST linter (`cargo-corexml-audit`) mirroring `CoreXml.Analyzers`. |

### Phase 6 — Industry Verticals Wave A (Finance, Government, Legal & Tax)

| Crate | Purpose |
| --- | --- |
| `corexml-iso20022` | Offline ISO 20022 Business Message envelope validator, dual-reference XMLDSig, HMAC LAU, and catalog XSD. |
| `corexml-einvoicing` | EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B, and FatturaPA v1.2.2 validator. |
| `corexml-taxfiling` | Streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC v2.0, SAF-T 2.0, and IRS MeF packages. |
| `corexml-fpml` | FpML 5.13/5.14 derivatives reader, bounded id/href graph validator, XPath 2.0 rules, and catalog XSD. |
| `corexml-xbrl` | XBRL 2.1, Taxonomy Package 1.0, DTS, Dimensions 1.0, iXBRL 1.1, OIM 1.0, Formula 1.0, and Table Linkbase 1.0. |
| `corexml-codelists` | OASIS genericode 1.0 (`.gc`) reader and CVA 1.0 compiler/validator over XPath 1.0 and XPath 2.0. |
| `corexml-legaldocml` | Akoma Ntoso 3.0 / LegalDocML FRBR URI parser, temporal provision model, and minimal-diff redliner. |
| `corexml-niem` | Offline NIEM 5.2 / 6.0 CTAS validator and IEPD ZIP/directory package loader. |

### Phase 7 — Industry Verticals Wave B (Publishing, Aero, Geospatial, Media & Tooling)

| Crate | Purpose |
| --- | --- |
| `corexml-epub` | EPUB 3.3 OCF container reader, validator, Accessibility 1.1/EAA reporter, and font de-obfuscation helper. |
| `corexml-publishing` | ONIX 3.0/3.1, DITA 1.3/2.0 map/conref/DITAVAL, DocBook 5.1/5.2, and JATS/BITS/Crossref/DataCite helpers. |
| `corexml-s1000d` | Air-gapped S1000D (Issues 4.1–6.0) DMC/PMC/ICN parser, applicability evaluator, BREX validator, and CSDB reader. |
| `corexml-manufacturing` | Streaming STEP-XML AP242 (`.stpx`/`.stpxz` spill-backed graph), IPC-2581 Rev B/C, and QIF 3.0 readers. |
| `corexml-gpx` | Streaming GPX 1.1 reader and writer with strict coordinate bounds and extension preservation. |
| `corexml-kml` | KML 2.2/2.3 (`gx:` extensions) and KMZ reader/writer with deny-by-default `NetworkLink` SSRF policy. |
| `corexml-gml` | Streaming GML 3.1/3.2/3.3 coordinate parser, bounded `gml:id`/`xlink:href` resolver, and CityGML/OWS bindings. |
| `corexml-geo-metadata` | ISO 19115-3 and ISO 19139 (`gmd`) metadata reader and INSPIRE-aligned XPath 2.0 Schematron / XSD validator. |
| `corexml-timedtext` | Streaming TTML parser, exact rational `i128` timecodes, IMSC 1.1/1.2, EBU-TT-D, and SMPTE-TT image reader. |
| `corexml-dash` | MPEG-DASH MPD reader/writer, exact rational `i128` ISO 8601 duration, `SegmentTimeline`, patcher, and XLink policy. |
| `corexml-imf` | SMPTE IMF package reader (`VOLINDEX`, `ASSETMAP`, `PKL`, `CPL`, `OPL`), MXF fixity verifier, and ST 430-2 trust policy. |
| `corexml-broadcast` | Streaming UTF-8 codecs for EBUCore v1.10, SMPTE ST 2021-4 BXF, and SCTE 224 (ESNI). |
| `corexml-buildtools` | Minimal-diff static editors for MSBuild, `.slnx`, NuSpec, and Maven POM with path-containment enforcement. |
| `corexml-localization` | Fail-closed, minimal-diff localization XML editors for `.resx`, XLIFF 1.2/2.x, and Android resource XML. |

### Verification Harness (`publish = false`)

| Crate | Purpose |
| --- | --- |
| `corexml-fuzz` | 28 libFuzzer (`cargo-fuzz`) targets, deterministic mutation/proptest regressions, and 6 Kani proofs (`crates/corexml-fuzz/README.md`). |

## Compile-Time Safety Gates & Supply Chain

Every crate inherits workspace lints denying `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, and `disallowed_types` backed by [`clippy.toml`](clippy.toml) (`Vec::clear`, `String::clear`, `String::from_utf8_lossy`, `from_utf8_unchecked`, `mem::transmute`). [`deny.toml`](deny.toml) enforces zero `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, or `bergshamra` in the dependency graph.

## Conformance Corpus Policy & Verified Results

External conformance test suites (including the W3C 20130923 XML Conformance Test Suite, OASIS, and IHE corpora) are **never** redistributed, committed to git, embedded via `include_bytes!`/`include_str!`, or packaged into published crates.

- Local runs supply a path via `COREXML_W3C_CORPUS_ROOT` (pointing to a local `w3c-20130923/xmlconf` checkout); tests skip cleanly when unset or absent.
- CI/CD pipelines fetch external corpora ephemerally into a gitignored `corpus/` directory only when explicitly triggered via `workflow_dispatch` and discard them in an `if: always()` step.
- `corexml-core` (`tests/w3c_20130923_corpus.rs`, `corpus/**`), `corexml-dtd-infoset` (`tests/w3c_20130923_dtd_corpus.rs`, `corpus/**`), and `corexml-schema` (`corpus/**`) explicitly exclude corpus assets from crates.io tarballs.

Latest local verification results:
- **W3C 20130923 XML 1.0 5e, XML 1.0 4e, XML 1.1 (`corexml-core`):** `divergences = 0`, `3/3` XML 1.1 OUTPUT matches, `76/76` chunked streaming & roundtrip parity.
- **W3C 20130923 Internal DTD Infoset (`corexml-dtd-infoset`):** `divergences = 0`, `226/227` (+ `3/3` OUTPUT matches).
- **Cross-Language Differential Oracle (`CoreXml` C# .NET 10 <-> `corexml-rs` Rust, `tools/diff-oracle/run-diff.sh`):** `72/72` synthetic non-W3C cases matched, `0` divergences across DOM, Exc-C14N, C14N 1.1, XPath 1.0/2.0, XSD 1.0, Schematron, RELAX NG, XML<->JSON, SVG sanitizer, ISO 20022, GPX, TTML, XBRL, and iXBRL.
- **Workspace Test Suite (`cargo test --workspace`):** `383` passing tests (1 ignored W3C-corpus test when `COREXML_W3C_CORPUS_ROOT` is unset), `corexml-lint --deny-warnings crates/` clean, `RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps` clean.

## Fuzzing & Formal Verification

See [`crates/corexml-fuzz/README.md`](crates/corexml-fuzz/README.md) for all **28 libFuzzer targets** (verified locally with 4.1M+ live nightly ASan/UBSan executions, 0 crashes) and **6 Kani bounded model checking proofs** (4 CI-fast proofs verified locally with `VERIFICATION:- SUCCESSFUL`, 2 deep solver proofs mirrored in stable tests and covered by libFuzzer), plus [`.github/workflows/fuzz-and-kani.yml`](.github/workflows/fuzz-and-kani.yml) (`workflow_dispatch`-only while the repository is private).

## Publishing & `corehie-rs` Integration

All 52 publishable crates carry complete `0.1.0` metadata (`readme`, `keywords`, `categories`, and offline-safe `[package.metadata.docs.rs]` without `all-features = true` so FIPS toolchains are never triggered on docs.rs). [`.github/workflows/release.yml`](.github/workflows/release.yml) provides `workflow_dispatch`-only crates.io Trusted Publishing (OIDC) across verified topological Tiers 0–6 (defaulting to `dry_run = true`).

Once the 10 crates consumed by `corehie-rs` (`corexml-core`, `corexml-dom`, `corexml-c14n`, `corexml-crypto`, `corexml-schema`, `corexml-schematron`, `corexml-xpath2`, `corexml-json`, `corexml-http`, `corexml-soap`) are published to crates.io in topological dependency order, remove the temporary `path = "../corexml-rs/crates/..."` entries in `corehie-rs/Cargo.toml` so `corehie-rs` resolves `0.1.0` directly from crates.io.

## Documentation

- [Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md)
- [Fuzzing & Kani (`crates/corexml-fuzz/README.md`)](crates/corexml-fuzz/README.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [Supply-Chain Policy (`deny.toml`)](deny.toml)
- [MIT License (`LICENSE`)](LICENSE)
