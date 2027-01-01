# `corexml-rs` Crate Catalog & Tiers

The `corexml-rs` workspace contains **53 crates** producing **52 publishable crates** (all targeting Rust `1.100.1+` / Edition 2024 with `#![forbid(unsafe_code)]`, zero `openssl`/`native-tls`, and zero third-party XML parser dependencies) plus `corexml-fuzz` (`publish = false`).

## Package Tiers

Every publishable crate carries its tier in its `Cargo.toml` `description` prefix (`[Core Tier]` / `[Preview Companion]` / `[Domain Companion]`) and its dedicated `crates/<crate>/README.md`:

| Tier | Count | Prefix | Support Expectations (Pre-1.0) |
| --- | :---: | --- | --- |
| **Core Tier** | 13 | `[Core Tier]` | Primary general-purpose crates prioritized for API stability, performance, and cross-stack parity with C# `CoreXml`. Start here for most applications. |
| **Preview Platform & Protocol Companions** | 17 | `[Preview Companion]` | Opt-in query, validation, packaging, compression, and security/protocol crates built on Core Tier primitives. APIs may evolve more rapidly before `1.0`. |
| **Preview Domain Vertical Companions** | 22 | `[Domain Companion]` | Bounded industry-format crates (finance, gov/tax, publishing, aerospace, geospatial, media, tooling) verified against synthetic in-repo fixtures. External conformance suites are separate and unbundled. |

---

## Core Tier (13 Crates)

| Crate | Optional Features | Purpose |
| --- | --- | --- |
| [corexml-core](../crates/corexml-core/README.md) | — | `ScrubbedBuf`/`ScrubbedString`, SIMD `Utf8TokenReader`, `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, XML 1.0 (4e/5e) & XML 1.1, encoding/BOM checks, XInclude 1.0/1.1, XSD projection |
| [corexml-dom](../crates/corexml-dom/README.md) | — | Flat 28-byte preorder row-arena read-only `XmlDocument` (strict `xml:id` & duplicate-ID guards) and mutable `XmlDocumentNode`/`XmlElementNode` |
| [corexml-derive](../crates/corexml-derive/README.md) | — | Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` proc-macro compiler with compile-time diagnostics (`CXMLG006`, `CXMLG007`, `CXMLG010`, `CXMLG011`) |
| [corexml-serialization](../crates/corexml-serialization/README.md) | `derive` *(default)*, `serde` *(opt-in)* | Tier-1 `FastXmlReader`/`FastXmlWriter`, Tier-2 sessions, `z:Ref`/choice/any-element/namespace-bag hooks (zero `serde` dep by default), and opt-in Tier-3 `serde` bridge |
| [corexml-lint](../crates/corexml-lint/README.md) | — | `cargo-corexml-audit` AST security policy linter (`CXML1001`–`CXML9009`), safe `--fix` autofixes, and SARIF 2.1.0 output |
| [corexml-c14n](../crates/corexml-c14n/README.md) | — | Streaming UTF-8 Exclusive C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0/1.1 |
| [corexml-crypto](../crates/corexml-crypto/README.md) | `fips`, `post-quantum` | XMLDSig 1.1, XMLEnc 1.1, XPath Filter 2.0, X.509/CRL trust, HMAC LAU, all 14 `XmlSecurityLimits`, anti-XSW `VerifiedXmlSelection`, ML-DSA/ML-KEM |
| [corexml-http](../crates/corexml-http/README.md) | `reqwest` *(default)*, `streaming-mtom` *(default)*, `serde`, `fips`, `test-utils` | Streaming `http`/`http-body`/`reqwest` XML adapters with RFC 7303 encoding checks and AES-256-GCM disk-spooled MTOM/XOP |
| [corexml-axum](../crates/corexml-axum/README.md) | `serde` | Axum/Tower streaming `CoreXml<T>` (and opt-in `SerdeXml<T>`) extractors, RFC 9457 `ProblemXml`, and FHIR R4 XML↔JSON directory bridge |
| [corexml-soap](../crates/corexml-soap/README.md) | `fips`, `post-quantum` | SOAP 1.2 (and opt-in SOAP 1.1/BSP 1.1) type-state pipeline, WS-Addressing 1.0, WS-Security 1.1.1, WS-Trust 1.3/1.4, XUA, SwA/MTOM protection & Tower middleware |
| [corexml-json](../crates/corexml-json/README.md) | — | Bounded streaming XML↔JSON transcoder (convention, schema, and FHIR R4 Directory profiles) |
| [corexml-schema](../crates/corexml-schema/README.md) | — | Bounded W3C XSD 1.0 schema compiler and streaming document validator (XSD 1.0 only) |
| [corexml-xpath2](../crates/corexml-xpath2/README.md) | — | Bounded W3C XPath 2.0 (opt-in 3.1 subset) engine and ISO Schematron `xpath2`/`xpath3` binding |

## Preview Platform & Protocol Companions (17 Crates)

| Crate | Optional Features | Purpose |
| --- | --- | --- |
| [corexml-xpath](../crates/corexml-xpath/README.md) | — | Bounded W3C XPath 1.0 compiler & evaluator over `corexml-dom` |
| [corexml-schematron](../crates/corexml-schematron/README.md) | — | ISO Schematron compiler and SVRL validator with pluggable query bindings |
| [corexml-relaxng](../crates/corexml-relaxng/README.md) | — | Streaming ISO/IEC 19757-2 RELAX NG (XML & Compact) validator and Part 4 NVDL dispatcher |
| [corexml-dtd-infoset](../crates/corexml-dtd-infoset/README.md) | — | Isolated opt-in catalog-jailed DTD Infoset adapter (DITA defaults, MathML/JATS entities) |
| [corexml-catalogs](../crates/corexml-catalogs/README.md) | — | Offline directory-jailed OASIS XML Catalogs 1.1 parser and symlink-checked resolver |
| [corexml-linking](../crates/corexml-linking/README.md) | — | Bounded SSRF-safe W3C XLink 1.0/1.1 graph traversal and XPointer `element()` resolver |
| [corexml-trivia](../crates/corexml-trivia/README.md) | — | Lossless trivia-preserving UTF-8 XML syntax tree and minimal-diff span patcher |
| [corexml-svg-sanitizer](../crates/corexml-svg-sanitizer/README.md) | — | Fail-closed allowlist SVG 1.1/2 sanitizer with XSS, SSRF, CSS URI, DTD & `<use>` DAG guards |
| [corexml-zip](../crates/corexml-zip/README.md) | — | Pure-Rust ZIP/ZIP64 and ECMA-376 OPC/OOXML/OCF/KMZ reader/writer with span-disjointness & bomb defenses |
| [corexml-asic](../crates/corexml-asic/README.md) | `fips`, `post-quantum` | Offline-first ETSI EN 319 162-1 ASiC-S and ASiC-E signed container writer and verifier |
| [corexml-compression](../crates/corexml-compression/README.md) | `fips` | Streaming Zstandard XML framing, RFC 9842 HTTP `dcz` dictionaries, and precompressed directory store |
| [corexml-crypto-legacy](../crates/corexml-crypto-legacy/README.md) | `fips` | Quarantined opt-in legacy XMLDSig (`RSA-SHA1`) & XMLEnc (`AES-CBC` ISO 10126, `RSA-1.5`, `RSA-OAEP-MGF1P`) interop |
| [corexml-xades](../crates/corexml-xades/README.md) | `fips` | Offline-first ETSI EN 319 132-1 V1.3.1 XAdES Baseline (`B-B`, `B-T`, `B-LT`, `B-LTA`) over `aws-lc-rs` |
| [corexml-saml2](../crates/corexml-saml2/README.md) | `fips`, `post-quantum` | Standalone OASIS SAML 2.0 WebSSO, HTTP-Redirect/POST bindings, metadata & `EncryptedAssertion` |
| [corexml-as4](../crates/corexml-as4/README.md) | `fips`, `post-quantum` | Bounded OASIS ebMS 3.0 / eDelivery AS4 (1.15 & 2.0), strict GZip, encrypted spill storage & NRR receipts |
| [corexml-wsdl](../crates/corexml-wsdl/README.md) | — | Offline catalog-jailed WSDL 1.1/2.0 parser, XSD compilation & Rust stub codegen |
| [corexml-rm](../crates/corexml-rm/README.md) | — | Bounded OASIS WS-ReliableMessaging 1.1/1.2 header codec and coalescing sequence state machine |

## Preview Domain Vertical Companions (22 Crates)

### Finance, Government, Legal & Tax (8 Crates)

| Crate | Optional Features | Purpose |
| --- | --- | --- |
| [corexml-iso20022](../crates/corexml-iso20022/README.md) | `fips`, `post-quantum` | Offline ISO 20022 Business Message envelope validator/writer, dual-reference XMLDSig, HMAC LAU & catalog XSD |
| [corexml-xbrl](../crates/corexml-xbrl/README.md) | — | XBRL 2.1, Taxonomy Package 1.0, DTS, Dimensions 1.0, iXBRL 1.1, OIM 1.0, Formula 1.0 & Table Linkbase 1.0 |
| [corexml-fpml](../crates/corexml-fpml/README.md) | — | FpML 5.13/5.14 derivatives reader, bounded id/href graph validator, XPath 2.0 rules & catalog XSD |
| [corexml-einvoicing](../crates/corexml-einvoicing/README.md) | `fips`, `post-quantum` | EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B & FatturaPA v1.2.2 validator |
| [corexml-taxfiling](../crates/corexml-taxfiling/README.md) | — | Streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC v2.0, SAF-T 2.0 & IRS MeF packages |
| [corexml-legaldocml](../crates/corexml-legaldocml/README.md) | — | Akoma Ntoso 3.0 / LegalDocML FRBR URI parser, temporal provision model & minimal-diff redliner |
| [corexml-niem](../crates/corexml-niem/README.md) | — | Offline NIEM 5.2 / 6.0 CTAS validator and IEPD ZIP/directory package loader |
| [corexml-codelists](../crates/corexml-codelists/README.md) | — | OASIS genericode 1.0 (`.gc`) reader and CVA 1.0 compiler/validator over XPath 1.0 & 2.0 |

### Publishing, Technical Documentation & Manufacturing (4 Crates)

| Crate | Optional Features | Purpose |
| --- | --- | --- |
| [corexml-epub](../crates/corexml-epub/README.md) | `fips`, `post-quantum` | EPUB 3.3 OCF container reader, validator, Accessibility 1.1/EAA reporter & font de-obfuscation |
| [corexml-publishing](../crates/corexml-publishing/README.md) | — | ONIX 3.0/3.1, DITA 1.3/2.0 map/conref/DITAVAL, DocBook 5.1/5.2 & JATS/BITS/Crossref/DataCite helpers |
| [corexml-s1000d](../crates/corexml-s1000d/README.md) | — | Air-gapped S1000D (4.1–6.0) DMC/PMC/ICN parser, applicability evaluator, BREX validator & CSDB reader |
| [corexml-manufacturing](../crates/corexml-manufacturing/README.md) | — | Streaming STEP-XML AP242 (`.stpx`/`.stpxz` spill-backed graph), IPC-2581 Rev B/C & QIF 3.0 readers |

### Geospatial, Media & Developer Tooling (10 Crates)

| Crate | Optional Features | Purpose |
| --- | --- | --- |
| [corexml-gpx](../crates/corexml-gpx/README.md) | — | Streaming GPX 1.1 reader/writer with strict coordinate bounds & extension preservation |
| [corexml-kml](../crates/corexml-kml/README.md) | — | KML 2.2/2.3 (`gx:` extensions) & KMZ reader/writer with deny-by-default `NetworkLink` SSRF policy |
| [corexml-gml](../crates/corexml-gml/README.md) | — | Streaming GML 3.1/3.2/3.3 coordinate parser, bounded `gml:id`/`xlink:href` resolver & CityGML/OWS bindings |
| [corexml-geo-metadata](../crates/corexml-geo-metadata/README.md) | — | ISO 19115-3 & ISO 19139 (`gmd`) metadata reader and INSPIRE-aligned XPath 2.0 Schematron/XSD validator |
| [corexml-timedtext](../crates/corexml-timedtext/README.md) | — | Streaming TTML parser, exact rational `i128` timecodes, IMSC 1.1/1.2, EBU-TT-D & SMPTE-TT image reader |
| [corexml-dash](../crates/corexml-dash/README.md) | — | MPEG-DASH MPD reader/writer, exact rational `i128` ISO 8601 duration, `SegmentTimeline`, patcher & XLink policy |
| [corexml-imf](../crates/corexml-imf/README.md) | `fips`, `post-quantum` | SMPTE IMF package reader (`VOLINDEX`, `ASSETMAP`, `PKL`, `CPL`, `OPL`), MXF fixity verifier & ST 430-2 trust |
| [corexml-broadcast](../crates/corexml-broadcast/README.md) | — | Streaming UTF-8 codecs for EBUCore v1.10, SMPTE ST 2021-4 BXF & SCTE 224 (ESNI) |
| [corexml-buildtools](../crates/corexml-buildtools/README.md) | — | Minimal-diff static editors for MSBuild, `.slnx`, NuSpec & Maven POM with path-containment enforcement |
| [corexml-localization](../crates/corexml-localization/README.md) | — | Fail-closed, minimal-diff localization XML editors for `.resx`, XLIFF 1.2/2.x & Android resource XML |

## Verification Harness (`publish = false`)

| Crate | Purpose |
| --- | --- |
| [corexml-fuzz](../crates/corexml-fuzz/README.md) | 28 nightly libFuzzer (`cargo-fuzz`) targets, deterministic mutation/proptest regressions, 6 Kani proofs & `corexml_diff_oracle` binary |
