# corexml-rs Roadmap (All 52 Projects / 51 Packages)

Reference implementation: `/home/chase/Coding/CSharp/Personal/Libraries/CoreXml` (~418k C# LoC across 52 `src/*` projects / 51 packable NuGet packages).

Sequenced so **Phases 1–2 remove 100% of third-party XML/XMLDSig dependencies (`quick-xml`, `uppsala`, `bergshamra`, `helios-serde` XML) from `tefca-rs` first**, **Phase 3 eliminates the external C-CDA R2.1 ISO Schematron sidecar**, and **Phases 4–7 port the remaining ecosystem cleanly in dependency-ordered waves**.

## Architecture & .NET-to-Rust Mapping

- **44 portable projects** (core XML, DOM, C14N, cryptography, query, schema, containers, and industry verticals) port 1-to-1 into `#![forbid(unsafe_code)]` Rust crates backed by `ScrubbedBuf` / `ScrubbedString` / `zeroize`.
- **8 .NET-runtime-specific projects** map to idiomatic Rust counterparts:
  - `CoreXml.SourceGeneration` (49,697 LoC) → `corexml-derive` (`proc-macro`) + `corexml-serde`
  - `CoreXml.Analyzers` (26,935 LoC) + `CoreXml.CodeFixes` (7,684 LoC) → `clippy.toml` banned APIs + `corexml-lint` (Dylint / `cargo-corexml-audit`)
  - `CoreXml.Http` (2,542 LoC) + `System.Net.Http.Xml` → `corexml-http` (`http`/`http-body`/`reqwest`)
  - `CoreXml.AspNetCore` (911 LoC) + `CoreXml.Json.AspNetCore` (212 LoC) → `corexml-axum` (`axum`/`tower`)
  - `CoreXml.CoreWCF` (4,331 LoC) + `CoreXml.CoreWCF.Security` (12,700 LoC) → `tefca-rs` Tower SOAP pipeline (plus optional generic `corexml-soap` middleware)
- **Workspace scaling:** Keep Phases 0–4 (~16–18 crates) inside `corexml-rs`. For Phases 5–7 (containers + 23 industry verticals), use workspace member groups or a companion `corexml-standards-rs` repo so core builds, `cargo-fuzz`, and crates.io releases stay fast.

---

## Phase 0 (M0) — Workspace Foundation & Compile-Time Safety Gates *(Complete — `03b5c22`)*

| Rust Crate | C# Source | Status |
| --- | --- | --- |
| Workspace gates (`Cargo.toml`, `clippy.toml`) | `Directory.Build.props`, `src/BannedSymbols.txt`, `CoreXml.InternalAnalyzers` (`CXMS001–004`) | Done (`unsafe_code = "forbid"`, `indexing_slicing`/`unwrap_used`/`expect_used`/`panic`/`disallowed_methods`/`disallowed_types = "deny"`) |
| `corexml-core`, `corexml-dom`, `corexml-c14n`, `corexml-crypto`, `corexml-fuzz` skeletons | Core options, `ScrubbedBuf`, `XmlProcessingFailureKind`, all 14 `XmlSecurityLimits`, 10 `XmlSecurityFailureKind` | Done (`aws-lc-rs` + `fips` verified, 8 tests passing) |

---

## Phase 1 (M1–M5) — Core XML Engine, Row DOM, Exc-C14N, XMLDSig 1.1 & `tefca-rs` Cutover #1

*Eliminates `bergshamra`, `uppsala` DOM, and SOAP/SAML/HL7v3/ebXML/XDS/C-CDA-header/ATNA `quick-xml` usage in `tefca-rs`.*

| Milestone | Rust Crate(s) | C# Source (~LoC) | Core Deliverables |
| --- | --- | --- | --- |
| **M1** | `corexml-core` | `CoreXml` Readers/Writers/Text/Scalars (~35k slice of 139,096) | Streaming `Utf8XmlReader` (XML 1.0 4e/5e + XML 1.1, strict UTF-8/UTF-16/UTF-32 BOM checks, fail-closed `allow_dtd = false`, expanded-name duplicate-attribute rejection, NCR overflow & leading-zero cap, `ScrubbedBuf`), breakout-safe `Utf8XmlWriter` (`]]>`, `--`, `?>`, name validation), `XmlScalar` (`xsd:dateTime`/duration/canonical Base64), `XmlStreamingRetryGuard`. **Gate:** **1,126/1,126** W3C 20130923 corpus (`corpus/w3c-20130923/xmlconf`) + `DIV-01`–`DIV-10`. |
| **M2** | `corexml-dom` | `CoreXml/Dom` + `CoreXml/Nodes` (~12k slice) | Flat 28-byte preorder `Row` arena `XmlDocument` (`DEFAULT_MAX_ROWS = 1_048_576`), `Zeroizing` backing bytes, strict `xml:id` & duplicate-ID enforcement, read-only `XmlElementView`, optional mutable `XmlElementNode`. |
| **M3** | `corexml-c14n` | `CoreXml.Cryptography/Utf8Canonicalizer` + `C14n11XmlBaseResolver` (~5k slice) | Streaming UTF-8 Exc-C14N 1.0 (`PrefixList`, with/without comments) + Inclusive C14N 1.0 & 1.1 directly into a sink/hasher with `max_expanded_canonical_bytes` enforcement + `C14N(C14N(x)) == C14N(x)` proptests. |
| **M4** | `corexml-crypto` | `CoreXml.Cryptography` XMLDSig 1.1 slice (~18k of 24,496) | Enveloped/enveloping/detached/multi-ref XMLDSig 1.1 (`RSA-SHA256/384/512`, `RSA-PSS`, `ECDSA P-256/384/521` via `aws-lc-rs` + `fips` + async `XmlDigestSigner` HSM trait), all 14 `XmlSecurityLimits`, `XmlSecurityAdmissionGate`, anti-XSW `VerifiedXmlSelection` backed by `ScrubbedBuf`, permanent ban on SHA-1/MD5/XPath1/XSLT/external URIs/`ds:RetrievalMethod`/DTDs. |
| **M5** | `corexml-fuzz` + `tefca-rs` Cutover #1 | `tools/CoreXml.Fuzzing` + `tests/CoreXml.FuzzRegressions` | `cargo-fuzz` targets (reader, writer, DOM, C14N, XMLDSig XSW) + Kani proofs; cut over `tefca-soap`, `tefca-ws-security`, `tefca-contracts-*`, `tefca-ccda` header, and `tefca-atna` (dropping `bergshamra` and `uppsala` DOM). |

---

## Phase 2 (M6–M8) — XPath 1.0, XSD 1.0, Catalogs, Serde/Derive & FHIR XML/JSON

*100% removal of `uppsala` and `quick-xml` (and `helios-serde` XML) from `tefca-rs`.*

| Milestone | Rust Crate(s) | C# Source (~LoC) | Core Deliverables |
| --- | --- | --- | --- |
| **M6** | `corexml-xpath` | `CoreXml.XPath` (4,999) | Bounded W3C XPath 1.0 compiler & evaluator over `XmlDocument` (step/depth/node-visit budgets, ReDoS-free). Unlocks **W3C XPath Filter 2.0** in `corexml-crypto`. |
| **M7** | `corexml-schema` + `corexml-catalogs` | `CoreXml.Schema` (9,824) + `CoreXml.Catalogs` (4,553) | Bounded W3C XSD 1.0 schema compiler & streaming validator (`maxOccurs`/depth/regex budgets, fail-closed `schemaLocation`) + offline directory-jailed OASIS XML Catalogs 1.1. Replaces `uppsala::XsdValidator` in `tefca-ccda` (zero `uppsala` in `tefca-rs`). |
| **M8** | `corexml-derive` + `corexml-serde` + `corexml-json` | `CoreXml` Serializer + `CoreXml.SourceGeneration` (49,697 → `proc-macro`) + `CoreXml.Json` (3,069) | Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` (closed enum/polymorphism allowlists, strict `xsi:nil`, `ScrubbedBuf`), `serde` bridge, and bounded streaming XML↔JSON transcoder including the FHIR R4 Directory profile. Replaces `quick-xml` / `helios-serde` XML in `tefca-directory` (zero `quick-xml` in `tefca-rs`). |

---

## Phase 3 (M9–M11) — ISO Schematron, XPath 2.0/3.1, RELAX NG & DTD Infoset

*Eliminates the need for an external JVM/Saxon or .NET sidecar for C-CDA R2.1 ISO Schematron validation.*

| Milestone | Rust Crate(s) | C# Source (~LoC) | Core Deliverables |
| --- | --- | --- | --- |
| **M9** | `corexml-schematron` | `CoreXml.Schematron` (2,662) | ISO Schematron rule compiler & validator (XPath 1.0 binding first, then XPath 2.0/3.1). |
| **M10** | `corexml-xpath2` | `CoreXml.XPath2` (10,301) | Bounded W3C XPath 2.0 (opt-in 3.1 subset) evaluator + Schematron `xpath2`/`xpath3` binding (`xslt2`/`xslt3` fail-closed). Unlocks pure-Rust C-CDA R2.1 ISO Schematron inside `tefca-ccda`. |
| **M11** | `corexml-relaxng` + `corexml-dtd-infoset` | `CoreXml.RelaxNg` (9,825) + `CoreXml.DtdInfoset` (4,291) | Streaming ISO/IEC 19757-2 RELAX NG (XML + Compact `.rnc`) + Part 4 NVDL dispatcher; opt-in catalog-jailed DTD Infoset adapter (DITA defaults, `NDATA`/`NOTATION`, MathML/JATS entities) isolated away from `corexml-core`. |

---

## Phase 4 (M12–M14) — XMLEnc 1.1, Post-Quantum, XAdES, SAML 2.0, Messaging & Web/Axum

| Milestone | Rust Crate(s) | C# Source (~LoC) | Core Deliverables |
| --- | --- | --- | --- |
| **M12** | `corexml-crypto` (XMLEnc 1.1 + PQ) + `corexml-crypto-legacy` + `corexml-xades` | `CoreXml.Cryptography` (XMLEnc/PQ) + `CoreXml.Cryptography.Legacy` (1,317) + `CoreXml.Cryptography.XAdES` (6,808) | XML Encryption 1.1 (`AES-256-GCM`, `RSA-OAEP-SHA256`, `ECDH-ES/HKDF`, detached binary AEAD), experimental Post-Quantum `ML-DSA-44/65/87` & `ML-KEM-512/768/1024`, quarantined `corexml-crypto-legacy` (Carequality/TEFCA fallback with constant-time CBC guard), and ETSI EN 319 132-1 XAdES (`B-B`/`B-T`/`B-LT`/`B-LTA`). |
| **M13** | `corexml-saml2` + `corexml-as4` + `corexml-rm` + `corexml-wsdl` | `CoreXml.Saml2` (5,056) + `CoreXml.As4` (7,592) + `CoreXml.ReliableMessaging` (2,405) + `CoreXml.Wsdl` (3,926) | Standalone OASIS SAML 2.0 (`AuthnRequest`/Response/Metadata/`EncryptedAssertion`), ebMS 3.0 / AS4 1.15 & 2.0, WS-ReliableMessaging 1.1/1.2 state machine, and offline catalog-jailed WSDL 1.1/2.0 parser + Rust DTO/client codegen. |
| **M14** | `corexml-http` + `corexml-axum` + optional `corexml-soap` | `CoreXml.Http` (2,542) + `System.Net.Http.Xml` + `CoreXml.AspNetCore` (911) + `CoreXml.Json.AspNetCore` (212) + `CoreXml.CoreWCF*` (17,031) | Streaming `http`/`http-body`/`reqwest` XML & MTOM adapters, `axum`/`tower` XML & FHIR XML↔JSON bridges, and optional generic WS-Security / WS-Trust 1.3/1.4 Tower middleware. |

---

## Phase 5 (M15–M16) — Containers, Compression, Trivia, Linking, SVG Sanitizer & Lint Pack

| Milestone | Rust Crate(s) | C# Source (~LoC) | Core Deliverables |
| --- | --- | --- | --- |
| **M15** | `corexml-zip` + `corexml-asic` + `corexml-compression` | `CoreXml.Packaging.Zip` (4,294) + `CoreXml.Packaging.Asic` (2,272) + `CoreXml.Compression` (1,517) | Bounded ZIP / ECMA-376 OPC/OOXML/OCF/KMZ (span-disjointness, zip-bomb & path-traversal confinement), ETSI EN 319 162-1 ASiC-S/ASiC-E signed containers, and Zstandard streaming framing with `max_decompressed_bytes` caps. |
| **M16** | `corexml-trivia` + `corexml-linking` + `corexml-svg-sanitizer` + `corexml-lint` | `CoreXml.Trivia` (3,735) + `CoreXml.Linking` (2,985) + `CoreXml.Svg.Sanitizer` (3,088) + `CoreXml.Analyzers`/`CodeFixes` (34,619) | Lossless trivia-preserving UTF-8 XML syntax tree & minimal-diff span patcher, SSRF-safe XLink 1.0/1.1 & XPointer resolver, fail-closed allowlist SVG 1.1/2 sanitizer (`<use>` DAG cycle/expansion guard), and consumer security lint pack (Dylint / `cargo-corexml-audit` mirroring `CXML1004/1013/1014/9001–9009`). |

---

## Phase 6 (M17) — Industry Verticals Wave A: Finance, Government, Legal & Tax *(8 Crates, ~22.3k C# LoC)*

| Rust Crate | C# Source (LoC) | Key Dependencies |
| --- | --- | --- |
| `corexml-iso20022` | `CoreXml.Iso20022` (4,545) | `core`, `catalogs`, `crypto`, `schema` |
| `corexml-einvoicing` | `CoreXml.EInvoicing` (1,884) | `core`, `catalogs`, `schema`, `schematron`, `xpath2`, `xades`, `asic` |
| `corexml-taxfiling` | `CoreXml.TaxFiling` (2,455) | `core`, `zip`, `catalogs`, `schema` |
| `corexml-fpml` | `CoreXml.Fpml` (1,764) | `core`, `catalogs`, `linking`, `schema`, `xpath2` |
| `corexml-xbrl` | `CoreXml.Xbrl` (6,623) | `core`, `zip`, `catalogs`, `linking`, `json`, `schema`, `xpath2` |
| `corexml-codelists` | `CoreXml.CodeLists` (2,907) | `core`, `xpath`, `xpath2` |
| `corexml-legaldocml` | `CoreXml.LegalDocML` (1,232) | `core`, `trivia` |
| `corexml-niem` | `CoreXml.Niem` (923) | `core`, `zip`, `catalogs`, `schema` |

---

## Phase 7 (M18) — Industry Verticals Wave B: Publishing, Aero, Geospatial, Media & Tooling *(14 Crates, ~34.8k C# LoC)*

| Domain | Rust Crates | C# Source (LoC) |
| --- | --- | --- |
| **Publishing & Aero/Industrial** | `corexml-epub`, `corexml-publishing`, `corexml-s1000d`, `corexml-manufacturing` | `Epub` (3,628), `Publishing` (3,042), `S1000D` (4,185), `Manufacturing` (3,447) |
| **Geospatial** | `corexml-gpx`, `corexml-kml`, `corexml-gml`, `corexml-geo-metadata` | `Gpx` (2,013), `Kml` (2,421), `Gml` (1,403), `Metadata` (866) |
| **Media & Broadcast** | `corexml-timedtext`, `corexml-dash`, `corexml-imf`, `corexml-broadcast` | `TimedText` (3,329), `Dash` (2,587), `Imf` (1,698), `Broadcast` (1,647) |
| **Dev & Localization** | `corexml-buildtools`, `corexml-localization` | `BuildTools` (2,340), `Localization` (2,182) |

---

## Universal Verification Gate (Every Milestone M1–M18)

1. **Zero-`unsafe` & banned-API gate:** `cargo clippy --workspace --all-targets -- -D warnings` with `unsafe_code = "forbid"`, `indexing_slicing` / `unwrap_used` / `expect_used` / `panic` / `disallowed_methods` / `disallowed_types = "deny"`.
2. **Object-reuse scrubbing (NIST SP 800-53 SC-4):** Scratch, payload, and crypto buffers use `ScrubbedBuf` / `ScrubbedString` / `Zeroizing` with single-pass volatile wipe on reuse and `Drop`.
3. **Conformance & adversarial parity:** W3C 20130923 **1,126/1,126** corpus (M1+), `DIV-01`–`DIV-10` divergence proofs, `cargo-fuzz` + permanent regression seeds, and Kani panic-freedom proofs on core parsers/codecs.
4. **Clean supply chain:** `cargo tree --edges normal` confirms zero `openssl`, `native-tls`, `quick-xml`, `uppsala`, or `bergshamra`, and `cargo check --features corexml-crypto/fips` remains green.
