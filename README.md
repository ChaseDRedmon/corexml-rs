# corexml-rs

`corexml-rs` is a `#![forbid(unsafe_code)]`, zero-on-reuse, fail-closed Rust XML stack (Rust `1.100.1+`, Edition 2024) ported from [`CoreXml`](https://github.com/ChaseDRedmon/CoreXml) for high-trust healthcare and enterprise systems. It combines zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` fast paths, SIMD-accelerated UTF-8 token APIs, flat row-arena and mutable DOMs, and modular crates for query, validation, SOAP 1.2/MTOM, XML cryptography (classical, FIPS 140-3, and post-quantum ML-DSA/ML-KEM), and industry standards.

**Pre-1.0** · `0.1.0` · [Getting Started](docs/GETTING-STARTED.md) · [Crates](docs/PACKAGES.md) · [Benchmarks](docs/BENCHMARKS.md) · [Docs Hub](docs/README.md) · [MIT](LICENSE)

## Highlights

- **3-tier zero-reflection serialization:** Tier-1 `#[derive(XmlSerialize, XmlDeserialize)]` (`FastXmlReader`/`FastXmlWriter` with XML prolog support, `z:Ref`, choice enums, any-element catch-alls, namespace bags, and compile-time `CXMLG*` diagnostics), Tier-2 fallback sessions, and a Tier-3 `serde` bridge ([Feature Map & Guide](docs/FEATURES.md)).
- **Zero-allocation UTF-8 & streaming I/O:** SIMD-accelerated `Utf8TokenReader`, namespace-resolving `Utf8XmlReader`, breakout-safe `Utf8XmlWriter`, exponential streaming retry backoff (`XmlStreamingRetryState`), and AES-256-GCM disk-spooled streaming MTOM/XOP (`corexml-http`).
- **Security-focused defaults & SC-4 memory hygiene:** `#![forbid(unsafe_code)]` in every crate, `allow_dtd = false`, bounded depth/size/attribute/namespace quotas, strict UTF-8/BOM validation (zero silent `U+FFFD`), `ScrubbedBuf`/`ScrubbedString` volatile zeroing on reuse and `Drop`, and zero `openssl`/`native-tls`/`quick-xml`/`uppsala`/`bergshamra` dependencies ([Conformance](docs/CONFORMANCE.md), [Security](SECURITY.md), [Regulated Hardening](docs/REGULATED-HARDENING.md)).
- **DOM, query & validation:** Flat 28-byte preorder row-arena `XmlDocument`, editable `XmlDocumentNode`/`XmlElementNode`, lossless `corexml-trivia` minimal-diff patcher, plus XPath 1.0/2.0, W3C XSD 1.0, ISO Schematron, RELAX NG/NVDL, and opt-in catalog-jailed DTD Infoset.
- **Modular 52-crate ecosystem:** **13 Core Tier**, **17 Preview Platform & Protocol Companion**, and **22 Preview Domain Vertical Companion** crates (plus `corexml-fuzz`) covering Axum, SOAP 1.2/WS-Security/XUA, XML Cryptography (`aws-lc-rs`, optional `fips` and `post-quantum` ML-DSA/ML-KEM), SAML 2.0, AS4, Zstandard, JSON/FHIR R4, and 22 regulated industry formats ([Crate Catalog](docs/PACKAGES.md)).
- **Static security linting & verification:** `corexml-lint` (`cargo-corexml-audit`, 39 AST rules `CXML1001`–`CXML9009`, `--fix`, SARIF), W3C 20130923 (`divergences = 0`), C# `CoreXml` <-> Rust `corexml-rs` differential oracle (`72/72`), 28 live nightly libFuzzer targets (`4.1M+` ASan/UBSan runs, `0` crashes), and Kani bounded proofs ([Analyzers](docs/analyzers.md), [Migration Guide](docs/MIGRATION.md)).

## Quick Start

```rust
use corexml_serialization::{XmlDeserialize, XmlSerializerOptions, XmlSerialize, from_xml_bytes, to_xml_bytes};

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Order", namespace = "urn:orders")]
struct Order {
    #[xml(attr, rename = "id")]
    id: u32,
    #[xml(rename = "Product", namespace = "urn:orders")]
    product: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let order = Order { id: 42, product: "Tea & Coffee".into() };
    let opts = XmlSerializerOptions::default();

    let xml = to_xml_bytes(&order, &opts)?;
    let copy: Order = from_xml_bytes(xml.as_slice(), &opts)?;
    assert_eq!(copy, order);
    Ok(())
}
```

See [Getting Started](docs/GETTING-STARTED.md) and [Runnable Samples](samples/README.md) for streaming token parsing, encrypted MTOM/XOP spooling, Axum + FHIR R4, SOAP 1.2 WS-Security, XMLDSig/XMLEnc/SAML 2.0/ISO 20022, and validation pipelines.

## Performance at a Glance

Measured on AMD Ryzen 9 5900X (Linux x86_64, `rustc 1.101.0`, `-C target-cpu=native`, CPU-pinned; [Benchmarks Overview](docs/BENCHMARKS.md), [Full Report](benchmarks/results/summary.md)):

| Workload | Headline Result (`corexml-rs`) |
| --- | --- |
| **PubMed `198.79 MB` scan (1T / 24T)** | **`280.47 ms`** (`0.660 GiB/s`, `194.1 MiB` RSS; `<0.1%` zero-on-drop overhead; **1.50×** vs `quick-xml`, **4.10×** vs `libxml2`); scales to **`6.367 GiB/s`** (`29.08 ms`) at 24T |
| **PubMed Tier-2 selective queries (1T)** | Q1 `//MeshHeading`: **`238.72 ms`** · Q2 `//DescriptorName[@MajorTopicYN='Y']`: **`249.97 ms`** · Q3 `//AbstractText` FNV-1a: **`280.29 ms`** (100% locked parity) |
| **Core Tier-1 derive & Row-Arena DOM** | `Flat` Read/Write **`163.3 / 60.3 ns`** · `FlatProlog` **`218.6 ns`** · `Attribute` **`196.4 / 63.1 ns`** · `XmlDom(1 / 128)` **`766.0 ns / 48.25 µs`** |
| **XMLDSig & XMLEnc 1.1 (`aws-lc-rs`, classical & PQ)** | `ML-DSA-65` sign/verify **`70.7 / 46.5 µs`** · `ML-KEM-768 + AES-256-GCM` enc/dec **`17.5 / 21.5 µs`** · `ECDSA-P384` **`75.8 / 162.8 µs`** · Exc-C14N `64 KiB` **`571.2 µs`** |
| **Companion & Vertical Engines** | `corexml-trivia` patch **`1.68 µs`** · SVG sanitize **`3.91 µs`** · FHIR R4 XML↔JSON **`5.07 / 4.11 µs`** · ISO 20022 + LAU **`12.75 µs`** · GML `10k` pts **`608.5 µs`** (`16.4M pts/s`) |

## Which Crate Should I Add?

**53 workspace crates** produce **52 publishable crates** (plus `corexml-fuzz` with `publish = false`):

| Tier | Count | Need | Crates |
| --- | :---: | --- | --- |
| **Core Tier** | 13 | Core streaming, DOM, Tier-1 derive/serde, security lint, C14N, XML crypto/PQ/FIPS, HTTP/MTOM, Axum, SOAP 1.2, JSON/FHIR, XSD 1.0, XPath 2.0 | `corexml-core`, `corexml-dom`, `corexml-derive`, `corexml-serialization`, `corexml-lint`, `corexml-c14n`, `corexml-crypto`, `corexml-http`, `corexml-axum`, `corexml-soap`, `corexml-json`, `corexml-schema`, `corexml-xpath2` |
| **Preview Platform & Protocol Companions** | 17 | XPath 1.0, Schematron, RELAX NG/NVDL, DTD Infoset, Catalogs, Linking, Trivia, SVG Sanitizer, ZIP/OPC, ASiC, Zstd, Legacy Crypto, XAdES, SAML 2.0, AS4, WSDL, WS-RM | Opt-in companion crates built on Core Tier primitives |
| **Preview Domain Vertical Companions** | 22 | ISO 20022, XBRL, FpML, e-Invoicing, Tax Filing, LegalDocML, NIEM, CodeLists, EPUB, Publishing, S1000D, Manufacturing, GPX/KML/GML/Geo-Metadata, TimedText/DASH/IMF/Broadcast, BuildTools/Localization | Bounded industry-format crates verified against synthetic fixtures |

Browse tiers, features, and per-crate READMEs in **[Crate Catalog (`docs/PACKAGES.md`)](docs/PACKAGES.md#package-tiers)**, try runnable **[samples/](samples/README.md)**, or migrate off `quick-xml`/`bergshamra` with **[docs/MIGRATION.md](docs/MIGRATION.md)**.

## Build & Test

Requires **Rust `1.100.1+` (Edition 2024)**:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p corexml-lint -- --deny-warnings crates/
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps
cargo test --workspace
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for ephemeral W3C 20130923 conformance setup, post-quantum/FIPS feature matrices, runnable samples, benchmarks, and the cross-language differential oracle.

## Documentation & License

[Documentation Hub](docs/README.md) · [Migration Guide](docs/MIGRATION.md) · [Samples](samples/README.md) · [Engineering Workflow](docs/ENGINEERING.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT License](LICENSE) · [Third-Party Notices](THIRD-PARTY-NOTICES.md) · [Tributes](TRIBUTES.md)
