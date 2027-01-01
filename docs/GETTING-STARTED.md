# Getting Started with `corexml-rs`

`corexml-rs` targets **Rust `1.100.1+` (Edition 2024)** across **53 workspace crates** (**52** publishable crates + `corexml-fuzz` with `publish = false`). Every crate enforces `#![forbid(unsafe_code)]`, fail-closed XML defaults (`allow_dtd = false`), bounded resource quotas, and NIST SP 800-53 SC-4 zero-on-reuse buffer scrubbing. This independent library is currently at `0.1.0` (pre-1.0).

## Which Crate Should I Add?

Start with **Core Tier** crates (13 crates prioritized for API stability, performance, and cross-stack parity):

| If you are building... | Add to `Cargo.toml` |
| --- | --- |
| Low-level streaming XML (`Utf8TokenReader`, `Utf8XmlReader`, `Utf8XmlWriter`, `ScrubbedBuf`, XInclude) | `corexml-core` |
| Read-only flat row-arena DOM (`XmlDocument`) or mutable `XmlDocumentNode` | `corexml-dom` |
| Fastest zero-reflection typed XML serialization (`#[derive(XmlSerialize, XmlDeserialize)]`) | `corexml-serialization = { version = "0.1", features = ["derive"] }` |
| Static security policy auditing (`cargo-corexml-audit`, `--fix`, SARIF) | `corexml-lint` |
| Streaming Exc-C14N / C14N 1.0 & 1.1 canonicalization | `corexml-c14n` |
| XMLDSig 1.1, XML Encryption 1.1, X.509/CRL trust, Post-Quantum (`post-quantum`), or FIPS (`fips`) | `corexml-crypto` |
| Streaming HTTP XML & AES-256-GCM disk-spooled MTOM/XOP (`streaming-mtom`) | `corexml-http` |
| Axum XML extractors, RFC 9457 `ProblemXml`, or FHIR R4 XML↔JSON HTTP bridge | `corexml-axum` |
| SOAP 1.2 typed pipeline, WS-Addressing, WS-Security, WS-Trust, XUA, or SwA/MTOM | `corexml-soap` |
| Streaming XML↔JSON & FHIR R4 Directory transcoding | `corexml-json` |
| Streaming W3C XSD 1.0 schema compilation & validation | `corexml-schema` |
| Bounded W3C XPath 2.0 (opt-in 3.1 subset) queries | `corexml-xpath2` |

Opt-in **Preview Platform & Protocol Companions** (17 crates) and **Preview Domain Vertical Companions** (22 crates) are listed with support expectations in [PACKAGES.md](PACKAGES.md#package-tiers).

## 1. Add Dependencies

```toml
[dependencies]
corexml-core = "0.1"
corexml-dom = "0.1"
corexml-serialization = { version = "0.1", features = ["derive"] }
```

*(Before `0.1.0` is published to crates.io, point to a local checkout with `path = "../corexml-rs/crates/<crate>"`.)*

## 2. Your First Tier-1 Derived Contract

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

Element namespaces default to empty (`""`); specify `namespace = "..."` explicitly on qualified child fields (matching C# `CoreXml` `DIV-09`). `to_xml_bytes` returns a `ScrubbedBuf` that wipes its heap allocation on `Drop`.

## 3. Low-Level Streaming & Row-Arena DOM

```rust
use corexml_core::{Utf8TokenReader, Utf8XmlReaderOptions, XmlToken};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

let xml = br#"<order xmlns="urn:shop"><item id="7">A &amp; B</item></order>"#;

// Zero-copy token scan:
let mut reader = Utf8TokenReader::new(xml, Utf8XmlReaderOptions::default())?;
while let Some(tok) = reader.read_token()? {
    if let XmlToken::StartElement { local_name, .. } = tok {
        println!("element: {local_name}");
    }
}

// Flat 28-byte row-arena read-only DOM:
let doc = XmlDocument::parse(xml, XmlDocumentOptions::default())?;
if let Some(item) = doc.root().first_child_element("item", "urn:shop") {
    println!("item {}: {}", item.attribute("id", "").unwrap_or(""), item.inner_text().as_str());
}
```

## 4. Static Security Auditing (`corexml-lint`)

Run `cargo-corexml-audit` in CI to catch weakened quotas, DTD opt-ins, legacy crypto URIs, or disabled buffer zeroing before deployment:

```bash
cargo run -p corexml-lint -- --deny-warnings src/
cargo run -p corexml-lint -- --format sarif src/ > corexml-audit.sarif
```

## 5. Where to Go Next

- [Documentation Hub](README.md) — full index of guides and all 52 crate READMEs.
- [Runnable Samples](../samples/README.md) — 6 copy-pasteable binaries verified in CI.
- [Migration Guide](MIGRATION.md) — Before/After patterns for `quick-xml`, `roxmltree`/`uppsala`, `serde-xml-rs`, and `bergshamra`.
- [Feature Map & Guide](FEATURES.md) — 3-tier engine ladder, contracts, DOM, streaming, and limits.
- [XML Cryptography & SOAP Security](CRYPTOGRAPHY.md) — XMLDSig 1.1, XMLEnc 1.1, Post-Quantum ML-DSA/ML-KEM, FIPS, and X.509 trust.
- [Conformance & Differential Parity](CONFORMANCE.md) — W3C 20130923, `DIV-01`–`DIV-10`, and C#↔Rust 72/72 diff oracle.
- [Benchmarks Overview](BENCHMARKS.md) — measured Rust vs. C# `CoreXml 0.3.0`, `quick-xml`, and `libxml2` numbers.
