# Migrating to `corexml-rs`

This guide provides side-by-side **Before / After** patterns for migrating Rust services off `quick-xml`, `roxmltree`/`uppsala`, `serde-xml-rs`, and `bergshamra`/OpenSSL XMLDSig onto `corexml-rs` (`0.1.0`).

> **Scope note:** `corexml-rs` enforces fail-closed defaults (`allow_dtd = false`, bounded depth/size/attribute/namespace quotas, strict UTF-8 without `U+FFFD` lossy replacement, and `#![forbid(unsafe_code)]`). See [CONFORMANCE.md](CONFORMANCE.md#intentional-security--specification-divergences-div-01div-10) for intentional security divergences (`DIV-01`–`DIV-10`).

---

## 1. `quick-xml` → `corexml-core` (`Utf8TokenReader` / `Utf8XmlReader` / `Utf8XmlWriter`)

**Before (`quick-xml`):**

```rust
use quick_xml::events::Event;
use quick_xml::reader::Reader;

let mut reader = Reader::from_str(xml);
let mut buf = Vec::new();
loop {
    match reader.read_event_into(&mut buf) {
        Ok(Event::Start(e)) => { /* ... */ }
        Ok(Event::Eof) => break,
        Err(e) => return Err(e.into()),
        _ => {}
    }
    buf.clear(); // Leaves previous PHI/tokens sitting in heap capacity!
}
```

**After (`corexml-core` — Zero-Copy Borrowed Tokens + Bounded Quotas + Zero-on-Drop):**

```rust
use corexml_core::{Utf8TokenReader, Utf8XmlReaderOptions, XmlToken};

let opts = Utf8XmlReaderOptions::default(); // allow_dtd = false, max_depth = 64, max_document_bytes = 16 MiB
let mut reader = Utf8TokenReader::new(xml.as_bytes(), opts)?;
while let Some(tok) = reader.read_token()? {
    if let XmlToken::StartElement { local_name, .. } = tok {
        // Zero-copy &str slice; DTDs, invalid UTF-8, NUL/C0, and duplicate attrs fail closed.
    }
}
```

For namespace-resolved events with automatically unescaped text, use `Utf8XmlReader::new(bytes, opts)` and `reader.read_event()?` (text yields `ScrubbedString`, wiped on `Drop`). For writing, `Utf8XmlWriter::new(Utf8XmlWriterOptions::default())` automatically blocks CDATA (`]]>`), comment (`--`), and PI (`?>`) breakouts and returns a `ScrubbedBuf`.

---

## 2. `roxmltree` / `uppsala` → `corexml-dom` & `corexml-schema`

**Before (`roxmltree` / `uppsala`):**

```rust
let doc = roxmltree::Document::parse(xml)?;
let root = doc.root_element();
let id = root.attribute("id");
```

**After (`corexml-dom` — Flat 28-Byte Row Arena + Strict `xml:id` / Quotas):**

```rust
use corexml_dom::{XmlDocument, XmlDocumentOptions};

let doc = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default())?;
let root = doc.root();
let id = root.attribute("id", "");
let text = root.inner_text(); // ScrubbedString, wiped on Drop
```

For editable trees, use `corexml_dom::XmlDocumentNode::parse(...)` / `XmlElementNode`; for lossless formatting-preserving edits, use `corexml_trivia::XmlTriviaDocument` + `XmlSpanPatcher`; and for W3C XSD 1.0 validation (replacing `uppsala::XsdValidator`), use `corexml_schema::XmlCompiledSchema::compile_bytes(...)`.

---

## 3. `serde-xml-rs` / `quick-xml` Serde → `corexml-serialization` + `corexml-derive`

**Tier-1 Derive (Recommended — Fastest, Zero Reflection):**

```rust
use corexml_serialization::{XmlDeserialize, XmlSerializerOptions, XmlSerialize, from_xml_bytes, to_xml_bytes};

#[derive(Debug, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Patient", namespace = "urn:med")]
struct Patient {
    #[xml(attr, rename = "id")]
    id: String,
    #[xml(rename = "Name", namespace = "urn:med")]
    name: String,
}

let opts = XmlSerializerOptions::default();
let xml = to_xml_bytes(&patient, &opts)?;
let copy: Patient = from_xml_bytes(xml.as_slice(), &opts)?;
```

**Tier-3 `serde` Bridge (Drop-In for Existing `#[derive(Serialize, Deserialize)]` Types):**

```rust
use corexml_serialization::{XmlSerializerOptions, serde_from_xml_bytes, serde_to_xml_bytes};

let opts = XmlSerializerOptions {
    root_name: Some("Patient".to_owned()),
    ..XmlSerializerOptions::default()
};
let xml = serde_to_xml_bytes(&patient, &opts)?;
let copy: Patient = serde_from_xml_bytes(xml.as_slice(), &opts)?;
```

---

## 4. `bergshamra` / OpenSSL XMLDSig → `corexml-c14n` & `corexml-crypto`

Eliminate `bergshamra`, `uppsala`, and `openssl-sys` in favor of a single `aws-lc-rs` crypto root (with optional `fips` and `post-quantum` features) and anti-XSW `VerifiedXmlSelection`:

```rust
use corexml_crypto::{
    StaticPublicKeyTrustPolicy, XmlSignatureProfile, verify_xml_signature,
};

let verified = verify_xml_signature(
    signed_wire_xml,
    &XmlSignatureProfile::strict_classical_enveloped(),
    &trust_policy,
    None,
    None,
)?;

// SAFE: Deserialize ONLY from verified.primary_target_xml_utf8(), never raw untrusted wire bytes.
let target_utf8 = verified.primary_target_xml_utf8().ok_or("missing verified target")?;
```

If an external legacy partner strictly mandates `RSA-SHA1`, `SHA-1`, `AES-CBC`, or `RSA-1.5`, isolate that boundary inside opt-in `corexml-crypto-legacy` so modern routes never downgrade.

---

## 5. Automated Security Auditing (`corexml-lint`)

Run `cargo-corexml-audit` across your workspace to enforce fail-closed options, strict crypto profiles, and safe quotas:

```bash
cargo run -p corexml-lint -- --deny-warnings src/
cargo run -p corexml-lint -- --fix src/
cargo run -p corexml-lint -- --format sarif src/ > corexml-audit.sarif
```

See [docs/analyzers.md](analyzers.md) for the complete 156-rule taxonomy (`CXMLG001`–`CXML9009`).
