# XML Conformance Status & Compatibility Boundaries

`corexml-rs` implements **XML 1.0 (Fourth & Fifth Editions)** and **XML 1.1 / Namespaces 1.1** entirely in `#![forbid(unsafe_code)]` Rust with zero third-party XML parser dependencies (`deny.toml` bans `quick-xml`, `uppsala`, and `bergshamra`).

## Current Automated Conformance & Parity Coverage

- **Workspace Test Suite (`cargo test --workspace`):** **461 passing workspace tests** (+ **49 passing opt-in `--features serde` tests**), **0 failures** (`1` ignored W3C corpus test when `COREXML_W3C_CORPUS_ROOT` is unset) spanning all 53 crates, including 19 dedicated adversarial/boundary integration suites.
- **W3C 20130923 XML Conformance Test Suite (ephemeral local/CI run):**
  - `corexml-core` (XML 1.0 5e, XML 1.0 4e, XML 1.1): **`divergences = 0`**, `3/3` XML 1.1 OUTPUT matches, `76/76` chunked streaming & roundtrip parity.
  - `corexml-dtd-infoset` (opt-in catalog-jailed DTD Infoset): **`divergences = 0`**, `227/227` Second Canonical Form exact matches (`xml11_exact = 3/3`).
- **Cross-Language Differential Oracle (`tools/diff-oracle/run-diff.sh`):** Compares C# `CoreXml` (.NET 10) vs. Rust `corexml-rs` across **72 synthetic non-W3C cases** spanning 12 domains (`xml_dom`, `exc_c14n`, `c14n11`, `xpath1`, `xpath2`, `xsd`, `schematron`, `relaxng`, `xml_to_json`, `svg_sanitize`, `iso20022`, `gpx`, `ttml`, `xbrl`, `ixbrl`): **`72/72 matched, 0 divergences`**.
- **Fuzzing & Kani Bounded Model Checking (`crates/corexml-fuzz`):** All **28 nightly libFuzzer targets** (`4.1M+` live ASan/UBSan executions, `0` crashes/panics/sanitizer findings) plus **6 Kani harnesses** (`4/6` CI-fast proofs `VERIFICATION:- SUCCESSFUL`; 2 deeper solver harnesses mirrored in unit tests and fuzzed).

These suites verify the documented profiles and bounded subsets below — they do not imply formal W3C/ISO/HIPAA/HITRUST certification.

## Ephemeral W3C 20130923 Corpus Reproduction

The W3C XML Conformance Test Suite (`xmlts20130923.tar.gz`) is **never** redistributed, committed to Git, embedded via `include_bytes!`/`include_str!`, or packaged into crates.io tarballs (`corexml-core`, `corexml-dtd-infoset`, and `corexml-schema` explicitly exclude corpus assets).

```bash
mkdir -p corpus/w3c-20130923
curl -fsSL https://www.w3.org/XML/Test/xmlts20130923.tar.gz | tar -xz -C corpus/w3c-20130923
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-core --test w3c_20130923_corpus
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-dtd-infoset --test w3c_20130923_dtd_corpus
rm -rf corpus
```

## Intentional Security & Specification Divergences (`DIV-01`–`DIV-10`)

Mirroring C# `CoreXml`, `corexml-rs` preserves these intentional security and specification divergences over permissive legacy XML parsers (never weaken them for legacy compatibility):

| ID | Permissive Legacy Behavior | `corexml-rs` Behavior | Rationale |
| --- | --- | --- | --- |
| **DIV-01** | DTD parsing enabled or silently skipped without failing closed. | `allow_dtd = false` by default across every reader, DOM, serializer, and protocol crate (`XmlProcessingFailureKind::DtdProhibited`). | Fail-closed XXE & DTD DoS defense. |
| **DIV-02** | Automatic network/file fetching of external DTD subsets or external entities. | External DTDs/entities are refused automatically; opt-in DTD Infoset is strictly isolated in catalog-jailed `corexml-dtd-infoset`. | Prevents SSRF & local file disclosure. |
| **DIV-03** | Mid-stream encoding switches when BOM contradicts `<?xml encoding="..."?>`. | Strict UTF-8/UTF-16/UTF-32 validation rejects BOM/declaration/HTTP-charset contradictions and overlong/surrogate sequences (zero `U+FFFD` lossy replacement). | Prevents Appendix F parser-differential smuggling. |
| **DIV-04** | Unbounded nesting depth, document size, or entity expansion by default. | Conservative bounded defaults (`max_depth = 64`, `max_document_bytes = 16 MiB`, `max_attributes_per_element = 256`, `max_namespace_declarations = 65_536`). | Out-of-the-box DoS resilience. |
| **DIV-05** | Emitting or accepting illegal XML 1.0 C0 controls (`&#x1;`) or NUL bytes. | Enforces XML 1.0 §2.2 character validity (and XML 1.1 C0 char-ref rules when opted in) on both read and write; blocks CDATA/comment/PI breakouts. | Prevents malformed XML injection. |
| **DIV-06** | Silent UTF-16 decoding in UTF-8 token APIs. | `Utf8TokenReader` / `Utf8XmlReader` are strictly UTF-8; use explicit transcoding/HTTP charset helpers for UTF-16/UTF-32 wire payloads. | Clear, zero-copy UTF-8 contract. |
| **DIV-07** | Stripping pure-whitespace element text content silently. | Preserves exact whitespace string values across Tier-1 derive, Tier-2 sessions, and DOM. | Lossless round-tripping. |
| **DIV-08** | Coercing `xsi:nil="true"` to `""` or ignoring child elements inside nil nodes. | Binds `xsi:nil="true"`/`"1"` to `None` on `Option<T>` and strictly rejects child elements or non-whitespace text inside nil elements (XML Schema §2.6.2). | Strict schema & null semantics. |
| **DIV-09** | Implicitly flowing root namespace onto unattributed child elements. | Child elements default to unqualified (`""`) unless explicitly annotated with `namespace = "..."`. | Explicit, unambiguous namespace contracts matching `CoreXml`. |
| **DIV-10** | Reusing heap buffers (`Vec::clear` / `String::clear`) with residual PHI/tokens. | `ScrubbedBuf` / `ScrubbedString` / `Zeroizing` wipe memory via `zeroize` on reuse and `Drop`; raw `clear()` is denied in `clippy.toml`. | NIST SP 800-53 SC-4 object-reuse hygiene. |
