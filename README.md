# corexml-rs

Zero-`unsafe`, zero-on-reuse, fail-closed Rust XML engine ported from `CoreXml` for high-trust healthcare and enterprise systems (HIPAA / HITRUST / NIST SP 800-53 SC-4).

## Workspace Crates (Phase 1)

| Crate | Purpose |
| --- | --- |
| `corexml-core` | Scrubbed buffers (`ScrubbedBuf`/`ScrubbedString`), XML 1.0/1.1 options, privacy-safe errors, and strict character/UTF-8 validators (M1: streaming `Utf8XmlReader` & breakout-safe `Utf8XmlWriter`). |
| `corexml-dom` | Read-only flat preorder row-arena `XmlDocument` options and `NodeId` handles (M2: full 28-byte row arena, `xml:id`, and duplicate-ID enforcement). |
| `corexml-c14n` | Exclusive C14N 1.0 (`PrefixList`, comments/no-comments) and Inclusive C14N 1.0/1.1 options and prefix validation (M3: streaming canonicalizer). |
| `corexml-crypto` | Exact 14-limit `XmlSecurityLimits`, privacy-safe `XmlSecurityError`, algorithm security tiers, and `aws-lc-rs` FIPS support (M4: XMLDSig 1.1 & anti-XSW `VerifiedXmlSelection`). |
| `corexml-fuzz` | `publish = false` fuzz/property-testing workspace crate (M5: libFuzzer targets & Kani proofs). |

## Full 8-Phase Porting Scope (All 51 CoreXml Packages)

- **Phase 0 (M0 — Done):** Workspace foundation, `clippy.toml` banned APIs, and Phase 1 crate skeletons.
- **Phase 1 (M1–M5):** Streaming `Utf8XmlReader`/`Utf8XmlWriter`, 28-byte preorder row DOM, streaming Exc-C14N/C14N 1.1, XMLDSig 1.1 + anti-XSW, fuzzing, and `tefca-rs` Cutover #1 (removes `bergshamra` & `uppsala` DOM).
- **Phase 2 (M6–M8):** XPath 1.0, XSD 1.0, OASIS Catalogs 1.1, `corexml-derive`/`corexml-serde`, and `corexml-json` FHIR R4 XML↔JSON (`tefca-rs` Cutover #2 — removes `uppsala` & `quick-xml` 100%).
- **Phase 3 (M9–M11):** ISO Schematron, XPath 2.0/3.1 (pure-Rust C-CDA R2.1 Schematron), RELAX NG/NVDL, and opt-in catalog-jailed DTD Infoset.
- **Phase 4 (M12–M14):** XML Encryption 1.1, Post-Quantum `ML-DSA`/`ML-KEM`, quarantined `corexml-crypto-legacy`, XAdES, SAML 2.0, AS4, WS-RM, WSDL 1.1/2.0, and `corexml-http`/`corexml-axum`.
- **Phase 5 (M15–M16):** ZIP/OPC, ASiC, Zstandard compression, lossless Trivia, XLink/XPointer, SVG sanitizer, and consumer security lint pack (`corexml-lint`).
- **Phases 6–7 (M17–M18):** All 22 remaining finance, government, legal, tax, publishing, aerospace, industrial, geospatial, media, and developer-tooling crates.

See [`docs/ROADMAP.md`](docs/ROADMAP.md) for the full milestone and C#-to-Rust package mapping.

## Compile-Time Safety Gates

Every crate inherits workspace lints denying `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, and `disallowed_types` backed by `clippy.toml`.

## Conformance Corpus Policy

External conformance test suites (including the W3C 20130923 XML Conformance Test Suite, OASIS, and IHE corpora) are **never** redistributed, committed to git, embedded via `include_bytes!`/`include_str!`, or packaged into published crates.

- Local runs supply a path via `COREXML_W3C_CORPUS_ROOT` (e.g., pointing to a local `w3c-20130923/xmlconf` checkout); tests skip cleanly when unset or absent.
- CI/CD pipelines fetch external corpora ephemerally into a gitignored `corpus/` directory for verification and discard them afterward.
- `corexml-core` explicitly excludes `tests/w3c_20130923_corpus.rs` and `corpus/**` from crates.io tarballs.

## Documentation

- [Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [MIT License (`LICENSE`)](LICENSE)
