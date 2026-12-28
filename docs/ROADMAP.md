# corexml-rs Roadmap

Reference implementation: `/home/chase/Coding/CSharp/Personal/Libraries/CoreXml`.

## M0 — Workspace & Compile-Time Safety Gates (Complete)
- Cargo workspace (`resolver = "3"`, Edition 2024, MSRV 1.95, MIT).
- `unsafe_code = "forbid"`, `indexing_slicing = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `disallowed_methods = "deny"`.
- `clippy.toml` banning unzeroed `Vec::clear`, `String::clear`, `String::from_utf8_lossy`, `from_utf8_unchecked`, and `mem::transmute`.
- Foundational types across `corexml-core`, `corexml-dom`, `corexml-c14n`, `corexml-crypto`, and `corexml-fuzz`.

## M1 — `corexml-core` Streaming Reader & Writer
- XML 1.0 (4th & 5th Edition) and strict UTF-8 / BOM-conflict validation.
- Streaming `Utf8XmlReader` (fail-closed `allow_dtd = false`, bounded depth/name/attribute/namespace quotas, expanded-name duplicate attribute rejection, NCR overflow + leading-zero rejection).
- Breakout-safe `Utf8XmlWriter` (CDATA `]]>`, comment `--`, PI `?>`, XML Name validation).
- W3C 20130923 1,126-case conformance harness referencing `/home/chase/Coding/CSharp/Personal/Libraries/CoreXml/corpus/w3c-20130923/xmlconf` plus `DIV-01`–`DIV-10` tests.

## M2 — `corexml-dom` Read-Only Row Arena
- Flat 28-byte preorder `Row` arena `XmlDocument` mirroring C# `CoreXml.Dom.XmlDocument`.
- `DefaultMaxRows = 1_048_576`, `Zeroizing` backing storage, strict `xml:id` indexing, and duplicate ID rejection.

## M3 — `corexml-c14n` Streaming Canonicalization
- Streaming UTF-8 Exc-C14N 1.0 (`PrefixList`, with/without comments) and Inclusive C14N 1.0/1.1 directly into a sink/hasher.
- `max_expanded_canonical_bytes` enforcement and `C14N(C14N(x)) == C14N(x)` property tests.

## M4 — `corexml-crypto` XMLDSig 1.1 & Anti-XSW
- RSA-SHA256/384/512, RSA-PSS, ECDSA P-256/384/521 via `aws-lc-rs` (with `fips` feature and pluggable `XmlDigestSigner`).
- Full 14-limit `XmlSecurityLimits` enforcement + bounded `XmlSecurityAdmissionGate`.
- Anti-XSW `VerifiedXmlSelection` backed by scrubbed buffers.
- Permanent rejection of SHA-1, MD5, AES-CBC, RSA-PKCS1-v1_5, legacy XPath 1.0 transform, XSLT, external URIs, `ds:RetrievalMethod`, and DTDs.

## M5 — `corexml-fuzz` & `tefca-rs` Integration
- `cargo-fuzz` libFuzzer targets + Kani bounded model checking proofs.
- Integrate Phase 1 crates into `tefca-rs`, removing `quick-xml`, `uppsala` DOM, and `bergshamra`.

## M6 — Phase 2 (`corexml-schema` & `corexml-serde`)
- `corexml-schema`: bounded XSD 1.0 validator replacing `uppsala::XsdValidator` in `tefca-ccda`.
- `corexml-serde`: hardened FHIR R4 XML codec replacing `quick-xml` in `helios-serde` / `tefca-directory`.
