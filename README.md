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

## Planned Phase 2 Crates

- `corexml-schema` — bounded XSD 1.0 subset (replaces `uppsala::XsdValidator`).
- `corexml-serde` — hardened FHIR R4 XML codec (replaces `quick-xml` / `helios-serde` XML path).

## Compile-Time Safety Gates

Every crate inherits workspace lints denying `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, and `disallowed_types` backed by `clippy.toml`.

## Documentation

- [Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [MIT License (`LICENSE`)](LICENSE)
