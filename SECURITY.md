# Security Policy

`corexml-rs` is a `#![forbid(unsafe_code)]`, zero-on-reuse, zero-on-drop Rust port of the security-critical core of `CoreXml`, engineered for regulated high-trust environments (HIPAA, HITRUST, NIST SP 800-53 SC-4).

## Default Security Posture

- **Zero `unsafe` code:** Enforced workspace-wide via `unsafe_code = "forbid"` in `Cargo.toml` and `#![forbid(unsafe_code)]` in every crate.
- **Compile-time banned APIs (`clippy.toml`):** Unzeroed `Vec::clear` and `String::clear`, `String::from_utf8_lossy` (`U+FFFD` substitution), `from_utf8_unchecked`, and `mem::transmute` fail `clippy -D warnings`. Indexing/slicing, `.unwrap()`, `.expect()`, `panic!`, and `todo!` are denied workspace-wide.
- **Object-reuse scrubbing (NIST SP 800-53 SC-4):** Scratch and payload buffers use `ScrubbedBuf` / `ScrubbedString` (`zeroize::Zeroizing` wrappers) performing a single-pass volatile wipe before clearing and on `Drop`.
- **Fail-closed XML defaults:** DTD processing is disabled by default (`allow_dtd = false`), external entities are never fetched, strict UTF-8 validation rejects BOM/encoding contradictions and XML 1.0 §2.2 illegal C0/NUL characters, and conservative depth/size/attribute/namespace quotas apply out of the box.
- **Hardened XML cryptography defaults:** `corexml-crypto` enforces all 14 `XmlSecurityLimits` bounds and permanently rejects SHA-1, MD5, AES-CBC, RSA-PKCS1-v1_5, legacy XPath 1.0 transform, XSLT, external URIs, `ds:RetrievalMethod`, and DTDs. Failures return constant, privacy-safe diagnostic codes with zero PHI or key material echoed.
