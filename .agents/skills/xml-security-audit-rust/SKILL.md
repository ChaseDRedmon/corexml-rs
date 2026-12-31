---
name: xml-security-audit-rust
description: >-
  Audit Rust XML serialization, streaming parsers, derive macros, MTOM/SOAP,
  XMLDSig/Exc-C14N, WS-Security, and SAML 2.0 crates (such as CoreXml-rs,
  tefca-rs, quick-xml, uppsala, and bergshamra stacks) for security bugs,
  UTF-8/BOM encoding flaws, writer injection, quota bypasses, Heartbleed-style
  buffer over-reads, scratch-buffer memory leaks, unsafe/ReadBuf seams,
  panic-DoS, and XSW vulnerabilities. Use when reviewing Rust XML or healthcare
  interoperability crates for security audits, PR reviews, or pre-release
  hardening.
---

# xml-security-audit-rust

Perform a deep, code-level security audit of Rust XML parser, serializer, cryptography, and messaging crates, targeting fail-closed parsing, UTF-8/BOM validation, writer sanitization, quota enforcement, panic-freedom, Heartbleed-style stale-tail and `ReadBuf` over-reads, memory zeroization, and cryptographic binding.

## When to Use

- Auditing Rust XML serializer/deserializer crates (`corexml-*`, `corexml-derive`, `corexml-http`, `corexml-crypto`, `corexml-soap`, `corexml-saml2`, `corehie-*`, `tefca-*`) or wrappers around `quick-xml`, `uppsala`, `bergshamra`, or `xml-sec`.
- Reviewing PRs that touch streaming byte parsers, `bytes::BytesMut`, `tokio::io::ReadBuf`, reusable `Vec<u8>` or `thread_local!` scratch buffers, `memchr`/SIMD scanning, `zeroize` cleanup, proc-macro derive codegen, or `unsafe` blocks (including transitive dependencies).
- Hunting for serializer/deserializer logic bugs, UTF-8/BOM/encoding differentials, writer breakouts, quota evasion, panic-DoS (`.unwrap()` / slice indexing / integer overflow), Heartbleed-style over-reads, XSW/SAML bypasses, or FIPS feature-gate leaks.
- Auditing cross-request memory residency across `hyper`/`h2`/`rustls` sockets, MTOM spools, and decompression buffers in regulated (PHI/HIPAA/TEFCA) services.

## Audit Workflow

1. **Map trust boundaries and dependency seams.** Inventory every untrusted input boundary (HTTP/`axum`/`tower` layers, `AsyncRead`/`Stream` adapters, MTOM multipart frames, XML readers, proc-macro deserializers, XMLDSig/SAML validators) and flag every crate boundary where defaults can drift (for example, an upstream XML crate silently skipping `Event::DocType` or defaulting `forbid_dtd: false`).
2. **Audit encoding, BOM, and character validation.** Inspect UTF-8 validation, BOM sniffing, XML prolog vs. HTTP `Content-Type` charset checks, NCR overflow/padding, and XML 1.0 vs. 1.1 control-character and line-ending rules against [references/security-checklist.md](references/security-checklist.md). Verify invalid bytes hard-fail with typed errors rather than lossy `String::from_utf8_lossy` (`U+FFFD`) substitution.
3. **Verify quotas, algorithmic complexity, and panic-freedom.** Check `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, checked arithmetic, slice-indexing safety, and bounded recursion/depth/attribute/namespace/byte/part quotas across both primary parsers and secondary passes (DOM, C14N, XMLDSig, XSD). Flag non-randomized hash maps (`FxHashMap`/FNV on untrusted keys), untrusted `Vec::with_capacity` pre-allocation, and Regex ReDoS.
4. **Inspect writer sanitization and serializer/derive semantics.** Check XML writers for CDATA (`]]>`) / comment (`--`, trailing `-`) / PI (`?>`) breakouts, dynamic name/URI validation, built-in entity shadowing, and NUL smuggling. Audit proc-macro derive or hand-coded deserializers for `xsi:type` allowlists, duplicate-element differentials, missing/unprefixed namespace attribute checks (`attr.ns.is_none()`), and scalar parsing traps.
5. **Hunt Heartbleed-style over-reads, scratch buffers, and `unsafe` seams.** Audit every reused buffer (`Vec<u8>::clear()`, `BytesMut::advance`/`split_to`/`try_reclaim()`, fixed `[u8; N]`, `thread_local! RefCell<Vec<u8>>`, arena slices, `BufReader`/`BufWriter`, compression contexts) for stale-tail slicing bugs, length-trust mismatches, and missing `Zeroizing` / `.zeroize()` scrubbing. Scrutinize any `unsafe` block in workspace or transitive crates for `BytesMut::chunk_mut()`, `advance_mut(n)`, `ReadBuf::assume_init(n)`, `Vec::set_len(n)`, `MaybeUninit`, and `from_utf8_unchecked` soundness.
6. **Audit cryptographic binding, transport residency, and supply chain.** Verify Exc-C14N idempotency, XMLDSig `NodeId` parser-to-consumer binding (XSW1–XSW8), explicit `rustcrypto` vs. `fips` (`aws-lc-rs`) mutual-exclusion `compile_error!`, BCP 195 mTLS (0-RTT disabled), `HeaderValue::set_sensitive(true)` for HTTP/2 HPACK tokens, bounded connection lifetimes, scrubbed `Display`/`Debug` error formatting, and `cargo-deny` advisory/license hygiene.
7. **Report findings by severity.** For each finding, provide:
   - **Severity** (`Critical`, `High`, `Medium`, `Low`, `Info`) and CWE / attack class.
   - **Exact crate, file path, and function/struct/macro location.**
   - **Concrete root cause** and theoretical failure or abuse scenario (focus on invariant violation, not weaponized exploit scripts).
   - **Minimal, idiomatic Rust fix** preserving zero-panic, fail-closed, and bounded-allocation invariants.
   - **Required verification:** unit, `proptest` (1-byte chunking), `trybuild` (type-state compile-fail), `cargo-fuzz`, or `kani` proof checks.

## Verification

- Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo run -p corexml-lint -- --deny-warnings crates/`, and FIPS / post-quantum feature-matrix builds (`--no-default-features --features fips`, `--features post-quantum`, and negative test for conflicting features where applicable).
- Run `cargo deny check` for advisories, yanked crates, and license compliance.
- Re-run deterministic fuzz-regression corpora, 1-byte chunk `proptest` suites, and `kani` bounded proofs for length/slice/bounds invariants.

## Gotchas

- **Do not fall for the Rust "safe by default" halo effect.** Safe Rust prevents out-of-bounds reads into unrelated allocations, but it does **not** prevent stale-tail cross-request leaks inside reused scratch buffers, parser differentials, panic-DoS from slicing/overflow, algorithmic complexity attacks, or fail-open defaults in upstream XML crates.
- `Vec::clear()` and `BytesMut::clear()` only reset length/cursors; previous request bytes remain intact in `len..capacity` and are never touched by a zero-on-free `#[global_allocator]` while the buffer stays alive.
- `Zeroizing<Vec<u8>>` does not scrub intermediate slabs abandoned during `Vec::realloc` growth (prefer `ScrubbedBuf::grow_scrubbed` / pre-sized buffers), nor does it scrub `hyper`/`h2`/`rustls` connection buffers while sockets remain open. Pair library-level `ScrubbedBuf` / `Zeroizing` with pre-sized buffers, bounded socket lifetimes, `set_sensitive(true)`, and a zero-on-free global allocator at the binary layer.
- Never allow `String::from_utf8_lossy` on security-relevant XML or cryptographic inputs; silent `U+FFFD` replacement breaks canonicalization determinism and opens differential smuggling.
