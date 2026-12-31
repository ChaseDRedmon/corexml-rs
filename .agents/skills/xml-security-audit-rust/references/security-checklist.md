# Rust XML (`corexml-rs` & Healthcare Interop) Deep Security Audit Checklist

Use this reference alongside [SKILL.md](../SKILL.md) during code-level security audits of `corexml-rs`, `corehie-rs`, and any Rust XML/SOAP/SAML/MTOM/FHIR crate.

## 1. BOM, UTF-8 / UTF-16 / UTF-32, and Character Encoding Hygiene

- **BOM Sniffing and Multi-BOM Smuggling:**
  - Verify UTF-32 LE (`FF FE 00 00`) is checked before UTF-16 LE (`FF FE`) so 4-byte BOMs are never misclassified as UTF-16 LE plus NUL.
  - Reject duplicate leading BOMs (`EF BB BF EF BB BF`, e.g. `CXML_HTTP_DUPLICATE_BOM`) and interior `U+FEFF` inside names, tags, or whitespace rather than silently stripping them.
  - Verify parity across `&[u8]`, `Read`, `AsyncRead` / `Stream`, and `axum::body::Body` entry points when a leading `U+FEFF` is present or split across 1-byte chunks (`EF | BB | BF`).
- **Transport vs. Wire vs. Prolog Encoding Conflicts:**
  - Check reconciliation across HTTP `Content-Type` (`charset=...`), wire BOM, and `<?xml version="1.0" encoding="..."?>` (enforcing fail-closed policy such as `CXML_HTTP_BOM_DECL_CONFLICT`). Reject conflicting declarations (e.g., UTF-16LE/BE BOM paired with `encoding="utf-8"`, or legacy/EBCDIC/UTF-7 encodings) to prevent WAF/parser differentials.
- **Malformed UTF-8 / UTF-16 and Surrogates:**
  - Confirm overlong UTF-8 sequences (`0xC0 0xBC` for `<`, `0xC0 0xAF` for `/`, `0xC0 0x80` for NUL), code points above `U+10FFFF`, truncated sequences, and invalid continuation bytes hard-fail with typed errors rather than substituting `U+FFFD` (`String::from_utf8_lossy` banned via `clippy.toml`).
  - Confirm malformed byte sequences cannot trap streaming/chunked decoders or scanning loops in zero-progress infinite loops (CWE-835).
  - Reject UTF-8-encoded surrogate halves (`ED A0 80`..`ED BF BF` / CESU-8 / WTF-8) and unpaired UTF-16 surrogates (`0xD800`..`0xDFFF`); verify valid surrogate pairs split across chunk boundaries decode accurately.
- **Numeric Character References (NCRs) and XML 1.0 vs. 1.1 Drift:**
  - Check NCR parsing for `u32`/`u64` wrap-around (`&#4294967361;` overflowing to valid ASCII), signed/negative hex bugs, and leading-zero padding DoS (`&#000...065;`) that overflows fixed token buffers or burns CPU.
  - Confirm XML 1.0 (4e/5e) rejects all C0 controls (`0x00`–`0x1F` except `0x09`, `0x0A`, `0x0D`) both raw and via NCRs, plus `U+FFFE`/`U+FFFF`.
  - Where opt-in XML 1.1 is supported, confirm `&#x1;`–`&#x1F;` are permitted only as character references, `&#x0;` and raw C0 bytes remain strictly rejected, and XML 1.1 rules never bleed into XML 1.0 mode.
  - Verify line-ending normalization (`\r\n`, lone `\r`, and XML 1.1 `U+0085` NEL / `U+2028` LS) and attribute-value normalization distinguishing literal `\r`/`\n`/`\t` (normalized to `0x20`) from `&#xD;`/`&#xA;`/`&#x9;` (preserved).

## 2. XML Structure, DTD / XXE, Quotas, Panic-Freedom & Algorithmic Complexity

- **Fail-Closed DTD and External Resource Controls:**
  - Verify `allow_dtd` defaults to `false` (`XmlProcessingFailureKind::DtdProhibited`) on primary readers (`Utf8TokenReader`, `Utf8XmlReader`) and every secondary pass (DOM, C14N, XMLDSig, XMLEnc, XSD, Schematron, RELAX NG, XPath 1/2, SOAP, SAML 2.0, AS4, XAdES, JSON/FHIR bridge, OPC/ZIP).
  - Confirm external DTDs and external entities remain refused even when opt-in DTD parsing is enabled, unless an explicit bounded catalog/directory-jailed resolver is supplied.
  - Audit `corexml-dtd-infoset`, `corexml-catalogs`, `corexml-linking` (XLink/XPointer), XInclude, WSDL, ZIP/OPC, and SAML metadata resolvers for `../` path traversal, symlink escapes (`CXML8202`), redirect following, and SSRF (`CXML8030`).
- **Panic-Freedom and Checked Arithmetic:**
  - Confirm `#![forbid(unsafe_code)]` and workspace denials of `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`, `clippy::todo`, and `clippy::dbg_macro` hold across all library crates.
  - Audit every length addition, offset calculation, Base64 decoded-length estimate, and chunk-size check for integer overflow (`checked_add` / `checked_mul` / `saturating_*`) and direct slice indexing (`buf[i]` / `buf[a..b]` -> `.get(...)`).
- **Bounded Quotas and Amplification Defense:**
  - Confirm `max_depth`, `max_document_bytes`, `max_attributes_per_element`, `max_namespace_declarations`, `max_rows`, `max_entities`, and all 14 `XmlSecurityLimits` apply identically across `&[u8]`, `Read`, and 1-byte chunked `Stream` inputs.
  - Check recursive paths (DOM, XPath, XSD, RELAX NG, nested `EncryptedData`, derive deserializers) for stack exhaustion before `max_depth` triggers; prefer explicit heap stacks or strict depth guards.
  - Audit dense tiny-element amplification (`<a/><a/>...`) and untrusted size hints (`Content-Length`, ZIP uncompressed size, `Vec::with_capacity(untrusted_len)`) that can trigger OOM before bytes arrive.
- **Hash-Flooding and Regex ReDoS:**
  - Audit hash maps/sets keyed by untrusted XML names, attributes, prefixes, or IDs to ensure randomized SipHash (`std::collections::HashMap` / `HashSet`) or `BTreeMap` rather than non-randomized `FxHashMap`/FNV.
  - Audit regexes in XSD `xs:pattern`, Schematron, and vertical validators for bounded NFA/DFA execution and absence of catastrophic backtracking.

## 3. Writer-Side Sanitization, Derive Codegen & Cross-Format Bridges

- **Delimiter Breakouts in `Utf8XmlWriter` / `corexml-trivia`:**
  - Verify CDATA writes reject or safely split `]]>` (into `]]]]><![CDATA[>`) to prevent CDATA breakout injection.
  - Verify comment writes reject `--` and trailing `-`, and processing instruction writes reject `?>` and invalid targets (including `xml` case variants).
  - Verify programmatic element names, attribute names, prefixes, and namespace URIs are validated against whitespace, `=`, quotes, `<`, `>`, and control characters; flag dynamic non-literal input to `write_raw_xml` (`CXML8020`).
  - Verify built-in XML entities (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`) cannot be shadowed and text escaping never double-escapes.
- **Sanitizers and Cross-Format Bridges:**
  - Audit `corexml-svg-sanitizer` for fail-closed element/attribute allowlisting, URI scheme filtering (`javascript:`, `data:`, control/whitespace obfuscation), CSS style/url injection, `<foreignObject>`/`<use>` DAG cycles & expansion caps (`CXML8010`), namespace confusion (MathML/XHTML/XLink), and re-parse idempotency.
  - Audit `corexml-json` and `corexml-axum` FHIR R4 bridges for NUL-byte (`&#0;` / `\u0000`) smuggling, duplicate JSON key differentials (`CXML4041`), lossless decimal scale preservation, and XHTML narrative sanitization/well-formedness.

## 4. Serializer, Deserializer, Derive Macro & Scalar Semantics

- **Proc-Macro Derive (`corexml-derive`) & `corexml-serde`:**
  - Audit `#[xml(polymorphic)]` / `xsi:type` discriminators for closed, compile-time allowlists with zero arbitrary type instantiation.
  - Verify Tier-1 (`#[derive(XmlSerialize, XmlDeserialize)]`), Tier-2 sessions, and Tier-3 `serde` bridge enforce consistent defaults, quotas, `xsi:nil`, namespace matching, and duplicate-element/duplicate-attribute rejection (no first-wins vs. last-wins authorization differentials).
  - Check attribute matching for unprefixed vs. namespaced attributes (`attr.ns.is_none()` checks so `evil:id` or `ns:nil` cannot spoof `id` or `xsi:nil`).
  - Check `z:Id` / `z:Ref` object-reference graphs for cycles and deep chains.
- **Unicode, Casing & Pathological Scalars:**
  - Audit identifier/header comparisons for ASCII case folding (`eq_ignore_ascii_case`) rather than locale-sensitive conversions; check NFC vs. NFD differentials and invisible/BiDi control characters (`U+200B`, `U+00AD`, `U+202E`) in security tokens.
  - Audit scalar codecs for extreme float/decimal exponents (`1e99999999`), non-RFC 8259 `NaN`/`Infinity` leaking across XML↔JSON (`CXML1006`), strict `xs:dateTime`/duration bounds (year `0000`, out-of-range fields, invalid timezone offsets, leap seconds), and `xs:base64Binary` non-canonical trailing padding bits and pre-quota allocation.

## 5. Heartbleed-Style Over-Reads, Scratch Buffers, `unsafe`/`ReadBuf` Seams & Zeroization

- **Length-Trust and Stale-Tail Over-Reads (CWE-125 / NIST SP 800-53 SC-4):**
  - Check every framing, MTOM/XOP, Zstandard, ZIP/OPC, Base64, HTTP body, and binary-span read to confirm wire-declared lengths are verified against actual received bytes (`declared_len <= available_bytes`) and hard caps before slicing, allocating, or copying.
  - Audit every reused scratch buffer (`Vec<u8>::clear()`, `BytesMut::clear()`/`advance`/`split_to`/`try_reclaim()`, fixed `[u8; N]`, `thread_local! RefCell<Vec<u8>>`, arena slices, `BufReader`/`BufWriter`, compression contexts) to confirm slicing uses exact `bytes_read` / tracked length and never leaks stale bytes in `len..capacity`.
  - Verify `ScrubbedBuf` / `ScrubbedString` / `ScrubbedBufPool` / `Zeroizing` are used for sensitive XML, PHI, SAML assertions, decrypted payloads, and keys; verify `grow_scrubbed` wipes old backing slabs on reallocation growth, and `core::mem::DropGuard` (`scrub_slice_guard` / `scrub_buf_guard` / `scrub_string_guard`) scrubs partial writes on early `?` error exits.
  - Flag unzeroed copies materialized from scrubbed buffers (`CXML1015`) or verified/decrypted crypto outputs (`CXML6010`); prefer borrowing via `.as_slice()`/`.as_str()`, streaming via `corexml_http::ScrubbedBody`, or wrapping in `ScrubbedBuf::from_vec(...)` / `Zeroizing::new(...)`.
  - Verify encrypted spill files (`corexml-http` streaming MTOM, `corexml-as4` spill storage) enforce `0o600` permissions, chunk-sequence AAD binding, and explicit zero-overwrite + flush before unlink on `Drop`.
- **`unsafe` Seams (Workspace & Transitive) and SIMD Scanning:**
  - Confirm zero `unsafe` across all workspace crates (`#![forbid(unsafe_code)]`).
  - When auditing transitive dependencies or FFI/buffer boundaries, scrutinize `BytesMut::chunk_mut()`, `advance_mut(n)`, `tokio::io::ReadBuf::assume_init(n)`, `Vec::set_len(n)`, `MaybeUninit::assume_init`, `std::str::from_utf8_unchecked`, and `mem::transmute` for uninitialized memory exposure or unsound length promotion on partial reads/errors.
  - Audit SIMD/fast-path scanners (`corexml-core/src/scan.rs`) for off-by-one scalar tail loops and fast paths that could skip `0x00`–`0x1F`, `0x7F`, or invalid UTF-8 (`>= 0x80`) inside text, attributes, comments, or CDATA.

## 6. Cryptographic Binding, Rolling Policies, Transport Residency & Supply Chain

- **C14N, XMLDSig 1.1, XMLEnc 1.1 & Rolling Deprecation (`corexml-crypto`, `corexml-crypto-legacy`):**
  - Confirm Exc-C14N / Inclusive C14N 1.0 / C14N 1.1 idempotency (`C14N(C14N(x)) == C14N(x)`), `InclusiveNamespaces PrefixList`, >256 B XML declaration handling, and BMP/supplementary code-point attribute ordering.
  - Audit parser-to-consumer binding against XML Signature Wrapping (XSW1–XSW8): cross-attribute uniqueness across `ID`/`Id`/`wsu:Id`/`xml:id`, strict NCName validation, `max_ids_in_document`, and ensuring downstream deserializers consume ONLY `VerifiedXmlSelection::primary_target_xml_utf8()`.
  - Confirm permanent core bans (`SHA-1`, `MD5`, `RSA-SHA1`, `HMAC-SHA1`, `AES-CBC`, `3DES-CBC`, `RSA-1.5`, `RSA-OAEP-MGF1P`, XPath 1.0, XSLT, `ds:RetrievalMethod`, external URIs, DTDs) and zero global mutable algorithm registry (`XmlCryptoProviderSet` is strictly per-profile).
  - Verify `corexml-crypto-legacy` routes enforce `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(...)` (`CXML9006`), constant-time ISO 10126 padding validation, and uniform `CXML_SEC_DECRYPTION_FAILED` oracle masking.
  - Verify `X509ChainTrustPolicy` fail-closed custom roots, anti-SSRF local anchor gating, per-call validity & CRL freshness on LRU leaf-cache hits (never caching untrusted/revoked leaves), and NIST ECDSA P1363 signature lengths (`64`/`96`/`132` bytes).
  - Verify unified `XmlReplayCache` / `XmlAsyncReplayCache` / `BoundedXmlReplayCache` SHA-256 hashed keys across SOAP, SAML 2.0, and AS4, plus constant-time `Available-Dictionary` matching in `corexml-compression`.
- **Transport Residency, Telemetry, Error Scrubbing & Supply Chain:**
  - Verify a single cryptographic root (`aws-lc-rs`, with `fips` -> `aws-lc-fips-sys` and `post-quantum` fail-closed when disabled) and zero `openssl-sys` / `native-tls` / `ring` in runtime dependency trees.
  - For HTTP/TLS services: verify BCP 195 mTLS (0-RTT disabled), `HeaderValue::set_sensitive(true)` on Authorization/assertion/token headers (preventing HTTP/2 HPACK dynamic-table residency), bounded connection lifetimes/idle timeouts, and zero-on-free global allocator consideration at the binary host layer.
  - Verify `XmlSecurityTelemetry` (`corexml.security`) and `FhirDirectoryTelemetry` (`corexml.fhir_bridge`) emit strictly low-cardinality non-PHI metadata (query-stripped paths, SHA-256 hashed replay keys, `signer_thumbprint_sha256: None` on failure).
  - Verify untrusted wire values are never interpolated into error/fault strings and `CoreXmlConfig::include_detailed_error_messages` defaults to `false`.
  - Verify `deny.toml` (`cargo deny check`), `.cargo/config.toml` (`min-publish-age`), and `corexml-lint` (`CXML1001`–`CXML9009`, 39 rules) pass cleanly.

## 7. Quick Read-Only Static Audit Commands (`corexml-rs`)

Run from the repository root to surface high-signal audit targets quickly:

```bash
# 1. Zero-unsafe, panic-freedom & disallowed buffer-clearing scans in crates/
rg -n '\bunsafe\b|from_utf8_unchecked|set_len\(|assume_init|transmute' crates/*/src/
rg -n '\.unwrap\(|\.expect\(|panic!\(|todo!\(|unimplemented!\(' crates/*/src/
rg -n 'from_utf8_lossy|\.clear\(\)' crates/*/src/

# 2. Untrusted capacity pre-allocation & non-randomized hash maps
rg -n 'with_capacity\(|FxHashMap|FxHashSet|FnvHashMap|HashMap::with_hasher' crates/*/src/

# 3. Secondary reader/DOM/crypto option instantiations (check fail-closed defaults)
rg -n 'allow_dtd:\s*true|zero_buffers_on_drop:\s*false|replay_cache:\s*None' crates/*/src/

# 4. Clippy strict lints, consumer security linter & docsrs check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p corexml-lint -- --deny-warnings crates/
cargo run -p corexml-lint -- --deny-warnings samples/
cargo run -p corexml-lint -- --enable-pq-hints crates/

# 5. Supply chain, crypto root & feature-matrix verification
cargo tree --edges normal | rg -i 'openssl|native-tls|ring|quick-xml|uppsala|bergshamra'
cargo check -p corexml-crypto --features post-quantum
python3 tools/verify-repo.py --check-packages
cargo deny check
```
