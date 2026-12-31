# CoreXml Rust Static Security Analyzers & Rule Mapping (`CXMLG001`–`CXML9009`)

This document maps all **156** diagnostic IDs from C# [`CoreXml.Analyzers`](https://github.com/ChaseDRedmon/CoreXml) into their Rust enforcement layer in `corexml-rs`:

1. **`corexml-derive`** — Compile-time proc-macro diagnostics verified by `trybuild` (`CXMLG006`, `CXMLG007`, `CXMLG010`, `CXMLG011`).
2. **`corexml-lint` (`cargo-corexml-audit`)** — 39 AST security policy rules (`CXML1001`–`CXML9009`, including all 9 crypto lifecycle governance rules) with safe `--fix` autofixes, `--enable-pq-hints`, `--format sarif`, `--min-severity`, and inline `// corexml-lint: allow(CXMLxxxx)` suppressions.
3. **Rust compiler / borrow checker / `Drop` / `clippy.toml` / `#[must_use]`** — Rules enforced unconditionally by Rust's type system and workspace lint gates (disposal, escaping views, zero-on-reuse, zero-`unsafe`, banned `Vec::clear`/`from_utf8_lossy`).
4. **.NET / BCL-specific (N/A in Rust)** — Rules specific to `System.Xml` migration, Roslyn source-generator contexts, ASP.NET Core / CoreWCF middleware registration, or `ArrayPool<T>`.

---

## CLI Usage (`cargo-corexml-audit`)

```bash
# Audit production code and fail on any warning or error
cargo run -p corexml-lint -- --deny-warnings src/

# Enable opt-in post-quantum / PQ-transition preset hints (CXML9008)
cargo run -p corexml-lint -- --enable-pq-hints src/

# Apply safe mechanical fail-closed autofixes (boolean opt-outs)
cargo run -p corexml-lint -- --fix src/

# Emit SARIF 2.1.0 for GitHub Code Scanning
cargo run -p corexml-lint -- --format sarif src/ > corexml-audit.sarif

# Suppress an intentional opt-in inline or on the preceding line
// corexml-lint: allow(CXML5012)
let profile = WsSecuritySoapProfile { allow_soap11: true, ..WsSecuritySoapProfile::soap12_signed_v1() };
```

---

## Complete 156-Rule Mapping Table

### 1. Source Generation / Derive Diagnostics (`CXMLG001`–`CXMLG011`, 11 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXMLG006` | **`corexml-derive`** (compile error) | Ambiguous duplicate XML wire name on enum variants (`#[xml(choice)]`, union, polymorphic). |
| `CXMLG007` | **`corexml-derive`** (compile error) | Invalid `#[xml(polymorphic)]` / `#[xml(choice)]` placement, conflicts, empty enums, missing discriminator. |
| `CXMLG010` | **`corexml-derive`** (compile error) | Invalid XML wire NCName on `root`, `rename`, `item`, `prefix`, or `discriminator`. |
| `CXMLG011` | **`corexml-derive`** (compile error) | Duplicate struct field wire names, duplicate singleton `text`/`any_element`/`any_attr`/`xmlns`, non-`Vec` catch-alls, invalid wildcard attrs. |
| `CXMLG001`–`CXMLG005`, `CXMLG008`–`CXMLG009` | .NET Roslyn SourceGen N/A | Rust `#[derive(XmlSerialize, XmlDeserialize)]` does not use `XmlSerializerContext` partial classes or reflection fallback modes. |

### 2. Core Options, Lifetime, Memory Safety & Quotas (`CXML1001`–`CXML1015`, 15 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML1001` | **`corexml-lint`** (Error) | Zero core resource quota (`max_depth: 0`, `max_document_bytes: 0`, etc.). |
| `CXML1004` | **`corexml-lint`** (Error, `--fix`) | `allow_dtd: true`, `allow_uri_schemes: true`, `allow_internal_subset: true`, `enable_dtd_infoset_for_unparsed_entities: true`. |
| `CXML1006` | **`corexml-lint`** (Warning, `--fix`) | Weakened strictness guards (`validate_names`, `prevent_breakouts`, `reject_processing_instructions`, `reject_duplicate_elements`, `reject_duplicate_ids`, `strict_xsi_nil`, `allow_non_finite*`). |
| `CXML1013` | **`corexml-lint`** (Warning) | Excessive or `MAX` depth, document/body/output byte, element, row, or XPath step quotas. |
| `CXML1014` | **`corexml-lint`** (Warning, `--fix`) | `zero_buffers_on_drop: false` opt-out. |
| `CXML1015` | **`corexml-lint`** (Info) | Materializing an unzeroed copy (`.as_slice().to_vec()` / `.as_str().to_owned()`) out of `ScrubbedBuf` / `ScrubbedString`. |
| `CXML1002`, `CXML1007`–`CXML1010` | **Rust type system / borrow checker** | Immutable `&Options`, deterministic `Drop` on `ScrubbedBuf`/`XmlDocument`, lifetime-checked `XmlElementView<'doc>`, `Utf8XmlWriter::finish(self)` consuming ownership, `#![forbid(unsafe_code)]`. |
| `CXML1003`, `CXML1005`, `CXML1011`–`CXML1012` | .NET N/A | .NET `IAsyncEnumerable`, `System.Xml.Serialization` attributes, and NativeAOT converter factories. |

### 3. Core Performance, SourceGen Companions & BCL Migration (`CXML2001`–`CXML3014`, 27 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML2005` | **`clippy.toml` (`disallowed-methods`)** | Bans `String::from_utf8_lossy` and unchecked UTF-8 conversions. |
| `CXML2001`–`CXML2004`, `CXML2006`–`CXML2010`, `CXML2050`–`CXML2055` | Rust / .NET N/A | `corexml-derive` is always zero-reflection Tier-1 by default; no `XmlSerializerContext`, `CultureInfo`, or `Utf16` string tags. |
| `CXML3001`–`CXML3014` | .NET BCL N/A | Migration rules for `System.Xml` / `DataContractSerializer`. |

### 4. HTTP, Axum/AspNetCore, JSON & Zstd Compression (`CXML4001`–`CXML4066`, 29 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML4001` | **`corexml-lint`** (Warning, `--fix`) | `allow_legacy_single_byte_charsets: true` on HTTP XML parsing. |
| `CXML4041` | **`corexml-lint`** (Warning, `--fix`) | `reject_duplicate_json_keys: false` on XML↔JSON transcoding. |
| `CXML4060` | **`corexml-lint`** (Warning) | Unbounded `max_decompressed_bytes: *::MAX` or `max_zip_compression_ratio: f64::INFINITY`. |
| `CXML4065` | **`corexml-lint`** (Warning) | Excessive Zstandard `max_window_log2 > 27`. |
| `CXML4006`, `CXML4061`–`CXML4062`, `CXML4064` | **Rust `Drop` & `#[must_use]`** | Deterministic resource cleanup, consuming `.finish()`, and `#[must_use]` `Result` checks. |
| `CXML4002`–`CXML4005`, `CXML4007`–`CXML4040`, `CXML4042`–`CXML4045`, `CXML4063`, `CXML4066` | .NET / ASP.NET Core N/A | ASP.NET Core MVC formatters, `CancellationToken`, Newtonsoft.Json, and `XmlSerializerContext`. |

### 5. SOAP / CoreWCF & WS-Security (`CXML5001`–`CXML5016`, 14 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML5001` | **`corexml-lint`** (Warning, `--fix`) | Legacy SOAP RPC/Encoded binding enabled (`allow_rpc_encoded: true`). |
| `CXML5012` | **`corexml-lint`** (Warning, `--fix`) | `allow_soap11: true` or excessive `max_clock_skew_seconds > 900`. |
| `CXML5013` | **`corexml-lint`** (Warning) | Missing shared replay protection (`replay_cache: None`). |
| `CXML5014` | **`corexml-lint`** (Warning, `--fix`) | `require_signature: false` or SOAP 1.1 with `bsp11_compliance: false`. |
| `CXML5010`, `CXML5011`, `CXML5015` | **Rust type-state & `Drop`** | `corexml_soap::pipeline::AuthenticatedSoapRequest` enforces pre-dispatch security ordering at compile time (`pub(crate)` constructor); `Drop` wipes buffers. |
| `CXML5002`–`CXML5007`, `CXML5016` | .NET CoreWCF N/A | CoreWCF `[OperationContract]` / `UseServiceModel()` integration. |

### 6. XML Cryptography & Lifecycle Governance (`CXML6001`–`CXML6010`, `CXML9001`–`CXML9009`, 19 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML6003` | **`corexml-lint`** (Warning, `--fix`) | Weakened reference selectors (`allow_detached_reference`, `allow_detached_cipher_reference`, `allow_whole_document_reference`). |
| `CXML6004` | **`corexml-lint`** (Error) | Zero `XmlSecurityLimits` (`max_references: 0`, `max_certificates_in_key_info: 0`, etc.). |
| `CXML6010` | **`corexml-lint`** (Warning) | Materializing verified/decrypted XML plaintext (`VerifiedXmlSelection`, `DecryptedXmlResult`) into an unzeroed `Vec<u8>`/`String` without `ScrubbedBuf`/`Zeroizing`. |
| `CXML6001`–`CXML6002` | **Rust `Drop` & `VerifiedXmlSelection`** | Zeroized verified/decrypted buffers on drop; `VerifiedXmlSelection` exposes only the authenticated subtree bytes. |
| `CXML9001` | **`corexml-lint`** (Warning) | Deprecated Stage-2 / legacy profile constructors (`soap11_bsp11_signed_v1`, `saml2_tefca_enveloped`, `soap_multi_reference`, `aes256_gcm_rsa_oaep_sha256_v1`, `modern_v1`, etc.) or omitted explicit profile defaults on SAML2/XUA/WS-Security options. |
| `CXML9002` | **`corexml-lint`** (Warning) | Classical RSA key floor below `3072` bits (`minimum_rsa_key_size_bits`) or NIST P-256 (`EcCurve::P256`). |
| `CXML9003` | **`corexml-lint`** (Warning, `--fix`) | Deprecated SHA-1 (`allow_legacy_sha1_bit_rot_check: true`, `RsaSha1`, `Sha1`) or Stage-2 classical algorithm enums (`Aes128Gcm`, `EcdsaP256Sha256`, `EcdhEsHkdfSha256*`, `RsaOaepSha256Mgf1Sha256`). |
| `CXML9004` | **`corexml-lint`** (Warning) | `use corexml_crypto_legacy::...` outside the quarantined crate. |
| `CXML9005` | **`corexml-lint`** (Info) | Prefer `RSA-PSS` (`RsaPssSha384`/`512`) or `ECDSA P-384+` over `RSASSA-PKCS1-v1_5` (`RsaSha256`/`384`/`512`). |
| `CXML9006` | **`corexml-lint`** (Warning) | Unauthenticated legacy AES-CBC (`LegacyCbcAlgorithm`, `Aes128Cbc`, `Aes256Cbc`, `TripleDesCbc`, `legacy_aes256_cbc_rsa15_encryption`, `with_legacy_aes_cbc_rsa15`) used without an enclosing `ensure_outer_signature_if_unauthenticated(...)` call. |
| `CXML9007` | **`corexml-lint`** (Warning) | Stage-4 deprecated legacy cryptography API scheduled for removal from `corexml-crypto-legacy` (e.g. `carequality_aes256_cbc_rsa15_encryption`). |
| `CXML9008` | **`corexml-lint`** (Info, opt-in via `--enable-pq-hints`) | Post-quantum or PQ/strict-classical transition preset available for active classical presets (`strict_classical_enveloped`, `classical_strong_v1`, `soap12_signed_v1`, etc.). |
| `CXML9009` | **`corexml-lint`** (Error) | Banned SHA-1 / CBC / RSA-1.5 / RSA-OAEP-MGF1P / XPath1 / XSLT URI string literals outside `corexml-crypto-legacy`. |
| `CXML6005`–`CXML6009` | .NET / advisory N/A | Legacy .NET `SignedXml` / `EncryptedXml` migration hints. |

### 7. XPath, Schema, Schematron & RELAX NG (`CXML7001`–`CXML7024`, 20 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML7008` | **`corexml-lint`** (Warning, `--fix`) | `validate_id_constraints: false`, `enforce_upa: Some(false)`. |
| `CXML7014` | **`corexml-lint`** (Warning, `--fix`) | `validate_schematron: false`, or `"xslt2"` / `"xslt3"` `query_binding`. |
| `CXML7022` | **`corexml-lint`** (Warning) | Unbounded `max_active_derivative_states`, `max_ast_depth`, or `max_assertions_evaluated` (`MAX`). |
| `CXML7003`, `CXML7007`, `CXML7013`, `CXML7023` | **Rust lifetimes & `#[must_use]`** | Borrowed XPath views cannot escape their `XmlDocument`; validation results are `#[must_use]`. |
| `CXML7001`–`CXML7002`, `CXML7004`–`CXML7006`, `CXML7009`–`CXML7011`, `CXML7015`–`CXML7016`, `CXML7020`–`CXML7021`, `CXML7024` | .NET / caching advisory N/A | BCL XPath/XSD/XSLT migration and caching hints. |

### 8. Containers, SVG, Trivia, Catalogs, Linking, Messaging & Verticals (`CXML8001`–`CXML8203`, 23 rules)

| Rule IDs | Enforcement in `corexml-rs` | Notes |
| --- | --- | --- |
| `CXML8001` | **`corexml-lint`** (Warning, `--fix`) | Unsafe ZIP/OPC opt-ins (`allow_external_relationships`, `allow_nested_archives`, `allow_interleaved_parts`). |
| `CXML8010` | **`corexml-lint`** (Warning, `--fix`) | Weakened SVG sanitizer (`allow_data_raster_images: true`, `max_use_depth: MAX`, `max_use_expansions: MAX`). |
| `CXML8020` | **`corexml-lint`** (Warning) | Dynamic non-literal input passed to `write_raw_xml(...)`. |
| `CXML8030` | **`corexml-lint`** (Warning, `--fix`) | External network link opt-in (`allow_external_network_links: true`). |
| `CXML8100` | **`corexml-lint`** (Error) | Synthetic test helpers (`create_synthetic_timestamp_token`, `create_synthetic_crl_der`, `create_synthetic_ocsp_response_der`) outside tests. |
| `CXML8102` | **`corexml-lint`** (Warning, `--fix`) | `require_success_status: false` on SAML 2.0 response verification. |
| `CXML8103` | **`corexml-lint`** (Warning, `--fix`) | `require_nrr_receipt: false` or `require_compression: false` on AS4. |
| `CXML8104` | **`corexml-lint`** (Warning, `--fix`) | Disabled ISO 20022 checks (`require_msg_def_idr_match`, `validate_character_set`, `validate_code_lists`, `validate_datetime_timezone`, `validate_decimals`). |
| `CXML8201` | **`corexml-lint`** (Warning, `--fix`) | Disabled vertical compliance checks (`validate_assembly_references`, `validate_content_documents`, `validate_accessibility_list196`). |
| `CXML8202` | **`corexml-lint`** (Warning, `--fix`) | Path-containment weakenings (`check_filesystem_symlinks: false`, `allow_file_refs: true`). |
| `CXML8002`–`CXML8005`, `CXML8011`, `CXML8021`–`CXML8022`, `CXML8031`–`CXML8032`, `CXML8101`, `CXML8105`, `CXML8200`, `CXML8203` | **Rust `#[must_use]` / .NET N/A** | Enforced by `#[must_use]` return values, consuming writers, or .NET BCL migration guidance. |
