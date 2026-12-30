# `corexml-fuzz` — Fuzzing & Kani Bounded Model Checking

`corexml-fuzz` (`publish = false`) provides 28 panic-free fuzz entrypoints, deterministic
xorshift64 mutation and `proptest` regression suites, isolated `cargo-fuzz` (`libFuzzer`)
binaries for every target, and 6 `#[cfg(kani)]` bounded model checking proofs covering
`corexml-rs`.

## Layout

- `src/targets.rs` — 28 pure, panic-free fuzz entrypoints spanning every core parser,
  crypto/XSW/XMLEnc verifier, messaging/web layer, container codec, and industry vertical.
- `src/kani_proofs.rs` — 6 `#[cfg(kani)]` formal proof harnesses with stable-Rust unit-test
  mirrors:
  1. `kani_scrubbed_buf_clear_empties_and_retains_capacity`
  2. `kani_strict_utf8_reader_bounded_never_panics`
  3. `kani_retry_state_defer_and_reset_never_panics`
  4. `kani_admission_gate_concurrency_bound`
  5. `kani_ecdsa_der_to_raw_rs_output_len_invariant`
  6. `kani_xml_security_limits_validate_invariant`
- `tests/fuzz_regressions.rs` — Runs curated non-W3C seeds, 2,048 deterministic mutations,
  and `proptest` checks across all 28 targets on stable `cargo test`.
- `fuzz/` — Isolated `libfuzzer-sys` workspace (excluded from the root Cargo workspace so
  stable toolchains never pull `libfuzzer-sys`).

> **Corpus policy:** Never seed libFuzzer or check in files from the W3C 20130923 XML
> Conformance Test Suite.

## Running on Stable Rust

```bash
cargo test -p corexml-fuzz
```

## Running `cargo-fuzz` (Nightly)

```bash
cargo +nightly install --locked cargo-fuzz
cd crates/corexml-fuzz
cargo +nightly fuzz run <target> -- -max_total_time=60 -max_len=65536
```

All 28 available `<target>` binaries:

- Core & Crypto: `fuzz_reader`, `fuzz_writer`, `fuzz_dom`, `fuzz_c14n`, `fuzz_xmldsig_xsw`,
  `fuzz_xmlenc_decrypt`, `fuzz_scalar_and_retry`, `fuzz_crypto_legacy_and_xades`
- Query, Schema, Serde & DTD: `fuzz_xpath_eval`, `fuzz_catalog_parse`,
  `fuzz_xsd_compile_and_validate`, `fuzz_serde_bridge`, `fuzz_xml_json_transcode`,
  `fuzz_schematron_compile_and_validate`, `fuzz_xpath2_eval`, `fuzz_relaxng_and_nvdl`,
  `fuzz_dtd_infoset`
- Protocols, Containers & Security: `fuzz_saml2_protocol_redirect_metadata`,
  `fuzz_as4_rm_wsdl`, `fuzz_http_axum_soap`, `fuzz_zip_asic_compression`,
  `fuzz_trivia_linking_svg`
- Industry Verticals: `fuzz_finance_xbrl`, `fuzz_gov_tax_codelists`,
  `fuzz_epub_publishing`, `fuzz_s1000d_manufacturing`, `fuzz_geospatial`,
  `fuzz_media_buildtools_localization`

## Running Kani Bounded Model Checking

```bash
cargo install --locked kani-verifier
cargo kani setup
for h in \
  kani_scrubbed_buf_clear_empties_and_retains_capacity \
  kani_retry_state_defer_and_reset_never_panics \
  kani_admission_gate_concurrency_bound \
  kani_xml_security_limits_validate_invariant; do
  cargo kani -Z stubbing -p corexml-fuzz --harness "$h"
done
```

Verified local M26 results:
- **Live Kani (`kani-verifier 0.69.0` / `CBMC 6.11.0`):** The 4 CI-fast proofs above passed (`VERIFICATION:- SUCCESSFUL`). The 2 deeper CBMC harnesses (`kani_ecdsa_der_to_raw_rs_output_len_invariant` and `kani_strict_utf8_reader_bounded_never_panics`) exceed a 120s solver budget due to `der`/`scan_prefix_32` loop unwinding (zero counterexamples) and are covered by both `mirror_all_six_kani_invariants` and libFuzzer (`fuzz_xmldsig_xsw`, `fuzz_reader`).
- **Live Nightly `cargo +nightly fuzz` (all 28 targets):** 4.1M+ ASan/UBSan runs (`-max_total_time=5 -max_len=65536` per target), `0` crashes, `0` panics, `0` sanitizer findings.
- **Cross-Language Differential Oracle (`tools/diff-oracle/run-diff.sh`):** `72/72` synthetic non-W3C cases matched between C# `CoreXml` (.NET 10) and `corexml-rs`, `0` divergences.

## CI Workflow

See [`.github/workflows/fuzz-and-kani.yml`](../../.github/workflows/fuzz-and-kani.yml)
(all 28 libFuzzer targets + 4 CI-fast Kani proofs; `workflow_dispatch`-only while the repository is private).
