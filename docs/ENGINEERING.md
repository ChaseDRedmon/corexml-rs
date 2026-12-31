# Local Engineering Workflow

Baseline: **Rust `1.100.1+` (Edition 2024)** across **53 workspace crates** (**52** publishable crates + `corexml-fuzz` with `publish = false`), plus three isolated companion workspaces excluded from the root `Cargo.lock` so dev/benchmark/example dependencies never pollute published crates:
- `benchmarks/` — reproducible performance suite (`corexml-benchmarks`)
- `samples/` — 6 runnable synthetic sample binaries
- `crates/corexml-fuzz/fuzz/` — nightly `libfuzzer-sys` workspace for all 28 fuzz targets

GitHub Issues and Milestones are the authoritative task tracker; [CONFORMANCE.md](CONFORMANCE.md) and [BENCHMARKS.md](BENCHMARKS.md) record conformance and performance evidence.

## 5-Layer Compile-Time & Supply-Chain Safety Gates

1. **Zero-`unsafe` & Rust `1.100.1` soundness lints:** Root `Cargo.toml` sets `unsafe_code = "forbid"`, `let_underscore_drop_guard = "deny"`, `invalid_runtime_symbol_definitions = "deny"`, `c_void_returns = "deny"`, `aligned_fields_in_packed = "deny"`, and `cargo::unused_dependencies = "warn"`, and every `crates/*/src/lib.rs` declares `#![forbid(unsafe_code)]`, verified in CI and `tools/verify-repo.py`.
2. **No panicking production code:** Workspace Clippy lints deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, and `disallowed_types`.
3. **Banned unzeroed / lossy APIs ([`clippy.toml`](../clippy.toml)):** Bans `Vec::clear`, `String::clear`, `String::from_utf8_lossy`, `from_utf8_unchecked`, and `mem::transmute`.
4. **Supply-chain policy ([`deny.toml`](../deny.toml) & [`.cargo/config.toml`](../.cargo/config.toml)):** Enforces OSI-permissive licenses, Cargo 1.100+ `min-publish-age = "7 days"` crates.io cooldown, and permanently bans `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, and `bergshamra`.
5. **Consumer security policy AST linter (`corexml-lint`):** Enforces 34 security/quota/crypto rules (`CXML1001`–`CXML9009`) via `cargo run -p corexml-lint -- --deny-warnings crates/`.

## Fuzzing & Kani Bounded Model Checking Runbook

See [`crates/corexml-fuzz/README.md`](../crates/corexml-fuzz/README.md) and [`.github/workflows/fuzz-and-kani.yml`](../.github/workflows/fuzz-and-kani.yml):

```bash
# Stable deterministic regression suite (all 28 targets, non-W3C synthetic seeds + mutations)
cargo test -p corexml-fuzz --release

# Nightly live libFuzzer across all 28 targets (ASan/UBSan)
cd crates/corexml-fuzz
for t in $(cargo +nightly fuzz list); do
  cargo +nightly fuzz run "$t" -- -max_total_time=60 -max_len=65536
done

# Kani bounded model checking (4 CI-fast proofs)
for h in \
  kani_scrubbed_buf_clear_empties_and_retains_capacity \
  kani_retry_state_defer_and_reset_never_panics \
  kani_admission_gate_concurrency_bound \
  kani_xml_security_limits_validate_invariant; do
  cargo kani -Z stubbing -p corexml-fuzz --harness "$h"
done
```

Latest verified local baseline: all **28** libFuzzer targets completed `4.1M+` live ASan/UBSan executions with `0` crashes/panics/findings, and `4/6` CI-fast Kani proofs passed (`VERIFICATION:- SUCCESSFUL`; 2 deeper CBMC harnesses hit the 120s unwind timeout with `0` counterexamples and remain covered by unit mirrors and libFuzzer).

## Cross-Language Differential Oracle (`CoreXml` C# <-> `corexml-rs` Rust)

When a local checkout of C# `CoreXml` (with `net10.0` assemblies built) is present, run:

```bash
./tools/diff-oracle/run-diff.sh
```

Expected output: `DIFF_ORACLE_ALL_OK (72/72 cases matched, 0 divergences)`. Never write into the C# `CoreXml` checkout.

## Release Provenance & crates.io Trusted Publishing

[`.github/workflows/release.yml`](../.github/workflows/release.yml) executes `workflow_dispatch`-only releases (`dry_run = true` by default while private):
- Runs `fmt`, `clippy`, `corexml-lint`, `docsrs` rustdoc, `cargo test --workspace`, and `tools/verify-repo.py --check-packages`.
- Emits Tier-0 `.crate` tarballs, `SHA256SUMS.txt`, and SLSA build provenance (`actions/attest-build-provenance@v2`).
- Authenticates via crates.io OIDC Trusted Publishing (`rust-lang/crates-io-auth-action@v1`) and publishes all 52 crates in graph-verified topological Tier 0–6 order (see [docs/ROADMAP.md](ROADMAP.md#release-010--corehie-rs-cutover-checklist)).
