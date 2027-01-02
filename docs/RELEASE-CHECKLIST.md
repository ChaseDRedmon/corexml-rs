# `corexml-rs` Pre-Deployment & Release Checklist

Use this checklist before cutting any `corexml-rs` release (`0.1.0` or `1.0.0+`). Every stage is command-backed and maps to actual repository gates across all **53 workspace crates** (**52** publishable crates across **13 Core Tier**, **17 Preview Platform & Protocol Companion**, and **22 Preview Domain Vertical Companion** crates, plus `corexml-fuzz` with `publish = false`), `samples/`, and `benchmarks/`.

> **Scope note:** Do not conflate source review, debug/release compilation, unit tests, standalone non-unified feature builds, external crate packaging, and downstream consumption. Each stage below produces distinct evidence. Never bump workspace versions, push tags, close release milestones, or trigger live crates.io publishing without explicit release approval.

---

## 1. Pre-Flight Hygiene, Milestone & Invariant Audit

- [ ] **Working tree & release branch clean:** Confirm `git status --short` is empty, `main` is synced with `origin/main` (`git rev-list --left-right --count HEAD...origin/main` returns `0 0`), and all targeted GitHub milestone issues are closed or linked (`Closes #...`).
- [ ] **Core architecture, zero-`unsafe` & supply-chain invariants:**
  - `#![forbid(unsafe_code)]` present in every `crates/*/src/lib.rs`, with zero `unsafe` blocks/items in `crates/*/src/`.
  - Workspace clippy lints active (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `dbg_macro`, `disallowed_methods`, `disallowed_types`, `let_underscore_drop_guard`, `invalid_runtime_symbol_definitions`, `c_void_returns`, `aligned_fields_in_packed`, `unused_dependencies`) backed by [`clippy.toml`](../clippy.toml) and [`deny.toml`](../deny.toml).
  - Zero `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, or `bergshamra` anywhere in the normal dependency tree.
  - Zero `serde` dependency by default in `corexml-serialization` and `corexml-http --no-default-features --features streaming-mtom` (`serde` is strictly opt-in via `feature = "serde"`).
  ```bash
  python3 -I -B tools/verify-repo.py
  cargo tree --edges normal | grep -Eq '\b(openssl|openssl-sys|native-tls|quick-xml|uppsala|bergshamra)\b' && exit 1 || echo SUPPLY_CHAIN_CLEAN
  cargo tree -p corexml-serialization --edges normal | grep -Eq '\bserde\b' && exit 1 || echo SERIALIZATION_ZERO_SERDE_OK
  cargo tree -p corexml-http --no-default-features --features streaming-mtom --edges normal | grep -Eq '\bserde\b' && exit 1 || echo HTTP_STREAMING_ZERO_SERDE_OK
  ```
- [ ] **Advisory & license audit** (locally when `cargo-deny` / `cargo-audit` are installed, and enforced in CI's `supply-chain` job):
  ```bash
  cargo deny check
  cargo audit
  ```
- [ ] **Toolchain & MSRV parity check:** Confirm `rustc --version` and `cargo --version` meet or exceed `workspace.package.rust-version` (`1.100.1`, Edition `2024`), and that `.cargo/config.toml` keeps `[registries.crates-io] min-publish-age = "7 days"` intact for normal development and CI.

---

## 2. Multi-Target Builds (`Debug` & `Release`), Format, Clippy, Lint & Rustdoc (`0` Warnings / `0` Errors)

All 53 workspace crates, non-unified default-feature crates, optional `serde` feature builds, `samples/`, and `benchmarks/` must build and lint with **`0` warnings** and **`0` errors**:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p corexml-serialization -p corexml-http -p corexml-axum -p corexml-compression --all-targets -- -D warnings
cargo clippy -p corexml-serialization -p corexml-http -p corexml-axum --all-targets --features serde -- -D warnings
cargo build --workspace --release
cargo run -q -p corexml-lint -- --deny-warnings crates/
cargo run -q -p corexml-lint -- --deny-warnings samples/
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc -p corexml-serialization -p corexml-http -p corexml-axum --features serde --no-deps
```

- [ ] `Debug` (`clippy`, `corexml-lint`, `rustdoc` default + `--features serde`): 0 warnings, 0 errors.
- [ ] `Release` (`cargo build --workspace --release`): 0 warnings, 0 errors.

---

## 3. Unit, Companion, Opt-In `serde`, Post-Quantum & FIPS Feature-Matrix Tests

- [ ] **Full 53-crate workspace suite:**
  ```bash
  cargo test --workspace
  ```
- [ ] **Standalone non-unified zero-`serde` crate tests** (prevents Cargo workspace feature unification with `corexml-fuzz`'s `serde` feature from masking missing `#[cfg(feature = "serde")]` gates; also exercises all 6 `trybuild` compile-fail `CXMLG*` derive diagnostics):
  ```bash
  cargo test -p corexml-serialization
  cargo test -p corexml-http
  cargo test -p corexml-axum
  cargo test -p corexml-compression
  ```
- [ ] **Opt-in `serde` bridge test suite:**
  ```bash
  cargo test -p corexml-serialization -p corexml-http -p corexml-axum --features serde
  ```
- [ ] **All 9 post-quantum crates (`ML-DSA` / `ML-KEM`):**
  ```bash
  cargo test \
    -p corexml-as4 -p corexml-asic -p corexml-crypto -p corexml-einvoicing \
    -p corexml-epub -p corexml-imf -p corexml-iso20022 -p corexml-saml2 -p corexml-soap \
    --features post-quantum
  ```
- [ ] **All 13 FIPS 140-3 crates (`aws-lc-fips-sys`; requires `cmake` + `go`) & no-default HTTP check:**
  ```bash
  cargo check -p corexml-http --no-default-features
  cargo check --workspace --features \
    corexml-as4/fips,corexml-asic/fips,corexml-compression/fips,corexml-crypto/fips,corexml-crypto-legacy/fips,corexml-einvoicing/fips,corexml-epub/fips,corexml-http/fips,corexml-imf/fips,corexml-iso20022/fips,corexml-saml2/fips,corexml-soap/fips,corexml-xades/fips
  ```

---

## 4. Integration, Web/SOAP, Real-World Interop, C#↔Rust Oracle & 6 Runnable Samples E2E

- [ ] **All 6 runnable `samples/` format, lint, and execute cleanly in `--release`:**
  ```bash
  (cd samples && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && \
    for bin in corexml-basic-derive corexml-streaming corexml-axum-http corexml-soap-ws-security corexml-crypto-and-verticals corexml-validation; do \
      cargo run -q --release -p "$bin"; \
    done)
  ```
- [ ] **Cross-language C# `CoreXml` (.NET 10) ↔ Rust `corexml-rs` differential oracle** (when local C# `CoreXml` assemblies are available; expect `DIFF_ORACLE_ALL_OK (72/72 cases matched, 0 divergences)`):
  ```bash
  ./tools/diff-oracle/run-diff.sh
  ```

---

## 5. Ephemeral W3C 20130923 XML 1.0/1.1 & DTD Infoset Conformance Corpus

The W3C XML Conformance Test Suite archive is **never** redistributed in Git or published `.crate` tarballs. Either reuse a pinned local read-only copy (verifying its SHA-256 first) or stage ephemerally in gitignored `corpus/w3c-20130923` and remove it immediately afterward:

- [ ] **Pinned local archive SHA-256 check** (when reusing an existing `original.zip`):
  ```bash
  echo "f9510b3532926e1b4c2e54855b021e4b8a66ec98a5337dcf4ff07e8a41968deb  /path/to/w3c-20130923/original.zip" | sha256sum -c -
  ```
- [ ] **Ephemeral fetch & full W3C 20130923 conformance run** (expect `divergences=0` across XML 1.0 4e/5e, XML 1.1, streaming/roundtrip parity, and DTD Infoset Second Canonical Form):
  ```bash
  mkdir -p corpus/w3c-20130923
  curl -fsSL https://www.w3.org/XML/Test/xmlts20130923.tar.gz | tar -xz -C corpus/w3c-20130923
  COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-core --test w3c_20130923_corpus -- --nocapture
  COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-dtd-infoset --test w3c_20130923_dtd_corpus -- --nocapture
  rm -rf corpus
  ```

---

## 6. Fuzzing, Physical Memory-Scrubbing & Kani Formal Verification Gate

- [ ] **Release fuzz-regression, proptest & physical `SpyAllocator` scrubbing canary suite:**
  ```bash
  cargo test -p corexml-fuzz --release
  ```
- [ ] **Nightly libFuzzer 28-target sweep** (required after parser, tokenizer, crypto, MTOM, container, or decompression changes; see [Engineering Workflow](ENGINEERING.md)):
  ```bash
  (cd crates/corexml-fuzz && for t in $(cargo +nightly fuzz list); do cargo +nightly fuzz run "$t" -- -max_total_time=15 -max_len=65536; done)
  ```
- [ ] **4 CI-fast Kani bounded model checking harnesses** (expect `VERIFICATION:- SUCCESSFUL` on all 4):
  ```bash
  for h in \
    kani_scrubbed_buf_clear_empties_and_retains_capacity \
    kani_retry_state_defer_and_reset_never_panics \
    kani_admission_gate_concurrency_bound \
    kani_xml_security_limits_validate_invariant; do
    cargo kani -Z stubbing -p corexml-fuzz --harness "$h"
  done
  ```

---

## 7. 52-Crate Packaging, Dry-Run Bootstrap, Leak Hygiene & Downstream Consumers

- [ ] **Full 52-crate hygiene, README absolute-link check & package file-list audit:**
  ```bash
  python3 -I -B tools/verify-repo.py --check-packages
  ./tools/publish-initial.sh --dry-run
  ```
  Expect `REPO_VERIFY_ALL_OK (52 publishable crates, ...)` and `DRY_RUN_INITIAL_PUBLISH_OK (crates=52, version=...)`.
- [ ] **Tier 0 `.crate` tarball size & zero-leak verification** (confirm zero `w3c_20130923`, `corpus/`, `TRIBUTES.md`, or `assets/icon.png` leaks, and every tarball well under the `10 MiB` crates.io limit):
  ```bash
  cargo package -p corexml-core -p corexml-derive -p corexml-lint
  ls -lh target/package/*.crate
  for c in target/package/corexml-core-*.crate target/package/corexml-derive-*.crate target/package/corexml-lint-*.crate; do
    tar -tzf "$c" | grep -Eq 'w3c_20130923|corpus/|TRIBUTES\.md|assets/icon\.png' && exit 1 || true
  done
  ```
- [ ] **Downstream consumer compatibility:** Run `cargo check --workspace` (and `cargo test --workspace` for release candidates) in downstream `corehie-rs` and `qhins/rust-qhin`.

---

## 8. Benchmarks Verification & Performance Regression Check

- [ ] **Benchmark harness clippy & fixture correctness verification (no timings):**
  ```bash
  (cd benchmarks && cargo clippy --all-targets -- -D warnings && cargo run --release -- verify)
  ```
- [ ] **Full performance benchmark suite** (required after parser, tokenizer, serializer, DOM, or crypto hot-path changes):
  ```bash
  ./benchmarks/run-benchmarks.sh --all
  ```
- [ ] Record exact measured numbers, `rustc` version, and hardware baseline in [docs/BENCHMARKS.md](BENCHMARKS.md) and [README.md](../README.md) without extrapolating unmeasured scenarios.

---

## 9. Documentation, READMEs, Wiki & Release Notes Sync

- [ ] **Top-level docs updated for the release version:**
  - [README.md](../README.md) (version, highlights, Quick Start, performance table, crate counts)
  - [CHANGELOG.md](../CHANGELOG.md) (new `[X.Y.Z]` section with Added / Security / Performance / Fixed / Changed and linked issues)
  - [SECURITY.md](../SECURITY.md) (version reference and updated default security posture controls)
  - [CONTRIBUTING.md](../CONTRIBUTING.md) (toolchain/MSRV pin, test commands, coding standards)
- [ ] **Docs hub & guides updated:**
  - [docs/README.md](README.md), [docs/GETTING-STARTED.md](GETTING-STARTED.md), [docs/FEATURES.md](FEATURES.md), [docs/PACKAGES.md](PACKAGES.md), [docs/CONFORMANCE.md](CONFORMANCE.md), [docs/BENCHMARKS.md](BENCHMARKS.md), [docs/ENGINEERING.md](ENGINEERING.md), [docs/MIGRATION.md](MIGRATION.md), [docs/CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), [docs/REGULATED-HARDENING.md](REGULATED-HARDENING.md), [docs/analyzers.md](analyzers.md), [docs/ROADMAP.md](ROADMAP.md), and [samples/README.md](../samples/README.md).
- [ ] **Packed `crates/*/README.md` hygiene:** Zero relative Markdown links (only `https://`, `http://`, `mailto:`, or `#anchor`), verified automatically by `tools/verify-repo.py`.
- [ ] **GitHub Wiki sync (when enabled):**
  1. Check repository wiki status: `gh api repos/ChaseDRedmon/corexml-rs --jq '{has_wiki, default_branch}'`.
  2. If the wiki is initialized (`git ls-remote git@github.com:ChaseDRedmon/corexml-rs.wiki.git` returns refs), clone to a temporary directory outside the checkout, sync Home / Getting Started / Migration / Security / Benchmarks / Release summary pages to match `docs/` and `README.md`, review `git diff`, push to `corexml-rs.wiki.git`, and remove the temporary clone.
  3. If the wiki has not been initialized yet in GitHub UI, note it in the release summary or initialize the Home page first if desired.

---

## 10. Final Release Cut & Post-Release Verification (Explicit Approval Required)

> **STOP:** Execute this stage **only** after explicit user approval to make the repository public, bump versions, push tags, or publish crates.

### A. Initial `0.1.0` Bootstrap (Brand-New Crates — One-Time)

Crates.io OIDC Trusted Publishing only binds to crates that **already exist**, so initial `0.1.0` publication of all 52 crates must be bootstrapped via [`tools/publish-initial.sh`](../tools/publish-initial.sh):

1. **Make `ChaseDRedmon/corexml-rs` Public & verify full CI matrix:**
   - Flip repository visibility to **Public** so every crate's `repository` and `README.md` links resolve on crates.io and docs.rs.
   - Enable `push:` / `pull_request:` triggers in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) and verify all CI jobs pass green (including `supply-chain` with `cargo-deny` + `rustsec/audit-check` and `cross-platform-sanity` on `windows-latest` + `macos-latest`).
2. **Verify crates.io account & create temporary scoped token:**
   - Confirm your email address is verified on crates.io.
   - Create a short-lived API token with scopes `publish-new` + `publish-update` scoped to pattern `corexml-*`.
3. **Run resumable initial bootstrap (`Tiers 0–6`):**
   - `tools/publish-initial.sh` exports `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` to override `.cargo/config.toml`'s 7-day `min-publish-age` cooldown for freshly published workspace tiers, checks the crates.io sparse index to skip already-published crates, and retries `429` rate limits automatically (default new-crate limit: burst of 5 then 1 every 10 minutes ≈ **8–8.5 hours** unattended, or **15–25 minutes** with a temporary `help@crates.io` burst lift).
   - Write logs outside the repo (e.g. `/tmp/publish-corexml-0.1.0.log`) so `git status` stays clean for `cargo publish`:
     ```bash
     read -rsp "crates.io token: " CARGO_REGISTRY_TOKEN && echo && export CARGO_REGISTRY_TOKEN
     ./tools/publish-initial.sh 2>&1 | tee /tmp/publish-corexml-0.1.0.log
     ```
4. **Bind OIDC Trusted Publishing & revoke bootstrap token:**
   - Create the `crates-io` GitHub Environment in `ChaseDRedmon/corexml-rs` Settings.
   - Bind all 52 crates on crates.io to Trusted Publishing (`ChaseDRedmon/corexml-rs`, workflow `release.yml`, environment `crates-io`).
   - **Immediately revoke** the temporary `corexml-*` bootstrap token on crates.io.

### B. Subsequent Releases (`0.1.1`, `0.2.0`, `1.0.0+` via OIDC Trusted Publishing)

1. Bump `workspace.package.version` and internal workspace dependency versions in root `Cargo.toml`, update `CHANGELOG.md`, and wait for `ci.yml` on `main` to pass 100%.
2. Dispatch [`.github/workflows/release.yml`](../.github/workflows/release.yml) with `dry_run = true` first and verify `DRY_RUN_TIERS_OK` across both publish batch jobs (`22 + 20 + 10 = 52` crates).
3. Create and push annotated tag `vX.Y.Z` on the verified `main` commit (or dispatch `release.yml` with `dry_run = false` and `create_github_release = true`) and monitor all 4 jobs:
   - `pre-release-verify`: fmt, clippy, `corexml-lint`, rustdoc, workspace tests, `verify-repo.py --check-packages`, Tier 0 `.crate` tarballs + `SHA256SUMS.txt`, and SLSA build provenance attestations (`actions/attest-build-provenance`).
   - `publish-crates-io-batch-1`: tokenless OIDC Trusted Publishing (`rust-lang/crates-io-auth-action@v1`) for Tiers 0–2 (`22` crates — within crates.io's 30-publish burst) via [`tools/publish-tiers.sh`](../tools/publish-tiers.sh) with `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`, sparse-index idempotent skips, and automatic `429` retry-after waits.
   - `publish-crates-io-batch-2`: sequential job publishing Tiers 3–4 (`20` crates) with a fresh OIDC token, then minting a fresh OIDC token for Tiers 5–6 (`10` crates) so 1-per-minute sustained rate-limit waits never hit the 30-minute OIDC token expiration.
   - `draft-github-release`: Draft-first GitHub Release with Tier 0 `.crate` artifacts and `SHA256SUMS.txt`.

### C. Post-Release Hygiene

- [ ] Spot-check SLSA provenance attestations on Tier 0 tarballs with `gh attestation verify target/package/corexml-core-*.crate --repo ChaseDRedmon/corexml-rs`.
- [ ] Finalize and publish the GitHub Release notes matching `CHANGELOG.md` (no inaccurate certification or blanket parity claims).
- [ ] Close any remaining milestone issues and close the GitHub Milestone.
- [ ] When ready to publish downstream `corehie-rs`, flip local `path = "../corexml-rs/crates/..."` dependencies in `corehie-rs/Cargo.toml` to the published `corexml-*` version.
