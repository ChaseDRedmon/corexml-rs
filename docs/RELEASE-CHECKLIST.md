# `corexml-rs` Pre-Deployment & Release Checklist

Use this checklist before cutting any `corexml-rs` release (`0.1.0` or `1.0.0+`). Every stage is command-backed across all **53 workspace crates** (**52** publishable crates + `corexml-fuzz`), `samples/`, and `benchmarks/`.

> **Scope note:** Never bump workspace versions, push tags, close release issues, or trigger live crates.io publishing without explicit release approval.

---

## 1. Pre-Flight Hygiene & Invariant Audit

- [ ] **Working tree & branch clean:** `git status --short` is clean and rebased onto `main`.
- [ ] **Zero-`unsafe` & supply-chain invariants:**
  ```bash
  python3 -I -B tools/verify-repo.py
  cargo tree --edges normal | grep -Eq '\b(openssl|openssl-sys|native-tls|quick-xml|uppsala|bergshamra)\b' && exit 1 || echo SUPPLY_CHAIN_CLEAN
  ```
- [ ] **Advisory & license audit** (when `cargo-deny` / `cargo-audit` are installed or in CI):
  ```bash
  cargo deny check
  cargo audit
  ```

## 2. Format, Clippy, Consumer Security Lint & Rustdoc (`0` Warnings)

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p corexml-lint -- --deny-warnings crates/
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps
```

## 3. Full Unit, Integration, Adversarial, Post-Quantum & FIPS Matrix

```bash
cargo test --workspace
cargo test -p corexml-fuzz --release

# All 9 post-quantum crates
cargo test \
  -p corexml-as4 -p corexml-asic -p corexml-crypto -p corexml-einvoicing \
  -p corexml-epub -p corexml-imf -p corexml-iso20022 -p corexml-saml2 -p corexml-soap \
  --features post-quantum

# All 13 FIPS crates (requires cmake + go)
cargo check --workspace --features \
  corexml-as4/fips,corexml-asic/fips,corexml-compression/fips,corexml-crypto/fips,corexml-crypto-legacy/fips,corexml-einvoicing/fips,corexml-epub/fips,corexml-http/fips,corexml-imf/fips,corexml-iso20022/fips,corexml-saml2/fips,corexml-soap/fips,corexml-xades/fips
```

## 4. Runnable Samples & Cross-Language Differential Oracle

```bash
(cd samples && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && \
  for bin in corexml-basic-derive corexml-streaming corexml-axum-http corexml-soap-ws-security corexml-crypto-and-verticals corexml-validation; do \
    cargo run --release -p "$bin"; \
  done)

# When local C# CoreXml net10.0 assemblies are available:
./tools/diff-oracle/run-diff.sh
```

## 5. Ephemeral W3C 20130923 XML Conformance Suite

```bash
mkdir -p corpus/w3c-20130923
curl -fsSL https://www.w3.org/XML/Test/xmlts20130923.tar.gz | tar -xz -C corpus/w3c-20130923
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-core --test w3c_20130923_corpus
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-dtd-infoset --test w3c_20130923_dtd_corpus
rm -rf corpus
```

## 6. Nightly libFuzzer & Kani Verification Gate

```bash
(cd crates/corexml-fuzz && for t in $(cargo +nightly fuzz list); do cargo +nightly fuzz run "$t" -- -max_total_time=15 -max_len=65536; done)
for h in kani_scrubbed_buf_clear_empties_and_retains_capacity kani_retry_state_defer_and_reset_never_panics kani_admission_gate_concurrency_bound kani_xml_security_limits_validate_invariant; do
  cargo kani -Z stubbing -p corexml-fuzz --harness "$h"
done
```

## 7. 52-Crate Packaging, README Link Hygiene & Corpus-Exclusion Audit

```bash
python3 -I -B tools/verify-repo.py --check-packages
cargo package --allow-dirty -p corexml-core -p corexml-derive -p corexml-lint
ls -lh target/package/*.crate
```

Confirm zero `w3c_20130923` / `corpus/` leaks, zero `TRIBUTES.md` / `assets/icon.png` leaks, zero relative Markdown links in any `crates/*/README.md`, and every tarball well under the `10 MiB` crates.io limit.

## 8. Benchmarks Verification & Regression Check

```bash
(cd benchmarks && cargo clippy --all-targets -- -D warnings && ./run-benchmarks.sh --verify)
# After parser/serializer/crypto hot-path changes:
./benchmarks/run-benchmarks.sh --all
```

## 9. Documentation, Changelog & Downstream Compatibility Sync

- [ ] Update `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/BENCHMARKS.md`, `docs/CRYPTOGRAPHY.md`, `docs/ROADMAP.md`, and affected `crates/*/README.md`.
- [ ] Run downstream `cargo test --workspace` on `corehie-rs` and `rust-qhin` against the release candidate.

## 10. Final Release Cut (Explicit Approval Required)

> **STOP:** Execute only after explicit user approval.

1. Ensure the repository is public and crates.io Trusted Publishing (OIDC) is configured for `.github/workflows/release.yml`.
2. Trigger `.github/workflows/release.yml` with `dry_run = true` first; verify `DRY_RUN_RELEASE_OK`.
3. Trigger `.github/workflows/release.yml` with `dry_run = false` (and `create_github_release = true` if desired) to publish all 52 crates in topological Tier 0–6 order with `SHA256SUMS.txt` and SLSA provenance attestations.
4. Once Tier 0–5 crates are live on crates.io, flip the 10 local `path = "../corexml-rs/crates/..."` entries in `corehie-rs/Cargo.toml` to published `0.1.0` versions.
