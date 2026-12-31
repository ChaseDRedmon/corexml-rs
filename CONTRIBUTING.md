# Contributing to corexml-rs

Thank you for your interest in contributing to `corexml-rs`!

## Prerequisites

- **Rust `1.100.1+` (Edition 2024)** with `rustfmt` and `clippy` components installed (`rustup component add rustfmt clippy`).
- **Nightly toolchain + `cargo-fuzz`** only if running live libFuzzer targets (`crates/corexml-fuzz`).
- **`kani-verifier`** only if running Kani bounded model checking harnesses (`cargo kani -Z stubbing -p corexml-fuzz`).
- **`cmake` and `go`** only if building with `aws-lc-fips-sys` (`--features <crate>/fips`).
- **`.NET 10 SDK`** only if running the cross-language C# `CoreXml` <-> Rust `corexml-rs` differential oracle (`tools/diff-oracle/run-diff.sh`).

## Branching & Pull Requests

We follow **GitHub Flow**:

1. Branch from `main` using a short descriptive name (`feat/...`, `fix/...`, `docs/...`, `chore/...`).
2. Keep changes focused and add unit, adversarial, conformance, or fuzz regression tests covering your changes.
3. Ensure the workspace builds and passes all quality/security gates with **zero warnings** (`clippy -D warnings`, `corexml-lint --deny-warnings`, `RUSTDOCFLAGS="--cfg docsrs -D warnings"`).
4. Open a pull request against `main` and wait for checks to pass before merging.

## Building & Running Tests

```bash
# Format, clippy (strict workspace lints), consumer security lint & rustdoc
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p corexml-lint -- --deny-warnings crates/
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps

# Full 53-crate unit, integration, adversarial & deterministic fuzz-regression suite
cargo test --workspace
cargo test -p corexml-fuzz --release

# Post-quantum feature tests (all 9 PQ crates)
cargo test \
  -p corexml-as4 -p corexml-asic -p corexml-crypto -p corexml-einvoicing \
  -p corexml-epub -p corexml-imf -p corexml-iso20022 -p corexml-saml2 -p corexml-soap \
  --features post-quantum

# FIPS 140-3 feature check (all 13 FIPS crates; requires cmake + go)
cargo check --workspace --features \
  corexml-as4/fips,corexml-asic/fips,corexml-compression/fips,corexml-crypto/fips,corexml-crypto-legacy/fips,corexml-einvoicing/fips,corexml-epub/fips,corexml-http/fips,corexml-imf/fips,corexml-iso20022/fips,corexml-saml2/fips,corexml-soap/fips,corexml-xades/fips

# Runnable samples & benchmark correctness verification
(cd samples && cargo clippy --workspace --all-targets -- -D warnings)
(cd benchmarks && cargo clippy --all-targets -- -D warnings && cargo run --release -- verify)

# Repository documentation, README link & zero-unsafe hygiene check
python3 -I -B tools/verify-repo.py
```

### Running the Full W3C 20130923 Corpus Locally

The W3C XML Conformance Test Suite archive is **not** redistributed in Git or published crates. Stage it ephemerally in gitignored `corpus/w3c-20130923` and point `COREXML_W3C_CORPUS_ROOT` at `xmlconf`:

```bash
mkdir -p corpus/w3c-20130923
curl -fsSL https://www.w3.org/XML/Test/xmlts20130923.tar.gz | tar -xz -C corpus/w3c-20130923
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-core --test w3c_20130923_corpus
COREXML_W3C_CORPUS_ROOT="$PWD/corpus/w3c-20130923/xmlconf" cargo test -p corexml-dtd-infoset --test w3c_20130923_dtd_corpus
```

See [docs/ENGINEERING.md](docs/ENGINEERING.md) for the fuzzing & Kani runbook, [docs/CONFORMANCE.md](docs/CONFORMANCE.md) for the `DIV-01`–`DIV-10` divergence ledger and C#↔Rust differential oracle, and [docs/RELEASE-CHECKLIST.md](docs/RELEASE-CHECKLIST.md) for the full pre-release checklist.

## Coding Standards

- **Zero `unsafe` code:** `#![forbid(unsafe_code)]` is mandatory in every crate.
- **No panicking production paths:** `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, and `dbg_macro` are denied workspace-wide.
- **Zero-on-reuse & strict UTF-8:** Use `ScrubbedBuf` / `ScrubbedString` / `Zeroizing` instead of raw `Vec::clear` / `String::clear`, and never use `String::from_utf8_lossy` (enforced by [`clippy.toml`](clippy.toml)).
- **Clean supply chain:** Never add `openssl`, `openssl-sys`, `native-tls`, `quick-xml`, `uppsala`, or `bergshamra` (enforced by [`deny.toml`](deny.toml)).
- **Crate README hygiene:** Every `crates/<name>/README.md` must use absolute `https://github.com/ChaseDRedmon/corexml-rs/blob/main/...` links (zero relative links) so crates.io renders cleanly.
