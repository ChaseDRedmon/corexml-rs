# Third-Party Notices

`corexml-rs` is licensed under the MIT License (see [LICENSE](LICENSE)).

This repository incorporates, ports architectural designs from, or interoperates with material governed by the following third-party notices:

## CoreXml (.NET) Heritage
`corexml-rs` is a pure-Rust port of the architecture, 3-tier XML engine, security limits, analyzer taxonomy, and companion specifications of [`CoreXml`](https://github.com/ChaseDRedmon/CoreXml) (MIT License).

## Cryptographic & Runtime Ecosystem Crates
Runtime dependencies are pinned in `Cargo.toml` / `Cargo.lock` and audited against [`deny.toml`](deny.toml) (strictly permissive OSI-approved licenses: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, 0BSD, CC0-1.0, MIT-0, BSL-1.0, Unlicense, CDLA-Permissive-2.0). Notably:
- **`aws-lc-rs` / `aws-lc-sys` / `aws-lc-fips-sys`** (ISC / Apache-2.0 / OpenSSL-lineage BoringSSL/AWS-LC license notices): provides all symmetric/asymmetric/post-quantum cryptographic primitives and optional FIPS 140-3 builds.
- **`rustls`**, **`x509-cert` / `der`** (RustCrypto), **`zeroize`**, **`memchr`**, **`encoding_rs`**, **`flate2`**, **`zstd`**, **`axum` / `tower` / `http` / `tokio`**: used under their respective MIT / Apache-2.0 / BSD licenses.

## W3C XML Conformance Test Suite (Not Redistributed)
The W3C XML Conformance Test Suite (`xmlts20130923`) contains contributor notices with collection-specific redistribution restrictions (including Sun, OASIS, IBM, James Clark's `xmltest`, and Edinburgh material). Accordingly, the W3C archive is **never** vendored, committed to Git, embedded via `include_bytes!`/`include_str!`, or packaged into crates.io tarballs; local runs supply `COREXML_W3C_CORPUS_ROOT` and CI fetches ephemerally from `w3.org` and discards afterward.

## NIH PubMed / MEDLINE Baseline Corpus (Not Redistributed)
Benchmark runs reference the public NIH PubMed/MEDLINE 2026 baseline file (`pubmed26n0653.xml.gz`, [NCBI FTP](https://ftp.ncbi.nlm.nih.gov/pubmed/baseline/pubmed26n0653.xml.gz)), which is **never** committed to Git or packaged into crates. `benchmarks/run-benchmarks.sh` downloads and verifies its SHA-256 into gitignored `benchmarks/data/` on demand.
