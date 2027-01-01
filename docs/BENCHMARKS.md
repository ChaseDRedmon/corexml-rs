# Benchmarks Overview

Measured on **AMD Ryzen 9 5900X** (12C / 24T, AVX2, Linux x86_64) with **`rustc 1.101.0` (`4fe83d837`)**, `RUSTFLAGS="-C target-cpu=native"`, `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, strictly sequential single-process runs pinned via `taskset`. Full harness, raw JSONL artifacts, and reproduction steps live in [`benchmarks/README.md`](../benchmarks/README.md) and [`benchmarks/results/summary.md`](../benchmarks/results/summary.md).

## Cross-Language PubMed XML Benchmark (`198.79 MB`, `pubmed26n0653.xml`)

Evaluated on the pinned NIH PubMed/MEDLINE 2026 baseline (`198,794,071` bytes, SHA-256 `9b51e60e471073bf268f8636a00bb6e161fbb249a77d40d346b4b3c42802b091`; `3,662,800` elements, `1,454,880` attributes, Q3 FNV-1a `0x72116f63628e4d12`) with locked anti-cheating verification on every timed iteration:

| Workload | `corexml-rs` (`Utf8TokenReader`) | `CoreXml 0.3.0` (C# `.NET 10`) | `quick-xml` (Rust, ref) | `libxml2` (C, ref) |
| --- | ---: | ---: | ---: | ---: |
| **Tier 1: Full Scan (1T)** | **`280.47 ms`** (`0.660 GiB/s`, `194.1 MiB` RSS) | `306.46 ms` (`0.604 GiB/s`) | `420.51 ms` (`0.440 GiB/s`) | `1,150.66 ms` (`0.161 GiB/s`) |
| **Tier 2 Q1:** `//MeshHeading` (`211,451`) | **`238.72 ms`** (`0.776 GiB/s`) | `299.44 ms` (`0.618 GiB/s`) | `335.46 ms` (`0.552 GiB/s`) | `1,020.76 ms` (`0.181 GiB/s`) |
| **Tier 2 Q2:** `//DescriptorName[@MajorTopicYN='Y']` (`48,993`) | **`249.97 ms`** (`0.741 GiB/s`) | `292.81 ms` (`0.632 GiB/s`) | `342.26 ms` (`0.541 GiB/s`) | `1,042.66 ms` (`0.178 GiB/s`) |
| **Tier 2 Q3:** `//AbstractText` FNV-1a (`22,731`) | **`280.29 ms`** (`0.661 GiB/s`) | `299.95 ms` (`0.617 GiB/s`) | `340.15 ms` (`0.544 GiB/s`) | `1,034.32 ms` (`0.179 GiB/s`) |
| **Tier 3: Multi-Threaded Scan (12C / 24T)** | **`4.633 GiB/s`** (12T) · **`6.367 GiB/s`** (`29.08 ms`, 24T) | `4.269 GiB/s` (12T) · `5.082 GiB/s` (`.NET 11` 24T) | `3.388 GiB/s` (12T) · `5.078 GiB/s` (24T) | — |

- **Zero-on-drop overhead:** Comparing `zero_buffers_on_drop = true` (`280.47 ms`) vs. `false` (`280.35 ms`) shows **`<0.1%` difference** on full 198.79 MB streaming scans.
- **Attribute-Dense 10 MB (`attr-heavy-10mb.xml`, `621,686` attrs):** Tier 1 **`18.58 ms`** (`0.526 GiB/s`), Tier 2 Q1/Q2/Q3 **`17.77 / 18.18 / 20.12 ms`** (vs. C# `CoreXml 0.3.0`: `19.94 / 19.40 / 19.64 / 23.79 ms`).

## Core Serializer, Deserializer & Row-Arena DOM Microbenchmarks (1T)

| Workload | Op | `corexml-rs` Tier-1 Derive | `corexml-rs` Tier-3 `serde` | `CoreXml 0.3.0` (C# Tier-1) |
| --- | --- | ---: | ---: | ---: |
| `Flat` (`69 B`) | Read / Write | **`163.3 ns`** / **`60.3 ns`** | `566.0 ns` / `395.1 ns` | `193.1 ns` / `81.1 ns` |
| `FlatProlog` (`107 B`) | Read | **`218.6 ns`** | `642.9 ns` | `282.5 ns` |
| `Attribute` (`65 B`) | Read / Write | **`196.4 ns`** / **`63.1 ns`** | `540.4 ns` / `426.4 ns` | `378.0 ns` / `83.7 ns` |
| `Nested(3)` (`494 B`) | Read / Write | **`1,100.1 ns`** / **`597.6 ns`** | `4,067.0 ns` / `2,755.8 ns` | `1,479.5 ns` / `545.3 ns` |
| `Nested(10)` (`908 B`) | Read / Write | **`2,219.9 ns`** / **`1,170.7 ns`** | `7,505.9 ns` / `5,671.9 ns` | `2,648.5 ns` / `1,116.0 ns` |
| `Nested(256)` (`19.8 KiB`) | Read / Write | **`50.51 µs`** / **`23.89 µs`** | `143.83 µs` / `106.49 µs` | `48.05 µs` / `27.23 µs` |
| `LongText(Plain)` (`10 KiB`) | Read / Write | **`625.3 ns`** / **`1,618.1 ns`** | `828.6 ns` / `3,103.9 ns` | `1,475.5 ns` / `1,431.0 ns` |
| `LongText(Unicode)` (`17.5 KiB`) | Read / Write | **`7.93 µs`** / **`2.81 µs`** | `8.24 µs` / `5.31 µs` | `10.46 µs` / `15.06 µs` |
| `DefaultNamespace` (`90 B`) | Read / Write | **`188.7 ns`** / **`68.3 ns`** | — | `345.4 ns` / `89.2 ns` |
| `XmlDom(1)` / `XmlDom(128)` | Read | **`766.0 ns`** / **`48.25 µs`** | — | `1,127.8 ns` / `54.82 µs` |

## Cryptography, Exc-C14N & Post-Quantum (`aws-lc-rs`, 1T)

| Workload | Median (µs) | Notes |
| --- | ---: | --- |
| Exc-C14N + SHA-256 (`4.1 KiB` / `64 KiB` / `1 MiB`) | **`37.29`** / **`571.24`** / **`9,076.79`** | Streaming UTF-8 Exc-C14N (`~115 MB/s`) |
| XMLDSig `RSA-PSS-3072/SHA-384` (Sign / Verify) | **`1,375.40`** / **`39.50`** | Strict classical enveloped XMLDSig |
| XMLDSig `ECDSA-P384/SHA-384` (Sign / Verify) | **`75.83`** / **`162.76`** | Strict classical enveloped XMLDSig |
| XMLDSig **`ML-DSA-65`** / **`ML-DSA-87`** (Sign / Verify) | **`70.72 / 46.47`** · **`102.23 / 67.36`** | FIPS 204 post-quantum (`post-quantum` feature) |
| XMLEnc `RSA-OAEP-3072` / `ECDH-ES-P384` + `AES-256-GCM` | **`35.31 / 1,384.28`** · **`158.74 / 118.66`** | Strict classical `#Element` encrypt / decrypt |
| XMLEnc **`ML-KEM-768`** / **`ML-KEM-1024`** + `AES-256-GCM` | **`17.48 / 21.50`** · **`22.10 / 27.19`** | FIPS 203 post-quantum (`post-quantum` feature) |

## Companion & Vertical Highlights (1T)

| Crate | Workload | Median (µs) | Throughput |
| --- | --- | ---: | ---: |
| `corexml-trivia` | Minimal-diff `.csproj` span patch | **`1.68`** | `595,238 ops/s` |
| `corexml-svg-sanitizer` | Allowlist sanitize (strip `<script>`/`onload`) | **`3.91`** | `255,755 ops/s` |
| `corexml-json` | FHIR R4 `Organization` XML→JSON / JSON→XML | **`5.07`** / **`4.11`** | `197k` / `243k ops/s` |
| `corexml-iso20022` | `pacs.008` envelope validate + HMAC-SHA256 LAU | **`12.75`** | `78,462 ops/s` |
| `corexml-compression` | Zstd compress / decompress (`28.3 KiB` XML) | **`33.21`** / **`14.85`** | `30k` / `67k ops/s` |
| `corexml-xpath` / `corexml-xpath2` | `sum()` (1.0) / `count()` (2.0) over 500 orders | **`38.02`** / **`146.27`** | `26.3k` / `6.8k ops/s` |
| `corexml-gml` | Streaming `10,000` 2D coordinates (`170 KiB`) | **`608.45`** | `16.4M pts/s` (`280 MB/s`) |
| `corexml-schema` / `schematron` / `relaxng` | 500-order validation pass | **`798.4`** / **`423.5`** / **`603.5`** | `1.25k`–`2.36k ops/s` |

## Reproducing Locally

```bash
./benchmarks/run-benchmarks.sh --verify                    # Fast correctness check (CI gate)
./benchmarks/run-benchmarks.sh --micro --crypto --companions
./benchmarks/run-benchmarks.sh --all                       # Includes ephemeral PubMed 198.79 MB download
```

## Automated Nightly Regression Tracking

`.github/workflows/nightly-benchmarks.yml` runs daily at 06:00 UTC (and on manual `workflow_dispatch`), executing `micro`, `crypto`, and `companions` on both the latest `v*` release tag (in a detached git worktree) and `HEAD`, then comparing the JSONL outputs with [`tools/benchmarks/compare_jsonl.py`](../tools/benchmarks/compare_jsonl.py) and publishing a Markdown diff summary to `GITHUB_STEP_SUMMARY`.

To compare two local JSONL benchmark runs directly:

```bash
python3 -I -B tools/benchmarks/compare_jsonl.py \
  --baseline baseline/micro.jsonl baseline/crypto.jsonl \
  --candidate benchmarks/results/micro.jsonl benchmarks/results/crypto.jsonl \
  --max-regression-pct 15.0 \
  --min-abs-ns 25.0
```
