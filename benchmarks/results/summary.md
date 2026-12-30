# `corexml-rs` Benchmark Report

Measured on **AMD Ryzen 9 5900X** (12C / 24T, AVX2, Linux x86_64), **`rustc 1.101.0` (`4fe83d837`)**, `RUSTFLAGS="-C target-cpu=native"`, `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, strictly sequential single-process runs pinned via `taskset` (1T pinned to CPU `0`; Tier 3 pinned to `0`, `0-3`, `0-5`, `0-11`, `0-23`).

Raw JSONL artifacts: [`micro.jsonl`](micro.jsonl) · [`pubmed.jsonl`](pubmed.jsonl) · [`attr_heavy.jsonl`](attr_heavy.jsonl) · [`crypto.jsonl`](crypto.jsonl) · [`companions.jsonl`](companions.jsonl)

---

## 1. Cross-Language PubMed XML Benchmark (`198.79 MB`, `pubmed26n0653.xml`)

Pinned NIH PubMed/MEDLINE 2026 baseline (`198,794,071` bytes, SHA-256 `9b51e60e471073bf268f8636a00bb6e161fbb249a77d40d346b4b3c42802b091`): `3,662,800` elements, `1,454,880` attributes, `Q1 = 211,451`, `Q2 = 48,993`, `Q3 = 22,731` / `15,304,674 B` / FNV-1a `0x72116f63628e4d12` (100% locked anti-cheating verification on every timed iteration).

### Tier 1 Full Streaming Scan & Tier 2 Selective Queries (1T, `taskset -c 0`)

| Workload | `corexml-rs` (`Utf8TokenReader`) | `corexml-rs` (`zero_buffers_on_drop=false`) | `CoreXml 0.3.0` (C# `.NET 10`) | `quick-xml` (Rust, ref) | `libxml2` (C, ref) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Tier 1: Full Scan (1T)** | **`280.47 ms`** (`0.660 GiB/s`, `194.1 MiB` RSS) | `280.35 ms` (`0.660 GiB/s`) | `306.46 ms` (`0.604 GiB/s`) | `420.51 ms` (`0.440 GiB/s`) | `1,150.66 ms` (`0.161 GiB/s`) |
| **Tier 2 Q1:** `//MeshHeading` | **`238.72 ms`** (`0.776 GiB/s`) | — | `299.44 ms` (`0.618 GiB/s`) | `335.46 ms` (`0.552 GiB/s`) | `1,020.76 ms` (`0.181 GiB/s`) |
| **Tier 2 Q2:** `//DescriptorName[@MajorTopicYN='Y']` | **`249.97 ms`** (`0.741 GiB/s`) | — | `292.81 ms` (`0.632 GiB/s`) | `342.26 ms` (`0.541 GiB/s`) | `1,042.66 ms` (`0.178 GiB/s`) |
| **Tier 2 Q3:** `//AbstractText` FNV-1a | **`280.29 ms`** (`0.661 GiB/s`) | — | `299.95 ms` (`0.617 GiB/s`) | `340.15 ms` (`0.544 GiB/s`) | `1,034.32 ms` (`0.179 GiB/s`) |

*(C# `CoreXml 0.3.0` measured on the same Ryzen 9 5900X host; `quick-xml 0.42.0` and `libxml2 2.15.4` reference numbers from the same host's `CoreXml.PubMedBenchmarks` report. Zero-on-drop buffer scrubbing adds `<0.1%` overhead on full streaming scans.)*

### Tier 3 Multi-Threaded Parallel Scan (`pubmed26n0653.xml`)

| Threads | CPU Pin | Median (ms) | Min (ms) | P95 (ms) | GiB/s | GB/s | Peak RSS (MiB) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `0` | `300.83` | `299.65` | `302.28` | `0.615` | `0.661` | `194.1` |
| 4 | `0-3` | `85.18` | `83.26` | `94.39` | `2.174` | `2.334` | `194.2` |
| 6 | `0-5` | `60.32` | `57.43` | `71.29` | `3.069` | `3.296` | `194.4` |
| 12 | `0-11` | `39.96` | `31.97` | `53.15` | `4.633` | `4.974` | `194.5` |
| **24** | **`0-23`** | **`29.08`** | **`28.07`** | **`34.46`** | **`6.367`** | **`6.836`** | **`194.8`** |

---

## 2. Attribute-Dense 10 MB Stress (`attr-heavy-10mb.xml`, 1T `taskset -c 0`)

`10,489,332` bytes (`61,025` elements, `621,686` attributes, FNV-1a `0xaabaa5f5723dc791`):

| Workload | `corexml-rs` Median (ms) | GiB/s | `CoreXml 0.3.0` (C#) Median (ms) | Ratio vs. C# |
| --- | ---: | ---: | ---: | ---: |
| Tier 1 Scan (`zero_buffers_on_drop = true`) | **`18.58 ms`** | `0.526` | `19.94 ms` | `0.93×` |
| Tier 1 Scan (`zero_buffers_on_drop = false`) | `18.40 ms` | `0.531` | — | — |
| Tier 2 Q1 (`//MeshHeading`) | **`17.77 ms`** | `0.550` | `19.40 ms` | `0.92×` |
| Tier 2 Q2 (`//DescriptorName[@MajorTopicYN='Y']`) | **`18.18 ms`** | `0.537` | `19.64 ms` | `0.93×` |
| Tier 2 Q3 (`//AbstractText` FNV-1a) | **`20.12 ms`** | `0.486` | `23.79 ms` | `0.85×` |

---

## 3. Core Serializer, Deserializer & Row-Arena DOM Microbenchmarks (1T)

| Workload | Op | `corexml-rs` Tier-1 Derive | `corexml-rs` Tier-3 `serde` Bridge | `CoreXml 0.3.0` Tier-1 SourceGen (C#) |
| --- | --- | ---: | ---: | ---: |
| `Flat` (`69 B`) | Read / Write | **`163.3 ns`** / **`60.3 ns`** | `566.0 ns` / `395.1 ns` | `193.1 ns` / `81.1 ns` |
| `FlatProlog` (`107 B`) | Read | **`218.6 ns`** | `642.9 ns` | `282.5 ns` |
| `Attribute` (`65 B`) | Read / Write | **`196.4 ns`** / **`63.1 ns`** | `540.4 ns` / `426.4 ns` | `378.0 ns` / `83.7 ns` |
| `Nested(3)` (`494 B`) | Read / Write | **`1,100.1 ns`** / **`597.6 ns`** | `4,067.0 ns` / `2,755.8 ns` | `1,479.5 ns` / `545.3 ns` |
| `Nested(10)` (`908 B`) | Read / Write | **`2,219.9 ns`** / **`1,170.7 ns`** | `7,505.9 ns` / `5,671.9 ns` | `2,648.5 ns` / `1,116.0 ns` |
| `Nested(256)` (`19.8 KiB`) | Read / Write | **`50.51 µs`** / **`23.89 µs`** | `143.83 µs` / `106.49 µs` | `48.05 µs` / `27.23 µs` |
| `LongText(Plain)` (`10 KiB`) | Read / Write | **`625.3 ns`** / **`1,618.1 ns`** | `828.6 ns` / `3,103.9 ns` | `1,475.5 ns` / `1,431.0 ns` |
| `LongText(Escaped)` (`27.5 KiB`) | Read / Write | **`18.77 µs`** / **`13.45 µs`** | `44.41 µs` / `14.90 µs` | `16.14 µs` / `10.91 µs` |
| `LongText(Unicode)` (`17.5 KiB`) | Read / Write | **`7.93 µs`** / **`2.81 µs`** | `8.24 µs` / `5.31 µs` | `10.46 µs` / `15.06 µs` |
| `DefaultNamespace` (`90 B`) | Read / Write | **`188.7 ns`** / **`68.3 ns`** | — | `345.4 ns` / `89.2 ns` |
| `MixedNamespace` (`146 B`) | Read / Write | **`278.1 ns`** / **`129.8 ns`** | — | `723.4 ns` / `109.0 ns` |
| `XmlDom(1)` / `XmlDom(128)` | Read | **`766.0 ns`** / **`48.25 µs`** | — | `1,127.8 ns` / `54.82 µs` |

---

## 4. Cryptography, Exc-C14N & Post-Quantum Microbenchmarks (`aws-lc-rs`, 1T)

| Suite | Operation | Algorithm / Workload | Median (µs) | Min (µs) | P95 (µs) |
| --- | --- | --- | ---: | ---: | ---: |
| `corexml-c14n` | Exc-C14N + SHA-256 | `clinical-4k` (`4.1 KiB`) | **`37.29`** | `36.76` | `39.53` |
| `corexml-c14n` | Exc-C14N + SHA-256 | `clinical-64k` (`64.0 KiB`) | **`571.24`** | `566.42` | `577.76` |
| `corexml-c14n` | Exc-C14N + SHA-256 | `clinical-1mb` (`1.0 MiB`) | **`9,076.79`** | `8,988.65` | `9,124.91` |
| `corexml-crypto` | XMLDSig Sign / Verify | `RSA-PSS-3072/SHA-384` | **`1,375.40`** / **`39.50`** | `1,370.30` / `39.05` | `1,404.60` / `40.19` |
| `corexml-crypto` | XMLDSig Sign / Verify | `ECDSA-P384/SHA-384` | **`75.83`** / **`162.76`** | `75.28` / `162.43` | `84.44` / `166.73` |
| `corexml-crypto` | XMLDSig Sign / Verify | **`ML-DSA-65/SHA-384`** (FIPS 204) | **`70.72`** / **`46.47`** | `51.25` / `46.16` | `211.76` / `46.98` |
| `corexml-crypto` | XMLDSig Sign / Verify | **`ML-DSA-87/SHA-384`** (FIPS 204) | **`102.23`** / **`67.36`** | `72.59` / `67.19` | `202.58` / `70.76` |
| `corexml-crypto` | XMLEnc Encrypt / Decrypt | `RSA-OAEP-3072 + AES-256-GCM` | **`35.31`** / **`1,384.28`** | `35.13` / `1,370.57` | `38.98` / `1,651.75` |
| `corexml-crypto` | XMLEnc Encrypt / Decrypt | `ECDH-ES-P384/HKDF-SHA384 + AES-256-GCM` | **`158.74`** / **`118.66`** | `157.70` / `118.31` | `166.72` / `129.36` |
| `corexml-crypto` | XMLEnc Encrypt / Decrypt | **`ML-KEM-768/HKDF-SHA384 + AES-256-GCM`** (FIPS 203) | **`17.48`** / **`21.50`** | `17.07` / `21.08` | `20.17` / `24.35` |
| `corexml-crypto` | XMLEnc Encrypt / Decrypt | **`ML-KEM-1024/HKDF-SHA384 + AES-256-GCM`** (FIPS 203) | **`22.10`** / **`27.19`** | `21.65` / `26.86` | `24.72` / `29.87` |

---

## 5. Companion & Vertical Benchmarks (1T `taskset -c 0`)

| Crate | Workload | Payload | Median (µs) | Ops / sec |
| --- | --- | ---: | ---: | ---: |
| `corexml-trivia` | `minimal_diff_patch` (`.csproj` span patch) | `204 B` | **`1.68`** | `595,238` |
| `corexml-svg-sanitizer` | `svg_sanitize` (strip `<script>`/`onload`) | `210 B` | **`3.91`** | `255,755` |
| `corexml-json` | `fhir_r4_json_to_xml` / `fhir_r4_xml_to_json` | `244` / `327 B` | **`4.11`** / **`5.07`** | `243,309` / `197,239` |
| `corexml-iso20022` | `envelope_validate_and_lau` (`pacs.008` + HMAC-SHA256) | `790 B` | **`12.75`** | `78,462` |
| `corexml-compression` | `zstd_decompress_orders` / `zstd_compress_orders` | `28.3 KiB` | **`14.85`** / **`33.21`** | `67,320` / `30,108` |
| `corexml-xpath` | `xpath1_sum_500` (`sum(/Orders/Order/Amount)`) | `28.3 KiB` | **`38.02`** | `26,299` |
| `corexml-xpath2` | `xpath2_count_500` (`count(/Orders/Order[@region='us'])`) | `28.3 KiB` | **`146.27`** | `6,836` |
| `corexml-zip` | `zip_write_read_orders` (deflate write + verify read) | `28.3 KiB` | **`410.58`** | `2,436` |
| `corexml-schematron` | `schematron_500` (500-order SVRL assert pass) | `28.3 KiB` | **`423.50`** | `2,361` |
| `corexml-relaxng` | `rnc_validate_500` (compact syntax streaming) | `28.3 KiB` | **`603.52`** | `1,657` |
| `corexml-gml` | `gml_stream_10k_points` (`10,000` 2D pts / `20,000` f64s) | `170.1 KiB` | **`608.45`** | `1,644` (`16.4M pts/s`) |
| `corexml-schema` | `xsd10_validate_500` (W3C XSD 1.0 streaming) | `28.3 KiB` | **`798.38`** | `1,253` |
