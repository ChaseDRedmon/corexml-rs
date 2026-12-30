# `corexml-rs` Benchmark Suite

Standalone, reproducible benchmark harness for `corexml-rs` (excluded from the root workspace so benchmark dependencies never affect published crates or root `Cargo.lock`).

## Benchmark Suites

| Suite | Subcommand | What It Measures |
| --- | --- | --- |
| **Core Serializer & DOM Micros** | `micro` | 46 workloads matching C# `CoreXml.Benchmarks` byte-for-byte (`Flat`, `FlatProlog`, `FlatXmlSpaceFallback`, `Attribute`, `Nested(3/10/256)`, `LongText(Plain/Escaped/Unicode)`, `DefaultNamespace`, `MixedNamespace`, `XmlDom(1/128)`) across Tier-1 derive, derive (`zero_buffers_on_drop = false`), Tier-3 `serde` bridge, and row-arena DOM |
| **PubMed 198.79 MB Cross-Language Scan** | `pubmed` | Tier 1 full streaming scan (`Utf8TokenReader` & `Utf8XmlReader`), Tier 2 selective queries (`Q1 //MeshHeading`, `Q2 //DescriptorName[@MajorTopicYN='Y']`, `Q3 //AbstractText` unescaped FNV-1a), and Tier 3 multi-threaded parallel scan (`1T`–`24T`) with locked anti-cheating verification |
| **Attribute-Dense 10 MB Stress** | `attr-heavy` | Tier 1 full scan + Tier 2 `Q1`–`Q3` over `attr-heavy-10mb.xml` (`61,025` elements, `621,686` attributes, FNV-1a `0xaabaa5f5723dc791`) |
| **Cryptography & Post-Quantum** | `crypto` | Streaming Exc-C14N + SHA-256 (`4 KiB`, `64 KiB`, `1 MiB`), XMLDSig enveloped sign/verify (`RSA-PSS-3072`, `ECDSA-P384`, `ML-DSA-65`, `ML-DSA-87`), and XML Encryption 1.1 `#Element` encrypt/decrypt (`RSA-OAEP-3072`, `ECDH-ES-P384`, `ML-KEM-768`, `ML-KEM-1024` + `AES-256-GCM`) |
| **Companion & Vertical Engines** | `companions` | XPath 1.0, XPath 2.0, XSD 1.0 validate, ISO Schematron SVRL, RELAX NG compact, FHIR R4 XML↔JSON, SVG allowlist sanitizer, lossless `corexml-trivia` span patch, ZIP + Zstandard XML framing, GML coordinate streaming, and ISO 20022 `pain.001` validate + HMAC LAU |
| **CI Correctness Gate** | `verify` | Fast zero-timing functional verification of all micro, crypto (classical & PQ), and companion workloads |

## Quick Start

```bash
# Fast correctness verification (runs in CI)
./benchmarks/run-benchmarks.sh --verify

# Run micro, crypto/PQ, and companion suites (pinned to CPU 0)
./benchmarks/run-benchmarks.sh --micro --crypto --companions

# Run everything including PubMed 198.79 MB (downloads ephemerally into gitignored benchmarks/data/)
./benchmarks/run-benchmarks.sh --all
```

## Corpus Provenance & Non-Redistribution Policy

External corpora are **never** committed to Git or packaged into crates. `benchmarks/data/` is gitignored:

- **PubMed 2026 Baseline (`pubmed26n0653.xml`):** Downloaded on demand by `run-benchmarks.sh` from [NIH NCBI FTP](https://ftp.ncbi.nlm.nih.gov/pubmed/baseline/pubmed26n0653.xml.gz) and verified against SHA-256 `9b51e60e471073bf268f8636a00bb6e161fbb249a77d40d346b4b3c42802b091` (`198,794,071` bytes).
- **Attribute-Dense Stress (`attr-heavy-10mb.xml`):** Generated deterministically locally via `cargo run --release -- generate-attr-heavy data/attr-heavy-10mb.xml` (or supplied from the shared C# `CoreXml` generator).

## Latest Measured Results

See [`results/summary.md`](results/summary.md) and [`../docs/BENCHMARKS.md`](../docs/BENCHMARKS.md).
