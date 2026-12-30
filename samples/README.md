# `corexml-rs` Runnable Samples

Each binary crate under `samples/` is self-contained, uses **100% synthetic data**, enforces `#![forbid(unsafe_code)]`, builds cleanly with `cargo clippy --workspace --all-targets -- -D warnings`, and is smoke-verified in CI.

| Sample | Demonstrates | Run |
| --- | --- | --- |
| [`corexml-basic-derive`](corexml-basic-derive/) | Tier-1 `#[derive(XmlSerialize, XmlDeserialize)]` order round-trip, zero-copy `Utf8TokenReader` + breakout-safe `Utf8XmlWriter`, and read-only row-arena `XmlDocument` + mutable DOM | `cargo run --release -p corexml-basic-derive` |
| [`corexml-streaming`](corexml-streaming/) | `Utf8XmlReader` + `XmlStreamingRetryState` backoff, zero-on-drop `ScrubbedBuf`, and streaming encrypted-temp-file MTOM/XOP package framing (`corexml-http`) | `cargo run --release -p corexml-streaming` |
| [`corexml-axum-http`](corexml-axum-http/) | Axum `CoreXml<T>` / `SerdeXml<T>` streaming extractors, fail-closed RFC 9457 `application/problem+xml` responses, and FHIR R4 XML↔JSON `FhirDirectoryBridge` via `tower::ServiceExt::oneshot` | `cargo run --release -p corexml-axum-http` |
| [`corexml-soap-ws-security`](corexml-soap-ws-security/) | SOAP 1.2 envelope with WS-Addressing 1.0 headers, WS-Security signed body + timestamp (`ECDSA-P384`), and `InMemorySoapReplayCache` replay rejection | `cargo run --release -p corexml-soap-ws-security` |
| [`corexml-crypto-and-verticals`](corexml-crypto-and-verticals/) | XMLDSig 1.1 enveloped sign/verify (`VerifiedXmlSelection`), XML Encryption 1.1 (`AES-256-GCM` + `RSA-OAEP`), SAML 2.0 assertion sign/verify, FHIR R4 XML↔JSON transcoding, and ISO 20022 `pacs.008` validate + HMAC LAU | `cargo run --release -p corexml-crypto-and-verticals` |
| [`corexml-validation`](corexml-validation/) | W3C XSD 1.0 validation, XPath 2.0 query, ISO Schematron SVRL check, RELAX NG compact validation, SVG 1.1/2 allowlist sanitization, and `corexml-trivia` minimal-diff span patching | `cargo run --release -p corexml-validation` |

## Build & Run All Samples

```bash
cd samples
cargo clippy --workspace --all-targets -- -D warnings
for bin in \
  corexml-basic-derive \
  corexml-streaming \
  corexml-axum-http \
  corexml-soap-ws-security \
  corexml-crypto-and-verticals \
  corexml-validation; do
  cargo run --release -p "$bin"
done
```
