# corexml-rm

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Bounded, zero-unsafe OASIS WS-ReliableMessaging 1.1/1.2 header codec and coalescing sequence state machine

## Overview

Bounded, zero-`unsafe` OASIS WS-ReliableMessaging 1.1 and 1.2 header codecs and
coalescing sequence state machine ported from `CoreXml.ReliableMessaging`.

## Installation

```toml
[dependencies]
corexml-rm = "0.1"
```

## Key Public APIs

- `parse_wsrm_headers`
- `write_ack_requested`
- `write_close_sequence`
- `write_create_sequence`
- `write_create_sequence_response`
- `write_sequence_acknowledgement`
- `write_sequence_header`
- `write_terminate_sequence`
- `write_wsrm_soap_envelope`
- `WsRmRecordOutcome`
- `WsRmSequenceManager`
- `WsRmSequenceSnapshot`
- `WsRmSequenceState`
- `ACK_REQUESTED_ACTION`

## Workspace Dependencies

[`corexml-core`](https://docs.rs/corexml-core), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-rm)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-rm)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
