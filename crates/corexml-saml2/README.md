# corexml-saml2

> **Package Tier:** [Preview Companion](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — platform or protocol companion crate.

Standalone zero-unsafe OASIS SAML 2.0 WebSSO, HTTP-Redirect/POST bindings, metadata, and EncryptedAssertion built on corexml-crypto

## Overview

Standalone zero-`unsafe` OASIS SAML 2.0 WebSSO, bindings (`HTTP-Redirect`, `HTTP-POST`),
wire scanner (`Saml2XmlScanner`), federation metadata (`EntityDescriptor`,
`EntitiesDescriptor`), and `EncryptedAssertion` ported from `CoreXml.Saml2`.

Anti-XSW invariant: verified SAML models are parsed strictly from
`corexml_crypto::VerifiedXmlSelection::primary_target_xml_utf8()`, never from untrusted
input bytes.

## Installation

```toml
[dependencies]
corexml-saml2 = "0.1"
```

### Optional Cargo Features

| Feature | Purpose |
|---|---|
| `fips` | Switches underlying `aws-lc-rs` primitives to the FIPS 140-3 module (`aws-lc-fips-sys`). |
| `post-quantum` | Enables NIST FIPS 203 (ML-KEM-768/1024) and FIPS 204 (ML-DSA-65/87) post-quantum XMLDSig/XMLEnc profiles. |

## Key Public APIs

- `Saml2HttpRedirectMessage`
- `Saml2RedirectMessageKind`
- `decode_and_verify_redirect`
- `decode_http_post_payload`
- `deflate_compress`
- `deflate_decompress`
- `encode_http_post_payload`
- `encode_redirect_request`
- `encode_redirect_response`
- `has_canonical_base64_padding`
- `AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT`
- `HTTP_POST_BINDING`
- `HTTP_REDIRECT_BINDING`
- `NAME_ID_FORMAT_EMAIL_ADDRESS`

## Workspace Dependencies

[`corexml-c14n`](https://docs.rs/corexml-c14n), [`corexml-core`](https://docs.rs/corexml-core), [`corexml-crypto`](https://docs.rs/corexml-crypto), [`corexml-dom`](https://docs.rs/corexml-dom)

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.
- **Single FIPS 140-3 crypto root**: Backed exclusively by `aws-lc-rs` (enable `fips` for `aws-lc-fips-sys`), with zero OpenSSL or `native-tls`.
- **Post-quantum ready**: Opt-in `post-quantum` feature supports NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-saml2)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-saml2)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
