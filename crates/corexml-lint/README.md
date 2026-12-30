# corexml-lint

> **Package Tier:** [Core Tier](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md#package-tiers) — foundational, stability-prioritized crate.

Consumer security policy AST linter (cargo-corexml-audit) with 34 CXML1001-CXML9009 rules, safe --fix autofixes, and SARIF 2.1.0 output

## Overview

Consumer security policy AST linter (`cargo-corexml-audit`) mirroring `CoreXml.Analyzers`
across 34 Rust-applicable rules (`CXML1001`–`CXML9009`), safe `--fix` autofixes, and
SARIF 2.1.0 reporting.

## Installation

```toml
[dependencies]
corexml-lint = "0.1"
```

## Key Public APIs

- `apply_fixes_to_source`
- `audit_and_fix_directory`
- `LintDiagnostic`
- `LintError`
- `LintFix`
- `LintOptions`
- `LintSeverity`
- `RULE_CATALOG`
- `RuleInfo`
- `audit_directory`
- `audit_source`
- `format_sarif`

## Security & Memory-Safety Posture

- **`#![forbid(unsafe_code)]`**: 100% safe Rust across all production modules.
- **Fail-closed XML defaults**: DTDs and external entities are prohibited by default; strict depth, byte, attribute, and namespace quotas guard against DoS.
- **Zero-on-drop sensitive buffers**: Uses `ScrubbedBuf` / `zeroize` to prevent cross-request PHI/PII or key material leakage across heap reuse.
- **Offline-first & zero ambient network I/O**: No implicit schema, DTD, or certificate fetching.

## Documentation & Resources

- [API Reference (docs.rs)](https://docs.rs/corexml-lint)
- [Repository & Source](https://github.com/ChaseDRedmon/corexml-rs/tree/main/crates/corexml-lint)
- [Getting Started Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/GETTING-STARTED.md)
- [Full Package Catalog & Tiers](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/PACKAGES.md)
- [Cryptography & Post-Quantum Guide](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CRYPTOGRAPHY.md)
- [Conformance & Security Posture](https://github.com/ChaseDRedmon/corexml-rs/blob/main/docs/CONFORMANCE.md)
- [Security Policy](https://github.com/ChaseDRedmon/corexml-rs/blob/main/SECURITY.md)

## License

Licensed under the [MIT License](https://github.com/ChaseDRedmon/corexml-rs/blob/main/LICENSE).
