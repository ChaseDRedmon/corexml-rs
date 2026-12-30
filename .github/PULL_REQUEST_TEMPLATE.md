## Summary
<!-- Describe what changed and why. Reference any related issues (e.g., Closes #123). -->

## Changes
-

## Verification
- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo run -p corexml-lint -- --deny-warnings crates/`
- [ ] `RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo doc --workspace --no-deps`
- [ ] `cargo test --workspace`
- [ ] Post-quantum / FIPS feature checks if crypto-consuming crates were affected
- [ ] `samples/` and `benchmarks/` compile and pass verification if public APIs changed
- [ ] Zero `unsafe` code and zero forbidden dependencies (`openssl`, `native-tls`, `quick-xml`, `uppsala`, `bergshamra`)
