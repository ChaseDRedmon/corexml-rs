//! Compile-fail UI tests verifying `corexml-derive` `CXMLG006`–`CXMLG011` diagnostics.

#[test]
fn derive_compile_fail_diagnostics() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
