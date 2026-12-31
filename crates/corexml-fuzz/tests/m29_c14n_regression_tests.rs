//! M29 (#53) deterministic fuzz regressions for `corexml-fuzz` covering large XML declarations
//! (> 256 bytes) and BMP (> U+DFFF) vs supplementary (> U+FFFF) Unicode sorting in C14N.

use corexml_fuzz::fuzz_c14n_idempotency;

#[test]
fn m29_c14n_fuzz_target_handles_large_xml_decls_and_unicode_sorting() {
    let pad = " ".repeat(300);
    let large_decl = format!(
        "<?xml{pad}version=\"1.0\"{pad}encoding=\"UTF-8\"?><a:R xmlns:a=\"urn:a\"><a:C>v</a:C></a:R>"
    );
    assert!(fuzz_c14n_idempotency(large_decl.as_bytes()));

    let unicode_sort = concat!(
        "<Root xmlns:s=\"urn:\u{1F600}\" xmlns:b=\"urn:\u{FF21}\" xmlns:p=\"urn:\u{E000}\" ",
        "s:x=\"1\" b:x=\"2\" p:x=\"3\"/>"
    );
    assert!(fuzz_c14n_idempotency(unicode_sort.as_bytes()));

    // Truncated / malformed variants near large declarations must never panic.
    let truncated_decl = format!("<?xml{pad}version=\"1.0\"");
    let _ = fuzz_c14n_idempotency(truncated_decl.as_bytes());
}
