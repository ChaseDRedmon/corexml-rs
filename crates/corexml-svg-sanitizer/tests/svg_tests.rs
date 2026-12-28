//! Integration tests for `corexml-svg-sanitizer`: allowlist filtering, XSS/CSS/URI stripping,
//! DTD/root/duplicate-id rejection, and `<use>` cycle / exponential DAG expansion bombs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_svg_sanitizer::{SvgSanitizationFailureKind, SvgSanitizerOptions, sanitize_svg};

#[test]
fn preserves_safe_svg_and_strips_scripts_handlers_uris_and_css() {
    let dirty = br#"<?xml-stylesheet type="text/xsl" href="evil.xsl"?>
<!-- comment -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 100" onload="alert(1)">
  <script>alert('xss')</script>
  <foreignObject><div>html</div></foreignObject>
  <animate attributeName="x" from="0" to="10"/>
  <rect x="0" y="0" width="50" height="50" style="fill:red; background:url(https://evil.example/x); width:expression(1)" onclick="bad()"/>
  <a href="javascript:alert(2)"><text>Click</text></a>
  <image xlink:href="data:image/svg+xml;base64,PHN2Zz4="/>
</svg>"#;
    let (clean, report) = sanitize_svg(dirty, SvgSanitizerOptions::default()).unwrap();
    let s = std::str::from_utf8(clean.as_slice()).unwrap();
    assert!(s.contains("<rect"));
    assert!(s.contains("fill:red"));
    assert!(!s.contains("script"));
    assert!(!s.contains("alert("));
    assert!(!s.contains("foreignObject"));
    assert!(!s.contains("animate"));
    assert!(!s.contains("onclick"));
    assert!(!s.contains("onload"));
    assert!(!s.contains("javascript:"));
    assert!(!s.contains("evil.example"));
    assert!(!s.contains("expression("));
    assert!(!s.contains("data:image/svg+xml"));
    assert!(report.removed_elements >= 3);
    assert!(report.removed_attributes >= 4);
    assert!(report.removed_css_declarations >= 2);
    assert!(report.removed_comments_or_pis >= 2);
}

#[test]
fn rejects_dtd_non_svg_root_duplicate_id_use_cycles_and_dag_bombs() {
    let opts = SvgSanitizerOptions::default();
    assert_eq!(
        sanitize_svg(b"<!DOCTYPE svg><svg/>", opts)
            .unwrap_err()
            .kind,
        SvgSanitizationFailureKind::DtdProhibited
    );
    assert_eq!(
        sanitize_svg(b"<html/>", opts).unwrap_err().kind,
        SvgSanitizationFailureKind::InvalidRoot
    );
    assert_eq!(
        sanitize_svg(
            br#"<svg xmlns="http://www.w3.org/2000/svg"><g id="d"/><g id="d"/></svg>"#,
            opts
        )
        .unwrap_err()
        .kind,
        SvgSanitizationFailureKind::DuplicateId
    );
    assert_eq!(
        sanitize_svg(
            br##"<svg xmlns="http://www.w3.org/2000/svg"><g id="a"><use href="#b"/></g><g id="b"><use href="#a"/></g></svg>"##,
            opts
        )
        .unwrap_err()
        .kind,
        SvgSanitizationFailureKind::UseCycleDetected
    );
    // Exponential diamond bomb: 10 levels x 2 uses = 2^10 expansions > max_use_expansions (32).
    let mut bomb =
        String::from(r#"<svg xmlns="http://www.w3.org/2000/svg"><defs><circle id="l0" r="1"/>"#);
    for i in 1..=9 {
        bomb.push_str(&format!(
            r##"<g id="l{i}"><use href="#l{}"/><use href="#l{}"/></g>"##,
            i - 1,
            i - 1
        ));
    }
    bomb.push_str(r##"</defs><use href="#l9"/></svg>"##);
    let tight = SvgSanitizerOptions {
        max_use_depth: 16,
        max_use_expansions: 32,
        ..SvgSanitizerOptions::default()
    };
    assert_eq!(
        sanitize_svg(bomb.as_bytes(), tight).unwrap_err().kind,
        SvgSanitizationFailureKind::UseExpansionBomb
    );
}
