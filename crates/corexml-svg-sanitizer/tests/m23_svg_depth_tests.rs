//! M23 depth parity tests for `corexml-svg-sanitizer`: `<style>` CSS stylesheet filtering,
//! comment-splice guards, obfuscated URI schemes, data-URI element gating, opt-in external links,
//! unreferenced `<defs>` `<use>` cycles/bombs, and detailed `SvgSanitizationReport` telemetry.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_svg_sanitizer::{
    SvgSanitizationFailureKind, SvgSanitizationFindingKind, SvgSanitizer, SvgSanitizerConfig,
    SvgSanitizerOptions, sanitize_svg,
};

#[test]
fn sanitizes_style_element_css_strips_at_rules_and_omits_empty_stylesheets() {
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en">
      <style type="text/css">
        @import url("https://evil.example/a.css");
        @font-face { font-family: "x"; src: url("https://evil.example/f.woff"); }
        /* safe comment */
        .box { fill: #ff0000; stroke: url(#grad1); background-image: url("https://evil.example/bg.png"); width: expression(alert(1)); }
        .only-bad { behavior: url(xss.htc); -moz-binding: url("https://evil.example/xbl"); }
        .splice { fill: u/*x*/rl(#grad1); opacity: 0.5; }
      </style>
      <rect class="box" width="10" height="10" fill="url(#grad1)" filter="url(https://evil.example/f.svg#x)"/>
    </svg>"##;

    let (clean, report) = sanitize_svg(svg, SvgSanitizerOptions::default()).unwrap();
    let s = std::str::from_utf8(clean.as_slice()).unwrap();
    assert!(s.contains("<style type=\"text/css\">"));
    assert!(s.contains(".box{fill:#ff0000;stroke:url(#grad1)}"));
    assert!(s.contains(".splice{opacity:0.5}"));
    assert!(!s.contains("@import"));
    assert!(!s.contains("@font-face"));
    assert!(!s.contains("evil.example"));
    assert!(!s.contains("expression("));
    assert!(!s.contains("only-bad"));
    assert!(!s.contains("filter="));
    assert!(s.contains("xml:lang=\"en\""));
    assert!(report.removed_css_declarations >= 5);
    assert!(report.blocked_uris >= 1);
    assert_eq!(report.sanitized_byte_count, clean.len());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == SvgSanitizationFindingKind::CssRuleStripped)
    );

    // Entirely malicious <style> is omitted cleanly.
    let all_bad_style = br#"<svg xmlns="http://www.w3.org/2000/svg"><style>@import url(x); .a { behavior: url(y); }</style><circle r="5"/></svg>"#;
    let (clean2, _) = sanitize_svg(all_bad_style, SvgSanitizerOptions::default()).unwrap();
    let s2 = std::str::from_utf8(clean2.as_slice()).unwrap();
    assert!(!s2.contains("<style"));
    assert!(s2.contains("<circle"));

    // Unclosed CSS comment fails closed (declaration stripped).
    let unclosed =
        br#"<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:red /* unclosed"/></svg>"#;
    let (clean3, rep3) = sanitize_svg(unclosed, SvgSanitizerOptions::default()).unwrap();
    let s3 = std::str::from_utf8(clean3.as_slice()).unwrap();
    assert!(!s3.contains("style="));
    assert!(rep3.removed_css_declarations >= 1);
}

#[test]
fn defeats_obfuscated_schemes_gates_data_and_external_links() {
    let obfuscated =
        br#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
      <a href="java&#x0A;script:alert(1)"><text>bad1</text></a>
      <a href="j&#x09;ava&#x0D;script:alert(2)"><text>bad2</text></a>
      <a href="//evil.example/path"><text>proto-rel</text></a>
      <a href="https://trusted.example/docs"><text>ext</text></a>
      <image href="data:image/png;base64,iVBORw0KGgo="/>
      <a href="data:image/png;base64,iVBORw0KGgo="><text>no-data-on-a</text></a>
      <image xlink:href="data:image/svg+xml;base64,PHN2Zz4=" xlink:title="bad-svg"/>
    </svg>"#;

    let cfg = SvgSanitizerConfig {
        options: SvgSanitizerOptions {
            allow_data_raster_images: true,
            ..SvgSanitizerOptions::default()
        },
        allow_external_links: true,
        ..SvgSanitizerConfig::default()
    };
    let sanitizer = SvgSanitizer::new(cfg);
    let (clean, report) = sanitizer.sanitize(obfuscated).unwrap();
    let s = std::str::from_utf8(clean.as_slice()).unwrap();
    assert!(!s.contains("javascript"));
    assert!(!s.contains("evil.example"));
    assert!(s.contains("https://trusted.example/docs"));
    assert!(s.contains("data:image/png;base64,iVBORw0KGgo="));
    assert!(!s.contains("data:image/svg+xml"));
    // data: URI was allowed on <image> but blocked on <a>, so only 1 occurrence survives.
    assert_eq!(s.matches("data:image/png;base64").count(), 1);
    assert!(s.contains("xmlns:xlink=\"http://www.w3.org/1999/xlink\""));
    assert!(s.contains("xlink:title=\"bad-svg\""));
    assert!(report.blocked_uris >= 5);

    // Leading UTF-8 BOM in string API rejected fail-closed.
    let bom_err = sanitizer
        .sanitize_str("\u{FEFF}<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
        .unwrap_err();
    assert_eq!(bom_err.kind, SvgSanitizationFailureKind::InvalidXml);
}

#[test]
fn catches_unreferenced_defs_use_cycle_and_expansion_bomb_and_reports_metrics() {
    // Unreferenced cycle hidden inside <defs> must still fail closed.
    let hidden_cycle = br##"<svg xmlns="http://www.w3.org/2000/svg">
      <defs>
        <g id="c1"><use href="#c2"/></g>
        <g id="c2"><use href="#c1"/></g>
      </defs>
      <rect width="10" height="10"/>
    </svg>"##;
    assert_eq!(
        sanitize_svg(hidden_cycle, SvgSanitizerOptions::default())
            .unwrap_err()
            .kind,
        SvgSanitizationFailureKind::UseCycleDetected
    );

    // Unreferenced exponential DAG bomb inside <defs> must also fail closed.
    let mut hidden_bomb =
        String::from(r#"<svg xmlns="http://www.w3.org/2000/svg"><defs><circle id="d0" r="1"/>"#);
    for i in 1..=8 {
        hidden_bomb.push_str(&format!(
            r##"<g id="d{i}"><use href="#d{}"/><use href="#d{}"/></g>"##,
            i - 1,
            i - 1
        ));
    }
    hidden_bomb.push_str(r#"</defs><rect width="5" height="5"/></svg>"#);
    let tight = SvgSanitizerOptions {
        max_use_depth: 16,
        max_use_expansions: 64,
        ..SvgSanitizerOptions::default()
    };
    assert_eq!(
        sanitize_svg(hidden_bomb.as_bytes(), tight)
            .unwrap_err()
            .kind,
        SvgSanitizationFailureKind::UseExpansionBomb
    );

    // Valid small <use> hierarchy reports exact expansion count & depth.
    let valid_use = br##"<svg xmlns="http://www.w3.org/2000/svg">
      <defs>
        <circle id="dot" r="2"/>
        <g id="pair"><use href="#dot"/><use href="#dot"/></g>
      </defs>
      <use href="#pair"/>
    </svg>"##;
    let (_, rep) = sanitize_svg(valid_use, SvgSanitizerOptions::default()).unwrap();
    assert_eq!(rep.max_observed_use_depth, 2);
    assert_eq!(rep.expanded_use_instance_count, 3);
}
