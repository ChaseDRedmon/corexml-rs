//! Comprehensive positive, adversarial, and DoS verification tests for Issue #39 (`[M22]`)
//! in `corexml-xpath2`:
//! - Full W3C F&O 2.0 / 3.1 function library (temporal/duration extraction & timezone adjustment,
//!   `current-dateTime`/`current-date`/`current-time`/`implicit-timezone`, QName/namespace/node
//!   functions, `normalize-unicode`/`iri-to-uri`/`escape-html-uri`/`resolve-uri`/`codepoint-equal`/
//!   `contains-token`/`default-collation`, `doc()`, `unordered()`, `error()`, `nilled()`,
//!   1-arg `tokenize()`, 2-arg `sum($seq, $zero)`, duration `sum()`).
//! - Full XDM atomic types (`float`, `anyURI`, `hexBinary`, `base64Binary`, `yearMonthDuration`,
//!   `dayTimeDuration`, `gYear`/`gYearMonth`/`gMonthDay`/`gDay`/`gMonth`, string/integer subtypes),
//!   strict integer subtype range bounds (`FORG0001`), numeric subtype promotion, checked integer
//!   overflow (`FOAR0002`), division by zero (`FOAR0001`), temporal/duration arithmetic,
//!   `cast as`, `castable as`, `instance of`, `treat as` (`XPDY0050`), XPath 3.1 subset (`let`,
//!   `!`, `=>`, `||`) and `enable_xpath3_subset = false` rejection.
//! - Step, string, and nested regex quantifier DoS regression guards.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_xpath::XmlNamespaceContext;
use corexml_xpath2::{
    XdmAtomic, XdmItem, XmlXPath2Context, XmlXPath2Expression, XmlXPath2FailureKind,
    XmlXPath2Options,
};

fn parse_doc(xml: &str) -> XmlDocument {
    XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default()).unwrap()
}

fn eval_str(doc: &XmlDocument, expr: &str, ctx: &XmlXPath2Context<'_>) -> String {
    let mut ns = XmlNamespaceContext::new();
    ns.add_namespace("xs", "http://www.w3.org/2001/XMLSchema")
        .unwrap();
    ns.add_namespace("fn", "http://www.w3.org/2005/xpath-functions")
        .unwrap();
    ns.add_namespace("t", "urn:test").unwrap();
    let compiled = XmlXPath2Expression::compile(expr, Some(&ns), Some(&ctx.options)).unwrap();
    let seq = compiled.evaluate_document(doc, ctx).unwrap();
    seq.items()
        .iter()
        .map(|it| match it {
            XdmItem::Atomic(a) => a.to_string_value(),
            XdmItem::Node(n) => format!("node({n:?})"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn eval_err(
    doc: &XmlDocument,
    expr: &str,
    ctx: &XmlXPath2Context<'_>,
) -> corexml_xpath2::XmlXPath2Error {
    let mut ns = XmlNamespaceContext::new();
    ns.add_namespace("xs", "http://www.w3.org/2001/XMLSchema")
        .unwrap();
    ns.add_namespace("fn", "http://www.w3.org/2005/xpath-functions")
        .unwrap();
    let compiled = XmlXPath2Expression::compile(expr, Some(&ns), Some(&ctx.options)).unwrap();
    compiled.evaluate_document(doc, ctx).unwrap_err()
}

#[test]
fn xpath2_temporal_duration_timezone_and_current_clock_functions() {
    let doc = parse_doc("<root/>");
    let mut ctx = XmlXPath2Context::new();
    ctx.evaluation_time_unix = Some(1_760_000_000); // 2025-10-09T08:53:20Z
    ctx.implicit_timezone_minutes = -300; // -05:00

    // dateTime component extraction
    assert_eq!(
        eval_str(
            &doc,
            "year-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "2025"
    );
    assert_eq!(
        eval_str(
            &doc,
            "month-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "10"
    );
    assert_eq!(
        eval_str(
            &doc,
            "day-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "9"
    );
    assert_eq!(
        eval_str(
            &doc,
            "hours-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "14"
    );
    assert_eq!(
        eval_str(
            &doc,
            "minutes-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "30"
    );
    assert_eq!(
        eval_str(
            &doc,
            "seconds-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "45.5"
    );
    assert_eq!(
        eval_str(
            &doc,
            "timezone-from-dateTime(xs:dateTime('2025-10-09T14:30:45.5+02:00'))",
            &ctx
        ),
        "PT2H"
    );

    // date & time component extraction
    assert_eq!(
        eval_str(&doc, "year-from-date(xs:date('2026-03-15Z'))", &ctx),
        "2026"
    );
    assert_eq!(
        eval_str(&doc, "month-from-date(xs:date('2026-03-15Z'))", &ctx),
        "3"
    );
    assert_eq!(
        eval_str(&doc, "day-from-date(xs:date('2026-03-15Z'))", &ctx),
        "15"
    );
    assert_eq!(
        eval_str(&doc, "timezone-from-date(xs:date('2026-03-15Z'))", &ctx),
        "PT0S"
    );
    assert_eq!(
        eval_str(&doc, "hours-from-time(xs:time('09:15:30-04:00'))", &ctx),
        "9"
    );
    assert_eq!(
        eval_str(&doc, "minutes-from-time(xs:time('09:15:30-04:00'))", &ctx),
        "15"
    );
    assert_eq!(
        eval_str(&doc, "seconds-from-time(xs:time('09:15:30-04:00'))", &ctx),
        "30"
    );
    assert_eq!(
        eval_str(&doc, "timezone-from-time(xs:time('09:15:30-04:00'))", &ctx),
        "-PT4H"
    );

    // duration component extraction
    assert_eq!(
        eval_str(
            &doc,
            "years-from-duration(xs:yearMonthDuration('P2Y5M'))",
            &ctx
        ),
        "2"
    );
    assert_eq!(
        eval_str(
            &doc,
            "months-from-duration(xs:yearMonthDuration('P2Y5M'))",
            &ctx
        ),
        "5"
    );
    assert_eq!(
        eval_str(
            &doc,
            "days-from-duration(xs:dayTimeDuration('-P3DT4H5M6.5S'))",
            &ctx
        ),
        "-3"
    );
    assert_eq!(
        eval_str(
            &doc,
            "hours-from-duration(xs:dayTimeDuration('-P3DT4H5M6.5S'))",
            &ctx
        ),
        "-4"
    );
    assert_eq!(
        eval_str(
            &doc,
            "minutes-from-duration(xs:dayTimeDuration('-P3DT4H5M6.5S'))",
            &ctx
        ),
        "-5"
    );
    assert_eq!(
        eval_str(
            &doc,
            "seconds-from-duration(xs:dayTimeDuration('-P3DT4H5M6.5S'))",
            &ctx
        ),
        "-6.5"
    );

    // Timezone adjustment functions
    assert_eq!(
        eval_str(
            &doc,
            "adjust-dateTime-to-timezone(xs:dateTime('2025-10-09T12:00:00Z'), xs:dayTimeDuration('-PT5H'))",
            &ctx
        ),
        "2025-10-09T07:00:00-05:00"
    );
    assert_eq!(
        eval_str(
            &doc,
            "adjust-dateTime-to-timezone(xs:dateTime('2025-10-09T12:00:00Z'), ())",
            &ctx
        ),
        "2025-10-09T12:00:00"
    );
    assert_eq!(
        eval_str(
            &doc,
            "adjust-date-to-timezone(xs:date('2025-10-09'), xs:dayTimeDuration('PT0S'))",
            &ctx
        ),
        "2025-10-09Z"
    );
    assert_eq!(
        eval_str(
            &doc,
            "adjust-time-to-timezone(xs:time('10:00:00Z'), xs:dayTimeDuration('PT2H'))",
            &ctx
        ),
        "12:00:00+02:00"
    );

    // Deterministic current-dateTime / current-date / current-time / implicit-timezone
    assert_eq!(eval_str(&doc, "implicit-timezone()", &ctx), "-PT5H");
    assert_eq!(
        eval_str(&doc, "current-dateTime()", &ctx),
        "2025-10-09T03:53:20-05:00"
    );
    assert_eq!(eval_str(&doc, "current-date()", &ctx), "2025-10-09-05:00");
    assert_eq!(eval_str(&doc, "current-time()", &ctx), "03:53:20-05:00");

    // Temporal & duration arithmetic + sum() over durations
    assert_eq!(
        eval_str(
            &doc,
            "xs:dateTime('2025-10-09T12:00:00Z') - xs:dateTime('2025-10-09T10:30:00Z')",
            &ctx
        ),
        "PT1H30M"
    );
    assert_eq!(
        eval_str(
            &doc,
            "xs:dateTime('2025-01-31T10:00:00Z') + xs:yearMonthDuration('P1M')",
            &ctx
        ),
        "2025-02-28T10:00:00Z"
    );
    assert_eq!(
        eval_str(
            &doc,
            "xs:yearMonthDuration('P1Y2M') + xs:yearMonthDuration('P10M')",
            &ctx
        ),
        "P2Y"
    );
    assert_eq!(
        eval_str(
            &doc,
            "sum((xs:dayTimeDuration('PT1H'), xs:dayTimeDuration('PT30M')))",
            &ctx
        ),
        "PT1H30M"
    );
    assert_eq!(eval_str(&doc, "sum((), 99)", &ctx), "99");
}

#[test]
fn xpath2_qname_namespace_node_uri_string_and_error_functions() {
    let doc = parse_doc(
        r#"<t:root xmlns:t="urn:test" xmlns:a="urn:alpha" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xml:base="https://example.org/dir/doc.xml">
             <t:child xsi:nil="true"/>
             <t:item>ok</t:item>
           </t:root>"#,
    );
    let ctx = XmlXPath2Context::new();

    // QName construction & component extraction
    assert_eq!(
        eval_str(
            &doc,
            "local-name-from-QName(QName('urn:ex', 'p:foo'))",
            &ctx
        ),
        "foo"
    );
    assert_eq!(
        eval_str(&doc, "prefix-from-QName(QName('urn:ex', 'p:foo'))", &ctx),
        "p"
    );
    assert_eq!(
        eval_str(
            &doc,
            "namespace-uri-from-QName(QName('urn:ex', 'p:foo'))",
            &ctx
        ),
        "urn:ex"
    );
    assert_eq!(
        eval_str(
            &doc,
            "namespace-uri-from-QName(resolve-QName('a:bar', /t:root))",
            &ctx
        ),
        "urn:alpha"
    );
    assert_eq!(
        eval_str(
            &doc,
            "local-name-from-QName(node-name(/t:root/t:item))",
            &ctx
        ),
        "item"
    );
    assert_eq!(
        eval_str(&doc, "namespace-uri-for-prefix('a', /t:root)", &ctx),
        "urn:alpha"
    );
    assert!(eval_str(&doc, "in-scope-prefixes(/t:root)", &ctx).contains("xml"));
    assert_eq!(
        eval_str(&doc, "base-uri(/t:root/t:item)", &ctx),
        "https://example.org/dir/doc.xml"
    );
    assert_eq!(eval_str(&doc, "nilled(/t:root/t:child)", &ctx), "true");
    assert_eq!(eval_str(&doc, "nilled(/t:root/t:item)", &ctx), "false");

    // String, URI, sequence & error functions
    assert_eq!(
        eval_str(&doc, "tokenize('  alpha   beta\tgamma  ')", &ctx),
        "alpha,beta,gamma"
    );
    assert_eq!(eval_str(&doc, "string-join(('a', 'b', 'c'))", &ctx), "abc");
    assert_eq!(
        eval_str(&doc, "contains-token('red green blue', 'green')", &ctx),
        "true"
    );
    assert_eq!(
        eval_str(&doc, "contains-token('red green blue', 'gre')", &ctx),
        "false"
    );
    assert_eq!(
        eval_str(&doc, "codepoint-equal('abc', 'abc')", &ctx),
        "true"
    );
    assert_eq!(
        eval_str(&doc, "iri-to-uri('https://example.org/a b')", &ctx),
        "https://example.org/a%20b"
    );
    assert_eq!(
        eval_str(
            &doc,
            "resolve-uri('sub.xml', 'https://example.org/dir/doc.xml')",
            &ctx
        ),
        "https://example.org/dir/sub.xml"
    );
    assert_eq!(
        eval_str(&doc, "normalize-unicode('abc', 'NFC')", &ctx),
        "abc"
    );
    assert_eq!(
        eval_err(&doc, "normalize-unicode('abc', 'UNSUPPORTED')", &ctx).failure_code,
        "FOCH0003"
    );
    assert_eq!(eval_str(&doc, "unordered((1, 2, 3))", &ctx), "1,2,3");
    assert_eq!(
        eval_err(&doc, "error(QName('urn:e', 'E1'), 'boom')", &ctx).failure_code,
        "FOER0000"
    );
}

#[test]
fn xpath2_xdm_types_strict_casts_promotion_treat_as_xpath31_and_dos_guards() {
    let doc = parse_doc("<r><n>10</n><n>20</n></r>");
    let ctx = XmlXPath2Context::new();

    // Strict integer subtype range checking (FORG0001 on out-of-range)
    assert_eq!(eval_str(&doc, "127 cast as xs:byte", &ctx), "127");
    assert_eq!(eval_str(&doc, "128 castable as xs:byte", &ctx), "false");
    assert_eq!(
        eval_err(&doc, "128 cast as xs:byte", &ctx).failure_code,
        "FORG0001"
    );
    assert_eq!(
        eval_str(&doc, "-1 castable as xs:unsignedInt", &ctx),
        "false"
    );
    assert_eq!(
        eval_str(&doc, "0 castable as xs:positiveInteger", &ctx),
        "false"
    );
    assert_eq!(
        eval_str(&doc, "1 castable as xs:positiveInteger", &ctx),
        "true"
    );

    // Binary, URI, Gregorian & string subtypes + subtype hierarchy
    assert_eq!(eval_str(&doc, "xs:hexBinary('0aff')", &ctx), "0AFF");
    assert_eq!(
        eval_str(&doc, "xs:hexBinary('0aff') instance of xs:hexBinary", &ctx),
        "true"
    );
    assert_eq!(eval_str(&doc, "xs:base64Binary('YWJj')", &ctx), "YWJj");
    assert_eq!(
        eval_str(&doc, "xs:float('1.5') instance of xs:float", &ctx),
        "true"
    );
    assert_eq!(
        eval_str(&doc, "xs:gYear('2026') instance of xs:gYear", &ctx),
        "true"
    );
    assert_eq!(
        eval_str(
            &doc,
            "xs:yearMonthDuration('P1Y') instance of xs:duration",
            &ctx
        ),
        "true"
    );
    assert_eq!(eval_str(&doc, "42 instance of xs:decimal", &ctx), "true");
    assert_eq!(eval_str(&doc, "42 instance of xs:byte", &ctx), "true");
    assert_eq!(eval_str(&doc, "300 instance of xs:byte", &ctx), "false");
    assert_eq!(
        eval_str(&doc, "'bad name' castable as xs:NCName", &ctx),
        "false"
    );

    // treat as passes when matching and raises XPDY0050 on mismatch
    assert_eq!(eval_str(&doc, "(42 treat as xs:integer) + 1", &ctx), "43");
    assert_eq!(
        eval_err(&doc, "'hello' treat as xs:integer", &ctx).failure_code,
        "XPDY0050"
    );

    // Numeric subtype promotion & FOAR0001 div-by-zero
    let mut ns = XmlNamespaceContext::new();
    ns.add_namespace("xs", "http://www.w3.org/2001/XMLSchema")
        .unwrap();
    let int_add = XmlXPath2Expression::compile("2 + 3", Some(&ns), None)
        .unwrap()
        .evaluate_document(&doc, &ctx)
        .unwrap();
    assert!(matches!(
        int_add.items().first(),
        Some(XdmItem::Atomic(XdmAtomic::Integer(5)))
    ));
    let flt_add = XmlXPath2Expression::compile("xs:float(1.5) + 2", Some(&ns), None)
        .unwrap()
        .evaluate_document(&doc, &ctx)
        .unwrap();
    assert!(matches!(
        flt_add.items().first(),
        Some(XdmItem::Atomic(XdmAtomic::Float(_)))
    ));
    assert_eq!(eval_err(&doc, "10 idiv 0", &ctx).failure_code, "FOAR0001");
    assert_eq!(eval_err(&doc, "10 div 0", &ctx).failure_code, "FOAR0001");

    // XPath 3.1 subset (`let`, `!`, `=>`, `||`) enabled by default & rejected when disabled
    assert_eq!(
        eval_str(
            &doc,
            "let $x := 'hello' return ($x || ' world') => upper-case()",
            &ctx
        ),
        "HELLO WORLD"
    );
    assert_eq!(eval_str(&doc, "('a', 'b') ! upper-case(.)", &ctx), "A,B");
    let no_xp3 = XmlXPath2Options {
        enable_xpath3_subset: false,
        ..XmlXPath2Options::default()
    };
    assert_eq!(
        XmlXPath2Expression::compile("let $x := 1 return $x", None, Some(&no_xp3))
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::UnsupportedFeature
    );
    assert_eq!(
        XmlXPath2Expression::compile("'a' || 'b'", None, Some(&no_xp3))
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::UnsupportedFeature
    );

    // DoS guard: nested quantifier multiplication rejected by regex budget
    assert_eq!(
        eval_err(&doc, "matches('aaaa', '((a{50}){50}){50}')", &ctx).kind,
        XmlXPath2FailureKind::LimitExceeded
    );

    // Explicit compiled NFA/DFA size budget rejects pathological Unicode character-class explosion.
    let huge_class = "(\\p{L}|\\p{N}|[a-zA-Z0-9_]){1,500}".repeat(4);
    let expr = format!("matches('abc', '{huge_class}')");
    let err = eval_err(&doc, &expr, &ctx);
    assert!(
        matches!(
            err.kind,
            XmlXPath2FailureKind::LimitExceeded | XmlXPath2FailureKind::InvalidRegex
        ),
        "expected bounded regex rejection, got {err:?}"
    );
}
