//! Comprehensive integration, Schematron binding, and security tests for `corexml-xpath2`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_schematron::{
    SCHEMATRON_NS_URI, SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_xpath::XmlNamespaceContext;
use corexml_xpath2::{
    InMemoryDocumentResolver, XPath2SchematronQueryBinding, XmlXPath2Context, XmlXPath2Expression,
    XmlXPath2FailureKind, XmlXPath2Options,
};

fn eval_str(doc: &XmlDocument, expr: &str, ns: Option<&XmlNamespaceContext>) -> String {
    let compiled = XmlXPath2Expression::compile(expr, ns, None).unwrap();
    let seq = compiled
        .evaluate_document(doc, &XmlXPath2Context::new())
        .unwrap();
    let xp_doc = corexml_xpath::XmlXPathDocument::from_document(doc);
    let budget = corexml_xpath::XmlXPathExecutionBudget::new(100_000, 1024 * 1024);
    seq.to_string_value(&xp_doc, &budget, 1024 * 1024).unwrap()
}

fn eval_bool(doc: &XmlDocument, expr: &str, ns: Option<&XmlNamespaceContext>) -> bool {
    let compiled = XmlXPath2Expression::compile(expr, ns, None).unwrap();
    compiled
        .evaluate_document(doc, &XmlXPath2Context::new())
        .unwrap()
        .effective_boolean_value()
        .unwrap()
}

#[test]
fn xpath2_sequences_for_quantified_comparisons_types_and_wildcards() {
    let xml = r#"<r xmlns:p="urn:p">
      <item id="a" n="1">foo</item>
      <item id="b" n="2">bar</item>
      <p:item id="c" n="3">baz</p:item>
      <for><to>kw-safe</to></for>
    </r>"#;
    let doc = XmlDocument::parse_str(xml, XmlDocumentOptions::default()).unwrap();
    let mut ns = XmlNamespaceContext::new();
    ns.add_namespace("p", "urn:p").unwrap();

    // Sequences, range, for, sum/avg/min/max.
    assert_eq!(
        eval_str(&doc, "string-join((1 to 4), '-')", None),
        "1-2-3-4"
    );
    assert_eq!(eval_str(&doc, "sum((1, 2, 3, 4))", None), "10");
    assert_eq!(eval_str(&doc, "avg((2, 4, 6))", None), "4");
    assert_eq!(eval_str(&doc, "min((5, 2, 9))", None), "2");
    assert_eq!(eval_str(&doc, "max((5, 2, 9))", None), "9");
    assert_eq!(
        eval_str(
            &doc,
            "string-join(for $x in (1, 2, 3) return $x * 2, ',')",
            None
        ),
        "2,4,6"
    );
    assert_eq!(eval_str(&doc, "7 idiv 2", None), "3");
    assert_eq!(eval_str(&doc, "7 mod 4", None), "3");

    // Keyword element names in path steps (`for`/`to`).
    assert_eq!(eval_str(&doc, "/r/for/to", None), "kw-safe");

    // Quantified expressions & if/then/else.
    assert!(eval_bool(
        &doc,
        "every $i in /r/item satisfies exists($i/@id)",
        None
    ));
    assert!(eval_bool(
        &doc,
        "some $i in /r/item satisfies $i/@n eq '2'",
        None
    ));
    assert_eq!(
        eval_str(&doc, "if (1 lt 2) then 'yes' else 'no'", None),
        "yes"
    );

    // Node comparisons & union/intersect/except.
    assert!(eval_bool(&doc, "/r/item[1] << /r/item[2]", None));
    assert!(eval_bool(&doc, "/r/item[2] >> /r/item[1]", None));
    assert!(eval_bool(&doc, "/r/item[1] is /r/item[@id='a']", None));
    assert_eq!(eval_str(&doc, "count(/r/item union /r/*:item)", None), "3");
    assert_eq!(
        eval_str(&doc, "count(/r/item intersect /r/*:item)", None),
        "2"
    );
    assert_eq!(eval_str(&doc, "count(/r/*:item except /r/item)", None), "1");

    // EQName wildcard `Q{ns}local`.
    assert_eq!(eval_str(&doc, "/r/Q{urn:p}item", None), "baz");

    // Cast, castable, instance of.
    assert!(eval_bool(&doc, "'42' castable as xs:integer", None));
    assert!(!eval_bool(&doc, "'abc' castable as xs:integer", None));
    assert_eq!(eval_str(&doc, "('42' cast as xs:integer) + 8", None), "50");
    assert!(eval_bool(&doc, "42 instance of xs:integer", None));
    assert!(eval_bool(&doc, "/r/item instance of element()+", None));
}

#[test]
fn xpath3_subset_and_string_regex_doc_functions() {
    let doc = XmlDocument::parse_str(
        "<root><v>Alpha</v><v>beta</v><v>Alpha</v></root>",
        XmlDocumentOptions::default(),
    )
    .unwrap();

    // XPath 3.0/3.1 subset enabled by default.
    assert_eq!(
        eval_str(&doc, "let $x := 'hello' return $x || ' world'", None),
        "hello world"
    );
    assert_eq!(
        eval_str(
            &doc,
            "string-join(('a', 'b', 'c') ! upper-case(.), '-')",
            None
        ),
        "A-B-C"
    );
    assert_eq!(
        eval_str(&doc, "'  hi  ' => normalize-space() => upper-case()", None),
        "HI"
    );

    // Disabled when enable_xpath3_subset = false.
    let no_xp3 = XmlXPath2Options {
        enable_xpath3_subset: false,
        ..XmlXPath2Options::default()
    };
    for expr in [
        "let $x := 1 return $x",
        "'a' || 'b'",
        "(1, 2) ! .",
        "'a' => upper-case()",
    ] {
        assert_eq!(
            XmlXPath2Expression::compile(expr, None, Some(&no_xp3))
                .unwrap_err()
                .kind,
            XmlXPath2FailureKind::UnsupportedFeature,
            "expr={expr}"
        );
    }

    // Regex & string functions.
    assert!(eval_bool(&doc, "matches('20261228', '^[0-9]{8}$')", None));
    assert!(eval_bool(&doc, "matches('ABC', '^abc$', 'i')", None));
    assert_eq!(
        eval_str(&doc, "replace('a1b2', '[0-9]', '#')", None),
        "a#b#"
    );
    assert_eq!(
        eval_str(&doc, "string-join(tokenize('x,y,z', ','), '|')", None),
        "x|y|z"
    );
    assert_eq!(eval_str(&doc, "count(distinct-values(/root/v))", None), "2");
    assert!(eval_bool(&doc, "ends-with('file.xml', '.xml')", None));
    assert_eq!(
        eval_str(
            &doc,
            "string-join(subsequence((10,20,30,40), 2, 2), ',')",
            None
        ),
        "20,30"
    );
    assert!(eval_bool(&doc, "deep-equal((1, 2), (1, 2))", None));

    // Offline doc()/doc-available() fail closed without resolver.
    assert!(!eval_bool(
        &doc,
        "doc-available('file:///etc/passwd')",
        None
    ));
    let compiled_doc =
        XmlXPath2Expression::compile("doc('file:///etc/passwd')", None, None).unwrap();
    assert_eq!(
        compiled_doc
            .evaluate_document(&doc, &XmlXPath2Context::new())
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::DynamicError
    );

    let mut resolver = InMemoryDocumentResolver::new();
    let other = Arc::new(XmlDocument::parse_str("<ext/>", XmlDocumentOptions::default()).unwrap());
    resolver.add("urn:ext", other);
    let ctx = XmlXPath2Context {
        document_resolver: Some(&resolver),
        ..XmlXPath2Context::new()
    };
    let avail = XmlXPath2Expression::compile("doc-available('urn:ext')", None, None).unwrap();
    assert!(
        avail
            .evaluate_document(&doc, &ctx)
            .unwrap()
            .effective_boolean_value()
            .unwrap()
    );
}

#[test]
fn schematron_xpath2_and_xpath3_binding_end_to_end_and_security_limits() {
    let sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}" queryBinding="xpath2">
          <ns prefix="c" uri="urn:c"/>
          <pattern>
            <rule context="c:doc">
              <let name="okTag" value="'OK'"/>
              <assert id="a_date" test="matches(@date, '^[0-9]{{8}}$')">bad date</assert>
              <assert id="a_items" test="every $i in c:item satisfies starts-with($i/@code, $okTag)">bad item</assert>
              <assert id="a_join" test="(('x' || 'y') = 'xy')">concat failed</assert>
            </rule>
          </pattern>
        </schema>"#
    );
    let binding = Arc::new(XPath2SchematronQueryBinding::default());
    let comp_opts = SchematronCompilationOptions {
        query_binding: Some(binding),
        ..SchematronCompilationOptions::default()
    };
    let schema = SchematronSchema::compile_str(&sch, &comp_opts).unwrap();

    let good = r#"<doc xmlns="urn:c" date="20261228"><item code="OK-1"/><item code="OK-2"/></doc>"#;
    let good_rep = schema
        .validate_str(good, &SchematronValidationOptions::default())
        .unwrap();
    assert!(good_rep.is_valid, "{:?}", good_rep.findings);

    let bad = r#"<doc xmlns="urn:c" date="bad"><item code="OK-1"/><item code="NO-2"/></doc>"#;
    let bad_rep = schema
        .validate_str(bad, &SchematronValidationOptions::default())
        .unwrap();
    assert!(!bad_rep.is_valid);
    assert_eq!(bad_rep.findings.len(), 2);

    // Regex quantifier bomb rejected.
    let doc = XmlDocument::parse_str("<r/>", XmlDocumentOptions::default()).unwrap();
    let bomb = XmlXPath2Expression::compile("matches('a', 'a{999999}')", None, None).unwrap();
    assert_eq!(
        bomb.evaluate_document(&doc, &XmlXPath2Context::new())
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::LimitExceeded
    );

    // Step budget & sequence length limits enforced.
    let tiny_steps = XmlXPath2Context {
        options: XmlXPath2Options {
            max_evaluation_steps: 2,
            ..XmlXPath2Options::default()
        },
        ..XmlXPath2Context::new()
    };
    let complex = XmlXPath2Expression::compile("sum((1, 2, 3, 4))", None, None).unwrap();
    assert_eq!(
        complex
            .evaluate_document(&doc, &tiny_steps)
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::LimitExceeded
    );

    let big_range = XmlXPath2Expression::compile("1 to 100000", None, None).unwrap();
    assert_eq!(
        big_range
            .evaluate_document(&doc, &XmlXPath2Context::new())
            .unwrap_err()
            .kind,
        XmlXPath2FailureKind::LimitExceeded
    );
}
