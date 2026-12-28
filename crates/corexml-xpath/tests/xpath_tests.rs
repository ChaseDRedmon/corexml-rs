//! Comprehensive W3C XPath 1.0 tests covering all 13 axes, all 27 core functions,
//! node-set comparisons, namespaces, variables, extensions, and bounded DoS quotas.

use std::sync::Arc;

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathError, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathFailureKind, XmlXPathFunctionResolver, XmlXPathNodeRef,
    XmlXPathOptions, XmlXPathValue, XmlXPathVariableResolver, number_to_xpath_string, xpath_round,
    xpath_string_to_number,
};

fn parse_doc(xml: &str) -> XmlDocument {
    let res = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(res.is_ok(), "failed to parse test XML: {:?}", res.err());
    match res {
        Ok(doc) => doc,
        Err(_) => unreachable!(),
    }
}

fn eval_str(doc: &XmlXPathDocument<'_>, expr: &str, ns: Option<&XmlNamespaceContext>) -> String {
    let compiled = XmlXPathExpression::compile(expr, ns, None);
    assert!(
        compiled.is_ok(),
        "compile failed for `{expr}`: {:?}",
        compiled.err()
    );
    let Ok(compiled) = compiled else {
        return String::new();
    };
    let val = compiled.evaluate_string(doc, doc.root_node(), &XmlXPathContext::new());
    assert!(val.is_ok(), "eval failed for `{expr}`: {:?}", val.err());
    val.map(|s| s.as_str().to_owned()).unwrap_or_default()
}

fn eval_bool(doc: &XmlXPathDocument<'_>, expr: &str, ns: Option<&XmlNamespaceContext>) -> bool {
    let compiled = XmlXPathExpression::compile(expr, ns, None);
    assert!(
        compiled.is_ok(),
        "compile failed for `{expr}`: {:?}",
        compiled.err()
    );
    let Ok(compiled) = compiled else {
        return false;
    };
    let val = compiled.evaluate_boolean(doc, doc.root_node(), &XmlXPathContext::new());
    assert!(val.is_ok(), "eval failed for `{expr}`: {:?}", val.err());
    val.unwrap_or(false)
}

fn eval_num(doc: &XmlXPathDocument<'_>, expr: &str, ns: Option<&XmlNamespaceContext>) -> f64 {
    let compiled = XmlXPathExpression::compile(expr, ns, None);
    assert!(
        compiled.is_ok(),
        "compile failed for `{expr}`: {:?}",
        compiled.err()
    );
    let Ok(compiled) = compiled else {
        return f64::NAN;
    };
    let val = compiled.evaluate_number(doc, doc.root_node(), &XmlXPathContext::new());
    assert!(val.is_ok(), "eval failed for `{expr}`: {:?}", val.err());
    val.unwrap_or(f64::NAN)
}

fn eval_names(
    doc: &XmlXPathDocument<'_>,
    expr: &str,
    ns: Option<&XmlNamespaceContext>,
) -> Vec<String> {
    let compiled = XmlXPathExpression::compile(expr, ns, None);
    assert!(
        compiled.is_ok(),
        "compile failed for `{expr}`: {:?}",
        compiled.err()
    );
    let Ok(compiled) = compiled else {
        return Vec::new();
    };
    let nodes = compiled.evaluate_node_set(doc, doc.root_node(), &XmlXPathContext::new());
    assert!(nodes.is_ok(), "eval failed for `{expr}`: {:?}", nodes.err());
    nodes
        .unwrap_or_default()
        .into_iter()
        .map(|n| doc.qname(n))
        .collect()
}

#[test]
fn all_13_axes_and_reverse_predicate_ordering() {
    let xml = r#"<!--prolog--><?pi target?><root id="r0"><a n="1"><x xml:id="x1">one</x><y>two</y></a><b n="2"><z>three</z><w>four</w></b><c n="3"/></root>"#;
    let dom = parse_doc(xml);
    let doc = XmlXPathDocument::from_document(&dom);

    // child, attribute, descendant, descendant-or-self, self, parent
    assert_eq!(
        eval_names(&doc, "/root/child::*", None),
        vec!["a", "b", "c"]
    );
    assert_eq!(eval_str(&doc, "/root/@id", None), "r0");
    assert_eq!(eval_str(&doc, "/root/a/x/parent::*/@n", None), "1");
    assert_eq!(
        eval_str(&doc, "/root/b/descendant::z/self::z", None),
        "three"
    );
    assert_eq!(
        eval_names(&doc, "/root/descendant-or-self::*[position() > 0]", None).len(),
        8
    );

    // Reverse axis predicate ordering: ancestor::*[1] is immediate parent (<b>), [2] is <root>.
    assert_eq!(eval_str(&doc, "/root/b/z/ancestor::*[1]/@n", None), "2");
    assert_eq!(
        eval_names(&doc, "/root/b/z/ancestor::*[2]", None),
        vec!["root"]
    );
    assert_eq!(
        eval_names(&doc, "/root/b/z/ancestor-or-self::*[1]", None),
        vec!["z"]
    );

    // Sibling axes: preceding-sibling::*[1] is immediately preceding sibling (<b>).
    assert_eq!(
        eval_names(&doc, "/root/c/preceding-sibling::*[1]", None),
        vec!["b"]
    );
    assert_eq!(
        eval_names(&doc, "/root/a/following-sibling::*", None),
        vec!["b", "c"]
    );

    // Following & preceding document axes (attributes excluded, ancestors excluded).
    assert_eq!(
        eval_names(&doc, "/root/a/x/following::*", None),
        vec!["y", "b", "z", "w", "c"]
    );
    assert_eq!(
        eval_names(&doc, "/root/b/w/preceding::*[1]", None),
        vec!["z"]
    );
    assert_eq!(
        eval_names(&doc, "/root/b/z/preceding::*", None),
        vec!["a", "x", "y"]
    );

    // Node type tests including comment() and processing-instruction('pi').
    assert_eq!(eval_str(&doc, "/comment()", None), "prolog");
    assert_eq!(
        eval_str(&doc, "/processing-instruction('pi')", None),
        "target"
    );
    assert_eq!(eval_str(&doc, "/root/a/x/text()", None), "one");

    // Namespace axis includes implicit xml namespace.
    assert!(eval_bool(&doc, "boolean(/root/namespace::xml)", None));
    assert_eq!(
        eval_str(&doc, "string(/root/namespace::xml)", None),
        "http://www.w3.org/XML/1998/namespace"
    );

    // id() lookup via xml:id.
    assert_eq!(eval_str(&doc, "id('x1')", None), "one");
    assert_eq!(eval_str(&doc, "id('missing')", None), "");
}

#[test]
fn all_27_core_functions_and_w3c_numeric_string_edge_cases() {
    let xml = r#"<doc xml:lang="en-US"><item>10</item><item>20.5</item><item>  hello   world  </item><p:ns xmlns:p="urn:example" xml:lang="fr">ok</p:ns></doc>"#;
    let dom = parse_doc(xml);
    let doc = XmlXPathDocument::from_document(&dom);
    let mut ns = XmlNamespaceContext::new();
    assert!(ns.add_namespace("p", "urn:example").is_ok());

    // Node-set functions: last, position, count, id, local-name, namespace-uri, name
    assert_eq!(
        eval_str(&doc, "/doc/item[last()]", None),
        "  hello   world  "
    );
    assert_eq!(eval_str(&doc, "/doc/item[position() = 2]", None), "20.5");
    assert_eq!(eval_num(&doc, "count(/doc/*)", None), 4.0);
    assert_eq!(eval_str(&doc, "local-name(/doc/p:ns)", Some(&ns)), "ns");
    assert_eq!(
        eval_str(&doc, "namespace-uri(/doc/p:ns)", Some(&ns)),
        "urn:example"
    );
    assert_eq!(eval_str(&doc, "name(/doc/p:ns)", Some(&ns)), "p:ns");

    // String functions
    assert_eq!(eval_str(&doc, "string(123)", None), "123");
    assert_eq!(eval_str(&doc, "concat('a', 'b', 'c')", None), "abc");
    assert!(eval_bool(&doc, "starts-with('tefca-rs', 'tefca')", None));
    assert!(eval_bool(&doc, "contains('tefca-rs', 'fca-')", None));
    assert_eq!(
        eval_str(&doc, "substring-before('2026-12-28', '-')", None),
        "2026"
    );
    assert_eq!(
        eval_str(&doc, "substring-after('2026-12-28', '-')", None),
        "12-28"
    );
    assert_eq!(eval_str(&doc, "substring('12345', 1.5, 2.6)", None), "234");
    assert_eq!(eval_str(&doc, "substring('12345', 0, 3)", None), "12");
    assert_eq!(
        eval_str(&doc, "substring('12345', -42, 1 div 0)", None),
        "12345"
    );
    assert_eq!(eval_str(&doc, "substring('12345', 0 div 0, 3)", None), "");
    assert_eq!(
        eval_str(&doc, "substring('12345', -1 div 0, 1 div 0)", None),
        ""
    );
    assert_eq!(eval_num(&doc, "string-length('a😀b')", None), 3.0);
    assert_eq!(
        eval_str(&doc, "normalize-space(/doc/item[3])", None),
        "hello world"
    );
    assert_eq!(
        eval_str(&doc, "translate('bar', 'abc', 'ABC')", None),
        "BAr"
    );
    assert_eq!(
        eval_str(&doc, "translate('--aaa--', 'abc-', 'ABC')", None),
        "AAA"
    );

    // Boolean functions including lang()
    assert!(eval_bool(
        &doc,
        "boolean(1) and not(false()) and true()",
        None
    ));
    assert!(eval_bool(&doc, "boolean(/doc/item[1][lang('en')])", None));
    assert!(eval_bool(
        &doc,
        "boolean(/doc/item[1][lang('EN-us')])",
        None
    ));
    assert!(!eval_bool(&doc, "boolean(/doc/item[1][lang('e')])", None));
    assert!(eval_bool(&doc, "boolean(/doc/p:ns[lang('fr')])", Some(&ns)));

    // Number functions & W3C quirks
    assert_eq!(eval_num(&doc, "number(' -12.5 ')", None), -12.5);
    assert!(eval_num(&doc, "number('+1')", None).is_nan());
    assert!(eval_num(&doc, "number('1e5')", None).is_nan());
    assert!(eval_num(&doc, "number('NaN')", None).is_nan());
    assert!(eval_num(&doc, "number('Infinity')", None).is_nan());
    assert_eq!(
        eval_num(&doc, "sum(/doc/item[position() <= 2])", None),
        30.5
    );
    assert_eq!(eval_num(&doc, "floor(1.9)", None), 1.0);
    assert_eq!(eval_num(&doc, "ceiling(1.1)", None), 2.0);
    assert_eq!(eval_num(&doc, "round(0.5)", None), 1.0);
    assert_eq!(eval_num(&doc, "round(-1.5)", None), -1.0);
    assert_eq!(xpath_round(-0.5).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(number_to_xpath_string(-0.0), "0");
    assert_eq!(number_to_xpath_string(f64::NAN), "NaN");
    assert_eq!(number_to_xpath_string(f64::INFINITY), "Infinity");
    assert_eq!(number_to_xpath_string(f64::NEG_INFINITY), "-Infinity");
    assert!(xpath_string_to_number("+1").is_nan());
}

#[test]
fn comparisons_namespaces_variables_and_extension_functions() {
    let xml =
        r#"<root xmlns:a="urn:a" xmlns:b="urn:b"><a:n>1</a:n><a:n>5</a:n><b:n>5</b:n></root>"#;
    let dom = parse_doc(xml);
    let doc = XmlXPathDocument::from_document(&dom);
    let mut ns = XmlNamespaceContext::new();
    assert!(ns.add_namespace("a", "urn:a").is_ok());
    assert!(ns.add_namespace("b", "urn:b").is_ok());

    // NodeSet-to-NodeSet existential semantics
    assert!(eval_bool(&doc, "/root/a:n = /root/b:n", Some(&ns)));
    assert!(eval_bool(&doc, "/root/a:n != /root/b:n", Some(&ns)));
    assert!(eval_bool(&doc, "/root/a:n < 3", Some(&ns)));
    assert!(!eval_bool(&doc, "/root/a:n > 10", Some(&ns)));
    assert_eq!(
        eval_names(&doc, "/root/a:* | /root/b:*", Some(&ns)),
        vec!["a:n", "a:n", "b:n"]
    );

    // Unbound prefix rejected eagerly
    let err = XmlXPathExpression::compile("/root/missing:el", Some(&ns), None);
    assert_eq!(
        err.err().map(|e| e.kind),
        Some(XmlXPathFailureKind::UnknownNamespacePrefix)
    );

    // Variable resolver & custom extension function (`here()`)
    struct Vars;
    impl XmlXPathVariableResolver for Vars {
        fn resolve_variable(&self, _ns: &str, local: &str) -> Option<XmlXPathValue> {
            (local == "target").then(|| XmlXPathValue::Number(5.0))
        }
    }
    struct HereFn(XmlXPathNodeRef);
    impl XmlXPathFunctionResolver for HereFn {
        fn invoke_function(
            &self,
            _ns: &str,
            local: &str,
            args: &[XmlXPathValue],
            _ctx: XmlXPathNodeRef,
        ) -> Result<Option<XmlXPathValue>, XmlXPathError> {
            if local == "here" && args.is_empty() {
                Ok(Some(XmlXPathValue::from_node(self.0)))
            } else {
                Ok(None)
            }
        }
    }

    let root_el = doc.root_element_node();
    assert!(root_el.is_some());
    let here_fn = HereFn(root_el.unwrap_or(doc.root_node()));
    let vars = Vars;
    let ctx = XmlXPathContext {
        variable_resolver: Some(&vars),
        function_resolver: Some(&here_fn),
        ..XmlXPathContext::new()
    };
    let expr = XmlXPathExpression::compile("count(here()/a:n[. = $target])", Some(&ns), None);
    assert!(expr.is_ok());
    if let Ok(expr) = expr {
        assert_eq!(
            expr.evaluate_number(&doc, doc.root_node(), &ctx).ok(),
            Some(1.0)
        );
    }
}

#[test]
fn enforces_all_compilation_and_evaluation_quotas() {
    let xml = r#"<a><b><c><d><e/></d></c></b></a>"#;
    let dom = parse_doc(xml);
    let doc = XmlXPathDocument::from_document(&dom);

    // max_expression_length
    let tight_len = XmlXPathOptions {
        max_expression_length: 4,
        ..XmlXPathOptions::default()
    };
    assert_eq!(
        XmlXPathExpression::compile("/a/b/c", None, Some(&tight_len))
            .err()
            .map(|e| e.kind),
        Some(XmlXPathFailureKind::LimitExceeded)
    );

    // max_ast_depth (chained operators cannot bypass depth cap!)
    let tight_ast = XmlXPathOptions {
        max_ast_depth: 4,
        ..XmlXPathOptions::default()
    };
    assert_eq!(
        XmlXPathExpression::compile("1 + 1 + 1 + 1 + 1 + 1", None, Some(&tight_ast))
            .err()
            .map(|e| e.kind),
        Some(XmlXPathFailureKind::LimitExceeded)
    );

    // max_evaluation_steps (//*//*//* explosion)
    let tight_steps = XmlXPathOptions {
        max_evaluation_steps: 20,
        ..XmlXPathOptions::default()
    };
    let compiled = XmlXPathExpression::compile("//*//*//*", None, None);
    assert!(compiled.is_ok());
    if let Ok(expr) = compiled {
        let ctx = XmlXPathContext {
            options: tight_steps,
            budget: Some(Arc::new(XmlXPathExecutionBudget::new(20, 1024))),
            ..XmlXPathContext::new()
        };
        assert_eq!(
            expr.evaluate(&doc, doc.root_node(), &ctx)
                .err()
                .map(|e| e.kind),
            Some(XmlXPathFailureKind::LimitExceeded)
        );
    }

    // max_result_nodes
    let tight_nodes = XmlXPathOptions {
        max_result_nodes: 2,
        ..XmlXPathOptions::default()
    };
    if let Ok(expr) = XmlXPathExpression::compile("//*", None, None) {
        let ctx = XmlXPathContext {
            options: tight_nodes,
            ..XmlXPathContext::new()
        };
        assert_eq!(
            expr.evaluate(&doc, doc.root_node(), &ctx)
                .err()
                .map(|e| e.kind),
            Some(XmlXPathFailureKind::LimitExceeded)
        );
    }

    // max_string_length & max_total_string_chars
    if let Ok(expr) = XmlXPathExpression::compile("concat('abcdef', 'ghijkl')", None, None) {
        let ctx_len = XmlXPathContext {
            options: XmlXPathOptions {
                max_string_length: 8,
                ..XmlXPathOptions::default()
            },
            ..XmlXPathContext::new()
        };
        assert_eq!(
            expr.evaluate(&doc, doc.root_node(), &ctx_len)
                .err()
                .map(|e| e.kind),
            Some(XmlXPathFailureKind::LimitExceeded)
        );

        let ctx_total = XmlXPathContext {
            options: XmlXPathOptions {
                max_total_string_chars: 10,
                ..XmlXPathOptions::default()
            },
            ..XmlXPathContext::new()
        };
        assert_eq!(
            expr.evaluate(&doc, doc.root_node(), &ctx_total)
                .err()
                .map(|e| e.kind),
            Some(XmlXPathFailureKind::LimitExceeded)
        );
    }
}
