//! M25 adversarial, boundary, and quota tests for `corexml-xpath`.

use std::sync::Arc;

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathExecutionBudget,
    XmlXPathExpression, XmlXPathFailureKind, XmlXPathOptions, number_to_xpath_string,
};

#[test]
fn rejects_unknown_functions_unbound_variables_and_syntax_errors() {
    let dom = XmlDocument::parse_str("<root><a/></root>", XmlDocumentOptions::default());
    assert!(dom.is_ok(), "{dom:?}");
    let Ok(dom) = dom else { return };
    let doc = XmlXPathDocument::from_document(&dom);
    let ctx = XmlXPathContext::new();

    // Unknown function fails cleanly (compile or evaluate).
    let bad_fn = XmlXPathExpression::compile("no_such_fn(1, 2)", None, None)
        .and_then(|e| e.evaluate(&doc, doc.root_node(), &ctx));
    assert_eq!(
        bad_fn.err().map(|e| e.kind),
        Some(XmlXPathFailureKind::UnknownFunction)
    );

    // Wrong argument count for core function fails cleanly.
    let bad_arity = XmlXPathExpression::compile("concat('only_one')", None, None)
        .and_then(|e| e.evaluate(&doc, doc.root_node(), &ctx));
    assert!(bad_arity.is_err());

    // Unbound variable fails cleanly.
    let unbound = XmlXPathExpression::compile("$missing_var", None, None)
        .and_then(|e| e.evaluate(&doc, doc.root_node(), &ctx));
    assert_eq!(
        unbound.err().map(|e| e.kind),
        Some(XmlXPathFailureKind::UnknownVariable)
    );

    // Malformed expressions fail compilation.
    for expr in ["", "///", "/root[", "1 + * 2", "child::"] {
        assert!(
            XmlXPathExpression::compile(expr, None, None).is_err(),
            "expected syntax error for `{expr}`"
        );
    }
}

#[test]
fn enforces_namespace_isolation_nan_inf_signed_zero_and_deep_predicate_dos_budget() {
    let xml = r#"<root xmlns="urn:default" xmlns:a="urn:a" xmlns:b="urn:b">
      <item>default</item>
      <a:item>alpha</a:item>
      <b:item>beta</b:item>
    </root>"#;
    let dom = XmlDocument::parse_str(xml, XmlDocumentOptions::default());
    assert!(dom.is_ok(), "{dom:?}");
    let Ok(dom) = dom else { return };
    let doc = XmlXPathDocument::from_document(&dom);
    let mut ns = XmlNamespaceContext::new();
    assert!(ns.add_namespace("a", "urn:a").is_ok());
    assert!(ns.add_namespace("d", "urn:default").is_ok());
    let ctx = XmlXPathContext::new();

    // Unprefixed name in XPath 1.0 never matches default namespace elements.
    if let Ok(e) = XmlXPathExpression::compile("count(/d:root/item)", Some(&ns), None) {
        assert_eq!(
            e.evaluate_number(&doc, doc.root_node(), &ctx).ok(),
            Some(0.0)
        );
    }
    if let Ok(e) = XmlXPathExpression::compile("string(/d:root/d:item)", Some(&ns), None) {
        assert_eq!(
            e.evaluate_string(&doc, doc.root_node(), &ctx)
                .ok()
                .map(|s| s.as_str().to_owned()),
            Some("default".to_owned())
        );
    }

    // Division by zero & IEEE-754 special values.
    if let Ok(e) = XmlXPathExpression::compile("1 div 0", None, None) {
        assert_eq!(
            e.evaluate_number(&doc, doc.root_node(), &ctx).ok(),
            Some(f64::INFINITY)
        );
    }
    if let Ok(e) = XmlXPathExpression::compile("-1 div 0", None, None) {
        assert_eq!(
            e.evaluate_number(&doc, doc.root_node(), &ctx).ok(),
            Some(f64::NEG_INFINITY)
        );
    }
    if let Ok(e) = XmlXPathExpression::compile("0 div 0", None, None) {
        assert!(
            e.evaluate_number(&doc, doc.root_node(), &ctx)
                .ok()
                .is_some_and(f64::is_nan)
        );
    }
    assert_eq!(number_to_xpath_string(-0.0), "0");
    assert_eq!(number_to_xpath_string(0.0), "0");

    // Step-budget DoS guard on quadratic axis traversal.
    let deep = "<a><a><a><a><a><a><a><a><x/></a></a></a></a></a></a></a></a>";
    let Ok(deep_dom) = XmlDocument::parse_str(deep, XmlDocumentOptions::default()) else {
        return;
    };
    let deep_doc = XmlXPathDocument::from_document(&deep_dom);
    if let Ok(expr) = XmlXPathExpression::compile("//*//*//*//*", None, None) {
        let tight = XmlXPathContext {
            options: XmlXPathOptions {
                max_evaluation_steps: 25,
                ..XmlXPathOptions::default()
            },
            budget: Some(Arc::new(XmlXPathExecutionBudget::new(25, 4096))),
            ..XmlXPathContext::new()
        };
        assert_eq!(
            expr.evaluate(&deep_doc, deep_doc.root_node(), &tight)
                .err()
                .map(|e| e.kind),
            Some(XmlXPathFailureKind::LimitExceeded)
        );
    }
}
