//! RELAX NG XML syntax (`.rng`) parser built over `corexml-dom::XmlDocument`.

use corexml_core::{Utf8XmlReaderOptions, split_qname};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::ast::{
    AstGrammar, AstPattern, CombineMethod, DatatypeSpec, DefineEntry, IncludeEntry, NameClass,
    RELAXNG_COMPAT_ANNOTATIONS_NS_URI, RELAXNG_NS_URI, StartEntry, fold_patterns,
};
use crate::error::{RelaxNgError, RelaxNgErrorCode};

#[derive(Debug, Clone)]
struct ParseEnv<'a> {
    ns: String,
    datatype_lib: String,
    base_uri: Option<&'a str>,
    max_depth: usize,
    is_attr_name: bool,
}

impl<'a> ParseEnv<'a> {
    fn child(&self, elem: XmlElementView<'_>) -> Self {
        let ns = elem
            .attribute("ns", "")
            .map_or_else(|| self.ns.clone(), str::to_owned);
        let datatype_lib = elem
            .attribute("datatypeLibrary", "")
            .map_or_else(|| self.datatype_lib.clone(), str::to_owned);
        Self {
            ns,
            datatype_lib,
            base_uri: self.base_uri,
            max_depth: self.max_depth,
            is_attr_name: self.is_attr_name,
        }
    }

    fn name_ns(&self, elem: XmlElementView<'_>) -> String {
        if let Some(explicit) = elem.attribute("ns", "") {
            explicit.to_owned()
        } else if self.is_attr_name {
            String::new()
        } else {
            self.ns.clone()
        }
    }
}

pub(crate) fn parse_rng_xml(
    bytes: &[u8],
    base_uri: Option<&str>,
    max_bytes: usize,
    max_depth: usize,
) -> Result<AstPattern, RelaxNgError> {
    if bytes.len() > max_bytes {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "RELAX NG XML schema exceeds max_schema_bytes.",
        ));
    }
    let reader_options = Utf8XmlReaderOptions {
        max_document_bytes: max_bytes,
        max_depth: max_depth.max(16),
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let doc_opts = XmlDocumentOptions {
        reader_options,
        max_document_bytes: max_bytes,
        max_rows: 262_144,
        ..XmlDocumentOptions::default()
    };
    let doc = XmlDocument::parse(bytes, doc_opts).map_err(|err| {
        let code = if matches!(
            err.kind,
            corexml_core::XmlProcessingFailureKind::MaxSizeExceeded
                | corexml_core::XmlProcessingFailureKind::MaxDepthExceeded
        ) {
            RelaxNgErrorCode::LimitExceeded
        } else {
            RelaxNgErrorCode::XmlSyntaxError
        };
        RelaxNgError::at(
            code,
            err.line,
            err.column,
            base_uri.map(str::to_owned),
            err.message,
        )
    })?;
    let root = doc.root();
    if root.namespace_uri() != RELAXNG_NS_URI {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            format!("RELAX NG root element must belong to namespace '{RELAXNG_NS_URI}'."),
        ));
    }
    let env = ParseEnv {
        ns: String::new(),
        datatype_lib: String::new(),
        base_uri,
        max_depth,
        is_attr_name: false,
    };
    parse_pattern(root, &env, 0)
}

fn rng_children<'a>(elem: XmlElementView<'a>) -> Vec<XmlElementView<'a>> {
    elem.child_elements()
        .filter(|c| c.namespace_uri() == RELAXNG_NS_URI)
        .collect()
}

fn check_depth(depth: usize, max_depth: usize) -> Result<(), RelaxNgError> {
    if depth > max_depth {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "RELAX NG XML schema exceeded max_recursion_depth.",
        ));
    }
    Ok(())
}

fn parse_combine(elem: XmlElementView<'_>) -> Result<Option<CombineMethod>, RelaxNgError> {
    match elem.attribute("combine", "") {
        None => Ok(None),
        Some("choice") => Ok(Some(CombineMethod::Choice)),
        Some("interleave") => Ok(Some(CombineMethod::Interleave)),
        Some(other) => Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            format!("Invalid combine method '{other}'."),
        )),
    }
}

fn parse_pattern(
    elem: XmlElementView<'_>,
    parent_env: &ParseEnv<'_>,
    depth: usize,
) -> Result<AstPattern, RelaxNgError> {
    check_depth(depth, parent_env.max_depth)?;
    let env = parent_env.child(elem);
    let children = rng_children(elem);

    match elem.local_name() {
        "empty" => Ok(AstPattern::Empty),
        "notAllowed" => Ok(AstPattern::NotAllowed),
        "text" => Ok(AstPattern::Text),
        "element" => {
            let (name, rest) = if let Some(raw_name) = elem.attribute("name", "") {
                (
                    resolve_qname(raw_name, elem, &env.ns, false)?,
                    children.as_slice(),
                )
            } else {
                let Some(nc_elem) = children.first() else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::XmlSyntaxError,
                        "<element> requires a @name attribute or name-class child.",
                    ));
                };
                let nc_env = ParseEnv {
                    is_attr_name: false,
                    ..env.clone()
                };
                (
                    parse_name_class(*nc_elem, &nc_env, depth.saturating_add(1))?,
                    children.get(1..).unwrap_or(&[]),
                )
            };
            if rest.is_empty() {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<element> requires at least one content pattern.",
                ));
            }
            let pats = parse_pattern_slice(rest, &env, depth.saturating_add(1))?;
            let content = fold_patterns(
                pats,
                |a, b| AstPattern::Group(Box::new(a), Box::new(b)),
                AstPattern::Empty,
            );
            Ok(AstPattern::Element {
                name,
                content: Box::new(content),
            })
        }
        "attribute" => {
            let default_value = elem
                .attribute("defaultValue", RELAXNG_COMPAT_ANNOTATIONS_NS_URI)
                .map(str::to_owned);
            let (name, rest) = if let Some(raw_name) = elem.attribute("name", "") {
                let attr_ns = elem.attribute("ns", "").unwrap_or("");
                (
                    resolve_qname(raw_name, elem, attr_ns, true)?,
                    children.as_slice(),
                )
            } else {
                let Some(nc_elem) = children.first() else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::XmlSyntaxError,
                        "<attribute> requires a @name attribute or name-class child.",
                    ));
                };
                let nc_env = ParseEnv {
                    is_attr_name: true,
                    ..env.clone()
                };
                (
                    parse_name_class(*nc_elem, &nc_env, depth.saturating_add(1))?,
                    children.get(1..).unwrap_or(&[]),
                )
            };
            let content = if rest.is_empty() {
                AstPattern::Text
            } else if rest.len() == 1 {
                if let Some(only) = rest.first() {
                    parse_pattern(*only, &env, depth.saturating_add(1))?
                } else {
                    AstPattern::Text
                }
            } else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<attribute> may contain at most one content pattern.",
                ));
            };
            Ok(AstPattern::Attribute {
                name,
                content: Box::new(content),
                default_value,
            })
        }
        "group" => {
            let pats = parse_pattern_slice(&children, &env, depth.saturating_add(1))?;
            Ok(fold_patterns(
                pats,
                |a, b| AstPattern::Group(Box::new(a), Box::new(b)),
                AstPattern::Empty,
            ))
        }
        "interleave" => {
            let pats = parse_pattern_slice(&children, &env, depth.saturating_add(1))?;
            Ok(fold_patterns(
                pats,
                |a, b| AstPattern::Interleave(Box::new(a), Box::new(b)),
                AstPattern::Empty,
            ))
        }
        "choice" => {
            let pats = parse_pattern_slice(&children, &env, depth.saturating_add(1))?;
            Ok(fold_patterns(
                pats,
                |a, b| AstPattern::Choice(Box::new(a), Box::new(b)),
                AstPattern::NotAllowed,
            ))
        }
        "optional" => {
            let inner = parse_group_children(&children, &env, depth.saturating_add(1))?;
            Ok(AstPattern::Optional(Box::new(inner)))
        }
        "zeroOrMore" => {
            let inner = parse_group_children(&children, &env, depth.saturating_add(1))?;
            Ok(AstPattern::ZeroOrMore(Box::new(inner)))
        }
        "oneOrMore" => {
            let inner = parse_group_children(&children, &env, depth.saturating_add(1))?;
            Ok(AstPattern::OneOrMore(Box::new(inner)))
        }
        "mixed" => {
            let inner = parse_group_children(&children, &env, depth.saturating_add(1))?;
            Ok(AstPattern::Mixed(Box::new(inner)))
        }
        "list" => {
            let inner = parse_group_children(&children, &env, depth.saturating_add(1))?;
            Ok(AstPattern::List(Box::new(inner)))
        }
        "data" => {
            let Some(type_name) = elem.attribute("type", "") else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<data> requires a @type attribute.",
                ));
            };
            let mut params = Vec::new();
            let mut excepts = Vec::new();
            for ch in children {
                match ch.local_name() {
                    "param" => {
                        let Some(pname) = ch.attribute("name", "") else {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::XmlSyntaxError,
                                "<param> requires a @name attribute.",
                            ));
                        };
                        params.push((pname.to_owned(), ch.inner_text().as_str().to_owned()));
                    }
                    "except" => {
                        let sub =
                            parse_pattern_slice(&rng_children(ch), &env, depth.saturating_add(1))?;
                        excepts.push(fold_patterns(
                            sub,
                            |a, b| AstPattern::Choice(Box::new(a), Box::new(b)),
                            AstPattern::NotAllowed,
                        ));
                    }
                    other => {
                        return Err(RelaxNgError::new(
                            RelaxNgErrorCode::XmlSyntaxError,
                            format!("Unexpected child <{other}> inside <data>."),
                        ));
                    }
                }
            }
            let except = if excepts.is_empty() {
                None
            } else {
                Some(Box::new(fold_patterns(
                    excepts,
                    |a, b| AstPattern::Choice(Box::new(a), Box::new(b)),
                    AstPattern::NotAllowed,
                )))
            };
            Ok(AstPattern::Data {
                spec: DatatypeSpec {
                    library_uri: env.datatype_lib,
                    type_name: type_name.to_owned(),
                    params,
                },
                except,
            })
        }
        "value" => {
            let type_name = elem.attribute("type", "").unwrap_or("token").to_owned();
            let library_uri = if elem.attribute("type", "").is_some() {
                env.datatype_lib
            } else {
                String::new()
            };
            Ok(AstPattern::Value {
                library_uri,
                type_name,
                value: elem.inner_text().as_str().to_owned(),
            })
        }
        "ref" => {
            let Some(name) = elem.attribute("name", "") else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<ref> requires a @name attribute.",
                ));
            };
            Ok(AstPattern::Ref(name.trim().to_owned()))
        }
        "parentRef" => {
            let Some(name) = elem.attribute("name", "") else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<parentRef> requires a @name attribute.",
                ));
            };
            Ok(AstPattern::ParentRef(name.trim().to_owned()))
        }
        "externalRef" => {
            let Some(href) = elem.attribute("href", "") else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "<externalRef> requires an @href attribute.",
                ));
            };
            Ok(AstPattern::ExternalRef {
                href: href.to_owned(),
                ns: env.ns,
                base_uri: env.base_uri.map(str::to_owned),
            })
        }
        "grammar" => {
            let mut grammar = AstGrammar::default();
            parse_grammar_contents(&children, &env, &mut grammar, depth.saturating_add(1))?;
            Ok(AstPattern::Grammar(grammar))
        }
        other => Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            format!("Unsupported or unexpected RELAX NG element <{other}>."),
        )),
    }
}

fn parse_grammar_contents(
    children: &[XmlElementView<'_>],
    env: &ParseEnv<'_>,
    grammar: &mut AstGrammar,
    depth: usize,
) -> Result<(), RelaxNgError> {
    check_depth(depth, env.max_depth)?;
    for &ch in children {
        let ch_env = env.child(ch);
        let sub = rng_children(ch);
        match ch.local_name() {
            "div" => {
                parse_grammar_contents(&sub, &ch_env, grammar, depth.saturating_add(1))?;
            }
            "start" => {
                let combine = parse_combine(ch)?;
                let pattern = parse_group_children(&sub, &ch_env, depth.saturating_add(1))?;
                grammar.starts.push(StartEntry { combine, pattern });
            }
            "define" => {
                let Some(name) = ch.attribute("name", "") else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::XmlSyntaxError,
                        "<define> requires a @name attribute.",
                    ));
                };
                let combine = parse_combine(ch)?;
                let pattern = parse_group_children(&sub, &ch_env, depth.saturating_add(1))?;
                grammar.defines.push(DefineEntry {
                    name: name.trim().to_owned(),
                    combine,
                    pattern,
                });
            }
            "include" => {
                let Some(href) = ch.attribute("href", "") else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::XmlSyntaxError,
                        "<include> requires an @href attribute.",
                    ));
                };
                let mut inner = AstGrammar::default();
                parse_grammar_contents(&sub, &ch_env, &mut inner, depth.saturating_add(1))?;
                grammar.includes.push(IncludeEntry {
                    href: href.to_owned(),
                    ns: ch_env.ns,
                    base_uri: ch_env.base_uri.map(str::to_owned),
                    starts: inner.starts,
                    defines: inner.defines,
                });
            }
            other => {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    format!("Unexpected element <{other}> inside <grammar>."),
                ));
            }
        }
    }
    Ok(())
}

fn parse_group_children(
    children: &[XmlElementView<'_>],
    env: &ParseEnv<'_>,
    depth: usize,
) -> Result<AstPattern, RelaxNgError> {
    if children.is_empty() {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            "RELAX NG pattern container requires at least one child pattern.",
        ));
    }
    let pats = parse_pattern_slice(children, env, depth)?;
    Ok(fold_patterns(
        pats,
        |a, b| AstPattern::Group(Box::new(a), Box::new(b)),
        AstPattern::Empty,
    ))
}

fn parse_pattern_slice(
    elems: &[XmlElementView<'_>],
    env: &ParseEnv<'_>,
    depth: usize,
) -> Result<Vec<AstPattern>, RelaxNgError> {
    let mut out = Vec::with_capacity(elems.len());
    for &e in elems {
        out.push(parse_pattern(e, env, depth)?);
    }
    Ok(out)
}

fn parse_name_class(
    elem: XmlElementView<'_>,
    parent_env: &ParseEnv<'_>,
    depth: usize,
) -> Result<NameClass, RelaxNgError> {
    check_depth(depth, parent_env.max_depth)?;
    let env = ParseEnv {
        is_attr_name: parent_env.is_attr_name,
        ..parent_env.child(elem)
    };
    let children = rng_children(elem);
    match elem.local_name() {
        "anyName" => {
            let except = parse_optional_nc_except(&children, &env, depth.saturating_add(1))?;
            Ok(NameClass::AnyName { except })
        }
        "nsName" => {
            let ns = env.name_ns(elem);
            let except = parse_optional_nc_except(&children, &env, depth.saturating_add(1))?;
            Ok(NameClass::NsName { ns, except })
        }
        "name" => {
            let raw = elem.inner_text().as_str().trim().to_owned();
            let ns = env.name_ns(elem);
            resolve_qname(&raw, elem, &ns, env.is_attr_name)
        }
        "choice" => {
            if children.is_empty() {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "Name-class <choice> requires at least one child.",
                ));
            }
            let mut iter = children.into_iter();
            let Some(first_el) = iter.next() else {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    "Name-class <choice> is empty.",
                ));
            };
            let mut acc = parse_name_class(first_el, &env, depth.saturating_add(1))?;
            for c in iter {
                let rhs = parse_name_class(c, &env, depth.saturating_add(1))?;
                acc = NameClass::Choice(Box::new(acc), Box::new(rhs));
            }
            Ok(acc)
        }
        other => Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            format!("Unexpected name-class element <{other}>."),
        )),
    }
}

fn parse_optional_nc_except(
    children: &[XmlElementView<'_>],
    env: &ParseEnv<'_>,
    depth: usize,
) -> Result<Option<Box<NameClass>>, RelaxNgError> {
    if children.is_empty() {
        return Ok(None);
    }
    let Some(ex) = children.first() else {
        return Ok(None);
    };
    if ex.local_name() != "except" || children.len() != 1 {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            "Only a single <except> child is allowed inside <anyName>/<nsName>.",
        ));
    }
    let sub = rng_children(*ex);
    let Some(first_el) = sub.first() else {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            "<except> inside name class requires at least one child.",
        ));
    };
    let mut acc = parse_name_class(*first_el, env, depth)?;
    for c in sub.iter().skip(1) {
        let rhs = parse_name_class(*c, env, depth)?;
        acc = NameClass::Choice(Box::new(acc), Box::new(rhs));
    }
    Ok(Some(Box::new(acc)))
}

fn resolve_qname(
    raw: &str,
    elem: XmlElementView<'_>,
    default_ns: &str,
    is_attr: bool,
) -> Result<NameClass, RelaxNgError> {
    let trimmed = raw.trim();
    let Some((prefix_opt, local)) = split_qname(trimmed, corexml_core::Xml10Edition::Fifth) else {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::XmlSyntaxError,
            format!("Invalid QName '{trimmed}' in RELAX NG schema."),
        ));
    };
    let ns = match prefix_opt {
        None => {
            if is_attr && elem.attribute("ns", "").is_none() {
                String::new()
            } else {
                default_ns.to_owned()
            }
        }
        Some("xml") => corexml_dom::XML_NS_URI.to_owned(),
        Some(prefix) => elem
            .in_scope_namespaces()
            .into_iter()
            .find(|(p, _)| *p == prefix)
            .map(|(_, uri)| uri.to_owned())
            .ok_or_else(|| {
                RelaxNgError::new(
                    RelaxNgErrorCode::XmlSyntaxError,
                    format!("Unbound namespace prefix '{prefix}' in RELAX NG schema."),
                )
            })?,
    };
    Ok(NameClass::Name {
        ns,
        local: local.to_owned(),
    })
}
