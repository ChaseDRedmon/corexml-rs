//! Canonical RELAX NG AST shared by XML (`.rng`) and Compact (`.rnc`) front-ends.

/// ISO/IEC 19757-2 RELAX NG XML structure namespace.
pub const RELAXNG_NS_URI: &str = "http://relaxng.org/ns/structure/1.0";

/// RELAX NG DTD Compatibility Annotations namespace (`a:defaultValue`).
pub const RELAXNG_COMPAT_ANNOTATIONS_NS_URI: &str =
    "http://relaxng.org/ns/compatibility/annotations/1.0";

/// W3C XML Schema Datatypes library URI.
pub const XSD_DATATYPES_NS_URI: &str = "http://www.w3.org/2001/XMLSchema-datatypes";

/// ISO/IEC 19757-4 NVDL structure namespace.
pub const NVDL_NS_URI: &str = "http://purl.oclc.org/dsdl/nvdl/ns/structure/1.0";

/// Combine method for duplicate `<start>` or `<define>` declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CombineMethod {
    Choice,
    Interleave,
}

/// RELAX NG name class matching `(namespace_uri, local_name)` pairs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NameClass {
    /// Matches any name unless excluded by `except`.
    AnyName { except: Option<Box<NameClass>> },
    /// Matches any local name in `ns` unless excluded by `except`.
    NsName {
        ns: String,
        except: Option<Box<NameClass>>,
    },
    /// Matches an exact expanded `(ns, local)` name.
    Name { ns: String, local: String },
    /// Union of two name classes.
    Choice(Box<NameClass>, Box<NameClass>),
}

impl NameClass {
    /// Returns `true` if this name class matches `(ns, local)`.
    pub(crate) fn matches(&self, ns: &str, local: &str) -> bool {
        match self {
            Self::AnyName { except } => !except.as_deref().is_some_and(|e| e.matches(ns, local)),
            Self::NsName { ns: target, except } => {
                target == ns && !except.as_deref().is_some_and(|e| e.matches(ns, local))
            }
            Self::Name {
                ns: target_ns,
                local: target_local,
            } => target_ns == ns && target_local == local,
            Self::Choice(a, b) => a.matches(ns, local) || b.matches(ns, local),
        }
    }

    /// Returns `true` if this name class matches an infinite set of names.
    pub(crate) fn is_infinite(&self) -> bool {
        match self {
            Self::AnyName { .. } | Self::NsName { .. } => true,
            Self::Name { .. } => false,
            Self::Choice(a, b) => a.is_infinite() || b.is_infinite(),
        }
    }

    /// Returns `true` if `self` and `other` share at least one expanded name.
    pub(crate) fn intersects(&self, other: &Self) -> bool {
        let mut names = Vec::new();
        let mut namespaces = Vec::new();
        self.collect_witness_candidates(&mut names, &mut namespaces);
        other.collect_witness_candidates(&mut names, &mut namespaces);

        for (ns, local) in &names {
            if self.matches(ns, local) && other.matches(ns, local) {
                return true;
            }
        }
        // Check a fresh local name in every mentioned namespace.
        let fresh_local = "__corexml_rng_witness_local__";
        for ns in &namespaces {
            if self.matches(ns, fresh_local) && other.matches(ns, fresh_local) {
                return true;
            }
        }
        // Check a fresh namespace and local name for AnyName overlaps.
        let fresh_ns = "__corexml_rng_witness_ns__";
        self.matches(fresh_ns, fresh_local) && other.matches(fresh_ns, fresh_local)
    }

    fn collect_witness_candidates(
        &self,
        names: &mut Vec<(String, String)>,
        namespaces: &mut Vec<String>,
    ) {
        match self {
            Self::AnyName { except } => {
                if let Some(e) = except {
                    e.collect_witness_candidates(names, namespaces);
                }
            }
            Self::NsName { ns, except } => {
                namespaces.push(ns.clone());
                if let Some(e) = except {
                    e.collect_witness_candidates(names, namespaces);
                }
            }
            Self::Name { ns, local } => {
                namespaces.push(ns.clone());
                names.push((ns.clone(), local.clone()));
            }
            Self::Choice(a, b) => {
                a.collect_witness_candidates(names, namespaces);
                b.collect_witness_candidates(names, namespaces);
            }
        }
    }

    /// Returns a compact readable description of this name class for diagnostics.
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::AnyName { except: None } => "*".to_owned(),
            Self::AnyName { except: Some(e) } => format!("* - ({})", e.describe()),
            Self::NsName { ns, except: None } => format!("{{{ns}}}*"),
            Self::NsName {
                ns,
                except: Some(e),
            } => format!("{{{ns}}}* - ({})", e.describe()),
            Self::Name { ns, local } if ns.is_empty() => local.clone(),
            Self::Name { ns, local } => format!("{{{ns}}}{local}"),
            Self::Choice(a, b) => format!("{}|{}", a.describe(), b.describe()),
        }
    }
}

/// Datatype reference plus parameter facets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatatypeSpec {
    pub(crate) library_uri: String,
    pub(crate) type_name: String,
    pub(crate) params: Vec<(String, String)>,
}

/// Named definition inside a `<grammar>`.
#[derive(Debug, Clone)]
pub(crate) struct DefineEntry {
    pub(crate) name: String,
    pub(crate) combine: Option<CombineMethod>,
    pub(crate) pattern: AstPattern,
}

/// Start rule inside a `<grammar>`.
#[derive(Debug, Clone)]
pub(crate) struct StartEntry {
    pub(crate) combine: Option<CombineMethod>,
    pub(crate) pattern: AstPattern,
}

/// Grammar include directive with optional overriding `<start>` and `<define>` items.
#[derive(Debug, Clone)]
pub(crate) struct IncludeEntry {
    pub(crate) href: String,
    pub(crate) ns: String,
    pub(crate) base_uri: Option<String>,
    pub(crate) starts: Vec<StartEntry>,
    pub(crate) defines: Vec<DefineEntry>,
}

/// Parsed `<grammar>` block.
#[derive(Debug, Clone, Default)]
pub(crate) struct AstGrammar {
    pub(crate) starts: Vec<StartEntry>,
    pub(crate) defines: Vec<DefineEntry>,
    pub(crate) includes: Vec<IncludeEntry>,
}

/// Unresolved RELAX NG pattern AST produced by XML and Compact parsers.
#[derive(Debug, Clone)]
pub(crate) enum AstPattern {
    Empty,
    NotAllowed,
    Text,
    Element {
        name: NameClass,
        content: Box<AstPattern>,
    },
    Attribute {
        name: NameClass,
        content: Box<AstPattern>,
        default_value: Option<String>,
    },
    Group(Box<AstPattern>, Box<AstPattern>),
    Interleave(Box<AstPattern>, Box<AstPattern>),
    Choice(Box<AstPattern>, Box<AstPattern>),
    OneOrMore(Box<AstPattern>),
    ZeroOrMore(Box<AstPattern>),
    Optional(Box<AstPattern>),
    Mixed(Box<AstPattern>),
    List(Box<AstPattern>),
    Data {
        spec: DatatypeSpec,
        except: Option<Box<AstPattern>>,
    },
    Value {
        library_uri: String,
        type_name: String,
        value: String,
    },
    Ref(String),
    ParentRef(String),
    ExternalRef {
        href: String,
        ns: String,
        base_uri: Option<String>,
    },
    Grammar(AstGrammar),
}

pub(crate) fn fold_patterns(
    mut items: Vec<AstPattern>,
    combine: fn(AstPattern, AstPattern) -> AstPattern,
    empty_fallback: AstPattern,
) -> AstPattern {
    if items.is_empty() {
        return empty_fallback;
    }
    let first = items.remove(0);
    items.into_iter().fold(first, combine)
}
