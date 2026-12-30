//! Immutable compiled W3C XSD 1.0 schema representation.

use std::collections::HashMap;

use crate::datatypes::{
    XsdBuiltInType, XsdFacets, XsdWhiteSpace, apply_whitespace, validate_facets,
};
use crate::error::XmlSchemaErrorCode;

/// W3C XML Schema 1.0 namespace URI.
pub const XSD_NS_URI: &str = "http://www.w3.org/2001/XMLSchema";

/// W3C XML Schema Instance namespace URI.
pub const XSI_NS_URI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Expanded XML qualified name key `(namespace_uri, local_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QNameKey {
    /// Namespace URI (`""` for unqualified names).
    pub namespace_uri: String,
    /// Local name.
    pub local_name: String,
}

impl QNameKey {
    /// Constructs a new expanded QName key.
    #[must_use]
    pub fn new(namespace_uri: impl Into<String>, local_name: impl Into<String>) -> Self {
        Self {
            namespace_uri: namespace_uri.into(),
            local_name: local_name.into(),
        }
    }

    /// Formats the key in Clark notation (`{ns}local` or `local`).
    #[must_use]
    pub fn display_name(&self) -> String {
        if self.namespace_uri.is_empty() {
            self.local_name.clone()
        } else {
            format!("{{{}}}{}", self.namespace_uri, self.local_name)
        }
    }
}

/// Occurrence bounds `(minOccurs, maxOccurs)`. `max: None` denotes `unbounded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurs {
    /// Minimum required occurrences.
    pub min: u64,
    /// Maximum allowed occurrences (`None` means unbounded).
    pub max: Option<u64>,
}

impl Default for Occurs {
    fn default() -> Self {
        Self {
            min: 1,
            max: Some(1),
        }
    }
}

/// Wildcard namespace matching rule (`xs:any` / `xs:anyAttribute`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WildcardConstraint {
    /// `##any`
    Any,
    /// `##other` (any namespace other than `target_ns`, and non-empty).
    Other(String),
    /// Explicit set of allowed namespace URIs (`""` represents `##local`).
    List(Vec<String>),
}

impl WildcardConstraint {
    /// Checks whether `ns` matches this wildcard constraint.
    #[must_use]
    pub fn matches(&self, ns: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Other(target) => !ns.is_empty() && ns != target,
            Self::List(list) => list.iter().any(|u| u == ns),
        }
    }
}

/// Wildcard `processContents` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessContents {
    /// Must have a matching global declaration.
    #[default]
    Strict,
    /// Validate if a matching global declaration exists.
    Lax,
    /// Do not validate matched nodes.
    Skip,
}

/// Compiled wildcard descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wildcard {
    /// Namespace constraint.
    pub constraint: WildcardConstraint,
    /// Process contents mode.
    pub process_contents: ProcessContents,
}

/// Compiled XSD simple type definition.
#[derive(Debug, Clone)]
pub enum SimpleTypeDef {
    /// Atomic restriction over a built-in XSD type.
    Atomic {
        /// Base built-in type.
        base: XsdBuiltInType,
        /// Accumulated constraining facets.
        facets: XsdFacets,
    },
    /// Whitespace-separated list of `item` values.
    List {
        /// Item simple type.
        item: Box<SimpleTypeDef>,
        /// Outer list facets (`length`, `minLength`, `maxLength`, `pattern`, `enumeration`).
        facets: XsdFacets,
    },
    /// Union of member simple types (first valid member wins).
    Union {
        /// Member simple types.
        members: Vec<SimpleTypeDef>,
        /// Outer union facets.
        facets: XsdFacets,
    },
}

impl SimpleTypeDef {
    /// Built-in unrestricted `xs:anySimpleType`.
    #[must_use]
    pub fn any_simple() -> Self {
        Self::Atomic {
            base: XsdBuiltInType::AnySimpleType,
            facets: XsdFacets::default(),
        }
    }

    /// Returns the underlying built-in type if this simple type is atomic.
    #[must_use]
    pub const fn built_in_base(&self) -> Option<XsdBuiltInType> {
        match self {
            Self::Atomic { base, .. } => Some(*base),
            Self::List { .. } | Self::Union { .. } => None,
        }
    }

    /// Validates a raw lexical string against this simple type, returning the normalized string.
    pub fn validate_value(&self, raw: &str) -> Result<String, (XmlSchemaErrorCode, &'static str)> {
        match self {
            Self::Atomic { base, facets } => {
                let ws = facets
                    .white_space
                    .unwrap_or_else(|| base.default_whitespace());
                let normalized = apply_whitespace(raw, ws);
                base.validate_lexical(&normalized)
                    .map_err(|msg| (XmlSchemaErrorCode::InvalidSimpleValue, msg))?;
                validate_facets(*base, &normalized, facets)?;
                Ok(normalized)
            }
            Self::List { item, facets } => {
                let collapsed = apply_whitespace(raw, XsdWhiteSpace::Collapse);
                let items: Vec<&str> = collapsed.split(' ').filter(|s| !s.is_empty()).collect();
                for entry in &items {
                    let _ = item.validate_value(entry)?;
                }
                if let Some(exact) = facets.length
                    && items.len() != exact
                {
                    return Err((
                        XmlSchemaErrorCode::FacetViolation,
                        "List length does not match xs:length facet.",
                    ));
                }
                if let Some(min) = facets.min_length
                    && items.len() < min
                {
                    return Err((
                        XmlSchemaErrorCode::FacetViolation,
                        "List length is below xs:minLength facet.",
                    ));
                }
                if let Some(max) = facets.max_length
                    && items.len() > max
                {
                    return Err((
                        XmlSchemaErrorCode::FacetViolation,
                        "List length exceeds xs:maxLength facet.",
                    ));
                }
                for group in &facets.pattern_groups {
                    if !group.is_empty() && !group.iter().any(|re| re.is_match(&collapsed)) {
                        return Err((
                            XmlSchemaErrorCode::PatternMismatch,
                            "List value does not match xs:pattern facet.",
                        ));
                    }
                }
                if !facets.enumerations.is_empty()
                    && !facets.enumerations.iter().any(|e| e == &collapsed)
                {
                    return Err((
                        XmlSchemaErrorCode::EnumerationMismatch,
                        "List value is not in allowed xs:enumeration set.",
                    ));
                }
                Ok(collapsed)
            }
            Self::Union { members, facets } => {
                let normalized = if let Some(ws) = facets.white_space {
                    apply_whitespace(raw, ws)
                } else {
                    raw.to_owned()
                };
                for group in &facets.pattern_groups {
                    if !group.is_empty() && !group.iter().any(|re| re.is_match(&normalized)) {
                        return Err((
                            XmlSchemaErrorCode::PatternMismatch,
                            "Union value does not match xs:pattern facet.",
                        ));
                    }
                }
                if !facets.enumerations.is_empty()
                    && !facets.enumerations.iter().any(|e| e == &normalized)
                {
                    return Err((
                        XmlSchemaErrorCode::EnumerationMismatch,
                        "Union value is not in allowed xs:enumeration set.",
                    ));
                }
                for member in members {
                    if let Ok(norm) = member.validate_value(&normalized) {
                        return Ok(norm);
                    }
                }
                Err((
                    XmlSchemaErrorCode::InvalidSimpleValue,
                    "Value did not satisfy any xs:union member type.",
                ))
            }
        }
    }
}

/// Compiled attribute declaration/use attached to a complex type.
#[derive(Debug, Clone)]
pub struct AttributeUse {
    /// Expanded attribute name.
    pub name: QNameKey,
    /// `use="required"`.
    pub required: bool,
    /// `use="prohibited"`.
    pub prohibited: bool,
    /// Optional default value.
    pub default: Option<String>,
    /// Optional fixed value.
    pub fixed: Option<String>,
    /// Attribute simple type.
    pub simple_type: SimpleTypeDef,
}

/// Complex type content model.
#[derive(Debug, Clone)]
pub enum ContentModel {
    /// Empty content (no child elements, no non-whitespace text).
    Empty,
    /// Simple text content only.
    Simple(SimpleTypeDef),
    /// Child elements only (no non-whitespace text).
    ElementOnly(Option<ParticleNode>),
    /// Child elements interleaved with character data.
    Mixed(Option<ParticleNode>),
}

/// Particle inside a complex content model.
#[derive(Debug, Clone)]
pub struct ParticleNode {
    /// Particle kind.
    pub kind: ParticleKind,
    /// Occurrence bounds.
    pub occurs: Occurs,
}

/// Variant of an XSD content-model particle.
#[derive(Debug, Clone)]
pub enum ParticleKind {
    /// Element declaration index into `XmlCompiledSchema::elements`.
    Element(usize),
    /// Ordered `xs:sequence`.
    Sequence(Vec<ParticleNode>),
    /// Alternation `xs:choice`.
    Choice(Vec<ParticleNode>),
    /// Unordered `xs:all`.
    All(Vec<ParticleNode>),
    /// Wildcard `xs:any`.
    Any(Wildcard),
}

/// Compiled XSD complex type definition.
#[derive(Debug, Clone)]
pub struct ComplexTypeDef {
    /// Base type QName (for `xsi:type` derivation checking).
    pub base: Option<QNameKey>,
    /// `true` when derived via `xs:extension`, `false` when derived via `xs:restriction` or base.
    pub derived_by_extension: bool,
    /// Whether this type is abstract.
    pub is_abstract: bool,
    /// `block` disallows `xsi:type` substitution via `extension`.
    pub block_extension: bool,
    /// `block` disallows `xsi:type` substitution via `restriction`.
    pub block_restriction: bool,
    /// `final` disallows deriving new types via `extension`.
    pub final_extension: bool,
    /// `final` disallows deriving new types via `restriction`.
    pub final_restriction: bool,
    /// Content model.
    pub content: ContentModel,
    /// Attribute uses.
    pub attributes: Vec<AttributeUse>,
    /// Optional `xs:anyAttribute` wildcard.
    pub any_attribute: Option<Wildcard>,
}

/// Compiled XSD type definition (simple or complex).
#[derive(Debug, Clone)]
pub enum TypeDef {
    /// Simple type.
    Simple(SimpleTypeDef),
    /// Complex type.
    Complex(ComplexTypeDef),
}

/// Reference from an element declaration to a type definition.
#[derive(Debug, Clone)]
pub enum TypeRef {
    /// Named global type reference.
    Named(QNameKey),
    /// Inline anonymous type definition.
    Inline(Box<TypeDef>),
    /// Unrestricted `xs:anyType`.
    AnyType,
}

/// Identity constraint kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityConstraintKind {
    /// `xs:unique`
    Unique,
    /// `xs:key`
    Key,
    /// `xs:keyref`
    KeyRef,
}

/// Single step in a restricted XSD identity-constraint path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdPathStep {
    /// `.`
    SelfNode,
    /// `//` descendant step.
    Descendant,
    /// Child element name (`None` for `*`).
    Child(Option<QNameKey>),
    /// Attribute name (`None` for `@*`).
    Attribute(Option<QNameKey>),
}

/// Compiled restricted XPath expression for `xs:selector` / `xs:field`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdPath {
    /// Union (`|`) branches.
    pub branches: Vec<Vec<IdPathStep>>,
}

/// Compiled identity constraint (`xs:unique`, `xs:key`, `xs:keyref`).
#[derive(Debug, Clone)]
pub struct IdentityConstraint {
    /// Constraint kind.
    pub kind: IdentityConstraintKind,
    /// Constraint QName key.
    pub name: QNameKey,
    /// Referenced `key`/`unique` constraint for `xs:keyref`.
    pub refer: Option<QNameKey>,
    /// Selector path.
    pub selector: IdPath,
    /// Field paths.
    pub fields: Vec<IdPath>,
}

/// Compiled element declaration stored inside [`XmlCompiledSchema`].
#[derive(Debug, Clone)]
pub struct ElementDecl {
    /// Expanded element name.
    pub name: QNameKey,
    /// Type reference.
    pub type_ref: TypeRef,
    /// `nillable="true"`.
    pub nillable: bool,
    /// `abstract="true"`.
    pub is_abstract: bool,
    /// `block` disallows `xsi:type` extension override.
    pub block_extension: bool,
    /// `block` disallows `xsi:type` restriction override.
    pub block_restriction: bool,
    /// `block` disallows substitution group members.
    pub block_substitution: bool,
    /// Optional fixed value.
    pub fixed: Option<String>,
    /// Optional default value.
    pub default: Option<String>,
    /// Optional substitution group head element.
    pub substitution_group: Option<QNameKey>,
    /// Identity constraints declared on this element.
    pub identity_constraints: Vec<IdentityConstraint>,
}

/// Immutable, thread-safe compiled W3C XSD 1.0 schema.
#[derive(Debug, Clone)]
pub struct XmlCompiledSchema {
    pub(crate) elements: Vec<ElementDecl>,
    pub(crate) global_elements: HashMap<QNameKey, usize>,
    pub(crate) global_types: HashMap<QNameKey, TypeDef>,
    pub(crate) simple_type_bases: HashMap<QNameKey, QNameKey>,
    pub(crate) substitution_members: HashMap<QNameKey, Vec<usize>>,
}

impl XmlCompiledSchema {
    /// Returns the number of global element declarations.
    #[must_use]
    pub fn global_element_count(&self) -> usize {
        self.global_elements.len()
    }

    /// Returns the number of global type definitions.
    #[must_use]
    pub fn global_type_count(&self) -> usize {
        self.global_types.len()
    }

    pub(crate) fn resolve_type<'a>(&'a self, type_ref: &'a TypeRef) -> Option<&'a TypeDef> {
        match type_ref {
            TypeRef::Named(key) => {
                if key.namespace_uri == XSD_NS_URI {
                    return None;
                }
                self.global_types.get(key)
            }
            TypeRef::Inline(def) => Some(def.as_ref()),
            TypeRef::AnyType => None,
        }
    }

    /// Checks whether `candidate` is validly derived from `base` without using any derivation
    /// method disallowed by `block_extension`/`block_restriction` (either on the element or on `base`).
    pub(crate) fn check_derivation(
        &self,
        candidate: &QNameKey,
        base: &QNameKey,
        elem_block_ext: bool,
        elem_block_res: bool,
    ) -> bool {
        if candidate == base {
            return true;
        }
        let (base_block_ext, base_block_res) = match self.global_types.get(base) {
            Some(TypeDef::Complex(bct)) => (bct.block_extension, bct.block_restriction),
            _ => (false, false),
        };
        let forbid_ext = elem_block_ext || base_block_ext;
        let forbid_res = elem_block_res || base_block_res;

        let mut cur = candidate.clone();
        for _ in 0..64 {
            match self.global_types.get(&cur) {
                Some(TypeDef::Complex(ct)) => {
                    if ct.derived_by_extension && forbid_ext {
                        return false;
                    }
                    if !ct.derived_by_extension && forbid_res {
                        return false;
                    }
                    let Some(next) = ct.base.as_ref() else {
                        return false;
                    };
                    if next == base {
                        return true;
                    }
                    cur = next.clone();
                }
                Some(TypeDef::Simple(_)) => {
                    if forbid_res {
                        return false;
                    }
                    let Some(next) = self.simple_type_bases.get(&cur) else {
                        return false;
                    };
                    if next == base {
                        return true;
                    }
                    cur = next.clone();
                }
                None => return false,
            }
        }
        false
    }
}
