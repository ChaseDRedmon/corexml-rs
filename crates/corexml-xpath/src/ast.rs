//! Immutable AST representation for compiled W3C XPath 1.0 expressions.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XPathAxis {
    Child,
    Descendant,
    Parent,
    Ancestor,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    Attribute,
    Namespace,
    SelfAxis,
    DescendantOrSelf,
    AncestorOrSelf,
}

impl XPathAxis {
    pub(crate) const fn is_reverse(self) -> bool {
        matches!(
            self,
            Self::Ancestor | Self::AncestorOrSelf | Self::Preceding | Self::PrecedingSibling
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XPathNodeTest {
    AnyNode,
    Text,
    Comment,
    ProcessingInstruction(Option<String>),
    PrincipalWildcard,
    NamespaceWildcard {
        namespace_uri: String,
    },
    ExpandedName {
        namespace_uri: String,
        local_name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XPathBinaryOp {
    Or,
    And,
    Equal,
    NotEqual,
    LessThan,
    LessOrEqual,
    GreaterThan,
    GreaterOrEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    Union,
}

#[derive(Debug, Clone)]
pub(crate) struct XPathStep {
    pub(crate) axis: XPathAxis,
    pub(crate) node_test: XPathNodeTest,
    pub(crate) predicates: Vec<XPathExpr>,
}

#[derive(Debug, Clone)]
pub(crate) enum XPathExpr {
    Literal(String),
    Number(f64),
    Variable {
        namespace_uri: String,
        local_name: String,
    },
    Negate(Box<XPathExpr>),
    Binary {
        op: XPathBinaryOp,
        left: Box<XPathExpr>,
        right: Box<XPathExpr>,
    },
    FunctionCall {
        namespace_uri: String,
        local_name: String,
        args: Vec<XPathExpr>,
    },
    LocationPath {
        is_absolute: bool,
        steps: Vec<XPathStep>,
    },
    Filter {
        primary: Box<XPathExpr>,
        predicates: Vec<XPathExpr>,
        trailing_steps: Vec<XPathStep>,
    },
}
