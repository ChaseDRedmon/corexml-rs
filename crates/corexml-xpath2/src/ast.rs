//! AST definitions for bounded W3C XPath 2.0 / 3.1 expressions.

use crate::xdm::XdmAtomic;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Axis2 {
    Child,
    Descendant,
    Attribute,
    SelfAxis,
    DescendantOrSelf,
    FollowingSibling,
    Following,
    Namespace,
    Parent,
    Ancestor,
    PrecedingSibling,
    Preceding,
    AncestorOrSelf,
}

#[derive(Debug, Clone)]
pub(crate) enum NodeTest2 {
    Any,
    AnyElement,
    AnyAttribute,
    QName { ns: String, local: String },
    WildcardPrefix(String), // p:*
    WildcardLocal(String),  // *:local
    Node,
    Text,
    Comment,
    ProcessingInstruction(Option<String>),
    DocumentNode,
    ElementName(Option<(String, String)>),
    AttributeName(Option<(String, String)>),
}

#[derive(Debug, Clone)]
pub(crate) struct Step2 {
    pub(crate) axis: Axis2,
    pub(crate) test: NodeTest2,
    pub(crate) predicates: Vec<Expr2>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinOp2 {
    Or,
    And,
    GenEq,
    GenNe,
    GenLt,
    GenLe,
    GenGt,
    GenGe,
    ValEq,
    ValNe,
    ValLt,
    ValLe,
    ValGt,
    ValGe,
    Is,
    Precedes,
    Follows,
    Union,
    Intersect,
    Except,
    Range,
    Add,
    Sub,
    Mul,
    Div,
    Idiv,
    Mod,
    Concat,
}

#[derive(Debug, Clone)]
pub(crate) struct SequenceType2 {
    pub(crate) local_name: String,
    pub(crate) is_node_kind: bool,
    pub(crate) is_empty: bool,
    pub(crate) occurrence: Occurrence2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Occurrence2 {
    One,
    Optional,   // ?
    ZeroOrMore, // *
    OneOrMore,  // +
}

#[derive(Debug, Clone)]
pub(crate) enum Expr2 {
    Literal(XdmAtomic),
    VarRef {
        ns: String,
        local: String,
    },
    ContextItem,
    Sequence(Vec<Expr2>),
    If {
        cond: Box<Expr2>,
        then_expr: Box<Expr2>,
        else_expr: Box<Expr2>,
    },
    For {
        bindings: Vec<(String, Expr2)>,
        body: Box<Expr2>,
    },
    Let {
        bindings: Vec<(String, Expr2)>,
        body: Box<Expr2>,
    },
    Quantified {
        every: bool,
        bindings: Vec<(String, Expr2)>,
        satisfies: Box<Expr2>,
    },
    Binary {
        op: BinOp2,
        left: Box<Expr2>,
        right: Box<Expr2>,
    },
    UnaryMinus(Box<Expr2>),
    UnaryPlus(Box<Expr2>),
    SimpleMap {
        left: Box<Expr2>,
        right: Box<Expr2>,
    },
    InstanceOf {
        expr: Box<Expr2>,
        ty: SequenceType2,
    },
    TreatAs {
        expr: Box<Expr2>,
        ty: SequenceType2,
    },
    CastAs {
        expr: Box<Expr2>,
        target_local: String,
        optional: bool,
    },
    CastableAs {
        expr: Box<Expr2>,
        target_local: String,
        optional: bool,
    },
    Path {
        absolute: bool,
        base: Option<Box<Expr2>>,
        steps: Vec<Step2>,
    },
    Filter {
        base: Box<Expr2>,
        predicates: Vec<Expr2>,
    },
    FunctionCall {
        ns: String,
        local: String,
        args: Vec<Expr2>,
    },
}
