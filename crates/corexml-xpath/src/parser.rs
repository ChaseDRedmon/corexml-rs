//! Recursive-descent W3C XPath 1.0 parser with strict AST depth enforcement and eager namespace resolution.

use crate::ast::{XPathAxis, XPathBinaryOp, XPathExpr, XPathNodeTest, XPathStep};
use crate::error::{XmlXPathError, XmlXPathFailureKind};
use crate::lexer::{Token, TokenKind, XPathLexer};
use crate::options::XmlNamespaceContext;

pub(crate) fn parse_xpath(
    source: &str,
    namespaces: &XmlNamespaceContext,
    max_ast_depth: usize,
) -> Result<XPathExpr, XmlXPathError> {
    let mut parser = XPathParser::new(source, namespaces, max_ast_depth)?;
    let expr = parser.parse_or_expr()?;
    if parser.current.kind != TokenKind::EndOfInput {
        return Err(XmlXPathError::at(
            XmlXPathFailureKind::InvalidExpression,
            "CXML_XPATH_UNEXPECTED_TOKEN",
            parser.current.position,
            "Unexpected trailing token in XPath expression.",
        ));
    }
    Ok(expr)
}

struct XPathParser<'a> {
    lexer: XPathLexer<'a>,
    namespaces: &'a XmlNamespaceContext,
    max_ast_depth: usize,
    current: Token,
    depth: usize,
}

impl<'a> XPathParser<'a> {
    fn new(
        source: &'a str,
        namespaces: &'a XmlNamespaceContext,
        max_ast_depth: usize,
    ) -> Result<Self, XmlXPathError> {
        let mut lexer = XPathLexer::new(source);
        let current = lexer.next_token()?;
        Ok(Self {
            lexer,
            namespaces,
            max_ast_depth,
            current,
            depth: 0,
        })
    }

    fn enter_depth(&mut self) -> Result<(), XmlXPathError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > self.max_ast_depth {
            return Err(XmlXPathError::at(
                XmlXPathFailureKind::LimitExceeded,
                "CXML_XPATH_LIMIT_AST_DEPTH",
                self.current.position,
                "XPath expression exceeded maximum AST nesting depth.",
            ));
        }
        Ok(())
    }

    fn exit_depth(&mut self, count: usize) {
        self.depth = self.depth.saturating_sub(count);
    }

    fn advance(&mut self) -> Result<Token, XmlXPathError> {
        let next = self.lexer.next_token()?;
        Ok(std::mem::replace(&mut self.current, next))
    }

    fn expect_close(
        &mut self,
        expected: TokenKind,
        message: &'static str,
    ) -> Result<(), XmlXPathError> {
        if self.current.kind == expected {
            let _ = self.advance()?;
            Ok(())
        } else {
            Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_EXPECTED_TOKEN",
                self.current.position,
                message,
            ))
        }
    }

    fn resolve_prefix(&self, prefix: &str, pos: usize) -> Result<String, XmlXPathError> {
        self.namespaces
            .lookup_namespace(prefix)
            .map(str::to_owned)
            .ok_or_else(|| {
                XmlXPathError::at(
                    XmlXPathFailureKind::UnknownNamespacePrefix,
                    "CXML_XPATH_UNKNOWN_PREFIX",
                    pos,
                    "Unbound XML namespace prefix in XPath expression.",
                )
            })
    }

    fn parse_or_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        self.enter_depth()?;
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_and_expr()?;
            while self.current.kind == TokenKind::Or {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let _ = self.advance()?;
                let right = self.parse_and_expr()?;
                left = XPathExpr::Binary {
                    op: XPathBinaryOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain.saturating_add(1));
        res
    }

    fn parse_and_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_equality_expr()?;
            while self.current.kind == TokenKind::And {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let _ = self.advance()?;
                let right = self.parse_equality_expr()?;
                left = XPathExpr::Binary {
                    op: XPathBinaryOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_equality_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_relational_expr()?;
            while matches!(self.current.kind, TokenKind::Equal | TokenKind::NotEqual) {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let op = if self.advance()?.kind == TokenKind::Equal {
                    XPathBinaryOp::Equal
                } else {
                    XPathBinaryOp::NotEqual
                };
                let right = self.parse_relational_expr()?;
                left = XPathExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_relational_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_additive_expr()?;
            while matches!(
                self.current.kind,
                TokenKind::LessThan
                    | TokenKind::LessOrEqual
                    | TokenKind::GreaterThan
                    | TokenKind::GreaterOrEqual
            ) {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let op = match self.advance()?.kind {
                    TokenKind::LessThan => XPathBinaryOp::LessThan,
                    TokenKind::LessOrEqual => XPathBinaryOp::LessOrEqual,
                    TokenKind::GreaterThan => XPathBinaryOp::GreaterThan,
                    _ => XPathBinaryOp::GreaterOrEqual,
                };
                let right = self.parse_additive_expr()?;
                left = XPathExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_additive_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_multiplicative_expr()?;
            while matches!(self.current.kind, TokenKind::Plus | TokenKind::Minus) {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let op = if self.advance()?.kind == TokenKind::Plus {
                    XPathBinaryOp::Add
                } else {
                    XPathBinaryOp::Subtract
                };
                let right = self.parse_multiplicative_expr()?;
                left = XPathExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_multiplicative_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_unary_expr()?;
            while matches!(
                self.current.kind,
                TokenKind::Multiply | TokenKind::Div | TokenKind::Mod
            ) {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let op = match self.advance()?.kind {
                    TokenKind::Multiply => XPathBinaryOp::Multiply,
                    TokenKind::Div => XPathBinaryOp::Divide,
                    _ => XPathBinaryOp::Modulo,
                };
                let right = self.parse_unary_expr()?;
                left = XPathExpr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_unary_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut neg_count = 0usize;
        while self.current.kind == TokenKind::Minus {
            self.enter_depth()?;
            neg_count = neg_count.saturating_add(1);
            let _ = self.advance()?;
        }
        let res = self.parse_union_expr();
        self.exit_depth(neg_count);
        let mut expr = res?;
        for _ in 0..neg_count {
            expr = XPathExpr::Negate(Box::new(expr));
        }
        Ok(expr)
    }

    fn parse_union_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let mut chain = 0usize;
        let res = (|| {
            let mut left = self.parse_path_expr()?;
            while self.current.kind == TokenKind::Pipe {
                self.enter_depth()?;
                chain = chain.saturating_add(1);
                let _ = self.advance()?;
                let right = self.parse_path_expr()?;
                left = XPathExpr::Binary {
                    op: XPathBinaryOp::Union,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
            Ok(left)
        })();
        self.exit_depth(chain);
        res
    }

    fn parse_path_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        match &self.current.kind {
            TokenKind::Slash | TokenKind::DoubleSlash => self.parse_absolute_location_path(),
            TokenKind::Variable { .. }
            | TokenKind::LeftParen
            | TokenKind::Literal(_)
            | TokenKind::Number(_)
            | TokenKind::FunctionName { .. } => self.parse_filter_expr(),
            _ => {
                let steps = self.parse_relative_location_path()?;
                Ok(XPathExpr::LocationPath {
                    is_absolute: false,
                    steps,
                })
            }
        }
    }

    fn parse_filter_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let primary = self.parse_primary_expr()?;
        let mut predicates = Vec::new();
        while self.current.kind == TokenKind::LeftBracket {
            predicates.push(self.parse_predicate()?);
        }
        let trailing_steps = match self.current.kind {
            TokenKind::Slash => {
                let _ = self.advance()?;
                self.parse_relative_location_path()?
            }
            TokenKind::DoubleSlash => {
                let _ = self.advance()?;
                let mut steps = vec![descendant_or_self_any_node()];
                steps.extend(self.parse_relative_location_path()?);
                steps
            }
            _ => Vec::new(),
        };
        if predicates.is_empty() && trailing_steps.is_empty() {
            Ok(primary)
        } else {
            Ok(XPathExpr::Filter {
                primary: Box::new(primary),
                predicates,
                trailing_steps,
            })
        }
    }

    fn parse_primary_expr(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let tok = self.advance()?;
        match tok.kind {
            TokenKind::Literal(s) => Ok(XPathExpr::Literal(s)),
            TokenKind::Number(n) => Ok(XPathExpr::Number(n)),
            TokenKind::Variable { prefix, local_name } => {
                let namespace_uri = match prefix {
                    Some(p) => self.resolve_prefix(&p, tok.position)?,
                    None => String::new(),
                };
                Ok(XPathExpr::Variable {
                    namespace_uri,
                    local_name,
                })
            }
            TokenKind::LeftParen => {
                let inner = self.parse_or_expr()?;
                self.expect_close(
                    TokenKind::RightParen,
                    "Expected ')' closing parenthesized XPath expression.",
                )?;
                Ok(inner)
            }
            TokenKind::FunctionName { prefix, local_name } => {
                let namespace_uri = match prefix {
                    Some(p) => self.resolve_prefix(&p, tok.position)?,
                    None => String::new(),
                };
                self.expect_close(
                    TokenKind::LeftParen,
                    "Expected '(' starting XPath function arguments.",
                )?;
                let mut args = Vec::new();
                if self.current.kind != TokenKind::RightParen {
                    loop {
                        args.push(self.parse_or_expr()?);
                        if self.current.kind == TokenKind::Comma {
                            let _ = self.advance()?;
                        } else {
                            break;
                        }
                    }
                }
                self.expect_close(
                    TokenKind::RightParen,
                    "Expected ')' closing XPath function arguments.",
                )?;
                Ok(XPathExpr::FunctionCall {
                    namespace_uri,
                    local_name,
                    args,
                })
            }
            _ => Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_EXPECTED_PRIMARY",
                tok.position,
                "Expected XPath primary expression.",
            )),
        }
    }

    fn parse_absolute_location_path(&mut self) -> Result<XPathExpr, XmlXPathError> {
        let is_double = self.advance()?.kind == TokenKind::DoubleSlash;
        let mut steps = Vec::new();
        if is_double {
            steps.push(descendant_or_self_any_node());
            steps.extend(self.parse_relative_location_path()?);
        } else if self.starts_step() {
            steps.extend(self.parse_relative_location_path()?);
        }
        Ok(XPathExpr::LocationPath {
            is_absolute: true,
            steps,
        })
    }

    fn parse_relative_location_path(&mut self) -> Result<Vec<XPathStep>, XmlXPathError> {
        let mut steps = vec![self.parse_step()?];
        loop {
            match self.current.kind {
                TokenKind::Slash => {
                    let _ = self.advance()?;
                    steps.push(self.parse_step()?);
                }
                TokenKind::DoubleSlash => {
                    let _ = self.advance()?;
                    steps.push(descendant_or_self_any_node());
                    steps.push(self.parse_step()?);
                }
                _ => break,
            }
        }
        Ok(steps)
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.current.kind,
            TokenKind::Dot
                | TokenKind::DotDot
                | TokenKind::At
                | TokenKind::AxisName(_)
                | TokenKind::NameTest { .. }
                | TokenKind::NodeType(_)
        )
    }

    fn parse_step(&mut self) -> Result<XPathStep, XmlXPathError> {
        match self.current.kind {
            TokenKind::Dot => {
                let _ = self.advance()?;
                Ok(XPathStep {
                    axis: XPathAxis::SelfAxis,
                    node_test: XPathNodeTest::AnyNode,
                    predicates: Vec::new(),
                })
            }
            TokenKind::DotDot => {
                let _ = self.advance()?;
                Ok(XPathStep {
                    axis: XPathAxis::Parent,
                    node_test: XPathNodeTest::AnyNode,
                    predicates: Vec::new(),
                })
            }
            _ => {
                let axis = match &self.current.kind {
                    TokenKind::At => {
                        let _ = self.advance()?;
                        XPathAxis::Attribute
                    }
                    TokenKind::AxisName(_) => {
                        let tok = self.advance()?;
                        let name = match tok.kind {
                            TokenKind::AxisName(n) => n,
                            _ => String::new(),
                        };
                        let axis = parse_axis_name(&name, tok.position)?;
                        self.expect_close(
                            TokenKind::DoubleColon,
                            "Expected '::' after XPath axis name.",
                        )?;
                        axis
                    }
                    _ => XPathAxis::Child,
                };
                let node_test = self.parse_node_test()?;
                let mut predicates = Vec::new();
                while self.current.kind == TokenKind::LeftBracket {
                    predicates.push(self.parse_predicate()?);
                }
                Ok(XPathStep {
                    axis,
                    node_test,
                    predicates,
                })
            }
        }
    }

    fn parse_node_test(&mut self) -> Result<XPathNodeTest, XmlXPathError> {
        let tok = self.advance()?;
        match tok.kind {
            TokenKind::NameTest { prefix, local_name } => match (prefix, local_name.as_str()) {
                (None, "*") => Ok(XPathNodeTest::PrincipalWildcard),
                (Some(p), "*") => {
                    let namespace_uri = self.resolve_prefix(&p, tok.position)?;
                    Ok(XPathNodeTest::NamespaceWildcard { namespace_uri })
                }
                (Some(p), local) => {
                    let namespace_uri = self.resolve_prefix(&p, tok.position)?;
                    Ok(XPathNodeTest::ExpandedName {
                        namespace_uri,
                        local_name: local.to_owned(),
                    })
                }
                (None, local) => Ok(XPathNodeTest::ExpandedName {
                    namespace_uri: String::new(),
                    local_name: local.to_owned(),
                }),
            },
            TokenKind::NodeType(kind_name) => {
                self.expect_close(
                    TokenKind::LeftParen,
                    "Expected '(' after XPath node type test.",
                )?;
                let test = match kind_name.as_str() {
                    "node" => XPathNodeTest::AnyNode,
                    "text" => XPathNodeTest::Text,
                    "comment" => XPathNodeTest::Comment,
                    "processing-instruction" => {
                        let target = if let TokenKind::Literal(_) = self.current.kind {
                            match self.advance()?.kind {
                                TokenKind::Literal(s) => Some(s),
                                _ => None,
                            }
                        } else {
                            None
                        };
                        XPathNodeTest::ProcessingInstruction(target)
                    }
                    _ => {
                        return Err(XmlXPathError::at(
                            XmlXPathFailureKind::InvalidExpression,
                            "CXML_XPATH_INVALID_NODE_TEST",
                            tok.position,
                            "Unknown XPath node type test.",
                        ));
                    }
                };
                self.expect_close(
                    TokenKind::RightParen,
                    "Expected ')' closing XPath node type test.",
                )?;
                Ok(test)
            }
            _ => Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_EXPECTED_NODE_TEST",
                tok.position,
                "Expected XPath node test.",
            )),
        }
    }

    fn parse_predicate(&mut self) -> Result<XPathExpr, XmlXPathError> {
        self.expect_close(TokenKind::LeftBracket, "Expected '[' starting predicate.")?;
        let expr = self.parse_or_expr()?;
        self.expect_close(TokenKind::RightBracket, "Expected ']' closing predicate.")?;
        Ok(expr)
    }
}

fn descendant_or_self_any_node() -> XPathStep {
    XPathStep {
        axis: XPathAxis::DescendantOrSelf,
        node_test: XPathNodeTest::AnyNode,
        predicates: Vec::new(),
    }
}

fn parse_axis_name(name: &str, pos: usize) -> Result<XPathAxis, XmlXPathError> {
    match name {
        "child" => Ok(XPathAxis::Child),
        "descendant" => Ok(XPathAxis::Descendant),
        "parent" => Ok(XPathAxis::Parent),
        "ancestor" => Ok(XPathAxis::Ancestor),
        "following-sibling" => Ok(XPathAxis::FollowingSibling),
        "preceding-sibling" => Ok(XPathAxis::PrecedingSibling),
        "following" => Ok(XPathAxis::Following),
        "preceding" => Ok(XPathAxis::Preceding),
        "attribute" => Ok(XPathAxis::Attribute),
        "namespace" => Ok(XPathAxis::Namespace),
        "self" => Ok(XPathAxis::SelfAxis),
        "descendant-or-self" => Ok(XPathAxis::DescendantOrSelf),
        "ancestor-or-self" => Ok(XPathAxis::AncestorOrSelf),
        _ => Err(XmlXPathError::at(
            XmlXPathFailureKind::InvalidExpression,
            "CXML_XPATH_UNKNOWN_AXIS",
            pos,
            "Unknown W3C XPath 1.0 axis name.",
        )),
    }
}
