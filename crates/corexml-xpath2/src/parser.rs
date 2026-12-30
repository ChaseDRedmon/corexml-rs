//! Bounded recursive-descent parser for W3C XPath 2.0 and opt-in XPath 3.0/3.1 subset.

use corexml_xpath::XmlNamespaceContext;

use crate::ast::{Axis2, BinOp2, Expr2, NodeTest2, Occurrence2, SequenceType2, Step2};
use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};
use crate::lexer::{Token, TokenKind};
use crate::options::XmlXPath2Options;
use crate::xdm::XdmAtomic;

pub(crate) fn parse_xpath2(
    tokens: &[Token],
    ns: &XmlNamespaceContext,
    opts: &XmlXPath2Options,
) -> Result<Expr2, XmlXPath2Error> {
    let mut parser = Parser {
        tokens,
        pos: 0,
        ns,
        opts,
    };
    let expr = parser.parse_expr(0)?;
    if parser.pos != parser.tokens.len() {
        return Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::SyntaxError,
            "XPST0003",
            "Unexpected trailing tokens in XPath 2.0/3.1 expression.",
        ));
    }
    Ok(expr)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    ns: &'a XmlNamespaceContext,
    opts: &'a XmlXPath2Options,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a TokenKind> {
        self.tokens.get(self.pos).map(|t| &t.kind)
    }

    fn peek_at(&self, offset: usize) -> Option<&'a TokenKind> {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .map(|t| &t.kind)
    }

    fn advance(&mut self) -> Option<&'a TokenKind> {
        let tok = self.tokens.get(self.pos).map(|t| &t.kind)?;
        self.pos = self.pos.saturating_add(1);
        Some(tok)
    }

    fn enter(&self, depth: usize) -> Result<usize, XmlXPath2Error> {
        let next = depth.saturating_add(1);
        if next > self.opts.max_ast_depth {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::LimitExceeded,
                "CXML_XP2_LIMIT_AST_DEPTH",
                "XPath 2.0/3.1 expression exceeded max_ast_depth.",
            ));
        }
        Ok(next)
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(TokenKind::Ident(s)) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn expect_tok(&mut self, expected: &TokenKind) -> Result<(), XmlXPath2Error> {
        if self.peek() == Some(expected) {
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Unexpected token in XPath 2.0/3.1 expression.",
            ))
        }
    }

    fn resolve_prefix(&self, prefix: &str) -> Result<String, XmlXPath2Error> {
        if let Some(uri) = self.ns.lookup_namespace(prefix) {
            return Ok(uri.to_owned());
        }
        if prefix == "xs" {
            return Ok("http://www.w3.org/2001/XMLSchema".to_owned());
        }
        if prefix == "fn" {
            return Ok("http://www.w3.org/2005/xpath-functions".to_owned());
        }
        Err(XmlXPath2Error::new(
            XmlXPath2FailureKind::UnknownNamespacePrefix,
            "XPST0081",
            "Unbound namespace prefix in XPath 2.0/3.1 expression.",
        ))
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr2, XmlXPath2Error> {
        let d = self.enter(depth)?;
        let first = self.parse_expr_single(d)?;
        if self.peek() != Some(&TokenKind::Comma) {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.peek() == Some(&TokenKind::Comma) {
            self.pos = self.pos.saturating_add(1);
            items.push(self.parse_expr_single(d)?);
        }
        Ok(Expr2::Sequence(items))
    }

    fn parse_expr_single(&mut self, depth: usize) -> Result<Expr2, XmlXPath2Error> {
        let d = self.enter(depth)?;
        // Disambiguate keywords from unprefixed element names via lookahead.
        if self.is_kw("for") && self.peek_at(1) == Some(&TokenKind::Dollar) {
            self.pos = self.pos.saturating_add(1);
            return self.parse_for(d);
        }
        if self.is_kw("let") && self.peek_at(1) == Some(&TokenKind::Dollar) {
            if !self.opts.enable_xpath3_subset {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::UnsupportedFeature,
                    "XPST0003",
                    "XPath 3.0 `let` expressions are disabled (enable_xpath3_subset = false).",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            return self.parse_let(d);
        }
        if (self.is_kw("some") || self.is_kw("every"))
            && self.peek_at(1) == Some(&TokenKind::Dollar)
        {
            let every = self.is_kw("every");
            self.pos = self.pos.saturating_add(1);
            return self.parse_quantified(every, d);
        }
        if self.is_kw("if") && self.peek_at(1) == Some(&TokenKind::LParen) {
            self.pos = self.pos.saturating_add(1);
            self.expect_tok(&TokenKind::LParen)?;
            let cond = self.parse_expr(d)?;
            self.expect_tok(&TokenKind::RParen)?;
            if !self.eat_kw("then") {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Expected `then` in XPath `if` expression.",
                ));
            }
            let then_expr = self.parse_expr_single(d)?;
            if !self.eat_kw("else") {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Expected `else` in XPath `if` expression.",
                ));
            }
            let else_expr = self.parse_expr_single(d)?;
            return Ok(Expr2::If {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        self.parse_or(d)
    }

    fn parse_for(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut bindings = Vec::new();
        loop {
            let name = self.expect_var_name()?;
            if !self.eat_kw("in") {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Expected `in` in `for` binding.",
                ));
            }
            let expr = self.parse_expr_single(d)?;
            bindings.push((name, expr));
            if self.peek() == Some(&TokenKind::Comma) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if !self.eat_kw("return") {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Expected `return` in `for` expression.",
            ));
        }
        let body = self.parse_expr_single(d)?;
        Ok(Expr2::For {
            bindings,
            body: Box::new(body),
        })
    }

    fn parse_let(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut bindings = Vec::new();
        loop {
            let name = self.expect_var_name()?;
            self.expect_tok(&TokenKind::ColonEq)?;
            let expr = self.parse_expr_single(d)?;
            bindings.push((name, expr));
            if self.peek() == Some(&TokenKind::Comma) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if !self.eat_kw("return") {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Expected `return` in `let` expression.",
            ));
        }
        let body = self.parse_expr_single(d)?;
        Ok(Expr2::Let {
            bindings,
            body: Box::new(body),
        })
    }

    fn parse_quantified(&mut self, every: bool, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut bindings = Vec::new();
        loop {
            let name = self.expect_var_name()?;
            if !self.eat_kw("in") {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Expected `in` in quantified expression.",
                ));
            }
            let expr = self.parse_expr_single(d)?;
            bindings.push((name, expr));
            if self.peek() == Some(&TokenKind::Comma) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if !self.eat_kw("satisfies") {
            return Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Expected `satisfies` in quantified expression.",
            ));
        }
        let satisfies = self.parse_expr_single(d)?;
        Ok(Expr2::Quantified {
            every,
            bindings,
            satisfies: Box::new(satisfies),
        })
    }

    fn expect_var_name(&mut self) -> Result<String, XmlXPath2Error> {
        self.expect_tok(&TokenKind::Dollar)?;
        match self.advance() {
            Some(TokenKind::Ident(name)) => Ok(name.clone()),
            _ => Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Expected variable name after '$'.",
            )),
        }
    }

    fn parse_or(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_and(d)?;
        while self.eat_kw("or") {
            let right = self.parse_and(d)?;
            left = Expr2::Binary {
                op: BinOp2::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_comparison(d)?;
        while self.eat_kw("and") {
            let right = self.parse_comparison(d)?;
            left = Expr2::Binary {
                op: BinOp2::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let left = self.parse_concat(d)?;
        let op = match self.peek() {
            Some(TokenKind::Eq) => Some(BinOp2::GenEq),
            Some(TokenKind::NotEq) => Some(BinOp2::GenNe),
            Some(TokenKind::Lt) => Some(BinOp2::GenLt),
            Some(TokenKind::LtEq) => Some(BinOp2::GenLe),
            Some(TokenKind::Gt) => Some(BinOp2::GenGt),
            Some(TokenKind::GtEq) => Some(BinOp2::GenGe),
            Some(TokenKind::Precedes) => Some(BinOp2::Precedes),
            Some(TokenKind::Follows) => Some(BinOp2::Follows),
            Some(TokenKind::Ident(s)) => match s.as_str() {
                "eq" => Some(BinOp2::ValEq),
                "ne" => Some(BinOp2::ValNe),
                "lt" => Some(BinOp2::ValLt),
                "le" => Some(BinOp2::ValLe),
                "gt" => Some(BinOp2::ValGt),
                "ge" => Some(BinOp2::ValGe),
                "is" => Some(BinOp2::Is),
                _ => None,
            },
            _ => None,
        };
        if let Some(bin_op) = op {
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_concat(d)?;
            Ok(Expr2::Binary {
                op: bin_op,
                left: Box::new(left),
                right: Box::new(right),
            })
        } else {
            Ok(left)
        }
    }

    fn parse_concat(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_range(d)?;
        while self.peek() == Some(&TokenKind::PipePipe) {
            if !self.opts.enable_xpath3_subset {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::UnsupportedFeature,
                    "XPST0003",
                    "XPath 3.0 `||` string concatenation is disabled.",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_range(d)?;
            left = Expr2::Binary {
                op: BinOp2::Concat,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_range(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let left = self.parse_additive(d)?;
        if self.eat_kw("to") {
            let right = self.parse_additive(d)?;
            Ok(Expr2::Binary {
                op: BinOp2::Range,
                left: Box::new(left),
                right: Box::new(right),
            })
        } else {
            Ok(left)
        }
    }

    fn parse_additive(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_multiplicative(d)?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::Plus) => BinOp2::Add,
                Some(TokenKind::Minus) => BinOp2::Sub,
                _ => break,
            };
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_multiplicative(d)?;
            left = Expr2::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_union(d)?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::Star) => BinOp2::Mul,
                Some(TokenKind::Ident(s)) if s == "div" => BinOp2::Div,
                Some(TokenKind::Ident(s)) if s == "idiv" => BinOp2::Idiv,
                Some(TokenKind::Ident(s)) if s == "mod" => BinOp2::Mod,
                _ => break,
            };
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_union(d)?;
            left = Expr2::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_union(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_intersect_except(d)?;
        while matches!(self.peek(), Some(TokenKind::Pipe)) || self.is_kw("union") {
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_intersect_except(d)?;
            left = Expr2::Binary {
                op: BinOp2::Union,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_intersect_except(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_type_expr(d)?;
        loop {
            let op = if self.is_kw("intersect") {
                BinOp2::Intersect
            } else if self.is_kw("except") {
                BinOp2::Except
            } else {
                break;
            };
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_type_expr(d)?;
            left = Expr2::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_type_expr(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut expr = self.parse_arrow(d)?;
        loop {
            if self.is_kw("instance")
                && matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "of")
            {
                self.pos = self.pos.saturating_add(2);
                let ty = self.parse_sequence_type()?;
                expr = Expr2::InstanceOf {
                    expr: Box::new(expr),
                    ty,
                };
            } else if self.is_kw("treat")
                && matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "as")
            {
                self.pos = self.pos.saturating_add(2);
                let ty = self.parse_sequence_type()?;
                expr = Expr2::TreatAs {
                    expr: Box::new(expr),
                    ty,
                };
            } else if self.is_kw("cast")
                && matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "as")
            {
                self.pos = self.pos.saturating_add(2);
                let (target_local, optional) = self.parse_single_type()?;
                expr = Expr2::CastAs {
                    expr: Box::new(expr),
                    target_local,
                    optional,
                };
            } else if self.is_kw("castable")
                && matches!(self.peek_at(1), Some(TokenKind::Ident(s)) if s == "as")
            {
                self.pos = self.pos.saturating_add(2);
                let (target_local, optional) = self.parse_single_type()?;
                expr = Expr2::CastableAs {
                    expr: Box::new(expr),
                    target_local,
                    optional,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_single_type(&mut self) -> Result<(String, bool), XmlXPath2Error> {
        let (_ns, local) = self.parse_qname()?;
        let optional = if self.peek() == Some(&TokenKind::Question) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        };
        Ok((local, optional))
    }

    fn parse_sequence_type(&mut self) -> Result<SequenceType2, XmlXPath2Error> {
        if self.is_kw("empty-sequence") {
            self.pos = self.pos.saturating_add(1);
            self.expect_tok(&TokenKind::LParen)?;
            self.expect_tok(&TokenKind::RParen)?;
            return Ok(SequenceType2 {
                local_name: String::new(),
                is_node_kind: false,
                is_empty: true,
                occurrence: Occurrence2::One,
            });
        }
        let (_ns, local) = self.parse_qname()?;
        let is_node_kind = if self.peek() == Some(&TokenKind::LParen) {
            self.pos = self.pos.saturating_add(1);
            while self.peek().is_some() && self.peek() != Some(&TokenKind::RParen) {
                self.pos = self.pos.saturating_add(1);
            }
            self.expect_tok(&TokenKind::RParen)?;
            true
        } else {
            false
        };
        let occurrence = match self.peek() {
            Some(TokenKind::Question) => {
                self.pos = self.pos.saturating_add(1);
                Occurrence2::Optional
            }
            Some(TokenKind::Star) => {
                self.pos = self.pos.saturating_add(1);
                Occurrence2::ZeroOrMore
            }
            Some(TokenKind::Plus) => {
                self.pos = self.pos.saturating_add(1);
                Occurrence2::OneOrMore
            }
            _ => Occurrence2::One,
        };
        Ok(SequenceType2 {
            local_name: local,
            is_node_kind,
            is_empty: false,
            occurrence,
        })
    }

    fn parse_arrow(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut expr = self.parse_unary(d)?;
        while self.peek() == Some(&TokenKind::Arrow) {
            if !self.opts.enable_xpath3_subset {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::UnsupportedFeature,
                    "XPST0003",
                    "XPath 3.1 `=>` arrow operator is disabled.",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            let (ns, local) = self.parse_qname()?;
            self.expect_tok(&TokenKind::LParen)?;
            let mut args = vec![expr];
            if self.peek() != Some(&TokenKind::RParen) {
                loop {
                    args.push(self.parse_expr_single(d)?);
                    if self.peek() == Some(&TokenKind::Comma) {
                        self.pos = self.pos.saturating_add(1);
                    } else {
                        break;
                    }
                }
            }
            self.expect_tok(&TokenKind::RParen)?;
            expr = Expr2::FunctionCall { ns, local, args };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        if self.peek() == Some(&TokenKind::Minus) {
            self.pos = self.pos.saturating_add(1);
            return Ok(Expr2::UnaryMinus(Box::new(self.parse_unary(d)?)));
        }
        if self.peek() == Some(&TokenKind::Plus) {
            self.pos = self.pos.saturating_add(1);
            return Ok(Expr2::UnaryPlus(Box::new(self.parse_unary(d)?)));
        }
        self.parse_simple_map(d)
    }

    fn parse_simple_map(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let mut left = self.parse_path(d)?;
        while self.peek() == Some(&TokenKind::Bang) {
            if !self.opts.enable_xpath3_subset {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::UnsupportedFeature,
                    "XPST0003",
                    "XPath 3.0 `!` simple map operator is disabled.",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            let right = self.parse_path(d)?;
            left = Expr2::SimpleMap {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_path(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let (absolute, mut steps, mut base) = match self.peek() {
            Some(TokenKind::Slash) => {
                self.pos = self.pos.saturating_add(1);
                if self.starts_step() {
                    (true, vec![self.parse_step(d)?], None)
                } else {
                    return Ok(Expr2::Path {
                        absolute: true,
                        base: None,
                        steps: Vec::new(),
                    });
                }
            }
            Some(TokenKind::SlashSlash) => {
                self.pos = self.pos.saturating_add(1);
                let mut s = vec![Step2 {
                    axis: Axis2::DescendantOrSelf,
                    test: NodeTest2::Node,
                    predicates: Vec::new(),
                }];
                s.push(self.parse_step(d)?);
                (true, s, None)
            }
            _ => {
                let primary = self.parse_primary(d)?;
                if matches!(self.peek(), Some(TokenKind::Slash | TokenKind::SlashSlash)) {
                    (false, Vec::new(), Some(Box::new(primary)))
                } else {
                    return Ok(primary);
                }
            }
        };

        loop {
            match self.peek() {
                Some(TokenKind::Slash) => {
                    self.pos = self.pos.saturating_add(1);
                    steps.push(self.parse_step(d)?);
                }
                Some(TokenKind::SlashSlash) => {
                    self.pos = self.pos.saturating_add(1);
                    steps.push(Step2 {
                        axis: Axis2::DescendantOrSelf,
                        test: NodeTest2::Node,
                        predicates: Vec::new(),
                    });
                    steps.push(self.parse_step(d)?);
                }
                _ => break,
            }
        }

        // Unwrap a synthetic single-step path if `base` was actually just a step parsed via primary.
        if let Some(b) = base.take() {
            Ok(Expr2::Path {
                absolute,
                base: Some(b),
                steps,
            })
        } else {
            Ok(Expr2::Path {
                absolute,
                base: None,
                steps,
            })
        }
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                TokenKind::At
                    | TokenKind::Star
                    | TokenKind::Dot
                    | TokenKind::DotDot
                    | TokenKind::Ident(_)
                    | TokenKind::EQName { .. }
            )
        )
    }

    fn parse_primary(&mut self, d: usize) -> Result<Expr2, XmlXPath2Error> {
        let expr = match self.peek() {
            Some(TokenKind::StringLit(s)) => {
                let val = s.clone();
                self.pos = self.pos.saturating_add(1);
                Expr2::Literal(XdmAtomic::string(&val))
            }
            Some(TokenKind::IntLit(raw)) => {
                let val = raw.parse::<i128>().map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::InvalidExpression,
                        "FOAR0002",
                        "Integer literal overflow.",
                    )
                })?;
                self.pos = self.pos.saturating_add(1);
                Expr2::Literal(XdmAtomic::Integer(val))
            }
            Some(TokenKind::DecLit(raw)) => {
                let s = raw.clone();
                self.pos = self.pos.saturating_add(1);
                Expr2::Literal(XdmAtomic::Decimal(s))
            }
            Some(TokenKind::DoubleLit(raw)) => {
                let f = raw.parse::<f64>().map_err(|_| {
                    XmlXPath2Error::new(
                        XmlXPath2FailureKind::InvalidExpression,
                        "FOAR0002",
                        "Invalid double literal.",
                    )
                })?;
                self.pos = self.pos.saturating_add(1);
                Expr2::Literal(XdmAtomic::Double(f))
            }
            Some(TokenKind::Dollar) => {
                self.pos = self.pos.saturating_add(1);
                let (ns, local) = self.parse_qname()?;
                Expr2::VarRef { ns, local }
            }
            Some(TokenKind::LParen) => {
                self.pos = self.pos.saturating_add(1);
                if self.peek() == Some(&TokenKind::RParen) {
                    self.pos = self.pos.saturating_add(1);
                    Expr2::Sequence(Vec::new())
                } else {
                    let inner = self.parse_expr(d)?;
                    self.expect_tok(&TokenKind::RParen)?;
                    inner
                }
            }
            Some(TokenKind::Dot) if !matches!(self.peek_at(1), Some(TokenKind::LBracket)) => {
                self.pos = self.pos.saturating_add(1);
                Expr2::ContextItem
            }
            _ => {
                // Check for function call `name(...)` or `prefix:name(...)` vs. relative step.
                if let Some((ns, local)) = self.try_peek_func_call()? {
                    let mut args = Vec::new();
                    self.expect_tok(&TokenKind::LParen)?;
                    if self.peek() != Some(&TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr_single(d)?);
                            if self.peek() == Some(&TokenKind::Comma) {
                                self.pos = self.pos.saturating_add(1);
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect_tok(&TokenKind::RParen)?;
                    Expr2::FunctionCall { ns, local, args }
                } else {
                    let step = self.parse_step(d)?;
                    return Ok(Expr2::Path {
                        absolute: false,
                        base: None,
                        steps: vec![step],
                    });
                }
            }
        };

        // Optional trailing filter predicates `[...]`.
        let mut predicates = Vec::new();
        while self.peek() == Some(&TokenKind::LBracket) {
            self.pos = self.pos.saturating_add(1);
            predicates.push(self.parse_expr(d)?);
            self.expect_tok(&TokenKind::RBracket)?;
        }
        if predicates.is_empty() {
            Ok(expr)
        } else {
            Ok(Expr2::Filter {
                base: Box::new(expr),
                predicates,
            })
        }
    }

    fn try_peek_func_call(&mut self) -> Result<Option<(String, String)>, XmlXPath2Error> {
        let is_kind_test = |s: &str| {
            matches!(
                s,
                "node"
                    | "text"
                    | "comment"
                    | "processing-instruction"
                    | "element"
                    | "attribute"
                    | "document-node"
            )
        };
        match (
            self.peek(),
            self.peek_at(1),
            self.peek_at(2),
            self.peek_at(3),
        ) {
            (Some(TokenKind::Ident(name)), Some(TokenKind::LParen), _, _)
                if !is_kind_test(name) =>
            {
                let local = name.clone();
                self.pos = self.pos.saturating_add(1);
                Ok(Some((String::new(), local)))
            }
            (
                Some(TokenKind::Ident(prefix)),
                Some(TokenKind::Colon),
                Some(TokenKind::Ident(local)),
                Some(TokenKind::LParen),
            ) => {
                let ns = self.resolve_prefix(prefix)?;
                let l = local.clone();
                self.pos = self.pos.saturating_add(3);
                Ok(Some((ns, l)))
            }
            (Some(TokenKind::EQName { ns, local }), Some(TokenKind::LParen), _, _) => {
                let pair = (ns.clone(), local.clone());
                self.pos = self.pos.saturating_add(1);
                Ok(Some(pair))
            }
            _ => Ok(None),
        }
    }

    fn parse_step(&mut self, d: usize) -> Result<Step2, XmlXPath2Error> {
        if self.peek() == Some(&TokenKind::Dot) {
            self.pos = self.pos.saturating_add(1);
            let predicates = self.parse_predicates(d)?;
            return Ok(Step2 {
                axis: Axis2::SelfAxis,
                test: NodeTest2::Node,
                predicates,
            });
        }
        if self.peek() == Some(&TokenKind::DotDot) {
            self.pos = self.pos.saturating_add(1);
            let predicates = self.parse_predicates(d)?;
            return Ok(Step2 {
                axis: Axis2::Parent,
                test: NodeTest2::Node,
                predicates,
            });
        }
        let axis = if self.peek() == Some(&TokenKind::At) {
            self.pos = self.pos.saturating_add(1);
            Axis2::Attribute
        } else if let (Some(TokenKind::Ident(name)), Some(TokenKind::ColonColon)) =
            (self.peek(), self.peek_at(1))
        {
            let a = match name.as_str() {
                "child" => Axis2::Child,
                "descendant" => Axis2::Descendant,
                "attribute" => Axis2::Attribute,
                "self" => Axis2::SelfAxis,
                "descendant-or-self" => Axis2::DescendantOrSelf,
                "following-sibling" => Axis2::FollowingSibling,
                "following" => Axis2::Following,
                "namespace" => Axis2::Namespace,
                "parent" => Axis2::Parent,
                "ancestor" => Axis2::Ancestor,
                "preceding-sibling" => Axis2::PrecedingSibling,
                "preceding" => Axis2::Preceding,
                "ancestor-or-self" => Axis2::AncestorOrSelf,
                _ => {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::SyntaxError,
                        "XPST0003",
                        "Unknown XPath axis name.",
                    ));
                }
            };
            self.pos = self.pos.saturating_add(2);
            a
        } else {
            Axis2::Child
        };

        let test = self.parse_node_test()?;
        let predicates = self.parse_predicates(d)?;
        Ok(Step2 {
            axis,
            test,
            predicates,
        })
    }

    fn parse_predicates(&mut self, d: usize) -> Result<Vec<Expr2>, XmlXPath2Error> {
        let mut out = Vec::new();
        while self.peek() == Some(&TokenKind::LBracket) {
            self.pos = self.pos.saturating_add(1);
            out.push(self.parse_expr(d)?);
            self.expect_tok(&TokenKind::RBracket)?;
        }
        Ok(out)
    }

    fn parse_node_test(&mut self) -> Result<NodeTest2, XmlXPath2Error> {
        match (self.peek(), self.peek_at(1), self.peek_at(2)) {
            (Some(TokenKind::Star), Some(TokenKind::Colon), Some(TokenKind::Ident(local))) => {
                let l = local.clone();
                self.pos = self.pos.saturating_add(3);
                Ok(NodeTest2::WildcardLocal(l))
            }
            (Some(TokenKind::Star), _, _) => {
                self.pos = self.pos.saturating_add(1);
                Ok(NodeTest2::Any)
            }
            (Some(TokenKind::EQName { ns, local }), _, _) => {
                let t = NodeTest2::QName {
                    ns: ns.clone(),
                    local: local.clone(),
                };
                self.pos = self.pos.saturating_add(1);
                Ok(t)
            }
            (Some(TokenKind::Ident(name)), Some(TokenKind::LParen), _) => {
                let kind = name.clone();
                self.pos = self.pos.saturating_add(2);
                match kind.as_str() {
                    "node" => {
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(NodeTest2::Node)
                    }
                    "text" => {
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(NodeTest2::Text)
                    }
                    "comment" => {
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(NodeTest2::Comment)
                    }
                    "document-node" => {
                        while self.peek().is_some() && self.peek() != Some(&TokenKind::RParen) {
                            self.pos = self.pos.saturating_add(1);
                        }
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(NodeTest2::DocumentNode)
                    }
                    "processing-instruction" => {
                        let target = match self.peek() {
                            Some(TokenKind::StringLit(s)) | Some(TokenKind::Ident(s)) => {
                                let t = s.clone();
                                self.pos = self.pos.saturating_add(1);
                                Some(t)
                            }
                            _ => None,
                        };
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(NodeTest2::ProcessingInstruction(target))
                    }
                    "element" => {
                        let name_opt = if self.peek() == Some(&TokenKind::Star) {
                            self.pos = self.pos.saturating_add(1);
                            None
                        } else if self.peek() != Some(&TokenKind::RParen) {
                            Some(self.parse_qname()?)
                        } else {
                            None
                        };
                        while self.peek().is_some() && self.peek() != Some(&TokenKind::RParen) {
                            self.pos = self.pos.saturating_add(1);
                        }
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(match name_opt {
                            Some(pair) => NodeTest2::ElementName(Some(pair)),
                            None => NodeTest2::AnyElement,
                        })
                    }
                    "attribute" => {
                        let name_opt = if self.peek() == Some(&TokenKind::Star) {
                            self.pos = self.pos.saturating_add(1);
                            None
                        } else if self.peek() != Some(&TokenKind::RParen) {
                            Some(self.parse_qname()?)
                        } else {
                            None
                        };
                        while self.peek().is_some() && self.peek() != Some(&TokenKind::RParen) {
                            self.pos = self.pos.saturating_add(1);
                        }
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(match name_opt {
                            Some(pair) => NodeTest2::AttributeName(Some(pair)),
                            None => NodeTest2::AnyAttribute,
                        })
                    }
                    _ => Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::SyntaxError,
                        "XPST0003",
                        "Unsupported node-kind test.",
                    )),
                }
            }
            (Some(TokenKind::Ident(prefix)), Some(TokenKind::Colon), Some(TokenKind::Star)) => {
                let ns = self.resolve_prefix(prefix)?;
                self.pos = self.pos.saturating_add(3);
                Ok(NodeTest2::WildcardPrefix(ns))
            }
            _ => {
                let (ns, local) = self.parse_qname()?;
                Ok(NodeTest2::QName { ns, local })
            }
        }
    }

    fn parse_qname(&mut self) -> Result<(String, String), XmlXPath2Error> {
        match (self.peek(), self.peek_at(1), self.peek_at(2)) {
            (Some(TokenKind::EQName { ns, local }), _, _) => {
                let pair = (ns.clone(), local.clone());
                self.pos = self.pos.saturating_add(1);
                Ok(pair)
            }
            (
                Some(TokenKind::Ident(prefix)),
                Some(TokenKind::Colon),
                Some(TokenKind::Ident(local)),
            ) => {
                let ns = self.resolve_prefix(prefix)?;
                let l = local.clone();
                self.pos = self.pos.saturating_add(3);
                Ok((ns, l))
            }
            (Some(TokenKind::Ident(local)), _, _) => {
                let l = local.clone();
                self.pos = self.pos.saturating_add(1);
                Ok((String::new(), l))
            }
            _ => Err(XmlXPath2Error::new(
                XmlXPath2FailureKind::SyntaxError,
                "XPST0003",
                "Expected QName in XPath 2.0/3.1 expression.",
            )),
        }
    }
}
