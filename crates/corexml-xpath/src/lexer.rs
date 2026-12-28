//! Zero-`unsafe` tokenizer implementing W3C XPath 1.0 §3.7 lexical disambiguation.

use corexml_core::{is_name_char_5e, is_name_start_char_5e, is_xml_whitespace};

use crate::error::{XmlXPathError, XmlXPathFailureKind};

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TokenKind {
    EndOfInput,
    LeftParen,
    RightParen,
    LeftBracket,
    RightBracket,
    Dot,
    DotDot,
    At,
    Comma,
    DoubleColon,
    Slash,
    DoubleSlash,
    Pipe,
    Plus,
    Minus,
    Multiply,
    Equal,
    NotEqual,
    LessThan,
    LessOrEqual,
    GreaterThan,
    GreaterOrEqual,
    And,
    Or,
    Mod,
    Div,
    Number(f64),
    Literal(String),
    Variable {
        prefix: Option<String>,
        local_name: String,
    },
    NameTest {
        prefix: Option<String>,
        local_name: String,
    },
    AxisName(String),
    NodeType(String),
    FunctionName {
        prefix: Option<String>,
        local_name: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
    pub(crate) position: usize,
}

pub(crate) struct XPathLexer<'a> {
    source: &'a str,
    pos: usize,
    prev_kind: Option<PrevClass>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrevClass {
    DelimOrOp,
    ExprEnd,
}

impl<'a> XPathLexer<'a> {
    pub(crate) const fn new(source: &'a str) -> Self {
        Self {
            source,
            pos: 0,
            prev_kind: None,
        }
    }

    pub(crate) fn next_token(&mut self) -> Result<Token, XmlXPathError> {
        self.skip_whitespace();
        let start = self.pos;
        let Some(ch) = self.peek_char() else {
            return Ok(Token {
                kind: TokenKind::EndOfInput,
                position: start,
            });
        };

        let tok = match ch {
            '(' => self.single(TokenKind::LeftParen, start, PrevClass::DelimOrOp),
            ')' => self.single(TokenKind::RightParen, start, PrevClass::ExprEnd),
            '[' => self.single(TokenKind::LeftBracket, start, PrevClass::DelimOrOp),
            ']' => self.single(TokenKind::RightBracket, start, PrevClass::ExprEnd),
            '@' => self.single(TokenKind::At, start, PrevClass::DelimOrOp),
            ',' => self.single(TokenKind::Comma, start, PrevClass::DelimOrOp),
            '|' => self.single(TokenKind::Pipe, start, PrevClass::DelimOrOp),
            '+' => self.single(TokenKind::Plus, start, PrevClass::DelimOrOp),
            '-' => self.single(TokenKind::Minus, start, PrevClass::DelimOrOp),
            '=' => self.single(TokenKind::Equal, start, PrevClass::DelimOrOp),
            '.' => {
                if self.remaining().starts_with("..") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::DotDot, start, PrevClass::ExprEnd)
                } else if self
                    .remaining()
                    .as_bytes()
                    .get(1)
                    .is_some_and(u8::is_ascii_digit)
                {
                    let n = self.scan_number(start)?;
                    self.emit(TokenKind::Number(n), start, PrevClass::ExprEnd)
                } else {
                    self.single(TokenKind::Dot, start, PrevClass::ExprEnd)
                }
            }
            '/' => {
                if self.remaining().starts_with("//") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::DoubleSlash, start, PrevClass::DelimOrOp)
                } else {
                    self.single(TokenKind::Slash, start, PrevClass::DelimOrOp)
                }
            }
            ':' => {
                if self.remaining().starts_with("::") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::DoubleColon, start, PrevClass::DelimOrOp)
                } else {
                    return Err(XmlXPathError::at(
                        XmlXPathFailureKind::InvalidExpression,
                        "CXML_XPATH_UNEXPECTED_CHAR",
                        start,
                        "Unexpected ':' token in XPath expression.",
                    ));
                }
            }
            '!' => {
                if self.remaining().starts_with("!=") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::NotEqual, start, PrevClass::DelimOrOp)
                } else {
                    return Err(XmlXPathError::at(
                        XmlXPathFailureKind::InvalidExpression,
                        "CXML_XPATH_UNEXPECTED_CHAR",
                        start,
                        "Unexpected '!' token in XPath expression.",
                    ));
                }
            }
            '<' => {
                if self.remaining().starts_with("<=") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::LessOrEqual, start, PrevClass::DelimOrOp)
                } else {
                    self.single(TokenKind::LessThan, start, PrevClass::DelimOrOp)
                }
            }
            '>' => {
                if self.remaining().starts_with(">=") {
                    self.pos = self.pos.saturating_add(2);
                    self.emit(TokenKind::GreaterOrEqual, start, PrevClass::DelimOrOp)
                } else {
                    self.single(TokenKind::GreaterThan, start, PrevClass::DelimOrOp)
                }
            }
            '*' => {
                self.pos = self.pos.saturating_add(1);
                if self.is_operator_context() {
                    self.emit(TokenKind::Multiply, start, PrevClass::DelimOrOp)
                } else {
                    self.emit(
                        TokenKind::NameTest {
                            prefix: None,
                            local_name: "*".to_owned(),
                        },
                        start,
                        PrevClass::ExprEnd,
                    )
                }
            }
            '"' | '\'' => {
                let lit = self.scan_literal(start, ch)?;
                self.emit(TokenKind::Literal(lit), start, PrevClass::ExprEnd)
            }
            '$' => {
                self.pos = self.pos.saturating_add(1);
                let (prefix, local_name) = self.scan_qname(start)?;
                self.emit(
                    TokenKind::Variable { prefix, local_name },
                    start,
                    PrevClass::ExprEnd,
                )
            }
            c if c.is_ascii_digit() => {
                let n = self.scan_number(start)?;
                self.emit(TokenKind::Number(n), start, PrevClass::ExprEnd)
            }
            c if is_ncname_start(c) => self.scan_name_or_operator(start)?,
            _ => {
                return Err(XmlXPathError::at(
                    XmlXPathFailureKind::InvalidExpression,
                    "CXML_XPATH_UNEXPECTED_CHAR",
                    start,
                    "Unexpected character in XPath expression.",
                ));
            }
        };
        Ok(tok)
    }

    fn remaining(&self) -> &'a str {
        self.source.get(self.pos..).unwrap_or("")
    }

    fn peek_char(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn skip_whitespace(&mut self) {
        for b in self.remaining().bytes() {
            if is_xml_whitespace(b) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn is_operator_context(&self) -> bool {
        self.prev_kind == Some(PrevClass::ExprEnd)
    }

    fn single(&mut self, kind: TokenKind, start: usize, class: PrevClass) -> Token {
        self.pos = self.pos.saturating_add(1);
        self.emit(kind, start, class)
    }

    fn emit(&mut self, kind: TokenKind, position: usize, class: PrevClass) -> Token {
        self.prev_kind = Some(class);
        Token { kind, position }
    }

    fn scan_literal(&mut self, start: usize, quote: char) -> Result<String, XmlXPathError> {
        self.pos = self.pos.saturating_add(quote.len_utf8());
        let body_start = self.pos;
        for (rel, ch) in self.remaining().char_indices() {
            if ch == quote {
                let body_end = body_start.saturating_add(rel);
                let text = self
                    .source
                    .get(body_start..body_end)
                    .unwrap_or("")
                    .to_owned();
                self.pos = body_end.saturating_add(quote.len_utf8());
                return Ok(text);
            }
        }
        Err(XmlXPathError::at(
            XmlXPathFailureKind::InvalidExpression,
            "CXML_XPATH_UNTERMINATED_LITERAL",
            start,
            "Unterminated string literal in XPath expression.",
        ))
    }

    fn scan_number(&mut self, start: usize) -> Result<f64, XmlXPathError> {
        let mut saw_dot = false;
        let mut saw_digit = false;
        for b in self.remaining().bytes() {
            if b.is_ascii_digit() {
                saw_digit = true;
                self.pos = self.pos.saturating_add(1);
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_NUMBER",
                start,
                "Invalid numeric literal in XPath expression.",
            ));
        }
        let slice = self.source.get(start..self.pos).unwrap_or("");
        slice.parse::<f64>().map_err(|_| {
            XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_INVALID_NUMBER",
                start,
                "Invalid numeric literal in XPath expression.",
            )
        })
    }

    fn scan_ncname(&mut self, err_pos: usize) -> Result<String, XmlXPathError> {
        let start = self.pos;
        let Some(first) = self.peek_char() else {
            return Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_EXPECTED_NAME",
                err_pos,
                "Expected XML NCName in XPath expression.",
            ));
        };
        if !is_ncname_start(first) {
            return Err(XmlXPathError::at(
                XmlXPathFailureKind::InvalidExpression,
                "CXML_XPATH_EXPECTED_NAME",
                err_pos,
                "Expected XML NCName in XPath expression.",
            ));
        }
        self.pos = self.pos.saturating_add(first.len_utf8());
        for ch in self.remaining().chars() {
            if is_ncname_char(ch) {
                self.pos = self.pos.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        Ok(self.source.get(start..self.pos).unwrap_or("").to_owned())
    }

    fn scan_qname(&mut self, err_pos: usize) -> Result<(Option<String>, String), XmlXPathError> {
        let first = self.scan_ncname(err_pos)?;
        let rem = self.remaining();
        if rem.starts_with(':') && !rem.starts_with("::") {
            self.pos = self.pos.saturating_add(1);
            let local = self.scan_ncname(self.pos)?;
            Ok((Some(first), local))
        } else {
            Ok((None, first))
        }
    }

    fn scan_name_or_operator(&mut self, start: usize) -> Result<Token, XmlXPathError> {
        let first = self.scan_ncname(start)?;
        if self.is_operator_context() {
            return match first.as_str() {
                "and" => Ok(self.emit(TokenKind::And, start, PrevClass::DelimOrOp)),
                "or" => Ok(self.emit(TokenKind::Or, start, PrevClass::DelimOrOp)),
                "mod" => Ok(self.emit(TokenKind::Mod, start, PrevClass::DelimOrOp)),
                "div" => Ok(self.emit(TokenKind::Div, start, PrevClass::DelimOrOp)),
                _ => Err(XmlXPathError::at(
                    XmlXPathFailureKind::InvalidExpression,
                    "CXML_XPATH_EXPECTED_OPERATOR",
                    start,
                    "Expected XPath operator after expression.",
                )),
            };
        }

        // Check for prefix:* or prefix:local
        let rem = self.remaining();
        let (prefix, local_name) = if rem.starts_with(':') && !rem.starts_with("::") {
            self.pos = self.pos.saturating_add(1);
            if self.remaining().starts_with('*') {
                self.pos = self.pos.saturating_add(1);
                return Ok(self.emit(
                    TokenKind::NameTest {
                        prefix: Some(first),
                        local_name: "*".to_owned(),
                    },
                    start,
                    PrevClass::ExprEnd,
                ));
            }
            let local = self.scan_ncname(self.pos)?;
            (Some(first), local)
        } else {
            (None, first)
        };

        // Peek past whitespace for `::` (axis) or `(` (node type / function call).
        let lookahead = skip_ws_slice(self.remaining());
        if prefix.is_none() && lookahead.starts_with("::") {
            return Ok(self.emit(TokenKind::AxisName(local_name), start, PrevClass::DelimOrOp));
        }
        if lookahead.starts_with('(') {
            if prefix.is_none()
                && matches!(
                    local_name.as_str(),
                    "node" | "text" | "comment" | "processing-instruction"
                )
            {
                return Ok(self.emit(TokenKind::NodeType(local_name), start, PrevClass::ExprEnd));
            }
            return Ok(self.emit(
                TokenKind::FunctionName { prefix, local_name },
                start,
                PrevClass::DelimOrOp,
            ));
        }

        Ok(self.emit(
            TokenKind::NameTest { prefix, local_name },
            start,
            PrevClass::ExprEnd,
        ))
    }
}

fn skip_ws_slice(s: &str) -> &str {
    let mut offset = 0usize;
    for b in s.bytes() {
        if is_xml_whitespace(b) {
            offset = offset.saturating_add(1);
        } else {
            break;
        }
    }
    s.get(offset..).unwrap_or("")
}

fn is_ncname_start(ch: char) -> bool {
    ch != ':' && is_name_start_char_5e(ch)
}

fn is_ncname_char(ch: char) -> bool {
    ch != ':' && is_name_char_5e(ch)
}
