//! Tokenizer for W3C XPath 2.0 / 3.1 expressions (supporting `||`, `:=`, `=>`, `<<`, `>>`,
//! `Q{ns}local` EQNames, `!`, `""`/`''` escaped quotes, and nested `(: ... :)` comments).

use crate::error::{XmlXPath2Error, XmlXPath2FailureKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ident(String),
    StringLit(String),
    IntLit(String),
    DecLit(String),
    DoubleLit(String),
    EQName { ns: String, local: String },
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dollar,
    At,
    Star,
    Plus,
    Minus,
    Slash,
    SlashSlash,
    Dot,
    DotDot,
    Colon,
    ColonColon,
    ColonEq,
    Pipe,
    PipePipe,
    Bang,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Precedes, // <<
    Follows,  // >>
    Arrow,    // =>
    Question,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
}

pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, XmlXPath2Error> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            pos = pos.saturating_add(1);
            continue;
        }
        // Nested XPath 2.0 comment `(: ... :)`.
        if b == b'(' && bytes.get(pos.saturating_add(1)) == Some(&b':') {
            pos = pos.saturating_add(2);
            let mut depth = 1usize;
            while depth > 0 {
                let Some(&c) = bytes.get(pos) else {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::SyntaxError,
                        "XPST0003",
                        "Unterminated XPath comment.",
                    ));
                };
                if c == b'(' && bytes.get(pos.saturating_add(1)) == Some(&b':') {
                    depth = depth.saturating_add(1);
                    pos = pos.saturating_add(2);
                } else if c == b':' && bytes.get(pos.saturating_add(1)) == Some(&b')') {
                    depth = depth.saturating_sub(1);
                    pos = pos.saturating_add(2);
                } else {
                    pos = pos.saturating_add(1);
                }
            }
            continue;
        }
        // String literal with doubled-quote escaping.
        if b == b'\'' || b == b'"' {
            let quote = b;
            pos = pos.saturating_add(1);
            let mut s = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                let Some(ch) = input.get(pos..).and_then(|rest| rest.chars().next()) else {
                    break;
                };
                pos = pos.saturating_add(ch.len_utf8());
                if ch as u32 == u32::from(quote) {
                    if bytes.get(pos) == Some(&quote) {
                        s.push(ch);
                        pos = pos.saturating_add(1);
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    s.push(ch);
                }
            }
            if !closed {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Unterminated string literal.",
                ));
            }
            out.push(Token {
                kind: TokenKind::StringLit(s),
            });
            continue;
        }
        // Numeric literal.
        if b.is_ascii_digit()
            || (b == b'.'
                && bytes
                    .get(pos.saturating_add(1))
                    .is_some_and(u8::is_ascii_digit))
        {
            let start = pos;
            let mut has_dot = false;
            let mut has_exp = false;
            while let Some(&c) = bytes.get(pos) {
                if c.is_ascii_digit() {
                    pos = pos.saturating_add(1);
                } else if c == b'.' && !has_dot && !has_exp {
                    has_dot = true;
                    pos = pos.saturating_add(1);
                } else if (c == b'e' || c == b'E') && !has_exp {
                    has_exp = true;
                    pos = pos.saturating_add(1);
                    if matches!(bytes.get(pos), Some(b'+' | b'-')) {
                        pos = pos.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
            let raw = input.get(start..pos).unwrap_or("").to_owned();
            let kind = if has_exp {
                TokenKind::DoubleLit(raw)
            } else if has_dot {
                TokenKind::DecLit(raw)
            } else {
                TokenKind::IntLit(raw)
            };
            out.push(Token { kind });
            continue;
        }
        // EQName `Q{uri}local`.
        if b == b'Q' && bytes.get(pos.saturating_add(1)) == Some(&b'{') {
            pos = pos.saturating_add(2);
            let ns_start = pos;
            while let Some(&c) = bytes.get(pos) {
                if c == b'}' {
                    break;
                }
                pos = pos.saturating_add(1);
            }
            if bytes.get(pos) != Some(&b'}') {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Unterminated Q{namespace}local EQName.",
                ));
            }
            let ns = input.get(ns_start..pos).unwrap_or("").to_owned();
            pos = pos.saturating_add(1);
            let local_start = pos;
            while let Some(&c) = bytes.get(pos) {
                if is_ident_cont(c) {
                    pos = pos.saturating_add(1);
                } else {
                    break;
                }
            }
            let local = input.get(local_start..pos).unwrap_or("").to_owned();
            if local.is_empty() {
                return Err(XmlXPath2Error::new(
                    XmlXPath2FailureKind::SyntaxError,
                    "XPST0003",
                    "Missing local name after Q{namespace}.",
                ));
            }
            out.push(Token {
                kind: TokenKind::EQName { ns, local },
            });
            continue;
        }

        let two = bytes.get(pos..pos.saturating_add(2));
        let (kind, advance) = match two {
            Some(b"//") => (TokenKind::SlashSlash, 2),
            Some(b"..") => (TokenKind::DotDot, 2),
            Some(b"::") => (TokenKind::ColonColon, 2),
            Some(b":=") => (TokenKind::ColonEq, 2),
            Some(b"||") => (TokenKind::PipePipe, 2),
            Some(b"!=") => (TokenKind::NotEq, 2),
            Some(b"<=") => (TokenKind::LtEq, 2),
            Some(b">=") => (TokenKind::GtEq, 2),
            Some(b"<<") => (TokenKind::Precedes, 2),
            Some(b">>") => (TokenKind::Follows, 2),
            Some(b"=>") => (TokenKind::Arrow, 2),
            _ => match b {
                b'(' => (TokenKind::LParen, 1),
                b')' => (TokenKind::RParen, 1),
                b'[' => (TokenKind::LBracket, 1),
                b']' => (TokenKind::RBracket, 1),
                b',' => (TokenKind::Comma, 1),
                b'$' => (TokenKind::Dollar, 1),
                b'@' => (TokenKind::At, 1),
                b'*' => (TokenKind::Star, 1),
                b'+' => (TokenKind::Plus, 1),
                b'-' => (TokenKind::Minus, 1),
                b'/' => (TokenKind::Slash, 1),
                b'.' => (TokenKind::Dot, 1),
                b':' => (TokenKind::Colon, 1),
                b'|' => (TokenKind::Pipe, 1),
                b'!' => (TokenKind::Bang, 1),
                b'=' => (TokenKind::Eq, 1),
                b'<' => (TokenKind::Lt, 1),
                b'>' => (TokenKind::Gt, 1),
                b'?' => (TokenKind::Question, 1),
                _ if is_ident_start(b) => {
                    let start = pos;
                    pos = pos.saturating_add(1);
                    while let Some(&c) = bytes.get(pos) {
                        if is_ident_cont(c) {
                            pos = pos.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    let ident = input.get(start..pos).unwrap_or("").to_owned();
                    out.push(Token {
                        kind: TokenKind::Ident(ident),
                    });
                    continue;
                }
                _ => {
                    return Err(XmlXPath2Error::new(
                        XmlXPath2FailureKind::SyntaxError,
                        "XPST0003",
                        "Unexpected character in XPath 2.0/3.1 expression.",
                    ));
                }
            },
        };
        pos = pos.saturating_add(advance);
        out.push(Token { kind });
    }
    Ok(out)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}
