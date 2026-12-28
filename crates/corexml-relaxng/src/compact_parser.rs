//! ISO/IEC 19757-2 Annex C RELAX NG Compact Syntax (`.rnc`) lexer and recursive-descent parser.

use std::collections::HashMap;

use corexml_dom::XML_NS_URI;

use crate::ast::{
    AstGrammar, AstPattern, CombineMethod, DatatypeSpec, DefineEntry, IncludeEntry, NameClass,
    RELAXNG_COMPAT_ANNOTATIONS_NS_URI, StartEntry, XSD_DATATYPES_NS_URI, fold_patterns,
};
use crate::error::{RelaxNgError, RelaxNgErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    EscapedIdent(String),
    Literal(String),
    PrefixedName(String, String),
    PrefixedWildcard(String),
    Eq,
    ChoiceEq,
    InterleaveEq,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Amp,
    Pipe,
    QMark,
    Star,
    Plus,
    Minus,
    Tilde,
    GtGt,
    Eof,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: u32,
    column: u32,
}

pub(crate) fn parse_rnc_compact(
    input: &str,
    base_uri: Option<&str>,
    max_bytes: usize,
    max_depth: usize,
) -> Result<AstPattern, RelaxNgError> {
    if input.len() > max_bytes {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "RELAX NG Compact schema exceeds max_schema_bytes.",
        ));
    }
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let tokens = tokenize(stripped, base_uri)?;
    let mut parser = CompactParser::new(tokens, base_uri, max_depth);
    let pat = parser.parse_top_level()?;
    if parser.peek_kind() != &TokKind::Eof {
        let t = parser.peek();
        return Err(RelaxNgError::at(
            RelaxNgErrorCode::CompactSyntaxError,
            t.line,
            t.column,
            base_uri.map(str::to_owned),
            "Unexpected trailing token in RELAX NG Compact schema.",
        ));
    }
    Ok(pat)
}

fn tokenize(src: &str, base_uri: Option<&str>) -> Result<Vec<Tok>, RelaxNgError> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut out = Vec::new();

    while let Some(&ch) = chars.get(i) {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if ch == '\n' {
                line = line.saturating_add(1);
                col = 1;
            } else {
                col = col.saturating_add(1);
            }
            i = i.saturating_add(1);
            continue;
        }
        if ch == '#' {
            // Skip `#` line comments and `##` doc comments.
            while let Some(&c) = chars.get(i) {
                i = i.saturating_add(1);
                if c == '\n' {
                    line = line.saturating_add(1);
                    col = 1;
                    break;
                }
            }
            continue;
        }

        let start_line = line;
        let start_col = col;
        let next = chars.get(i.saturating_add(1)).copied();

        let simple = match ch {
            '=' => Some((TokKind::Eq, 1)),
            '{' => Some((TokKind::LBrace, 1)),
            '}' => Some((TokKind::RBrace, 1)),
            '(' => Some((TokKind::LParen, 1)),
            ')' => Some((TokKind::RParen, 1)),
            '[' => Some((TokKind::LBracket, 1)),
            ']' => Some((TokKind::RBracket, 1)),
            ',' => Some((TokKind::Comma, 1)),
            '?' => Some((TokKind::QMark, 1)),
            '*' => Some((TokKind::Star, 1)),
            '+' => Some((TokKind::Plus, 1)),
            '-' => Some((TokKind::Minus, 1)),
            '~' => Some((TokKind::Tilde, 1)),
            '|' if next == Some('=') => Some((TokKind::ChoiceEq, 2)),
            '|' => Some((TokKind::Pipe, 1)),
            '&' if next == Some('=') => Some((TokKind::InterleaveEq, 2)),
            '&' => Some((TokKind::Amp, 1)),
            '>' if next == Some('>') => Some((TokKind::GtGt, 2)),
            _ => None,
        };
        if let Some((kind, advance)) = simple {
            out.push(Tok {
                kind,
                line: start_line,
                column: start_col,
            });
            i = i.saturating_add(advance);
            col = col.saturating_add(advance as u32);
            continue;
        }

        if ch == '"' || ch == '\'' {
            let (lit, new_i, new_line, new_col) = scan_string(&chars, i, line, col, base_uri)?;
            out.push(Tok {
                kind: TokKind::Literal(lit),
                line: start_line,
                column: start_col,
            });
            i = new_i;
            line = new_line;
            col = new_col;
            continue;
        }

        if ch == '\\' {
            i = i.saturating_add(1);
            col = col.saturating_add(1);
            let mut ident = String::new();
            while let Some(&c) = chars.get(i) {
                if is_rnc_ident_char(c) {
                    ident.push(c);
                    i = i.saturating_add(1);
                    col = col.saturating_add(1);
                } else {
                    break;
                }
            }
            if ident.is_empty() {
                return Err(RelaxNgError::at(
                    RelaxNgErrorCode::CompactSyntaxError,
                    start_line,
                    start_col,
                    base_uri.map(str::to_owned),
                    "Empty escaped identifier in RELAX NG Compact schema.",
                ));
            }
            out.push(Tok {
                kind: TokKind::EscapedIdent(ident),
                line: start_line,
                column: start_col,
            });
            continue;
        }

        if is_rnc_ident_start(ch) {
            let mut first = String::new();
            while let Some(&c) = chars.get(i) {
                if is_rnc_ident_char(c) {
                    first.push(c);
                    i = i.saturating_add(1);
                    col = col.saturating_add(1);
                } else {
                    break;
                }
            }
            if chars.get(i) == Some(&':') {
                i = i.saturating_add(1);
                col = col.saturating_add(1);
                if chars.get(i) == Some(&'*') {
                    i = i.saturating_add(1);
                    col = col.saturating_add(1);
                    out.push(Tok {
                        kind: TokKind::PrefixedWildcard(first),
                        line: start_line,
                        column: start_col,
                    });
                } else {
                    let mut local = String::new();
                    while let Some(&c) = chars.get(i) {
                        if is_rnc_ident_char(c) {
                            local.push(c);
                            i = i.saturating_add(1);
                            col = col.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if local.is_empty() {
                        return Err(RelaxNgError::at(
                            RelaxNgErrorCode::CompactSyntaxError,
                            start_line,
                            start_col,
                            base_uri.map(str::to_owned),
                            "Expected local name or '*' after prefix ':' in RNC.",
                        ));
                    }
                    out.push(Tok {
                        kind: TokKind::PrefixedName(first, local),
                        line: start_line,
                        column: start_col,
                    });
                }
            } else {
                out.push(Tok {
                    kind: TokKind::Ident(first),
                    line: start_line,
                    column: start_col,
                });
            }
            continue;
        }

        return Err(RelaxNgError::at(
            RelaxNgErrorCode::CompactSyntaxError,
            start_line,
            start_col,
            base_uri.map(str::to_owned),
            format!("Unexpected character '{ch}' in RELAX NG Compact schema."),
        ));
    }

    out.push(Tok {
        kind: TokKind::Eof,
        line,
        column: col,
    });
    Ok(out)
}

fn scan_string(
    chars: &[char],
    start: usize,
    mut line: u32,
    mut col: u32,
    base_uri: Option<&str>,
) -> Result<(String, usize, u32, u32), RelaxNgError> {
    let quote = chars.get(start).copied().unwrap_or('"');
    let triple = chars.get(start.saturating_add(1)) == Some(&quote)
        && chars.get(start.saturating_add(2)) == Some(&quote);
    let mut i = start.saturating_add(if triple { 3 } else { 1 });
    col = col.saturating_add(if triple { 3 } else { 1 });
    let mut buf = String::new();
    while let Some(&c) = chars.get(i) {
        if triple {
            if c == quote
                && chars.get(i.saturating_add(1)) == Some(&quote)
                && chars.get(i.saturating_add(2)) == Some(&quote)
            {
                return Ok((buf, i.saturating_add(3), line, col.saturating_add(3)));
            }
        } else if c == quote {
            return Ok((buf, i.saturating_add(1), line, col.saturating_add(1)));
        }
        if c == '\n' {
            if !triple {
                return Err(RelaxNgError::at(
                    RelaxNgErrorCode::CompactSyntaxError,
                    line,
                    col,
                    base_uri.map(str::to_owned),
                    "Unterminated string literal in RNC schema.",
                ));
            }
            line = line.saturating_add(1);
            col = 1;
        } else {
            col = col.saturating_add(1);
        }
        buf.push(c);
        i = i.saturating_add(1);
    }
    Err(RelaxNgError::at(
        RelaxNgErrorCode::CompactSyntaxError,
        line,
        col,
        base_uri.map(str::to_owned),
        "Unterminated string literal at EOF in RNC schema.",
    ))
}

fn is_rnc_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn is_rnc_ident_char(c: char) -> bool {
    c == '_' || c == '-' || c == '.' || c.is_alphanumeric()
}

struct CompactParser<'a> {
    tokens: Vec<Tok>,
    pos: usize,
    base_uri: Option<&'a str>,
    max_depth: usize,
    namespaces: HashMap<String, String>,
    default_ns: String,
    datatypes: HashMap<String, String>,
    pending_default_value: Option<String>,
}

impl<'a> CompactParser<'a> {
    fn new(tokens: Vec<Tok>, base_uri: Option<&'a str>, max_depth: usize) -> Self {
        let mut namespaces = HashMap::new();
        namespaces.insert("xml".to_owned(), XML_NS_URI.to_owned());
        let mut datatypes = HashMap::new();
        datatypes.insert("xsd".to_owned(), XSD_DATATYPES_NS_URI.to_owned());
        Self {
            tokens,
            pos: 0,
            base_uri,
            max_depth,
            namespaces,
            default_ns: String::new(),
            datatypes,
            pending_default_value: None,
        }
    }

    fn peek(&self) -> &Tok {
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF_TOK)
    }

    fn peek_kind(&self) -> &TokKind {
        &self.peek().kind
    }

    fn peek_at(&self, offset: usize) -> &TokKind {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .map_or(&TokKind::Eof, |t| &t.kind)
    }

    fn advance(&mut self) -> Tok {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos = self.pos.saturating_add(1);
        }
        tok
    }

    fn err(&self, msg: impl Into<String>) -> RelaxNgError {
        let t = self.peek();
        RelaxNgError::at(
            RelaxNgErrorCode::CompactSyntaxError,
            t.line,
            t.column,
            self.base_uri.map(str::to_owned),
            msg,
        )
    }

    fn check_depth(&self, depth: usize) -> Result<(), RelaxNgError> {
        if depth > self.max_depth {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG Compact schema exceeded max_recursion_depth.",
            ));
        }
        Ok(())
    }

    fn expect(&mut self, want: &TokKind) -> Result<(), RelaxNgError> {
        if self.peek_kind() == want {
            let _ = self.advance();
            Ok(())
        } else {
            Err(self.err(format!("Expected {want:?}, found {:?}.", self.peek_kind())))
        }
    }

    fn parse_literal(&mut self) -> Result<String, RelaxNgError> {
        let first = match self.advance().kind {
            TokKind::Literal(s) => s,
            other => return Err(self.err(format!("Expected string literal, found {other:?}."))),
        };
        let mut out = first;
        while self.peek_kind() == &TokKind::Tilde {
            let _ = self.advance();
            match self.advance().kind {
                TokKind::Literal(s) => out.push_str(&s),
                other => {
                    return Err(self.err(format!("Expected literal after '~', found {other:?}.")));
                }
            }
        }
        Ok(out)
    }

    fn parse_top_level(&mut self) -> Result<AstPattern, RelaxNgError> {
        self.parse_decls()?;
        if self.starts_grammar_content() {
            let mut grammar = AstGrammar::default();
            self.parse_grammar_content(&mut grammar, 0)?;
            Ok(AstPattern::Grammar(grammar))
        } else {
            self.skip_annotations(0)?;
            self.parse_pattern(0)
        }
    }

    fn parse_decls(&mut self) -> Result<(), RelaxNgError> {
        loop {
            match self.peek_kind() {
                TokKind::Ident(kw) if kw == "namespace" => {
                    let _ = self.advance();
                    let prefix = self.parse_ident_or_escaped()?;
                    self.expect(&TokKind::Eq)?;
                    let uri = self.parse_ns_uri()?;
                    self.namespaces.insert(prefix, uri);
                }
                TokKind::Ident(kw) if kw == "default" => {
                    let _ = self.advance();
                    match self.advance().kind {
                        TokKind::Ident(w) if w == "namespace" => {}
                        _ => return Err(self.err("Expected 'namespace' after 'default'.")),
                    }
                    let prefix = match self.peek_kind() {
                        TokKind::Ident(_) | TokKind::EscapedIdent(_) => {
                            Some(self.parse_ident_or_escaped()?)
                        }
                        _ => None,
                    };
                    self.expect(&TokKind::Eq)?;
                    let uri = self.parse_ns_uri()?;
                    self.default_ns = uri.clone();
                    if let Some(p) = prefix {
                        self.namespaces.insert(p, uri);
                    }
                }
                TokKind::Ident(kw) if kw == "datatypes" => {
                    let _ = self.advance();
                    let prefix = self.parse_ident_or_escaped()?;
                    self.expect(&TokKind::Eq)?;
                    let uri = self.parse_literal()?;
                    self.datatypes.insert(prefix, uri);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_ns_uri(&mut self) -> Result<String, RelaxNgError> {
        if let TokKind::Ident(w) = self.peek_kind()
            && w == "inherit"
        {
            let _ = self.advance();
            return Ok(self.default_ns.clone());
        }
        self.parse_literal()
    }

    fn starts_grammar_content(&self) -> bool {
        let mut idx = 0usize;
        if self.peek_at(idx) == &TokKind::LBracket {
            let mut depth = 1usize;
            idx = idx.saturating_add(1);
            while depth > 0 {
                match self.peek_at(idx) {
                    TokKind::LBracket => depth = depth.saturating_add(1),
                    TokKind::RBracket => depth = depth.saturating_sub(1),
                    TokKind::Eof => return false,
                    _ => {}
                }
                idx = idx.saturating_add(1);
            }
        }
        match self.peek_at(idx) {
            TokKind::Ident(kw) if matches!(kw.as_str(), "start" | "include" | "div") => {
                if kw == "start" {
                    matches!(
                        self.peek_at(idx.saturating_add(1)),
                        TokKind::Eq | TokKind::ChoiceEq | TokKind::InterleaveEq
                    )
                } else {
                    true
                }
            }
            TokKind::Ident(_) | TokKind::EscapedIdent(_) => matches!(
                self.peek_at(idx.saturating_add(1)),
                TokKind::Eq | TokKind::ChoiceEq | TokKind::InterleaveEq
            ),
            _ => false,
        }
    }

    fn parse_grammar_content(
        &mut self,
        grammar: &mut AstGrammar,
        depth: usize,
    ) -> Result<(), RelaxNgError> {
        self.check_depth(depth)?;
        while self.peek_kind() != &TokKind::RBrace && self.peek_kind() != &TokKind::Eof {
            self.skip_annotations(depth.saturating_add(1))?;
            match self.peek_kind().clone() {
                TokKind::Ident(kw) if kw == "div" => {
                    let _ = self.advance();
                    self.expect(&TokKind::LBrace)?;
                    self.parse_grammar_content(grammar, depth.saturating_add(1))?;
                    self.expect(&TokKind::RBrace)?;
                }
                TokKind::Ident(kw) if kw == "include" => {
                    let _ = self.advance();
                    let href = self.parse_literal()?;
                    let ns = self.parse_optional_inherit()?;
                    let mut overrides = AstGrammar::default();
                    if self.peek_kind() == &TokKind::LBrace {
                        let _ = self.advance();
                        self.parse_grammar_content(&mut overrides, depth.saturating_add(1))?;
                        self.expect(&TokKind::RBrace)?;
                    }
                    grammar.includes.push(IncludeEntry {
                        href,
                        ns,
                        base_uri: self.base_uri.map(str::to_owned),
                        starts: overrides.starts,
                        defines: overrides.defines,
                    });
                }
                TokKind::Ident(kw) if kw == "start" => {
                    let _ = self.advance();
                    let combine = self.parse_assign_op()?;
                    let pattern = self.parse_pattern(depth.saturating_add(1))?;
                    grammar.starts.push(StartEntry { combine, pattern });
                }
                TokKind::Ident(_) | TokKind::EscapedIdent(_) => {
                    let name = self.parse_ident_or_escaped()?;
                    let combine = self.parse_assign_op()?;
                    let pattern = self.parse_pattern(depth.saturating_add(1))?;
                    grammar.defines.push(DefineEntry {
                        name,
                        combine,
                        pattern,
                    });
                }
                _ => {
                    return Err(
                        self.err("Expected grammar member (start, define, include, or div).")
                    );
                }
            }
        }
        Ok(())
    }

    fn parse_optional_inherit(&mut self) -> Result<String, RelaxNgError> {
        if let TokKind::Ident(kw) = self.peek_kind()
            && kw == "inherit"
        {
            let _ = self.advance();
            self.expect(&TokKind::Eq)?;
            let prefix = self.parse_ident_or_escaped()?;
            self.namespaces
                .get(&prefix)
                .cloned()
                .ok_or_else(|| self.err(format!("Unknown namespace prefix '{prefix}' in inherit.")))
        } else {
            Ok(self.default_ns.clone())
        }
    }

    fn parse_assign_op(&mut self) -> Result<Option<CombineMethod>, RelaxNgError> {
        match self.advance().kind {
            TokKind::Eq => Ok(None),
            TokKind::ChoiceEq => Ok(Some(CombineMethod::Choice)),
            TokKind::InterleaveEq => Ok(Some(CombineMethod::Interleave)),
            other => Err(self.err(format!("Expected '=', '|=', or '&=', found {other:?}."))),
        }
    }

    fn skip_annotations(&mut self, depth: usize) -> Result<(), RelaxNgError> {
        self.pending_default_value = None;
        while self.peek_kind() == &TokKind::LBracket {
            let _ = self.advance();
            self.parse_annotation_body(depth)?;
            self.expect(&TokKind::RBracket)?;
        }
        // Skip following `>>` annotation elements.
        while self.peek_kind() == &TokKind::GtGt {
            let _ = self.advance();
            let _ = self.advance();
            if self.peek_kind() == &TokKind::LBracket {
                let _ = self.advance();
                self.parse_annotation_body(depth)?;
                self.expect(&TokKind::RBracket)?;
            }
        }
        Ok(())
    }

    fn parse_annotation_body(&mut self, depth: usize) -> Result<(), RelaxNgError> {
        self.check_depth(depth)?;
        while self.peek_kind() != &TokKind::RBracket && self.peek_kind() != &TokKind::Eof {
            match self.peek_kind().clone() {
                TokKind::PrefixedName(p, l) => {
                    let _ = self.advance();
                    if self.peek_kind() == &TokKind::Eq {
                        let _ = self.advance();
                        let val = self.parse_literal()?;
                        if l == "defaultValue"
                            && self.namespaces.get(&p).map(String::as_str)
                                == Some(RELAXNG_COMPAT_ANNOTATIONS_NS_URI)
                        {
                            self.pending_default_value = Some(val);
                        }
                    } else if self.peek_kind() == &TokKind::LBracket {
                        let _ = self.advance();
                        self.parse_annotation_body(depth.saturating_add(1))?;
                        self.expect(&TokKind::RBracket)?;
                    }
                }
                TokKind::LBracket => {
                    let _ = self.advance();
                    self.parse_annotation_body(depth.saturating_add(1))?;
                    self.expect(&TokKind::RBracket)?;
                }
                _ => {
                    let _ = self.advance();
                }
            }
        }
        Ok(())
    }

    fn parse_pattern(&mut self, depth: usize) -> Result<AstPattern, RelaxNgError> {
        self.check_depth(depth)?;
        let first = self.parse_particle(depth.saturating_add(1))?;
        match self.peek_kind() {
            TokKind::Comma => {
                let mut items = vec![first];
                while self.peek_kind() == &TokKind::Comma {
                    let _ = self.advance();
                    items.push(self.parse_particle(depth.saturating_add(1))?);
                }
                Ok(fold_patterns(
                    items,
                    |a, b| AstPattern::Group(Box::new(a), Box::new(b)),
                    AstPattern::Empty,
                ))
            }
            TokKind::Amp => {
                let mut items = vec![first];
                while self.peek_kind() == &TokKind::Amp {
                    let _ = self.advance();
                    items.push(self.parse_particle(depth.saturating_add(1))?);
                }
                Ok(fold_patterns(
                    items,
                    |a, b| AstPattern::Interleave(Box::new(a), Box::new(b)),
                    AstPattern::Empty,
                ))
            }
            TokKind::Pipe => {
                let mut items = vec![first];
                while self.peek_kind() == &TokKind::Pipe {
                    let _ = self.advance();
                    items.push(self.parse_particle(depth.saturating_add(1))?);
                }
                Ok(fold_patterns(
                    items,
                    |a, b| AstPattern::Choice(Box::new(a), Box::new(b)),
                    AstPattern::NotAllowed,
                ))
            }
            _ => Ok(first),
        }
    }

    fn parse_particle(&mut self, depth: usize) -> Result<AstPattern, RelaxNgError> {
        self.check_depth(depth)?;
        let mut pat = self.parse_primary(depth.saturating_add(1))?;
        loop {
            match self.peek_kind() {
                TokKind::QMark => {
                    let _ = self.advance();
                    pat = AstPattern::Optional(Box::new(pat));
                }
                TokKind::Star => {
                    let _ = self.advance();
                    pat = AstPattern::ZeroOrMore(Box::new(pat));
                }
                TokKind::Plus => {
                    let _ = self.advance();
                    pat = AstPattern::OneOrMore(Box::new(pat));
                }
                _ => break,
            }
        }
        Ok(pat)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<AstPattern, RelaxNgError> {
        self.check_depth(depth)?;
        self.skip_annotations(depth.saturating_add(1))?;
        let pending_default = self.pending_default_value.take();

        match self.peek_kind().clone() {
            TokKind::LParen => {
                let _ = self.advance();
                let pat = self.parse_pattern(depth.saturating_add(1))?;
                self.expect(&TokKind::RParen)?;
                Ok(pat)
            }
            TokKind::Literal(_) => {
                let value = self.parse_literal()?;
                Ok(AstPattern::Value {
                    library_uri: String::new(),
                    type_name: "token".to_owned(),
                    value,
                })
            }
            TokKind::Ident(kw) if kw == "empty" => {
                let _ = self.advance();
                Ok(AstPattern::Empty)
            }
            TokKind::Ident(kw) if kw == "notAllowed" => {
                let _ = self.advance();
                Ok(AstPattern::NotAllowed)
            }
            TokKind::Ident(kw) if kw == "text" => {
                let _ = self.advance();
                Ok(AstPattern::Text)
            }
            TokKind::Ident(kw) if kw == "string" || kw == "token" => {
                let _ = self.advance();
                if matches!(self.peek_kind(), TokKind::Literal(_)) {
                    let value = self.parse_literal()?;
                    Ok(AstPattern::Value {
                        library_uri: String::new(),
                        type_name: kw,
                        value,
                    })
                } else {
                    let except = self.parse_optional_data_except(depth.saturating_add(1))?;
                    Ok(AstPattern::Data {
                        spec: DatatypeSpec {
                            library_uri: String::new(),
                            type_name: kw,
                            params: Vec::new(),
                        },
                        except,
                    })
                }
            }
            TokKind::Ident(kw) if kw == "element" => {
                let _ = self.advance();
                let name = self.parse_name_class(false, depth.saturating_add(1))?;
                self.expect(&TokKind::LBrace)?;
                let content = self.parse_pattern(depth.saturating_add(1))?;
                self.expect(&TokKind::RBrace)?;
                Ok(AstPattern::Element {
                    name,
                    content: Box::new(content),
                })
            }
            TokKind::Ident(kw) if kw == "attribute" => {
                let _ = self.advance();
                let name = self.parse_name_class(true, depth.saturating_add(1))?;
                self.expect(&TokKind::LBrace)?;
                let content = self.parse_pattern(depth.saturating_add(1))?;
                self.expect(&TokKind::RBrace)?;
                Ok(AstPattern::Attribute {
                    name,
                    content: Box::new(content),
                    default_value: pending_default,
                })
            }
            TokKind::Ident(kw) if kw == "list" => {
                let _ = self.advance();
                self.expect(&TokKind::LBrace)?;
                let inner = self.parse_pattern(depth.saturating_add(1))?;
                self.expect(&TokKind::RBrace)?;
                Ok(AstPattern::List(Box::new(inner)))
            }
            TokKind::Ident(kw) if kw == "mixed" => {
                let _ = self.advance();
                self.expect(&TokKind::LBrace)?;
                let inner = self.parse_pattern(depth.saturating_add(1))?;
                self.expect(&TokKind::RBrace)?;
                Ok(AstPattern::Mixed(Box::new(inner)))
            }
            TokKind::Ident(kw) if kw == "grammar" => {
                let _ = self.advance();
                self.expect(&TokKind::LBrace)?;
                let mut g = AstGrammar::default();
                self.parse_grammar_content(&mut g, depth.saturating_add(1))?;
                self.expect(&TokKind::RBrace)?;
                Ok(AstPattern::Grammar(g))
            }
            TokKind::Ident(kw) if kw == "external" => {
                let _ = self.advance();
                let href = self.parse_literal()?;
                let ns = self.parse_optional_inherit()?;
                Ok(AstPattern::ExternalRef {
                    href,
                    ns,
                    base_uri: self.base_uri.map(str::to_owned),
                })
            }
            TokKind::Ident(kw) if kw == "parent" => {
                let _ = self.advance();
                let name = self.parse_ident_or_escaped()?;
                Ok(AstPattern::ParentRef(name))
            }
            TokKind::PrefixedName(prefix, type_name) => {
                let _ = self.advance();
                let lib = self.datatypes.get(&prefix).cloned().ok_or_else(|| {
                    self.err(format!(
                        "Unknown datatypes prefix '{prefix}' in RNC schema."
                    ))
                })?;
                if matches!(self.peek_kind(), TokKind::Literal(_)) {
                    let value = self.parse_literal()?;
                    Ok(AstPattern::Value {
                        library_uri: lib,
                        type_name,
                        value,
                    })
                } else {
                    let mut params = Vec::new();
                    if self.peek_kind() == &TokKind::LBrace {
                        let _ = self.advance();
                        while self.peek_kind() != &TokKind::RBrace {
                            let pname = self.parse_ident_or_escaped()?;
                            self.expect(&TokKind::Eq)?;
                            let pval = self.parse_literal()?;
                            params.push((pname, pval));
                        }
                        self.expect(&TokKind::RBrace)?;
                    }
                    let except = self.parse_optional_data_except(depth.saturating_add(1))?;
                    Ok(AstPattern::Data {
                        spec: DatatypeSpec {
                            library_uri: lib,
                            type_name,
                            params,
                        },
                        except,
                    })
                }
            }
            TokKind::Ident(_) | TokKind::EscapedIdent(_) => {
                let name = self.parse_ident_or_escaped()?;
                Ok(AstPattern::Ref(name))
            }
            other => Err(self.err(format!("Unexpected token {other:?} in RNC pattern."))),
        }
    }

    fn parse_optional_data_except(
        &mut self,
        depth: usize,
    ) -> Result<Option<Box<AstPattern>>, RelaxNgError> {
        if self.peek_kind() == &TokKind::Minus {
            let _ = self.advance();
            let ex = self.parse_primary(depth)?;
            Ok(Some(Box::new(ex)))
        } else {
            Ok(None)
        }
    }

    fn parse_name_class(&mut self, is_attr: bool, depth: usize) -> Result<NameClass, RelaxNgError> {
        self.check_depth(depth)?;
        let first = self.parse_simple_name_class(is_attr, depth.saturating_add(1))?;
        if self.peek_kind() == &TokKind::Pipe {
            let mut acc = first;
            while self.peek_kind() == &TokKind::Pipe {
                let _ = self.advance();
                let rhs = self.parse_simple_name_class(is_attr, depth.saturating_add(1))?;
                acc = NameClass::Choice(Box::new(acc), Box::new(rhs));
            }
            Ok(acc)
        } else {
            Ok(first)
        }
    }

    fn parse_simple_name_class(
        &mut self,
        is_attr: bool,
        depth: usize,
    ) -> Result<NameClass, RelaxNgError> {
        self.check_depth(depth)?;
        match self.peek_kind().clone() {
            TokKind::LParen => {
                let _ = self.advance();
                let nc = self.parse_name_class(is_attr, depth.saturating_add(1))?;
                self.expect(&TokKind::RParen)?;
                Ok(nc)
            }
            TokKind::Star => {
                let _ = self.advance();
                let except = if self.peek_kind() == &TokKind::Minus {
                    let _ = self.advance();
                    Some(Box::new(
                        self.parse_simple_name_class(is_attr, depth.saturating_add(1))?,
                    ))
                } else {
                    None
                };
                Ok(NameClass::AnyName { except })
            }
            TokKind::PrefixedWildcard(prefix) => {
                let _ = self.advance();
                let ns = self.namespaces.get(&prefix).cloned().ok_or_else(|| {
                    self.err(format!("Unbound namespace prefix '{prefix}' in RNC."))
                })?;
                let except = if self.peek_kind() == &TokKind::Minus {
                    let _ = self.advance();
                    Some(Box::new(
                        self.parse_simple_name_class(is_attr, depth.saturating_add(1))?,
                    ))
                } else {
                    None
                };
                Ok(NameClass::NsName { ns, except })
            }
            TokKind::PrefixedName(prefix, local) => {
                let _ = self.advance();
                let ns = self.namespaces.get(&prefix).cloned().ok_or_else(|| {
                    self.err(format!("Unbound namespace prefix '{prefix}' in RNC."))
                })?;
                Ok(NameClass::Name { ns, local })
            }
            TokKind::Ident(_) | TokKind::EscapedIdent(_) => {
                let local = self.parse_ident_or_escaped()?;
                let ns = if is_attr {
                    String::new()
                } else {
                    self.default_ns.clone()
                };
                Ok(NameClass::Name { ns, local })
            }
            other => Err(self.err(format!("Unexpected token {other:?} in RNC name class."))),
        }
    }

    fn parse_ident_or_escaped(&mut self) -> Result<String, RelaxNgError> {
        match self.advance().kind {
            TokKind::Ident(s) | TokKind::EscapedIdent(s) => Ok(s),
            other => Err(self.err(format!("Expected identifier, found {other:?}."))),
        }
    }
}

static EOF_TOK: Tok = Tok {
    kind: TokKind::Eof,
    line: 0,
    column: 0,
};
