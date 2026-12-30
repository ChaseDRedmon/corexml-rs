//! Hash-consed Brzozowski derivative streaming validator (James Clark's algorithm)
//! executing directly over `corexml-core::Utf8XmlReader`.

use std::collections::{HashMap, HashSet};

use corexml_core::{Utf8XmlReader, XmlEvent, XmlProcessingFailureKind};

use crate::ast::NameClass;
use crate::compiler::{CompiledNode, PatId, RelaxNgSchema};
use crate::datatypes::{is_only_xml_whitespace, split_xml_tokens, values_equal};
use crate::error::{
    RelaxNgDefaultAttribute, RelaxNgDiagnostic, RelaxNgError, RelaxNgErrorCode, RelaxNgSeverity,
    RelaxNgValidationResult,
};
use crate::options::RelaxNgValidationOptions;

const EMPTY_ID: PatId = PatId(0);
const NOT_ALLOWED_ID: PatId = PatId(1);
const TEXT_ID: PatId = PatId(2);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum MemoKey {
    StartTagOpen(PatId, String, String),
    StartTagClose(PatId),
    EndTag(PatId),
}

struct DerivEngine<'a> {
    defs: Vec<PatId>,
    nodes: Vec<CompiledNode>,
    max_nodes: usize,
    max_steps: usize,
    steps: usize,
    memo: HashMap<MemoKey, PatId>,
    group_intern: HashMap<(PatId, PatId), PatId>,
    interleave_intern: HashMap<(PatId, PatId), PatId>,
    choice_intern: HashMap<(PatId, PatId), PatId>,
    after_intern: HashMap<(PatId, PatId), PatId>,
    one_or_more_intern: HashMap<PatId, PatId>,
    options: &'a RelaxNgValidationOptions,
    diagnostics: Vec<RelaxNgDiagnostic>,
    truncated: bool,
    defaulted_attributes: Vec<RelaxNgDefaultAttribute>,
}

impl<'a> DerivEngine<'a> {
    fn new(schema: &RelaxNgSchema, options: &'a RelaxNgValidationOptions) -> Self {
        let base_len = schema.nodes.len();
        Self {
            defs: schema.defs.clone(),
            nodes: schema.nodes.clone(),
            max_nodes: base_len.saturating_add(options.max_active_derivative_states),
            max_steps: options.max_derivative_steps,
            steps: 0,
            memo: HashMap::new(),
            group_intern: HashMap::new(),
            interleave_intern: HashMap::new(),
            choice_intern: HashMap::new(),
            after_intern: HashMap::new(),
            one_or_more_intern: HashMap::new(),
            options,
            diagnostics: Vec::new(),
            truncated: false,
            defaulted_attributes: Vec::new(),
        }
    }

    fn emit(&mut self, code: RelaxNgErrorCode, path: &str, rule: &str, message: impl Into<String>) {
        if self.diagnostics.len() >= self.options.max_diagnostics {
            self.truncated = true;
            return;
        }
        self.diagnostics.push(RelaxNgDiagnostic {
            severity: RelaxNgSeverity::Error,
            error_code: code,
            message: message.into(),
            line: 0,
            column: 0,
            byte_offset: 0,
            path: path.to_owned(),
            rule: rule.to_owned(),
        });
    }

    fn step(&mut self) -> Result<(), RelaxNgError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.max_steps {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG validation exceeded max_derivative_steps.",
            ));
        }
        Ok(())
    }

    fn alloc(&mut self, node: CompiledNode) -> Result<PatId, RelaxNgError> {
        if self.nodes.len() >= self.max_nodes {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "RELAX NG validation exceeded max_active_derivative_states.",
            ));
        }
        let id = PatId(self.nodes.len() as u32);
        self.nodes.push(node);
        Ok(id)
    }

    fn node(&self, p: PatId) -> Option<CompiledNode> {
        self.nodes.get(p.0 as usize).cloned()
    }

    fn resolve(&self, mut p: PatId) -> PatId {
        let mut guard = 0usize;
        while guard < 1024 {
            match self.nodes.get(p.0 as usize) {
                Some(CompiledNode::Ref(idx)) => match self.defs.get(*idx as usize) {
                    Some(&target) => p = target,
                    None => return NOT_ALLOWED_ID,
                },
                _ => return p,
            }
            guard = guard.saturating_add(1);
        }
        NOT_ALLOWED_ID
    }

    fn choice(&mut self, a: PatId, b: PatId) -> Result<PatId, RelaxNgError> {
        if a == NOT_ALLOWED_ID {
            return Ok(b);
        }
        if b == NOT_ALLOWED_ID || a == b {
            return Ok(a);
        }
        let key = if a.0 <= b.0 { (a, b) } else { (b, a) };
        if let Some(&cached) = self.choice_intern.get(&key) {
            return Ok(cached);
        }
        let id = self.alloc(CompiledNode::Choice(key.0, key.1))?;
        self.choice_intern.insert(key, id);
        Ok(id)
    }

    fn group(&mut self, a: PatId, b: PatId) -> Result<PatId, RelaxNgError> {
        if a == NOT_ALLOWED_ID || b == NOT_ALLOWED_ID {
            return Ok(NOT_ALLOWED_ID);
        }
        if a == EMPTY_ID {
            return Ok(b);
        }
        if b == EMPTY_ID {
            return Ok(a);
        }
        if let Some(&cached) = self.group_intern.get(&(a, b)) {
            return Ok(cached);
        }
        let id = self.alloc(CompiledNode::Group(a, b))?;
        self.group_intern.insert((a, b), id);
        Ok(id)
    }

    fn interleave(&mut self, a: PatId, b: PatId) -> Result<PatId, RelaxNgError> {
        if a == NOT_ALLOWED_ID || b == NOT_ALLOWED_ID {
            return Ok(NOT_ALLOWED_ID);
        }
        if a == EMPTY_ID {
            return Ok(b);
        }
        if b == EMPTY_ID {
            return Ok(a);
        }
        let key = if a.0 <= b.0 { (a, b) } else { (b, a) };
        if let Some(&cached) = self.interleave_intern.get(&key) {
            return Ok(cached);
        }
        let id = self.alloc(CompiledNode::Interleave(key.0, key.1))?;
        self.interleave_intern.insert(key, id);
        Ok(id)
    }

    fn one_or_more(&mut self, a: PatId) -> Result<PatId, RelaxNgError> {
        if a == NOT_ALLOWED_ID {
            return Ok(NOT_ALLOWED_ID);
        }
        if a == EMPTY_ID {
            return Ok(EMPTY_ID);
        }
        if let Some(&cached) = self.one_or_more_intern.get(&a) {
            return Ok(cached);
        }
        let id = self.alloc(CompiledNode::OneOrMore(a))?;
        self.one_or_more_intern.insert(a, id);
        Ok(id)
    }

    fn after(&mut self, content: PatId, rest: PatId) -> Result<PatId, RelaxNgError> {
        if content == NOT_ALLOWED_ID || rest == NOT_ALLOWED_ID {
            return Ok(NOT_ALLOWED_ID);
        }
        if let Some(&cached) = self.after_intern.get(&(content, rest)) {
            return Ok(cached);
        }
        let id = self.alloc(CompiledNode::After(content, rest))?;
        self.after_intern.insert((content, rest), id);
        Ok(id)
    }

    fn apply_after_after(&mut self, p: PatId, outer: PatId) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::After(c, r) => {
                let nr = self.after(r, outer)?;
                self.after(c, nr)
            }
            CompiledNode::Choice(a, b) => {
                let la = self.apply_after_after(a, outer)?;
                let lb = self.apply_after_after(b, outer)?;
                self.choice(la, lb)
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn apply_after_group(&mut self, p: PatId, tail: PatId) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::After(c, r) => {
                let nr = self.group(r, tail)?;
                self.after(c, nr)
            }
            CompiledNode::Choice(a, b) => {
                let la = self.apply_after_group(a, tail)?;
                let lb = self.apply_after_group(b, tail)?;
                self.choice(la, lb)
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn apply_after_interleave(&mut self, p: PatId, other: PatId) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::After(c, r) => {
                let nr = self.interleave(r, other)?;
                self.after(c, nr)
            }
            CompiledNode::Choice(a, b) => {
                let la = self.apply_after_interleave(a, other)?;
                let lb = self.apply_after_interleave(b, other)?;
                self.choice(la, lb)
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn nullable(&self, p: PatId) -> bool {
        self.nullable_inner(p, &mut HashSet::new())
    }

    fn nullable_inner(&self, p: PatId, seen: &mut HashSet<PatId>) -> bool {
        let p = self.resolve(p);
        if matches!(p, EMPTY_ID | TEXT_ID) {
            return true;
        }
        if !seen.insert(p) {
            return false;
        }
        let res = match self.nodes.get(p.0 as usize) {
            Some(CompiledNode::Empty | CompiledNode::Text) => true,
            Some(CompiledNode::Group(a, b) | CompiledNode::Interleave(a, b)) => {
                self.nullable_inner(*a, seen) && self.nullable_inner(*b, seen)
            }
            Some(CompiledNode::Choice(a, b)) => {
                self.nullable_inner(*a, seen) || self.nullable_inner(*b, seen)
            }
            Some(CompiledNode::OneOrMore(a)) => self.nullable_inner(*a, seen),
            _ => false,
        };
        seen.remove(&p);
        res
    }

    fn start_tag_open(&mut self, p: PatId, ns: &str, local: &str) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let key = MemoKey::StartTagOpen(p, ns.to_owned(), local.to_owned());
        if let Some(&cached) = self.memo.get(&key) {
            return Ok(cached);
        }
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        let res = match node {
            CompiledNode::Element { name, content } => {
                if name.matches(ns, local) {
                    self.after(content, EMPTY_ID)?
                } else {
                    NOT_ALLOWED_ID
                }
            }
            CompiledNode::Group(a, b) => {
                let da = self.start_tag_open(a, ns, local)?;
                let left = self.apply_after_group(da, b)?;
                if self.nullable(a) {
                    let db = self.start_tag_open(b, ns, local)?;
                    self.choice(left, db)?
                } else {
                    left
                }
            }
            CompiledNode::Interleave(a, b) => {
                let da = self.start_tag_open(a, ns, local)?;
                let left = self.apply_after_interleave(da, b)?;
                let db = self.start_tag_open(b, ns, local)?;
                let right = self.apply_after_interleave(db, a)?;
                self.choice(left, right)?
            }
            CompiledNode::Choice(a, b) => {
                let da = self.start_tag_open(a, ns, local)?;
                let db = self.start_tag_open(b, ns, local)?;
                self.choice(da, db)?
            }
            CompiledNode::OneOrMore(a) => {
                let da = self.start_tag_open(a, ns, local)?;
                let tail = self.choice(p, EMPTY_ID)?;
                self.apply_after_group(da, tail)?
            }
            CompiledNode::After(c, r) => {
                let dc = self.start_tag_open(c, ns, local)?;
                self.apply_after_after(dc, r)?
            }
            _ => NOT_ALLOWED_ID,
        };
        if self.memo.len() < self.max_nodes {
            self.memo.insert(key, res);
        }
        Ok(res)
    }

    fn att_deriv(
        &mut self,
        p: PatId,
        ns: &str,
        local: &str,
        val: &str,
    ) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::Attribute { name, content, .. } => {
                if name.matches(ns, local) && self.value_match(content, val)? {
                    Ok(EMPTY_ID)
                } else {
                    Ok(NOT_ALLOWED_ID)
                }
            }
            CompiledNode::After(c, r) => {
                let dc = self.att_deriv(c, ns, local, val)?;
                self.after(dc, r)
            }
            CompiledNode::Group(a, b) => {
                let da = self.att_deriv(a, ns, local, val)?;
                let left = self.group(da, b)?;
                let db = self.att_deriv(b, ns, local, val)?;
                let right = self.group(a, db)?;
                self.choice(left, right)
            }
            CompiledNode::Interleave(a, b) => {
                let da = self.att_deriv(a, ns, local, val)?;
                let left = self.interleave(da, b)?;
                let db = self.att_deriv(b, ns, local, val)?;
                let right = self.interleave(a, db)?;
                self.choice(left, right)
            }
            CompiledNode::Choice(a, b) => {
                let da = self.att_deriv(a, ns, local, val)?;
                let db = self.att_deriv(b, ns, local, val)?;
                self.choice(da, db)
            }
            CompiledNode::OneOrMore(a) => {
                let da = self.att_deriv(a, ns, local, val)?;
                let tail = self.choice(p, EMPTY_ID)?;
                self.group(da, tail)
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn has_matching_attr_name(
        &self,
        p: PatId,
        ns: &str,
        local: &str,
        seen: &mut HashSet<PatId>,
    ) -> bool {
        let p = self.resolve(p);
        if !seen.insert(p) {
            return false;
        }
        match self.nodes.get(p.0 as usize) {
            Some(CompiledNode::Attribute { name, .. }) => name.matches(ns, local),
            Some(CompiledNode::After(c, _)) => self.has_matching_attr_name(*c, ns, local, seen),
            Some(
                CompiledNode::Group(a, b)
                | CompiledNode::Interleave(a, b)
                | CompiledNode::Choice(a, b),
            ) => {
                self.has_matching_attr_name(*a, ns, local, seen)
                    || self.has_matching_attr_name(*b, ns, local, seen)
            }
            Some(CompiledNode::OneOrMore(a)) => self.has_matching_attr_name(*a, ns, local, seen),
            _ => false,
        }
    }

    fn start_tag_close(&mut self, p: PatId) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let key = MemoKey::StartTagClose(p);
        if let Some(&cached) = self.memo.get(&key) {
            return Ok(cached);
        }
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        let res = match node {
            CompiledNode::Attribute { .. } => NOT_ALLOWED_ID,
            CompiledNode::After(c, r) => {
                let dc = self.start_tag_close(c)?;
                self.after(dc, r)?
            }
            CompiledNode::Group(a, b) => {
                let da = self.start_tag_close(a)?;
                let db = self.start_tag_close(b)?;
                self.group(da, db)?
            }
            CompiledNode::Interleave(a, b) => {
                let da = self.start_tag_close(a)?;
                let db = self.start_tag_close(b)?;
                self.interleave(da, db)?
            }
            CompiledNode::Choice(a, b) => {
                let da = self.start_tag_close(a)?;
                let db = self.start_tag_close(b)?;
                self.choice(da, db)?
            }
            CompiledNode::OneOrMore(a) => {
                let da = self.start_tag_close(a)?;
                self.one_or_more(da)?
            }
            _ => p,
        };
        if self.memo.len() < self.max_nodes {
            self.memo.insert(key, res);
        }
        Ok(res)
    }

    fn text_deriv(&mut self, p: PatId, text: &str) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::Text => Ok(p),
            CompiledNode::After(c, r) => {
                let dc = self.text_deriv(c, text)?;
                self.after(dc, r)
            }
            CompiledNode::Group(a, b) => {
                let da = self.text_deriv(a, text)?;
                let left = self.group(da, b)?;
                if self.nullable(a) {
                    let db = self.text_deriv(b, text)?;
                    self.choice(left, db)
                } else {
                    Ok(left)
                }
            }
            CompiledNode::Interleave(a, b) => {
                let da = self.text_deriv(a, text)?;
                let left = self.interleave(da, b)?;
                let db = self.text_deriv(b, text)?;
                let right = self.interleave(a, db)?;
                self.choice(left, right)
            }
            CompiledNode::Choice(a, b) => {
                let da = self.text_deriv(a, text)?;
                let db = self.text_deriv(b, text)?;
                self.choice(da, db)
            }
            CompiledNode::OneOrMore(a) => {
                let da = self.text_deriv(a, text)?;
                let tail = self.choice(p, EMPTY_ID)?;
                self.group(da, tail)
            }
            CompiledNode::Data { .. } | CompiledNode::Value { .. } | CompiledNode::List(_) => {
                if self.value_match(p, text)? {
                    Ok(EMPTY_ID)
                } else {
                    Ok(NOT_ALLOWED_ID)
                }
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn value_match(&mut self, p: PatId, text: &str) -> Result<bool, RelaxNgError> {
        let p = self.resolve(p);
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(false);
        };
        match node {
            CompiledNode::Empty => Ok(is_only_xml_whitespace(text)),
            CompiledNode::NotAllowed => Ok(false),
            CompiledNode::Text => Ok(true),
            CompiledNode::Data { dtype, except } => {
                if !dtype.is_valid(text) {
                    return Ok(false);
                }
                if let Some(ex) = except {
                    return Ok(!self.value_match(ex, text)?);
                }
                Ok(true)
            }
            CompiledNode::Value {
                library_uri,
                type_name,
                value,
            } => Ok(values_equal(&library_uri, &type_name, &value, text)),
            CompiledNode::List(inner) => {
                let tokens = split_xml_tokens(text);
                let mut cur = inner;
                for tok in tokens {
                    cur = self.list_token_deriv(cur, tok)?;
                    if cur == NOT_ALLOWED_ID {
                        return Ok(false);
                    }
                }
                Ok(self.nullable(cur))
            }
            CompiledNode::Choice(a, b) => {
                Ok(self.value_match(a, text)? || self.value_match(b, text)?)
            }
            CompiledNode::Group(a, b) | CompiledNode::Interleave(a, b) => Ok(self.nullable(a)
                && self.value_match(b, text)?
                || self.nullable(b) && self.value_match(a, text)?),
            CompiledNode::OneOrMore(a) => self.value_match(a, text),
            _ => Ok(false),
        }
    }

    fn list_token_deriv(&mut self, p: PatId, tok: &str) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        match node {
            CompiledNode::Empty => Ok(NOT_ALLOWED_ID),
            CompiledNode::Data { .. } | CompiledNode::Value { .. } => {
                if self.value_match(p, tok)? {
                    Ok(EMPTY_ID)
                } else {
                    Ok(NOT_ALLOWED_ID)
                }
            }
            CompiledNode::Group(a, b) => {
                let da = self.list_token_deriv(a, tok)?;
                let left = self.group(da, b)?;
                if self.nullable(a) {
                    let db = self.list_token_deriv(b, tok)?;
                    self.choice(left, db)
                } else {
                    Ok(left)
                }
            }
            CompiledNode::Interleave(a, b) => {
                let da = self.list_token_deriv(a, tok)?;
                let left = self.interleave(da, b)?;
                let db = self.list_token_deriv(b, tok)?;
                let right = self.interleave(a, db)?;
                self.choice(left, right)
            }
            CompiledNode::Choice(a, b) => {
                let da = self.list_token_deriv(a, tok)?;
                let db = self.list_token_deriv(b, tok)?;
                self.choice(da, db)
            }
            CompiledNode::OneOrMore(a) => {
                let da = self.list_token_deriv(a, tok)?;
                let tail = self.choice(p, EMPTY_ID)?;
                self.group(da, tail)
            }
            _ => Ok(NOT_ALLOWED_ID),
        }
    }

    fn end_tag(&mut self, p: PatId) -> Result<PatId, RelaxNgError> {
        let p = self.resolve(p);
        let key = MemoKey::EndTag(p);
        if let Some(&cached) = self.memo.get(&key) {
            return Ok(cached);
        }
        self.step()?;
        let Some(node) = self.node(p) else {
            return Ok(NOT_ALLOWED_ID);
        };
        let res = match node {
            CompiledNode::After(c, r) => {
                if self.nullable(c) {
                    r
                } else {
                    NOT_ALLOWED_ID
                }
            }
            CompiledNode::Choice(a, b) => {
                let da = self.end_tag(a)?;
                let db = self.end_tag(b)?;
                self.choice(da, db)?
            }
            _ => NOT_ALLOWED_ID,
        };
        if self.memo.len() < self.max_nodes {
            self.memo.insert(key, res);
        }
        Ok(res)
    }

    fn collect_default_attrs(
        &mut self,
        p: PatId,
        present: &HashSet<(String, String)>,
        path: &str,
        seen: &mut HashSet<PatId>,
    ) {
        let p = self.resolve(p);
        if !seen.insert(p) {
            return;
        }
        let Some(node) = self.node(p) else {
            return;
        };
        match node {
            CompiledNode::After(c, _) => self.collect_default_attrs(c, present, path, seen),
            CompiledNode::Attribute {
                name: NameClass::Name { ns, local },
                default_value: Some(val),
                ..
            } => {
                if !present.contains(&(ns.clone(), local.clone())) {
                    self.defaulted_attributes.push(RelaxNgDefaultAttribute {
                        path: path.to_owned(),
                        namespace_uri: ns,
                        local_name: local,
                        value: val,
                    });
                }
            }
            CompiledNode::Group(a, b)
            | CompiledNode::Interleave(a, b)
            | CompiledNode::Choice(a, b) => {
                self.collect_default_attrs(a, present, path, seen);
                self.collect_default_attrs(b, present, path, seen);
            }
            CompiledNode::OneOrMore(a) => self.collect_default_attrs(a, present, path, seen),
            _ => {}
        }
    }

    fn is_text_only_leaf(&self, p: PatId) -> bool {
        let mut seen = HashSet::new();
        self.has_data_or_value_or_empty(p, &mut seen)
    }

    fn has_data_or_value_or_empty(&self, p: PatId, seen: &mut HashSet<PatId>) -> bool {
        let p = self.resolve(p);
        if !seen.insert(p) {
            return false;
        }
        match self.nodes.get(p.0 as usize) {
            Some(CompiledNode::After(c, _)) => self.has_data_or_value_or_empty(*c, seen),
            Some(
                CompiledNode::Data { .. }
                | CompiledNode::Value { .. }
                | CompiledNode::List(_)
                | CompiledNode::Empty,
            ) => true,
            Some(
                CompiledNode::Choice(a, b)
                | CompiledNode::Group(a, b)
                | CompiledNode::Interleave(a, b),
            ) => {
                self.has_data_or_value_or_empty(*a, seen)
                    || self.has_data_or_value_or_empty(*b, seen)
            }
            Some(CompiledNode::OneOrMore(a)) => self.has_data_or_value_or_empty(*a, seen),
            _ => false,
        }
    }
}

struct Frame {
    path: String,
    saw_child_element: bool,
    text: String,
}

pub(crate) fn validate_with_reader(
    schema: &RelaxNgSchema,
    reader: &mut Utf8XmlReader<'_>,
    options: &RelaxNgValidationOptions,
) -> RelaxNgValidationResult {
    let mut engine = DerivEngine::new(schema, options);
    let mut current = schema.start;
    let mut stack: Vec<Frame> = Vec::new();
    let mut error_skip_depth: usize = 0;

    loop {
        let event = match reader.read_event() {
            Ok(Some(ev)) => ev,
            Ok(None) => break,
            Err(err) => {
                let code = if matches!(
                    err.kind,
                    XmlProcessingFailureKind::MaxSizeExceeded
                        | XmlProcessingFailureKind::MaxDepthExceeded
                ) {
                    RelaxNgErrorCode::LimitExceeded
                } else {
                    RelaxNgErrorCode::XmlSyntaxError
                };
                engine.emit(code, current_path(&stack), "xml-syntax", err.message);
                break;
            }
        };

        match event {
            XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                ..
            } => {
                if error_skip_depth > 0 {
                    error_skip_depth = error_skip_depth.saturating_add(1);
                    continue;
                }
                if stack.len() >= options.max_depth {
                    engine.emit(
                        RelaxNgErrorCode::LimitExceeded,
                        current_path(&stack),
                        "max_depth",
                        "XML element nesting exceeded max_depth.",
                    );
                    break;
                }

                // Flush buffered text in parent before entering child element.
                if let Some(parent) = stack.last_mut() {
                    parent.saw_child_element = true;
                    let pending = std::mem::take(&mut parent.text);
                    if !pending.is_empty() && !is_only_xml_whitespace(&pending) {
                        match engine.text_deriv(current, &pending) {
                            Ok(next) if next != NOT_ALLOWED_ID => current = next,
                            Ok(_) => {
                                engine.emit(
                                    RelaxNgErrorCode::InvalidTextContent,
                                    &parent.path,
                                    "text",
                                    "Unexpected non-whitespace text content.",
                                );
                            }
                            Err(err) => {
                                engine.emit(err.code, &parent.path, "limits", err.message);
                                break;
                            }
                        }
                    }
                }

                let ns = namespace_uri.as_deref().unwrap_or("");
                let path = match stack.last() {
                    Some(p) => format!("{}/{local_name}", p.path),
                    None => format!("/{local_name}"),
                };

                let open_res = match engine.start_tag_open(current, ns, &local_name) {
                    Ok(p) => p,
                    Err(err) => {
                        engine.emit(err.code, &path, "limits", err.message);
                        break;
                    }
                };
                if open_res == NOT_ALLOWED_ID {
                    engine.emit(
                        RelaxNgErrorCode::UnexpectedElement,
                        &path,
                        "element",
                        format!("Unexpected element '{local_name}'."),
                    );
                    error_skip_depth = 1;
                    continue;
                }

                let mut elem_pat = open_res;
                let mut present = HashSet::new();
                for attr in &attributes {
                    let attr_ns = attr.namespace_uri.as_deref().unwrap_or("");
                    present.insert((attr_ns.to_owned(), attr.local_name.clone()));
                    let val = attr.value.as_str();
                    let next_res = match engine.att_deriv(elem_pat, attr_ns, &attr.local_name, val)
                    {
                        Ok(p) => p,
                        Err(err) => {
                            engine.emit(err.code, &path, "limits", err.message);
                            error_skip_depth = 1;
                            break;
                        }
                    };
                    if next_res == NOT_ALLOWED_ID {
                        let matched_name = engine.has_matching_attr_name(
                            elem_pat,
                            attr_ns,
                            &attr.local_name,
                            &mut HashSet::new(),
                        );
                        let code = if matched_name {
                            RelaxNgErrorCode::InvalidAttributeValue
                        } else {
                            RelaxNgErrorCode::UnexpectedAttribute
                        };
                        engine.emit(
                            code,
                            &path,
                            "attribute",
                            format!("Invalid or unexpected attribute '{}'.", attr.local_name),
                        );
                    } else {
                        elem_pat = next_res;
                    }
                }
                if error_skip_depth > 0 {
                    continue;
                }

                if options.collect_infoset_annotations {
                    engine.collect_default_attrs(elem_pat, &present, &path, &mut HashSet::new());
                }

                let closed_res = match engine.start_tag_close(elem_pat) {
                    Ok(p) => p,
                    Err(err) => {
                        engine.emit(err.code, &path, "limits", err.message);
                        break;
                    }
                };
                if closed_res == NOT_ALLOWED_ID {
                    engine.emit(
                        RelaxNgErrorCode::MissingRequiredAttribute,
                        &path,
                        "attribute",
                        format!("Element '{local_name}' is missing required attribute(s)."),
                    );
                    error_skip_depth = 1;
                    continue;
                }

                current = closed_res;
                stack.push(Frame {
                    path,
                    saw_child_element: false,
                    text: String::new(),
                });
            }
            XmlEvent::Text(text) | XmlEvent::CData(text) => {
                if error_skip_depth > 0 {
                    continue;
                }
                if let Some(frame) = stack.last_mut() {
                    if frame.text.len().saturating_add(text.len()) > options.max_element_text_chars
                    {
                        engine.emit(
                            RelaxNgErrorCode::LimitExceeded,
                            &frame.path,
                            "max_element_text_chars",
                            "Element text content exceeded max_element_text_chars.",
                        );
                        break;
                    }
                    frame.text.push_str(text.as_str());
                }
            }
            XmlEvent::EndElement { local_name, .. } => {
                if error_skip_depth > 0 {
                    error_skip_depth = error_skip_depth.saturating_sub(1);
                    continue;
                }
                let Some(frame) = stack.pop() else {
                    engine.emit(
                        RelaxNgErrorCode::XmlSyntaxError,
                        "/",
                        "xml-syntax",
                        "Unmatched closing element.",
                    );
                    break;
                };
                let text = frame.text;
                if !text.is_empty() {
                    if !is_only_xml_whitespace(&text)
                        || (!frame.saw_child_element && engine.is_text_only_leaf(current))
                    {
                        match engine.text_deriv(current, &text) {
                            Ok(next) if next != NOT_ALLOWED_ID => current = next,
                            Ok(_) if is_only_xml_whitespace(&text) => {}
                            Ok(_) => {
                                let code = if engine.is_text_only_leaf(current) {
                                    RelaxNgErrorCode::InvalidDatatypeValue
                                } else {
                                    RelaxNgErrorCode::InvalidTextContent
                                };
                                engine.emit(
                                    code,
                                    &frame.path,
                                    "data",
                                    format!(
                                        "Text content inside '{local_name}' did not match schema."
                                    ),
                                );
                            }
                            Err(err) => {
                                engine.emit(err.code, &frame.path, "limits", err.message);
                                break;
                            }
                        }
                    }
                } else if !frame.saw_child_element
                    && !engine.nullable(current)
                    && engine.is_text_only_leaf(current)
                    && let Ok(next) = engine.text_deriv(current, "")
                    && next != NOT_ALLOWED_ID
                {
                    current = next;
                }

                match engine.end_tag(current) {
                    Ok(next) if next != NOT_ALLOWED_ID => current = next,
                    Ok(_) => {
                        engine.emit(
                            RelaxNgErrorCode::MissingRequiredElement,
                            &frame.path,
                            "element",
                            format!("Element '{local_name}' content is incomplete or invalid."),
                        );
                        // Recover gracefully for remaining document if possible.
                        if let Some(CompiledNode::After(_, r)) = engine.node(current) {
                            current = r;
                        }
                    }
                    Err(err) => {
                        engine.emit(err.code, &frame.path, "limits", err.message);
                        break;
                    }
                }
            }
            XmlEvent::XmlDeclaration(_)
            | XmlEvent::Comment(_)
            | XmlEvent::ProcessingInstruction { .. } => {}
        }
    }

    if engine.diagnostics.is_empty() && !engine.nullable(current) && current != TEXT_ID {
        engine.emit(
            RelaxNgErrorCode::ContentNotAllowed,
            "/",
            "start",
            "Document did not satisfy the RELAX NG start pattern.",
        );
    }

    let is_valid = !engine.truncated
        && !engine
            .diagnostics
            .iter()
            .any(|d| d.severity == RelaxNgSeverity::Error);

    RelaxNgValidationResult {
        is_valid,
        diagnostics: engine.diagnostics,
        truncated: engine.truncated,
        defaulted_attributes: engine.defaulted_attributes,
    }
}

fn current_path(stack: &[Frame]) -> &str {
    stack.last().map_or("/", |f| f.path.as_str())
}
