//! Bounded internal and catalog-jailed external DTD subset parser.

use std::collections::{HashMap, HashSet};

use corexml_core::{decode_xml_bytes, is_name_char_5e, is_name_start_char_5e, is_xml_whitespace};

use crate::entities::is_predefined_xml_entity;
use crate::error::{DtdInfosetError, DtdInfosetFailureKind};
use crate::model::{DtdAttDef, DtdAttDefault, DtdMetadata, DtdNotation, DtdUnparsedEntity};
use crate::options::DtdInfosetOptions;
use crate::resolver::ExternalDtdRequest;

#[derive(Debug, Clone)]
pub(crate) enum GeneralEntityDecl {
    Internal { value: String, from_external: bool },
    ExternalParsed,
    ExternalUnparsed { notation_name: String },
}

#[derive(Debug, Clone)]
enum ParamEntityDecl {
    Internal(String),
    External {
        public_id: Option<String>,
        system_id: String,
    },
}

#[derive(Debug)]
pub(crate) struct ParsedDtd {
    pub(crate) metadata: DtdMetadata,
    pub(crate) general_entities: HashMap<String, GeneralEntityDecl>,
    param_entities: HashMap<String, ParamEntityDecl>,
    pub(crate) attlists: HashMap<String, Vec<DtdAttDef>>,
    pub(crate) notations: HashMap<String, DtdNotation>,
    pub(crate) unparsed_entities: HashMap<String, DtdUnparsedEntity>,
    decl_count: usize,
    external_fetches: usize,
    external_bytes_total: usize,
    pe_expanded_chars: usize,
    active_pe: HashSet<String>,
}

impl ParsedDtd {
    fn new(root_name: String, public_id: Option<String>, system_id: Option<String>) -> Self {
        Self {
            metadata: DtdMetadata {
                root_name,
                public_id,
                system_id,
                has_internal_subset: false,
                has_external_subset: false,
            },
            general_entities: HashMap::new(),
            param_entities: HashMap::new(),
            attlists: HashMap::new(),
            notations: HashMap::new(),
            unparsed_entities: HashMap::new(),
            decl_count: 0,
            external_fetches: 0,
            external_bytes_total: 0,
            pe_expanded_chars: 0,
            active_pe: HashSet::new(),
        }
    }

    fn count_decl(&mut self, options: &DtdInfosetOptions) -> Result<(), DtdInfosetError> {
        self.decl_count = self.decl_count.saturating_add(1);
        if self.decl_count > options.external_dtd_limits.max_dtd_declarations {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_DECLS",
                "DTD declaration count exceeded max_dtd_declarations.",
            ));
        }
        Ok(())
    }

    fn fetch_external(
        &mut self,
        public_id: Option<String>,
        system_id: Option<String>,
        options: &DtdInfosetOptions,
    ) -> Result<String, DtdInfosetError> {
        let Some(resolver) = options.external_dtd_resolver.as_ref() else {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::ExternalResourceRejected,
                "CXML_DTD_NO_RESOLVER",
                "External DTD or entity reference rejected: no ExternalDtdResolver configured.",
            ));
        };
        if self.external_fetches >= options.external_dtd_limits.max_external_resources {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_EXT_COUNT",
                "External DTD resource count exceeded max_external_resources.",
            ));
        }
        let req = ExternalDtdRequest {
            public_id,
            system_id,
            base_uri: options.base_uri.clone(),
        };
        let Some(buf) = resolver.resolve(&req)? else {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::ExternalResourceRejected,
                "CXML_DTD_UNMAPPED_EXT",
                "External DTD resource was not mapped in the confined catalog.",
            ));
        };
        self.external_fetches = self.external_fetches.saturating_add(1);
        self.external_bytes_total = self.external_bytes_total.saturating_add(buf.len());
        if self.external_bytes_total > options.external_dtd_limits.max_external_bytes_total {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_EXT_BYTES",
                "Cumulative external DTD bytes exceeded max_external_bytes_total.",
            ));
        }
        let decoded = decode_xml_bytes(buf.as_slice(), options.max_characters_in_document)
            .map_err(|e| {
                DtdInfosetError::new(
                    DtdInfosetFailureKind::MalformedDtd,
                    "CXML_DTD_EXT_ENC",
                    e.message,
                )
            })?;
        let text = decoded.as_str();
        // Strip optional XML/text declaration `<?xml ...?>` at start of external subset.
        let body = if let Some(rest) = text.strip_prefix("<?xml")
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii() && is_xml_whitespace(c as u8))
        {
            match rest.find("?>") {
                Some(end) => rest.get(end.saturating_add(2)..).unwrap_or(""),
                None => {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::MalformedDtd,
                        "CXML_DTD_BAD_TEXT_DECL",
                        "Unterminated text declaration in external DTD subset.",
                    ));
                }
            }
        } else {
            text
        };
        Ok(body.to_owned())
    }
}

/// Parses a `<!DOCTYPE ...>` header starting right after `<!DOCTYPE`.
/// Returns `(ParsedDtd, byte_offset_after_closing_gt)`.
pub(crate) fn parse_doctype(
    src: &str,
    options: &DtdInfosetOptions,
) -> Result<(ParsedDtd, usize), DtdInfosetError> {
    let mut cur = Cursor::new(src);
    if !cur.skip_ws() {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::MalformedDtd,
            "CXML_DTD_MISSING_WS",
            "Expected whitespace after <!DOCTYPE.",
        ));
    }
    let root_name = cur.read_name()?;
    let _ = cur.skip_ws();

    let (public_id, system_id) = if cur.starts_with("PUBLIC") {
        cur.advance(6);
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after PUBLIC."));
        }
        let pub_id = cur.read_quoted()?;
        if !cur.skip_ws() {
            return Err(malformed("Expected system literal after PUBLIC literal."));
        }
        let sys_id = cur.read_quoted()?;
        (Some(pub_id), Some(sys_id))
    } else if cur.starts_with("SYSTEM") {
        cur.advance(6);
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after SYSTEM."));
        }
        let sys_id = cur.read_quoted()?;
        (None, Some(sys_id))
    } else {
        (None, None)
    };

    let mut dtd = ParsedDtd::new(root_name, public_id.clone(), system_id.clone());
    let _ = cur.skip_ws();

    if cur.starts_with("[") {
        if !options.allow_internal_subset {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::DtdNotAllowed,
                "CXML_DTD_INTERNAL_DISALLOWED",
                "Internal DTD subset is disabled by DtdInfosetOptions.",
            ));
        }
        cur.advance(1);
        dtd.metadata.has_internal_subset = true;
        parse_subset(&mut cur, &mut dtd, options, false, 0)?;
        if !cur.consume("]") {
            return Err(malformed("Expected ']' closing internal DTD subset."));
        }
        let _ = cur.skip_ws();
    }

    if !cur.consume(">") {
        return Err(malformed("Expected '>' closing <!DOCTYPE>."));
    }

    // Per XML 1.0 §4.2, internal subset declarations have precedence over external subset.
    if system_id.is_some() || public_id.is_some() {
        let ext_body = dtd.fetch_external(public_id, system_id, options)?;
        dtd.metadata.has_external_subset = true;
        let mut ext_cur = Cursor::new(&ext_body);
        parse_subset(&mut ext_cur, &mut dtd, options, true, 1)?;
    }

    Ok((dtd, cur.pos))
}

fn parse_subset(
    cur: &mut Cursor<'_>,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
    is_external: bool,
    depth: usize,
) -> Result<(), DtdInfosetError> {
    if depth > options.external_dtd_limits.max_external_entity_depth {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::EntityExpansionLimitExceeded,
            "CXML_DTD_LIMIT_PE_DEPTH",
            "Parameter entity nesting exceeded max_external_entity_depth.",
        ));
    }

    loop {
        let _ = cur.skip_ws();
        if cur.is_eof() {
            break;
        }
        if !is_external && cur.starts_with("]") {
            break;
        }
        if is_external && cur.starts_with("]]>") {
            break;
        }

        if cur.starts_with("<!--") {
            cur.skip_comment()?;
        } else if cur.starts_with("<?") {
            cur.skip_pi()?;
        } else if cur.starts_with("%") {
            cur.advance(1);
            let pe_name = cur.read_name()?;
            if !cur.consume(";") {
                return Err(malformed(
                    "Expected ';' terminating parameter entity reference.",
                ));
            }
            expand_param_entity(&pe_name, dtd, options, is_external, depth)?;
        } else if cur.starts_with("<![") {
            if !is_external {
                return Err(malformed(
                    "Conditional sections are only allowed in external DTD subsets.",
                ));
            }
            parse_conditional_section(cur, dtd, options, depth)?;
        } else if cur.starts_with("<!ENTITY") {
            cur.advance(8);
            dtd.count_decl(options)?;
            parse_entity_decl(cur, dtd, options, is_external)?;
        } else if cur.starts_with("<!ATTLIST") {
            cur.advance(9);
            dtd.count_decl(options)?;
            parse_attlist_decl(cur, dtd, options, is_external)?;
        } else if cur.starts_with("<!ELEMENT") {
            cur.advance(9);
            dtd.count_decl(options)?;
            skip_markup_decl(cur)?;
        } else if cur.starts_with("<!NOTATION") {
            cur.advance(10);
            dtd.count_decl(options)?;
            parse_notation_decl(cur, dtd)?;
        } else {
            return Err(malformed("Unexpected construct in DTD subset."));
        }
    }
    Ok(())
}

fn expand_param_entity(
    name: &str,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
    is_external: bool,
    depth: usize,
) -> Result<(), DtdInfosetError> {
    if !dtd.active_pe.insert(name.to_owned()) {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::CyclicEntityReference,
            "CXML_DTD_CYCLIC_PE",
            format!("Cyclic parameter entity reference '%{name};'."),
        ));
    }
    let decl = dtd.param_entities.get(name).cloned();
    let res = match decl {
        Some(ParamEntityDecl::Internal(val)) => {
            dtd.pe_expanded_chars = dtd.pe_expanded_chars.saturating_add(val.len());
            if dtd.pe_expanded_chars > options.max_characters_from_entities {
                Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                    "CXML_DTD_LIMIT_PE_CHARS",
                    "Parameter entity expansion exceeded max_characters_from_entities.",
                ))
            } else {
                let mut pe_cur = Cursor::new(&val);
                parse_subset(
                    &mut pe_cur,
                    dtd,
                    options,
                    is_external,
                    depth.saturating_add(1),
                )
            }
        }
        Some(ParamEntityDecl::External {
            public_id,
            system_id,
        }) => {
            let body = dtd.fetch_external(public_id, Some(system_id), options)?;
            let mut pe_cur = Cursor::new(&body);
            parse_subset(&mut pe_cur, dtd, options, true, depth.saturating_add(1))
        }
        None => Err(DtdInfosetError::new(
            DtdInfosetFailureKind::UnknownEntityReference,
            "CXML_DTD_UNKNOWN_PE",
            format!("Undeclared parameter entity '%{name};'."),
        )),
    };
    dtd.active_pe.remove(name);
    res
}

fn parse_conditional_section(
    cur: &mut Cursor<'_>,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
    depth: usize,
) -> Result<(), DtdInfosetError> {
    cur.advance(3); // `<![`
    let _ = cur.skip_ws();
    let kw = if cur.starts_with("%") {
        cur.advance(1);
        let name = cur.read_name()?;
        if !cur.consume(";") {
            return Err(malformed("Expected ';' in conditional section keyword."));
        }
        match dtd.param_entities.get(&name) {
            Some(ParamEntityDecl::Internal(v)) => v.trim().to_owned(),
            _ => {
                return Err(malformed(
                    "Conditional section keyword entity must be internal.",
                ));
            }
        }
    } else {
        cur.read_name()?
    };
    let _ = cur.skip_ws();
    if !cur.consume("[") {
        return Err(malformed("Expected '[' after INCLUDE/IGNORE."));
    }
    match kw.as_str() {
        "INCLUDE" => {
            parse_subset(cur, dtd, options, true, depth.saturating_add(1))?;
            if !cur.consume("]]>") {
                return Err(malformed("Unterminated <![INCLUDE[ section."));
            }
            Ok(())
        }
        "IGNORE" => {
            let mut nesting = 1usize;
            while nesting > 0 {
                if cur.is_eof() {
                    return Err(malformed("Unterminated <![IGNORE[ section."));
                }
                if cur.starts_with("<![") {
                    cur.advance(3);
                    nesting = nesting.saturating_add(1);
                } else if cur.starts_with("]]>") {
                    cur.advance(3);
                    nesting = nesting.saturating_sub(1);
                } else {
                    cur.advance_one_char();
                }
            }
            Ok(())
        }
        _ => Err(malformed(
            "Conditional section keyword must be INCLUDE or IGNORE.",
        )),
    }
}

fn parse_entity_decl(
    cur: &mut Cursor<'_>,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!ENTITY."));
    }
    let is_param = if cur.consume("%") {
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after '%' in <!ENTITY>."));
        }
        true
    } else {
        false
    };
    let name = cur.read_name()?;
    if !is_param && is_predefined_xml_entity(&name) {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::PredefinedEntityShadowing,
            "CXML_DTD_PREDEFINED_SHADOW",
            format!("Redeclaring or shadowing predefined XML entity '{name}' is prohibited."),
        ));
    }
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after entity name."));
    }

    if cur.starts_with("SYSTEM") || cur.starts_with("PUBLIC") {
        let (pub_id, sys_id) = read_external_id(cur)?;
        let _ = cur.skip_ws();
        let notation = if !is_param && cur.starts_with("NDATA") {
            cur.advance(5);
            if !cur.skip_ws() {
                return Err(malformed("Expected whitespace after NDATA."));
            }
            Some(cur.read_name()?)
        } else {
            None
        };
        let _ = cur.skip_ws();
        if !cur.consume(">") {
            return Err(malformed("Expected '>' closing <!ENTITY>."));
        }
        if is_param {
            dtd.param_entities
                .entry(name)
                .or_insert(ParamEntityDecl::External {
                    public_id: pub_id,
                    system_id: sys_id,
                });
        } else if let Some(notation_name) = notation {
            dtd.unparsed_entities
                .entry(name.clone())
                .or_insert_with(|| DtdUnparsedEntity {
                    name: name.clone(),
                    public_id: pub_id.clone(),
                    system_id: Some(sys_id.clone()),
                    notation_name: notation_name.clone(),
                });
            dtd.general_entities
                .entry(name)
                .or_insert(GeneralEntityDecl::ExternalUnparsed { notation_name });
        } else {
            dtd.general_entities
                .entry(name)
                .or_insert(GeneralEntityDecl::ExternalParsed);
        }
    } else {
        let raw_val = cur.read_quoted()?;
        let _ = cur.skip_ws();
        if !cur.consume(">") {
            return Err(malformed("Expected '>' closing <!ENTITY>."));
        }
        let expanded_val = expand_entity_decl_value(&raw_val, dtd, options)?;
        if is_param {
            dtd.param_entities
                .entry(name)
                .or_insert(ParamEntityDecl::Internal(expanded_val));
        } else {
            // XML 1.0 §4.2: first declaration wins.
            dtd.general_entities
                .entry(name)
                .or_insert(GeneralEntityDecl::Internal {
                    value: expanded_val,
                    from_external,
                });
        }
    }
    Ok(())
}

fn expand_entity_decl_value(
    raw: &str,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
) -> Result<String, DtdInfosetError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find(['&', '%']) {
        out.push_str(rest.get(..idx).unwrap_or(""));
        let ch = rest.as_bytes().get(idx).copied().unwrap_or(b'&');
        rest = rest.get(idx..).unwrap_or("");
        if ch == b'%' {
            let Some(semi) = rest.find(';') else {
                return Err(malformed("Unterminated parameter entity in entity value."));
            };
            let pe_name = rest.get(1..semi).unwrap_or("");
            rest = rest.get(semi.saturating_add(1)..).unwrap_or("");
            match dtd.param_entities.get(pe_name).cloned() {
                Some(ParamEntityDecl::Internal(v)) => {
                    dtd.pe_expanded_chars = dtd.pe_expanded_chars.saturating_add(v.len());
                    if dtd.pe_expanded_chars > options.max_characters_from_entities {
                        return Err(DtdInfosetError::new(
                            DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                            "CXML_DTD_LIMIT_PE_CHARS",
                            "Entity value expansion exceeded max_characters_from_entities.",
                        ));
                    }
                    out.push_str(&v);
                }
                _ => {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::UnknownEntityReference,
                        "CXML_DTD_UNKNOWN_PE",
                        format!("Cannot expand '%{pe_name};' inside entity value."),
                    ));
                }
            }
        } else {
            // Keep general and numeric refs for expansion at reference site (XML 1.0 §4.4.5).
            out.push('&');
            rest = rest.get(1..).unwrap_or("");
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_attlist_decl(
    cur: &mut Cursor<'_>,
    dtd: &mut ParsedDtd,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!ATTLIST."));
    }
    let elem_name = cur.read_name()?;
    let mut defs = Vec::new();
    loop {
        let _ = cur.skip_ws();
        if cur.consume(">") {
            break;
        }
        if cur.starts_with("%") {
            cur.advance(1);
            let pe_name = cur.read_name()?;
            if !cur.consume(";") {
                return Err(malformed("Expected ';' in <!ATTLIST> parameter entity."));
            }
            if let Some(ParamEntityDecl::Internal(v)) = dtd.param_entities.get(&pe_name).cloned() {
                let mut pe_cur = Cursor::new(&v);
                read_attdefs(&mut pe_cur, &mut defs, from_external)?;
                continue;
            }
            return Err(malformed(
                "Unsupported external parameter entity inside <!ATTLIST>.",
            ));
        }
        let att_name = cur.read_name()?;
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace after attribute name in <!ATTLIST>.",
            ));
        }
        let att_type = read_att_type(cur)?;
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace before attribute default in <!ATTLIST>.",
            ));
        }
        let default = read_att_default(cur)?;
        defs.push(DtdAttDef {
            name: att_name,
            att_type,
            default,
            from_external,
        });
        if defs.len() > options.external_dtd_limits.max_dtd_declarations {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::EntityExpansionLimitExceeded,
                "CXML_DTD_LIMIT_DECLS",
                "ATTLIST definition count exceeded max_dtd_declarations.",
            ));
        }
    }
    let entry = dtd.attlists.entry(elem_name).or_default();
    for def in defs {
        // XML 1.0 §3.3: first declaration wins.
        if !entry.iter().any(|existing| existing.name == def.name) {
            entry.push(def);
        }
    }
    Ok(())
}

fn read_attdefs(
    cur: &mut Cursor<'_>,
    defs: &mut Vec<DtdAttDef>,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    loop {
        let _ = cur.skip_ws();
        if cur.is_eof() {
            break;
        }
        let att_name = cur.read_name()?;
        let _ = cur.skip_ws();
        let att_type = read_att_type(cur)?;
        let _ = cur.skip_ws();
        let default = read_att_default(cur)?;
        defs.push(DtdAttDef {
            name: att_name,
            att_type,
            default,
            from_external,
        });
    }
    Ok(())
}

fn read_att_type(cur: &mut Cursor<'_>) -> Result<String, DtdInfosetError> {
    if cur.starts_with("(") {
        let start = cur.pos;
        cur.advance(1);
        while !cur.is_eof() && !cur.starts_with(")") {
            cur.advance_one_char();
        }
        if !cur.consume(")") {
            return Err(malformed(
                "Unterminated enumerated attribute type in <!ATTLIST>.",
            ));
        }
        return Ok(cur.src.get(start..cur.pos).unwrap_or("").to_owned());
    }
    let kw = cur.read_name()?;
    if kw == "NOTATION" {
        let _ = cur.skip_ws();
        if cur.consume("(") {
            while !cur.is_eof() && !cur.starts_with(")") {
                cur.advance_one_char();
            }
            if !cur.consume(")") {
                return Err(malformed("Unterminated NOTATION attribute type."));
            }
        }
    }
    Ok(kw)
}

fn read_att_default(cur: &mut Cursor<'_>) -> Result<DtdAttDefault, DtdInfosetError> {
    if cur.consume("#REQUIRED") {
        Ok(DtdAttDefault::Required)
    } else if cur.consume("#IMPLIED") {
        Ok(DtdAttDefault::Implied)
    } else if cur.consume("#FIXED") {
        let _ = cur.skip_ws();
        Ok(DtdAttDefault::Fixed(cur.read_quoted()?))
    } else {
        Ok(DtdAttDefault::Default(cur.read_quoted()?))
    }
}

fn parse_notation_decl(cur: &mut Cursor<'_>, dtd: &mut ParsedDtd) -> Result<(), DtdInfosetError> {
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!NOTATION."));
    }
    let name = cur.read_name()?;
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after notation name."));
    }
    let (pub_id, sys_id) = if cur.starts_with("PUBLIC") {
        cur.advance(6);
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace after PUBLIC in <!NOTATION>.",
            ));
        }
        let p = cur.read_quoted()?;
        let _ = cur.skip_ws();
        let s = if cur.starts_with("\"") || cur.starts_with("'") {
            Some(cur.read_quoted()?)
        } else {
            None
        };
        (Some(p), s)
    } else if cur.starts_with("SYSTEM") {
        cur.advance(6);
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace after SYSTEM in <!NOTATION>.",
            ));
        }
        (None, Some(cur.read_quoted()?))
    } else {
        return Err(malformed("Expected PUBLIC or SYSTEM in <!NOTATION>."));
    };
    let _ = cur.skip_ws();
    if !cur.consume(">") {
        return Err(malformed("Expected '>' closing <!NOTATION>."));
    }
    dtd.notations.entry(name.clone()).or_insert(DtdNotation {
        name,
        public_id: pub_id,
        system_id: sys_id,
    });
    Ok(())
}

fn read_external_id(cur: &mut Cursor<'_>) -> Result<(Option<String>, String), DtdInfosetError> {
    if cur.consume("PUBLIC") {
        let _ = cur.skip_ws();
        let p = cur.read_quoted()?;
        let _ = cur.skip_ws();
        let s = cur.read_quoted()?;
        Ok((Some(p), s))
    } else if cur.consume("SYSTEM") {
        let _ = cur.skip_ws();
        let s = cur.read_quoted()?;
        Ok((None, s))
    } else {
        Err(malformed("Expected SYSTEM or PUBLIC keyword."))
    }
}

fn skip_markup_decl(cur: &mut Cursor<'_>) -> Result<(), DtdInfosetError> {
    while !cur.is_eof() {
        if cur.starts_with("\"") || cur.starts_with("'") {
            let _ = cur.read_quoted()?;
        } else if cur.consume(">") {
            return Ok(());
        } else {
            cur.advance_one_char();
        }
    }
    Err(malformed("Unterminated DTD markup declaration."))
}

fn malformed(msg: &'static str) -> DtdInfosetError {
    DtdInfosetError::new(DtdInfosetFailureKind::MalformedDtd, "CXML_DTD_SYNTAX", msg)
}

struct Cursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn advance(&mut self, bytes: usize) {
        self.pos = self.pos.saturating_add(bytes).min(self.src.len());
    }

    fn advance_one_char(&mut self) {
        if let Some(ch) = self.rest().chars().next() {
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
    }

    fn consume(&mut self, pat: &str) -> bool {
        if self.starts_with(pat) {
            self.advance(pat.len());
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while let Some(&b) = self.rest().as_bytes().first() {
            if is_xml_whitespace(b) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        self.pos > start
    }

    fn read_name(&mut self) -> Result<String, DtdInfosetError> {
        let mut chars = self.rest().chars();
        let Some(first) = chars.next() else {
            return Err(malformed("Expected XML Name in DTD."));
        };
        if !is_name_start_char_5e(first) {
            return Err(malformed("Invalid XML NameStartChar in DTD."));
        }
        let mut len = first.len_utf8();
        for ch in chars {
            if is_name_char_5e(ch) {
                len = len.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        let name = self.rest().get(..len).unwrap_or("").to_owned();
        self.advance(len);
        Ok(name)
    }

    fn read_quoted(&mut self) -> Result<String, DtdInfosetError> {
        let quote = if self.consume("\"") {
            '"'
        } else if self.consume("'") {
            '\''
        } else {
            return Err(malformed("Expected quoted literal in DTD."));
        };
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch == quote {
                let s = self.src.get(start..self.pos).unwrap_or("").to_owned();
                self.advance(1);
                return Ok(s);
            }
            self.advance(ch.len_utf8());
        }
        Err(malformed("Unterminated quoted literal in DTD."))
    }

    fn skip_comment(&mut self) -> Result<(), DtdInfosetError> {
        self.advance(4); // `<!--`
        let Some(idx) = self.rest().find("-->") else {
            return Err(malformed("Unterminated comment in DTD."));
        };
        self.advance(idx.saturating_add(3));
        Ok(())
    }

    fn skip_pi(&mut self) -> Result<(), DtdInfosetError> {
        self.advance(2); // `<?`
        let Some(idx) = self.rest().find("?>") else {
            return Err(malformed("Unterminated processing instruction in DTD."));
        };
        self.advance(idx.saturating_add(2));
        Ok(())
    }
}
