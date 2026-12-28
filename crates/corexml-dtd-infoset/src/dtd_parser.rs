//! Bounded internal and catalog-jailed external DTD subset parser.

use std::collections::{HashMap, HashSet};

use corexml_core::{
    ScrubbedString, XmlVersion, decode_xml_bytes, is_name_char, is_name_start_char, is_ncname,
    is_valid_xml_10_char, is_valid_xml_11_char_ref, is_valid_xml_11_raw_char, is_xml_whitespace,
    split_qname,
};

use crate::entities::is_predefined_xml_entity;
use crate::error::{DtdInfosetError, DtdInfosetFailureKind};
use crate::model::{
    DtdAttDef, DtdAttDefault, DtdMetadata, DtdNotation, DtdProcessingInstruction, DtdUnparsedEntity,
};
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
    pub(crate) internal_subset_pis: Vec<DtdProcessingInstruction>,
    decl_count: usize,
    external_fetches: usize,
    external_bytes_total: usize,
    pe_expanded_chars: usize,
    active_pe: HashSet<String>,
    saw_param_entity_ref: bool,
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
            internal_subset_pis: Vec::new(),
            decl_count: 0,
            external_fetches: 0,
            external_bytes_total: 0,
            pe_expanded_chars: 0,
            active_pe: HashSet::new(),
            saw_param_entity_ref: false,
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
    ) -> Result<ScrubbedString, DtdInfosetError> {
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
        normalize_and_validate_chars(body, options.version)
    }
}

pub(crate) fn is_valid_raw_char(ch: char, version: XmlVersion) -> bool {
    match version {
        XmlVersion::Xml10 => is_valid_xml_10_char(ch),
        XmlVersion::Xml11 => is_valid_xml_11_raw_char(ch),
    }
}

pub(crate) fn is_valid_char_ref(ch: char, version: XmlVersion) -> bool {
    match version {
        XmlVersion::Xml10 => is_valid_xml_10_char(ch),
        XmlVersion::Xml11 => is_valid_xml_11_char_ref(ch),
    }
}

pub(crate) fn normalize_and_validate_chars(
    input: &str,
    version: XmlVersion,
) -> Result<ScrubbedString, DtdInfosetError> {
    let mut out = ScrubbedString::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if !is_valid_raw_char(ch, version) {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::MalformedXml,
                "CXML_DTD_ILLEGAL_CHAR",
                "Illegal XML character in input.",
            ));
        }
        if ch == '\r' {
            if chars.peek() == Some(&'\n')
                || (version == XmlVersion::Xml11 && chars.peek() == Some(&'\u{0085}'))
            {
                let _ = chars.next();
            }
            out.push('\n');
        } else if version == XmlVersion::Xml11 && matches!(ch, '\u{0085}' | '\u{2028}') {
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub(crate) fn parse_char_ref_body(num: &str, version: XmlVersion) -> Result<char, DtdInfosetError> {
    if num.is_empty() {
        return Err(malformed("Empty numeric character reference."));
    }
    let scalar = if let Some(hex) = num.strip_prefix('x') {
        if hex.is_empty() {
            return Err(malformed("Empty hexadecimal character reference."));
        }
        for &b in hex.as_bytes() {
            if hex_digit(b).is_none() {
                return Err(malformed(
                    "Invalid digit in hexadecimal character reference.",
                ));
            }
        }
        let mut acc = 0u32;
        for &b in hex.trim_start_matches('0').as_bytes() {
            let Some(digit) = hex_digit(b) else {
                return Err(malformed(
                    "Invalid digit in hexadecimal character reference.",
                ));
            };
            acc = acc
                .checked_mul(16)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| malformed("Numeric character reference overflow."))?;
        }
        acc
    } else {
        if !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed("Invalid digit in decimal character reference."));
        }
        let mut acc = 0u32;
        for &b in num.trim_start_matches('0').as_bytes() {
            let digit = u32::from(b - b'0');
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| malformed("Numeric character reference overflow."))?;
        }
        acc
    };
    char::from_u32(scalar)
        .filter(|&c| is_valid_char_ref(c, version))
        .ok_or_else(|| malformed("Illegal Unicode character reference."))
}

const fn hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn is_valid_pubid_char(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\r'
            | '\n'
            | 'a'..='z'
            | 'A'..='Z'
            | '0'..='9'
            | '-'
            | '\''
            | '('
            | ')'
            | '+'
            | ','
            | '.'
            | '/'
            | ':'
            | '='
            | '?'
            | ';'
            | '!'
            | '*'
            | '#'
            | '@'
            | '$'
            | '_'
            | '%'
    )
}

fn validate_pubid_literal(pubid: &str) -> Result<(), DtdInfosetError> {
    if !pubid.chars().all(is_valid_pubid_char) {
        return Err(malformed("Invalid character in PUBLIC identifier literal."));
    }
    Ok(())
}

fn is_xml_dtd_name_start(ch: char, edition: corexml_core::Xml10Edition) -> bool {
    ch == ':' || is_name_start_char(ch, edition)
}

fn is_xml_dtd_name_char(ch: char, edition: corexml_core::Xml10Edition) -> bool {
    ch == ':' || is_name_char(ch, edition)
}

fn is_valid_qname_for_dtd(name: &str, edition: corexml_core::Xml10Edition) -> bool {
    split_qname(name, edition).is_some()
}

/// Parses a `<!DOCTYPE ...>` header starting right after `<!DOCTYPE`.
/// Returns `(ParsedDtd, byte_offset_after_closing_gt)`.
pub(crate) fn parse_doctype(
    src: &str,
    options: &DtdInfosetOptions,
) -> Result<(ParsedDtd, usize), DtdInfosetError> {
    let mut cur = Cursor::new(src, options);
    if !cur.skip_ws() {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::MalformedDtd,
            "CXML_DTD_MISSING_WS",
            "Expected whitespace after <!DOCTYPE.",
        ));
    }
    let root_name = cur.read_name()?;
    match split_qname(&root_name, options.edition) {
        Some((Some("xmlns"), _)) | None => {
            return Err(malformed("Invalid <!DOCTYPE> root QName."));
        }
        Some(_) => {}
    }
    let ws_after_name = cur.skip_ws();

    let (public_id, system_id) = if cur.starts_with("PUBLIC") {
        if !ws_after_name {
            return Err(malformed("Expected whitespace before PUBLIC."));
        }
        cur.advance(6);
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after PUBLIC."));
        }
        let pub_id = cur.read_quoted()?;
        validate_pubid_literal(&pub_id)?;
        if !cur.skip_ws() {
            return Err(malformed("Expected system literal after PUBLIC literal."));
        }
        let sys_id = cur.read_quoted()?;
        (Some(pub_id), Some(sys_id))
    } else if cur.starts_with("SYSTEM") {
        if !ws_after_name {
            return Err(malformed("Expected whitespace before SYSTEM."));
        }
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

    // Parse internal subset before external fetch so malformed internal subsets fail on syntax.
    // Per XML 1.0 §4.2, internal subset declarations take precedence over external subset.
    if system_id.is_some() || public_id.is_some() {
        let ext_body = dtd.fetch_external(public_id, system_id, options)?;
        dtd.metadata.has_external_subset = true;
        let mut ext_cur = Cursor::new(ext_body.as_str(), options);
        parse_subset(&mut ext_cur, &mut dtd, options, true, 1)?;
        if !ext_cur.is_eof() {
            return Err(malformed(
                "Unexpected trailing content in external DTD subset.",
            ));
        }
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
            let pi = cur.read_pi()?;
            if !is_external {
                dtd.count_decl(options)?;
                dtd.internal_subset_pis.push(pi);
            }
        } else if cur.starts_with("%") {
            cur.advance(1);
            let pe_name = cur.read_name()?;
            if !is_ncname(&pe_name, options.edition) {
                return Err(malformed("Parameter entity name must be a valid NCName."));
            }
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
            parse_element_decl(cur, options, is_external)?;
        } else if cur.starts_with("<!NOTATION") {
            cur.advance(10);
            dtd.count_decl(options)?;
            parse_notation_decl(cur, dtd, is_external)?;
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
    dtd.saw_param_entity_ref = true;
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
                let mut pe_cur = Cursor::new(&val, options);
                parse_subset(
                    &mut pe_cur,
                    dtd,
                    options,
                    is_external,
                    depth.saturating_add(1),
                )?;
                if !pe_cur.is_eof() {
                    Err(malformed(
                        "Incomplete markup inside parameter entity replacement text.",
                    ))
                } else {
                    Ok(())
                }
            }
        }
        Some(ParamEntityDecl::External {
            public_id,
            system_id,
        }) => {
            let body = dtd.fetch_external(public_id, Some(system_id), options)?;
            let mut pe_cur = Cursor::new(body.as_str(), options);
            parse_subset(&mut pe_cur, dtd, options, true, depth.saturating_add(1))?;
            if !pe_cur.is_eof() {
                Err(malformed(
                    "Unexpected trailing content in external parameter entity.",
                ))
            } else {
                Ok(())
            }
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

fn parse_element_decl(
    cur: &mut Cursor<'_>,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!ELEMENT."));
    }
    if cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity reference in <!ELEMENT> name is unsupported.",
        ));
    }
    let elem_name = cur.read_name()?;
    if !is_valid_qname_for_dtd(&elem_name, options.edition) {
        return Err(malformed("Invalid element name in <!ELEMENT>."));
    }
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!ELEMENT> name."));
    }

    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ELEMENT> in the internal DTD subset.",
        ));
    }

    if cur.consume("EMPTY") || cur.consume("ANY") {
        let _ = cur.skip_ws();
        if !cur.consume(">") {
            return Err(malformed("Expected '>' closing <!ELEMENT>."));
        }
        return Ok(());
    }

    if !cur.starts_with("(") {
        return Err(malformed("Expected EMPTY, ANY, or '(' in <!ELEMENT>."));
    }
    let max_model_depth = options.max_depth.min(256);
    parse_contentspec_group(cur, options, from_external, 0, max_model_depth)?;
    let _ = cur.skip_ws();
    if !cur.consume(">") {
        return Err(malformed("Expected '>' closing <!ELEMENT>."));
    }
    Ok(())
}

fn parse_contentspec_group(
    cur: &mut Cursor<'_>,
    options: &DtdInfosetOptions,
    from_external: bool,
    depth: usize,
    max_depth: usize,
) -> Result<(), DtdInfosetError> {
    if depth >= max_depth {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::EntityExpansionLimitExceeded,
            "CXML_DTD_LIMIT_MODEL_DEPTH",
            "Element content model nesting exceeded depth limit.",
        ));
    }
    if !cur.consume("(") {
        return Err(malformed("Expected '(' in <!ELEMENT> content model."));
    }
    let _ = cur.skip_ws();

    if cur.consume("#PCDATA") {
        let _ = cur.skip_ws();
        if cur.consume(")") {
            let _ = cur.consume("*");
            return Ok(());
        }
        let mut saw_branch = false;
        while cur.consume("|") {
            saw_branch = true;
            let _ = cur.skip_ws();
            if !from_external && cur.starts_with("%") {
                return Err(malformed(
                    "Parameter entity references are prohibited inside mixed content model in the internal DTD subset.",
                ));
            }
            let child = cur.read_name()?;
            if !is_valid_qname_for_dtd(&child, options.edition) {
                return Err(malformed("Invalid child name in mixed content model."));
            }
            let _ = cur.skip_ws();
        }
        if !saw_branch || !cur.consume(")") {
            return Err(malformed("Malformed mixed content model in <!ELEMENT>."));
        }
        if !cur.consume("*") {
            return Err(malformed(
                "Mixed content model with element names must end with ')*'.",
            ));
        }
        return Ok(());
    }

    parse_cp(
        cur,
        options,
        from_external,
        depth.saturating_add(1),
        max_depth,
    )?;
    let _ = cur.skip_ws();
    let mut sep: Option<u8> = None;
    loop {
        let next = if cur.consume(",") {
            Some(b',')
        } else if cur.consume("|") {
            Some(b'|')
        } else {
            None
        };
        let Some(ch) = next else {
            break;
        };
        if let Some(prev) = sep
            && prev != ch
        {
            return Err(malformed(
                "Cannot mix ',' and '|' connectors in the same content model group.",
            ));
        }
        sep = Some(ch);
        let _ = cur.skip_ws();
        parse_cp(
            cur,
            options,
            from_external,
            depth.saturating_add(1),
            max_depth,
        )?;
        let _ = cur.skip_ws();
    }
    if !cur.consume(")") {
        return Err(malformed("Expected ')' closing content model group."));
    }
    let _ = cur.consume("?") || cur.consume("*") || cur.consume("+");
    Ok(())
}

fn parse_children_group(
    cur: &mut Cursor<'_>,
    options: &DtdInfosetOptions,
    from_external: bool,
    depth: usize,
    max_depth: usize,
) -> Result<(), DtdInfosetError> {
    if depth >= max_depth {
        return Err(DtdInfosetError::new(
            DtdInfosetFailureKind::EntityExpansionLimitExceeded,
            "CXML_DTD_LIMIT_MODEL_DEPTH",
            "Element content model nesting exceeded depth limit.",
        ));
    }
    if !cur.consume("(") {
        return Err(malformed("Expected '(' in <!ELEMENT> content model."));
    }
    let _ = cur.skip_ws();
    parse_cp(
        cur,
        options,
        from_external,
        depth.saturating_add(1),
        max_depth,
    )?;
    let _ = cur.skip_ws();
    let mut sep: Option<u8> = None;
    loop {
        let next = if cur.consume(",") {
            Some(b',')
        } else if cur.consume("|") {
            Some(b'|')
        } else {
            None
        };
        let Some(ch) = next else {
            break;
        };
        if let Some(prev) = sep
            && prev != ch
        {
            return Err(malformed(
                "Cannot mix ',' and '|' connectors in the same content model group.",
            ));
        }
        sep = Some(ch);
        let _ = cur.skip_ws();
        parse_cp(
            cur,
            options,
            from_external,
            depth.saturating_add(1),
            max_depth,
        )?;
        let _ = cur.skip_ws();
    }
    if !cur.consume(")") {
        return Err(malformed("Expected ')' closing content model group."));
    }
    let _ = cur.consume("?") || cur.consume("*") || cur.consume("+");
    Ok(())
}

fn parse_cp(
    cur: &mut Cursor<'_>,
    options: &DtdInfosetOptions,
    from_external: bool,
    depth: usize,
    max_depth: usize,
) -> Result<(), DtdInfosetError> {
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ELEMENT> in the internal DTD subset.",
        ));
    }
    if cur.starts_with("(") {
        // XML 1.0 §3.2.2: #PCDATA is only permitted in the outermost Mixed group.
        parse_children_group(cur, options, from_external, depth, max_depth)
    } else {
        let child = cur.read_name()?;
        if !is_valid_qname_for_dtd(&child, options.edition) {
            return Err(malformed("Invalid element name in content particle."));
        }
        let _ = cur.consume("?") || cur.consume("*") || cur.consume("+");
        Ok(())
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
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ENTITY> in the internal DTD subset.",
        ));
    }
    let name = cur.read_name()?;
    if !is_ncname(&name, options.edition) {
        return Err(malformed("Entity name must be a valid NCName."));
    }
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
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ENTITY> in the internal DTD subset.",
        ));
    }

    if cur.starts_with("SYSTEM") || cur.starts_with("PUBLIC") {
        let (pub_id, sys_id) = read_external_id(cur)?;
        let ws_before_ndata = cur.skip_ws();
        let notation = if cur.starts_with("NDATA") {
            if is_param {
                return Err(malformed("NDATA is prohibited on parameter entities."));
            }
            if !ws_before_ndata {
                return Err(malformed("Expected whitespace before NDATA."));
            }
            cur.advance(5);
            if !cur.skip_ws() {
                return Err(malformed("Expected whitespace after NDATA."));
            }
            let n_name = cur.read_name()?;
            if !is_ncname(&n_name, options.edition) {
                return Err(malformed("NDATA notation name must be a valid NCName."));
            }
            Some(n_name)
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
        let expanded_val = expand_entity_decl_value(&raw_val, dtd, options, from_external)?;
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
    from_external: bool,
) -> Result<String, DtdInfosetError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find(['&', '%']) {
        out.push_str(rest.get(..idx).unwrap_or(""));
        let ch = rest.as_bytes().get(idx).copied().unwrap_or(b'&');
        rest = rest.get(idx..).unwrap_or("");
        if ch == b'%' {
            if !from_external {
                return Err(malformed(
                    "Parameter entity references are prohibited inside entity values in the internal DTD subset.",
                ));
            }
            let Some(semi) = rest.find(';') else {
                return Err(malformed("Unterminated parameter entity in entity value."));
            };
            let pe_name = rest.get(1..semi).unwrap_or("");
            if !is_ncname(pe_name, options.edition) {
                return Err(malformed("Invalid parameter entity name in entity value."));
            }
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
            let Some(semi) = rest.find(';') else {
                return Err(malformed("Unterminated reference in entity value."));
            };
            let ref_body = rest.get(1..semi).unwrap_or("");
            rest = rest.get(semi.saturating_add(1)..).unwrap_or("");
            if let Some(num) = ref_body.strip_prefix('#') {
                // XML 1.0 §4.4.5: expand character references immediately without re-scanning.
                let ch = parse_char_ref_body(num, options.version)?;
                out.push(ch);
            } else {
                if !is_ncname(ref_body, options.edition) {
                    return Err(malformed(
                        "Invalid general entity reference name in entity value.",
                    ));
                }
                // Preserve general entity references for expansion at reference site.
                out.push('&');
                out.push_str(ref_body);
                out.push(';');
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_attlist_default_syntax(
    raw: &str,
    dtd: &ParsedDtd,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    if raw.contains('<') {
        return Err(malformed("Unescaped '<' inside attribute default value."));
    }
    let require_declared = !from_external
        && !dtd.saw_param_entity_ref
        && dtd.metadata.system_id.is_none()
        && dtd.metadata.public_id.is_none();
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        let after = rest.get(amp.saturating_add(1)..).unwrap_or("");
        let Some(semi) = after.find(';') else {
            return Err(malformed(
                "Unterminated reference in attribute default value.",
            ));
        };
        let ref_body = after.get(..semi).unwrap_or("");
        if let Some(num) = ref_body.strip_prefix('#') {
            let _ = parse_char_ref_body(num, options.version)?;
        } else {
            if !is_ncname(ref_body, options.edition) {
                return Err(malformed(
                    "Invalid entity reference name in attribute default value.",
                ));
            }
            if !is_predefined_xml_entity(ref_body) {
                match dtd.general_entities.get(ref_body) {
                    Some(GeneralEntityDecl::ExternalParsed) => {
                        return Err(malformed(
                            "External parsed entity reference is prohibited in attribute default value.",
                        ));
                    }
                    Some(GeneralEntityDecl::ExternalUnparsed { .. }) => {
                        return Err(malformed(
                            "Unparsed NDATA entity reference is prohibited in attribute default value.",
                        ));
                    }
                    Some(GeneralEntityDecl::Internal { .. }) => {}
                    None if require_declared => {
                        return Err(DtdInfosetError::new(
                            DtdInfosetFailureKind::UnknownEntityReference,
                            "CXML_DTD_UNDECL_DEFAULT_ENTITY",
                            format!(
                                "Undeclared entity '&{ref_body};' referenced in attribute default value."
                            ),
                        ));
                    }
                    None => {}
                }
            }
        }
        rest = after.get(semi.saturating_add(1)..).unwrap_or("");
    }
    Ok(())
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
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ATTLIST> in the internal DTD subset.",
        ));
    }
    let elem_name = cur.read_name()?;
    if !is_valid_qname_for_dtd(&elem_name, options.edition) {
        return Err(malformed("Invalid element name in <!ATTLIST>."));
    }
    let mut defs = Vec::new();
    loop {
        let had_ws = cur.skip_ws();
        if cur.consume(">") {
            break;
        }
        if !had_ws {
            return Err(malformed(
                "Expected whitespace before attribute definition in <!ATTLIST>.",
            ));
        }
        if cur.starts_with("%") {
            if !from_external {
                return Err(malformed(
                    "Parameter entity references are prohibited inside <!ATTLIST> in the internal DTD subset.",
                ));
            }
            cur.advance(1);
            let pe_name = cur.read_name()?;
            if !cur.consume(";") {
                return Err(malformed("Expected ';' in <!ATTLIST> parameter entity."));
            }
            if let Some(ParamEntityDecl::Internal(v)) = dtd.param_entities.get(&pe_name).cloned() {
                let mut pe_cur = Cursor::new(&v, options);
                read_attdefs(&mut pe_cur, dtd, options, &mut defs, from_external)?;
                continue;
            }
            return Err(malformed(
                "Unsupported external parameter entity inside <!ATTLIST>.",
            ));
        }
        let att_name = cur.read_name()?;
        if !is_valid_qname_for_dtd(&att_name, options.edition) {
            return Err(malformed("Invalid attribute name in <!ATTLIST>."));
        }
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace after attribute name in <!ATTLIST>.",
            ));
        }
        let att_type = read_att_type(cur, options, from_external)?;
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace before attribute default in <!ATTLIST>.",
            ));
        }
        let default = read_att_default(cur, dtd, options, from_external)?;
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
    dtd: &ParsedDtd,
    options: &DtdInfosetOptions,
    defs: &mut Vec<DtdAttDef>,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    loop {
        let _ = cur.skip_ws();
        if cur.is_eof() {
            break;
        }
        let att_name = cur.read_name()?;
        if !is_valid_qname_for_dtd(&att_name, options.edition) {
            return Err(malformed("Invalid attribute name in <!ATTLIST>."));
        }
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after attribute name."));
        }
        let att_type = read_att_type(cur, options, from_external)?;
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace before attribute default."));
        }
        let default = read_att_default(cur, dtd, options, from_external)?;
        defs.push(DtdAttDef {
            name: att_name,
            att_type,
            default,
            from_external,
        });
    }
    Ok(())
}

fn read_att_type(
    cur: &mut Cursor<'_>,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<String, DtdInfosetError> {
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ATTLIST> in the internal DTD subset.",
        ));
    }
    if cur.starts_with("(") {
        let start = cur.pos;
        cur.advance(1);
        let _ = cur.skip_ws();
        let first = cur.read_nmtoken()?;
        if first.is_empty() {
            return Err(malformed("Empty enumeration member in <!ATTLIST>."));
        }
        let _ = cur.skip_ws();
        while cur.consume("|") {
            let _ = cur.skip_ws();
            let member = cur.read_nmtoken()?;
            if member.is_empty() {
                return Err(malformed("Empty enumeration member in <!ATTLIST>."));
            }
            let _ = cur.skip_ws();
        }
        if !cur.consume(")") {
            return Err(malformed(
                "Unterminated enumerated attribute type in <!ATTLIST>.",
            ));
        }
        return Ok(cur.src.get(start..cur.pos).unwrap_or("").to_owned());
    }
    let kw = cur.read_name()?;
    match kw.as_str() {
        "CDATA" | "ID" | "IDREF" | "IDREFS" | "ENTITY" | "ENTITIES" | "NMTOKEN" | "NMTOKENS" => {
            Ok(kw)
        }
        "NOTATION" => {
            if !cur.skip_ws() {
                return Err(malformed("Expected whitespace after NOTATION keyword."));
            }
            if !cur.consume("(") {
                return Err(malformed("Expected '(' after NOTATION keyword."));
            }
            let _ = cur.skip_ws();
            let first = cur.read_name()?;
            if !is_ncname(&first, options.edition) {
                return Err(malformed(
                    "NOTATION attribute member must be a valid NCName.",
                ));
            }
            let _ = cur.skip_ws();
            while cur.consume("|") {
                let _ = cur.skip_ws();
                let member = cur.read_name()?;
                if !is_ncname(&member, options.edition) {
                    return Err(malformed(
                        "NOTATION attribute member must be a valid NCName.",
                    ));
                }
                let _ = cur.skip_ws();
            }
            if !cur.consume(")") {
                return Err(malformed("Unterminated NOTATION attribute type."));
            }
            Ok(kw)
        }
        _ => Err(malformed("Unknown attribute type keyword in <!ATTLIST>.")),
    }
}

fn read_att_default(
    cur: &mut Cursor<'_>,
    dtd: &ParsedDtd,
    options: &DtdInfosetOptions,
    from_external: bool,
) -> Result<DtdAttDefault, DtdInfosetError> {
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!ATTLIST> in the internal DTD subset.",
        ));
    }
    if cur.consume("#REQUIRED") {
        Ok(DtdAttDefault::Required)
    } else if cur.consume("#IMPLIED") {
        Ok(DtdAttDefault::Implied)
    } else if cur.consume("#FIXED") {
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after #FIXED."));
        }
        let raw = cur.read_quoted()?;
        validate_attlist_default_syntax(&raw, dtd, options, from_external)?;
        Ok(DtdAttDefault::Fixed(raw))
    } else if cur.starts_with("\"") || cur.starts_with("'") {
        let raw = cur.read_quoted()?;
        validate_attlist_default_syntax(&raw, dtd, options, from_external)?;
        Ok(DtdAttDefault::Default(raw))
    } else {
        Err(malformed(
            "Expected #REQUIRED, #IMPLIED, #FIXED, or default value in <!ATTLIST>.",
        ))
    }
}

fn parse_notation_decl(
    cur: &mut Cursor<'_>,
    dtd: &mut ParsedDtd,
    from_external: bool,
) -> Result<(), DtdInfosetError> {
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after <!NOTATION."));
    }
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!NOTATION> in the internal DTD subset.",
        ));
    }
    let name = cur.read_name()?;
    if !is_ncname(&name, cur.options.edition) {
        return Err(malformed("Notation name must be a valid NCName."));
    }
    if !cur.skip_ws() {
        return Err(malformed("Expected whitespace after notation name."));
    }
    if !from_external && cur.starts_with("%") {
        return Err(malformed(
            "Parameter entity references are prohibited inside <!NOTATION> in the internal DTD subset.",
        ));
    }
    let (pub_id, sys_id) = if cur.consume("PUBLIC") {
        if !cur.skip_ws() {
            return Err(malformed(
                "Expected whitespace after PUBLIC in <!NOTATION>.",
            ));
        }
        let p = cur.read_quoted()?;
        validate_pubid_literal(&p)?;
        let ws_after = cur.skip_ws();
        let s = if cur.starts_with("\"") || cur.starts_with("'") {
            if !ws_after {
                return Err(malformed(
                    "Expected whitespace before system literal in <!NOTATION>.",
                ));
            }
            Some(cur.read_quoted()?)
        } else {
            None
        };
        (Some(p), s)
    } else if cur.consume("SYSTEM") {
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
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after PUBLIC."));
        }
        let p = cur.read_quoted()?;
        validate_pubid_literal(&p)?;
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace before system literal."));
        }
        let s = cur.read_quoted()?;
        Ok((Some(p), s))
    } else if cur.consume("SYSTEM") {
        if !cur.skip_ws() {
            return Err(malformed("Expected whitespace after SYSTEM."));
        }
        let s = cur.read_quoted()?;
        Ok((None, s))
    } else {
        Err(malformed("Expected SYSTEM or PUBLIC keyword."))
    }
}

fn malformed(msg: &'static str) -> DtdInfosetError {
    DtdInfosetError::new(DtdInfosetFailureKind::MalformedDtd, "CXML_DTD_SYNTAX", msg)
}

struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    options: &'a DtdInfosetOptions,
}

impl<'a> Cursor<'a> {
    const fn new(src: &'a str, options: &'a DtdInfosetOptions) -> Self {
        Self {
            src,
            pos: 0,
            options,
        }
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
        if !is_xml_dtd_name_start(first, self.options.edition) {
            return Err(malformed("Invalid XML NameStartChar in DTD."));
        }
        let mut len = first.len_utf8();
        for ch in chars {
            if is_xml_dtd_name_char(ch, self.options.edition) {
                len = len.saturating_add(ch.len_utf8());
                if len > self.options.max_name_length {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::OutputLimitExceeded,
                        "CXML_DTD_LIMIT_NAME",
                        "DTD name exceeded max_name_length.",
                    ));
                }
            } else {
                break;
            }
        }
        let name = self.rest().get(..len).unwrap_or("").to_owned();
        self.advance(len);
        Ok(name)
    }

    fn read_nmtoken(&mut self) -> Result<String, DtdInfosetError> {
        let mut len = 0usize;
        for ch in self.rest().chars() {
            if is_xml_dtd_name_char(ch, self.options.edition) {
                len = len.saturating_add(ch.len_utf8());
                if len > self.options.max_name_length {
                    return Err(DtdInfosetError::new(
                        DtdInfosetFailureKind::OutputLimitExceeded,
                        "CXML_DTD_LIMIT_NAME",
                        "DTD Nmtoken exceeded max_name_length.",
                    ));
                }
            } else {
                break;
            }
        }
        if len == 0 {
            return Err(malformed("Expected Nmtoken in DTD."));
        }
        let token = self.rest().get(..len).unwrap_or("").to_owned();
        self.advance(len);
        Ok(token)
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
            if !is_valid_raw_char(ch, self.options.version) {
                return Err(malformed("Illegal character in DTD literal."));
            }
            self.advance(ch.len_utf8());
        }
        Err(malformed("Unterminated quoted literal in DTD."))
    }

    fn skip_comment(&mut self) -> Result<(), DtdInfosetError> {
        self.advance(4); // `<!--`
        while !self.is_eof() {
            if self.starts_with("-->") {
                self.advance(3);
                return Ok(());
            }
            if self.starts_with("--") {
                return Err(malformed("Illegal '--' inside DTD comment."));
            }
            let Some(ch) = self.rest().chars().next() else {
                break;
            };
            if !is_valid_raw_char(ch, self.options.version) {
                return Err(malformed("Illegal character in DTD comment."));
            }
            self.advance(ch.len_utf8());
        }
        Err(malformed("Unterminated comment in DTD."))
    }

    fn read_pi(&mut self) -> Result<DtdProcessingInstruction, DtdInfosetError> {
        self.advance(2); // `<?`
        let target = self.read_name()?;
        if !is_ncname(&target, self.options.edition) || target.eq_ignore_ascii_case("xml") {
            return Err(malformed("Invalid processing instruction target in DTD."));
        }
        if self.consume("?>") {
            return Ok(DtdProcessingInstruction {
                target,
                data: String::new(),
            });
        }
        if !self.skip_ws() {
            return Err(malformed(
                "Expected whitespace after processing instruction target in DTD.",
            ));
        }
        let data_start = self.pos;
        while !self.is_eof() {
            if self.starts_with("?>") {
                let data = self.src.get(data_start..self.pos).unwrap_or("").to_owned();
                self.advance(2);
                return Ok(DtdProcessingInstruction { target, data });
            }
            let Some(ch) = self.rest().chars().next() else {
                break;
            };
            if !is_valid_raw_char(ch, self.options.version) {
                return Err(malformed(
                    "Illegal character in DTD processing instruction.",
                ));
            }
            self.advance(ch.len_utf8());
        }
        Err(malformed("Unterminated processing instruction in DTD."))
    }
}
