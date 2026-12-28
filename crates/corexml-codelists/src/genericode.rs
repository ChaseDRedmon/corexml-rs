//! Streaming UTF-8 reader for OASIS genericode 1.0 (`.gc`) code-list files built on
//! `corexml-core::Utf8XmlReader`.

use std::collections::{HashMap, HashSet};

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{CodeListOptions, CodeListsError, CodeListsFailureKind};
use crate::models::{
    CodeListColumn, CodeListColumnUse, CodeListIdentification, CodeListRow, CodeListTable,
};

/// The OASIS genericode 1.0 XML namespace URI.
pub const GENERICODE_NAMESPACE: &str = "http://docs.oasis-open.org/codelist/ns/genericode/1.0/";

/// Streaming parser for OASIS genericode 1.0 (`.gc`) documents.
#[derive(Debug, Clone, Copy, Default)]
pub struct GenericodeReader;

impl GenericodeReader {
    /// Parses a genericode 1.0 document from UTF-8 XML bytes into an immutable [`CodeListTable`].
    pub fn parse_utf8(
        utf8_xml: &[u8],
        options: &CodeListOptions,
    ) -> Result<CodeListTable, CodeListsError> {
        options.validate()?;
        if utf8_xml.len() > options.max_bytes {
            return Err(CodeListsError::new(
                CodeListsFailureKind::LimitExceeded,
                format!(
                    "Genericode document exceeds max_bytes ({}).",
                    options.max_bytes
                ),
            ));
        }
        if utf8_xml.is_empty() {
            return Err(CodeListsError::new(
                CodeListsFailureKind::SyntaxError,
                "Genericode document is empty.",
            ));
        }

        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_bytes,
            max_attributes_per_element: 64,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_reader_error)?;

        let mut parser = ParserState::new(options);
        let mut seen_root = false;

        while let Some(event) = reader.read_event().map_err(|e| {
            if options.privacy_safe_diagnostics
                && !matches!(
                    e.kind,
                    XmlProcessingFailureKind::DtdProhibited
                        | XmlProcessingFailureKind::MaxDepthExceeded
                )
            {
                CodeListsError::new(
                    CodeListsFailureKind::SyntaxError,
                    "Malformed genericode XML document.",
                )
            } else {
                map_reader_error(e)
            }
        })? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    let ns = namespace_uri.as_deref().unwrap_or("");
                    if !seen_root {
                        seen_root = true;
                        if local_name != "CodeList" || ns != GENERICODE_NAMESPACE {
                            return Err(CodeListsError::new(
                                CodeListsFailureKind::InvalidDocument,
                                "Root element must be <CodeList> in the OASIS genericode 1.0 namespace.",
                            ));
                        }
                    }
                    parser.on_start(ns, &local_name, &attributes)?;
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => parser.on_text(t.as_str())?,
                XmlEvent::EndElement {
                    local_name,
                    namespace_uri,
                    ..
                } => {
                    let ns = namespace_uri.as_deref().unwrap_or("");
                    parser.on_end(ns, &local_name)?;
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }

        if !seen_root {
            return Err(CodeListsError::new(
                CodeListsFailureKind::SyntaxError,
                "Genericode document does not contain a root <CodeList> element.",
            ));
        }
        parser.finish()
    }
}

fn map_reader_error(err: corexml_core::XmlProcessingError) -> CodeListsError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => CodeListsFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            CodeListsFailureKind::LimitExceeded
        }
        _ => CodeListsFailureKind::SyntaxError,
    };
    CodeListsError::new(kind, err.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    Identification,
    ColumnSet,
    Column,
    Key,
    SimpleCodeList,
    Row,
    Value,
    SimpleValue,
    Skipped,
}

struct ParserState<'a> {
    options: &'a CodeListOptions,
    stack: Vec<Section>,
    skip_depth: usize,
    text_buf: String,

    short_name: Option<String>,
    long_name: Option<String>,
    version: Option<String>,
    canonical_uri: Option<String>,
    canonical_version_uri: Option<String>,
    location_uris: Vec<String>,
    ident_field: Option<String>,

    columns: Vec<CodeListColumn>,
    column_index_map: HashMap<String, usize>,
    cur_col: Option<PendingColumn>,

    single_column_keys: Vec<String>,
    primary_key_column_id: Option<String>,
    cur_key_refs: Vec<String>,

    rows: Vec<CodeListRow>,
    per_column_indexes: Vec<HashMap<String, usize>>,
    cur_row_values: Vec<Option<String>>,
    cur_row_seen: Vec<bool>,
    cur_row_value_count: usize,
    cur_value_col_idx: Option<usize>,
    cur_simple_value: Option<String>,
}

struct PendingColumn {
    id: String,
    use_kind: CodeListColumnUse,
    short_name: Option<String>,
    long_name: Option<String>,
    data_type: Option<String>,
    data_type_library: Option<String>,
    language: Option<String>,
    field: Option<String>,
}

impl<'a> ParserState<'a> {
    fn new(options: &'a CodeListOptions) -> Self {
        Self {
            options,
            stack: Vec::new(),
            skip_depth: 0,
            text_buf: String::new(),
            short_name: None,
            long_name: None,
            version: None,
            canonical_uri: None,
            canonical_version_uri: None,
            location_uris: Vec::new(),
            ident_field: None,
            columns: Vec::new(),
            column_index_map: HashMap::new(),
            cur_col: None,
            single_column_keys: Vec::new(),
            primary_key_column_id: None,
            cur_key_refs: Vec::new(),
            rows: Vec::new(),
            per_column_indexes: Vec::new(),
            cur_row_values: Vec::new(),
            cur_row_seen: Vec::new(),
            cur_row_value_count: 0,
            cur_value_col_idx: None,
            cur_simple_value: None,
        }
    }

    fn is_gc_ns(ns: &str) -> bool {
        ns == GENERICODE_NAMESPACE || ns.is_empty()
    }

    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        attrs: &[XmlAttribute],
    ) -> Result<(), CodeListsError> {
        if self.skip_depth > 0 {
            self.skip_depth = self.skip_depth.saturating_add(1);
            return Ok(());
        }

        let Some(&parent) = self.stack.last() else {
            self.stack.push(Section::Root);
            return Ok(());
        };

        if !Self::is_gc_ns(ns) {
            self.skip_depth = 1;
            self.stack.push(Section::Skipped);
            return Ok(());
        }

        match (parent, local) {
            (Section::Root, "Identification") => self.stack.push(Section::Identification),
            (Section::Root, "ColumnSet") => self.stack.push(Section::ColumnSet),
            (Section::Root, "SimpleCodeList") => {
                if self.columns.is_empty() {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::InvalidDocument,
                        "Genericode <SimpleCodeList> appeared before <ColumnSet> column definitions.",
                    ));
                }
                self.stack.push(Section::SimpleCodeList);
            }
            (Section::Identification, field) => {
                if matches!(
                    field,
                    "ShortName"
                        | "LongName"
                        | "Version"
                        | "CanonicalUri"
                        | "CanonicalVersionUri"
                        | "LocationUri"
                ) {
                    self.ident_field = Some(field.to_owned());
                    self.text_buf = String::new();
                    self.stack.push(Section::Identification);
                } else {
                    self.skip_depth = 1;
                    self.stack.push(Section::Skipped);
                }
            }
            (Section::ColumnSet, "Column") => {
                if self.columns.len() >= self.options.max_columns {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::LimitExceeded,
                        format!(
                            "Genericode column count exceeds max_columns ({}).",
                            self.options.max_columns
                        ),
                    ));
                }
                let id = unprefixed_attr(attrs, "Id").ok_or_else(|| {
                    CodeListsError::new(
                        CodeListsFailureKind::InvalidDocument,
                        "Genericode <Column> element is missing required 'Id' attribute.",
                    )
                })?;
                if id.is_empty() {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::InvalidDocument,
                        "Genericode <Column> element has empty 'Id' attribute.",
                    ));
                }
                self.check_string_len(id)?;
                let use_kind = match unprefixed_attr(attrs, "Use") {
                    Some("required") => CodeListColumnUse::Required,
                    _ => CodeListColumnUse::Optional,
                };
                self.cur_col = Some(PendingColumn {
                    id: id.to_owned(),
                    use_kind,
                    short_name: None,
                    long_name: None,
                    data_type: None,
                    data_type_library: None,
                    language: None,
                    field: None,
                });
                self.stack.push(Section::Column);
            }
            (Section::ColumnSet, "Key") => {
                self.cur_key_refs = Vec::new();
                self.stack.push(Section::Key);
            }
            (Section::Column, field) => {
                let max_len = self.options.max_string_length;
                if let Some(col) = &mut self.cur_col {
                    match field {
                        "ShortName" | "LongName" => {
                            col.field = Some(field.to_owned());
                            self.text_buf = String::new();
                            self.stack.push(Section::Column);
                        }
                        "Data" => {
                            if let Some(t) = unprefixed_attr(attrs, "Type") {
                                if t.len() > max_len {
                                    return Err(CodeListsError::new(
                                        CodeListsFailureKind::LimitExceeded,
                                        format!(
                                            "Genericode attribute value exceeds max_string_length ({max_len})."
                                        ),
                                    ));
                                }
                                col.data_type = Some(t.to_owned());
                            }
                            if let Some(lib) = unprefixed_attr(attrs, "DataTypeLibrary") {
                                if lib.len() > max_len {
                                    return Err(CodeListsError::new(
                                        CodeListsFailureKind::LimitExceeded,
                                        format!(
                                            "Genericode attribute value exceeds max_string_length ({max_len})."
                                        ),
                                    ));
                                }
                                col.data_type_library = Some(lib.to_owned());
                            }
                            if let Some(lang) = unprefixed_attr(attrs, "Lang") {
                                if lang.len() > max_len {
                                    return Err(CodeListsError::new(
                                        CodeListsFailureKind::LimitExceeded,
                                        format!(
                                            "Genericode attribute value exceeds max_string_length ({max_len})."
                                        ),
                                    ));
                                }
                                col.language = Some(lang.to_owned());
                            }
                            self.skip_depth = 1;
                            self.stack.push(Section::Skipped);
                        }
                        _ => {
                            self.skip_depth = 1;
                            self.stack.push(Section::Skipped);
                        }
                    }
                } else {
                    self.skip_depth = 1;
                    self.stack.push(Section::Skipped);
                }
            }
            (Section::Key, "ColumnRef") => {
                if let Some(r) = unprefixed_attr(attrs, "Ref")
                    && !r.is_empty()
                {
                    self.check_string_len(r)?;
                    self.cur_key_refs.push(r.to_owned());
                }
                self.skip_depth = 1;
                self.stack.push(Section::Skipped);
            }
            (Section::SimpleCodeList, "Row") => {
                if self.rows.len() >= self.options.max_rows {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::LimitExceeded,
                        format!(
                            "Genericode row count exceeds max_rows ({}).",
                            self.options.max_rows
                        ),
                    ));
                }
                let n = self.columns.len();
                self.cur_row_values = vec![None; n];
                self.cur_row_seen = vec![false; n];
                self.cur_row_value_count = 0;
                self.stack.push(Section::Row);
            }
            (Section::Row, "Value") => {
                self.cur_row_value_count = self.cur_row_value_count.saturating_add(1);
                if self.cur_row_value_count > self.options.max_values_per_row {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::LimitExceeded,
                        format!(
                            "Genericode row value count exceeds max_values_per_row ({}).",
                            self.options.max_values_per_row
                        ),
                    ));
                }
                self.cur_value_col_idx = unprefixed_attr(attrs, "ColumnRef")
                    .and_then(|c| self.column_index_map.get(c).copied());
                self.cur_simple_value = None;
                self.stack.push(Section::Value);
            }
            (Section::Value, "SimpleValue") => {
                self.text_buf = String::new();
                self.stack.push(Section::SimpleValue);
            }
            _ => {
                self.skip_depth = 1;
                self.stack.push(Section::Skipped);
            }
        }
        Ok(())
    }

    fn on_text(&mut self, chunk: &str) -> Result<(), CodeListsError> {
        if self.skip_depth > 0 {
            return Ok(());
        }
        let capturing = matches!(self.stack.last(), Some(Section::SimpleValue))
            || self.ident_field.is_some()
            || self.cur_col.as_ref().is_some_and(|c| c.field.is_some());
        if capturing {
            let new_len = self.text_buf.len().saturating_add(chunk.len());
            if new_len > self.options.max_string_length {
                return Err(CodeListsError::new(
                    CodeListsFailureKind::LimitExceeded,
                    format!(
                        "Genericode text value exceeds max_string_length ({}).",
                        self.options.max_string_length
                    ),
                ));
            }
            self.text_buf.push_str(chunk);
        }
        Ok(())
    }

    fn on_end(&mut self, _ns: &str, _local: &str) -> Result<(), CodeListsError> {
        if self.skip_depth > 0 {
            self.skip_depth = self.skip_depth.saturating_sub(1);
            if self.skip_depth == 0 {
                let _ = self.stack.pop();
            }
            return Ok(());
        }

        let Some(section) = self.stack.pop() else {
            return Ok(());
        };
        match section {
            Section::Identification => {
                if let Some(field) = self.ident_field.take() {
                    let val = std::mem::take(&mut self.text_buf);
                    match field.as_str() {
                        "ShortName" => self.short_name = Some(val),
                        "LongName" => self.long_name = Some(val),
                        "Version" => self.version = Some(val),
                        "CanonicalUri" => self.canonical_uri = Some(val),
                        "CanonicalVersionUri" => self.canonical_version_uri = Some(val),
                        "LocationUri" if !val.is_empty() => self.location_uris.push(val),
                        _ => {}
                    }
                }
            }
            Section::Column => {
                if let Some(field) = self.cur_col.as_mut().and_then(|c| c.field.take()) {
                    let val = std::mem::take(&mut self.text_buf);
                    if let Some(col) = &mut self.cur_col {
                        match field.as_str() {
                            "ShortName" => col.short_name = Some(val),
                            "LongName" => col.long_name = Some(val),
                            _ => {}
                        }
                    }
                } else if let Some(col) = self.cur_col.take() {
                    let idx = self.columns.len();
                    if self.column_index_map.insert(col.id.clone(), idx).is_some() {
                        return Err(CodeListsError::new(
                            CodeListsFailureKind::InvalidDocument,
                            "Duplicate <Column> identifier in genericode document.",
                        ));
                    }
                    self.columns.push(CodeListColumn {
                        id: col.id,
                        use_kind: col.use_kind,
                        short_name: col.short_name,
                        long_name: col.long_name,
                        data_type: col.data_type,
                        data_type_library: col.data_type_library,
                        language: col.language,
                    });
                    self.per_column_indexes.push(HashMap::new());
                }
            }
            Section::Key => {
                if self.cur_key_refs.len() == 1
                    && let Some(col_id) = self.cur_key_refs.pop()
                {
                    if self.primary_key_column_id.is_none() {
                        self.primary_key_column_id = Some(col_id.clone());
                    }
                    if !self.single_column_keys.contains(&col_id) {
                        self.single_column_keys.push(col_id);
                    }
                }
                self.cur_key_refs = Vec::new();
            }
            Section::SimpleValue => {
                self.cur_simple_value = Some(std::mem::take(&mut self.text_buf));
            }
            Section::Value => {
                let row_idx = self.rows.len();
                if let (Some(col_idx), Some(val)) =
                    (self.cur_value_col_idx.take(), self.cur_simple_value.take())
                {
                    if let Some(seen) = self.cur_row_seen.get_mut(col_idx) {
                        if *seen {
                            return Err(CodeListsError::new(
                                CodeListsFailureKind::InvalidDocument,
                                "Duplicate <Value> for the same ColumnRef within a genericode <Row>.",
                            ));
                        }
                        *seen = true;
                    }
                    if let Some(slot) = self.cur_row_values.get_mut(col_idx) {
                        *slot = Some(val.clone());
                    }
                    if let Some(idx_map) = self.per_column_indexes.get_mut(col_idx) {
                        idx_map.entry(val).or_insert(row_idx);
                    }
                }
            }
            Section::Row => {
                let row_idx = self.rows.len();
                let values = std::mem::take(&mut self.cur_row_values);
                self.rows.push(CodeListRow::new(row_idx, values));
                self.cur_row_seen = Vec::new();
            }
            Section::Root | Section::ColumnSet | Section::SimpleCodeList | Section::Skipped => {}
        }
        Ok(())
    }

    fn check_string_len(&self, s: &str) -> Result<(), CodeListsError> {
        if s.len() > self.options.max_string_length {
            return Err(CodeListsError::new(
                CodeListsFailureKind::LimitExceeded,
                format!(
                    "Genericode attribute value exceeds max_string_length ({}).",
                    self.options.max_string_length
                ),
            ));
        }
        Ok(())
    }

    fn finish(self) -> Result<CodeListTable, CodeListsError> {
        if self.columns.is_empty() {
            return Err(CodeListsError::new(
                CodeListsFailureKind::InvalidDocument,
                "Genericode document contains no <Column> definitions.",
            ));
        }

        // Verify required columns are populated on every row and keyed columns have unique values.
        for row in &self.rows {
            for (idx, col) in self.columns.iter().enumerate() {
                if col.use_kind == CodeListColumnUse::Required && row.value_at(idx).is_none() {
                    return Err(CodeListsError::new(
                        CodeListsFailureKind::InvalidDocument,
                        format!(
                            "Row {} is missing required column '{}'.",
                            row.index(),
                            col.id
                        ),
                    ));
                }
            }
        }

        let primary_key_id = self
            .primary_key_column_id
            .filter(|id| self.column_index_map.contains_key(id))
            .or_else(|| {
                self.single_column_keys
                    .first()
                    .filter(|id| self.column_index_map.contains_key(*id))
                    .cloned()
            })
            .or_else(|| {
                self.column_index_map
                    .contains_key("code")
                    .then(|| "code".to_owned())
            })
            .or_else(|| self.columns.first().map(|c| c.id.clone()))
            .ok_or_else(|| {
                CodeListsError::new(
                    CodeListsFailureKind::InvalidDocument,
                    "Unable to determine primary key column.",
                )
            })?;

        // Validate key column uniqueness strictly.
        let keys_to_check: Vec<String> = if self.single_column_keys.is_empty() {
            vec![primary_key_id.clone()]
        } else {
            self.single_column_keys.clone()
        };
        for key_id in &keys_to_check {
            if let Some(&col_idx) = self.column_index_map.get(key_id) {
                let mut seen_keys = HashSet::new();
                for row in &self.rows {
                    if let Some(val) = row.value_at(col_idx)
                        && !seen_keys.insert(val)
                    {
                        return Err(CodeListsError::new(
                            CodeListsFailureKind::InvalidDocument,
                            format!("Duplicate key value detected in column '{key_id}'."),
                        ));
                    }
                }
            }
        }

        let primary_col_idx = self
            .column_index_map
            .get(&primary_key_id)
            .copied()
            .ok_or_else(|| {
                CodeListsError::new(
                    CodeListsFailureKind::InvalidDocument,
                    "Primary key column missing from column index map.",
                )
            })?;
        let primary_row_index = self
            .per_column_indexes
            .get(primary_col_idx)
            .cloned()
            .unwrap_or_default();

        let mut column_row_indexes = HashMap::new();
        for col in &self.columns {
            if col.id == primary_key_id {
                column_row_indexes.insert(col.id.clone(), primary_row_index.clone());
            } else if self.single_column_keys.contains(&col.id)
                && let Some(&col_idx) = self.column_index_map.get(&col.id)
                && let Some(map) = self.per_column_indexes.get(col_idx)
            {
                column_row_indexes.insert(col.id.clone(), map.clone());
            }
        }

        let ident = CodeListIdentification {
            short_name: self.short_name,
            long_name: self.long_name,
            version: self.version,
            canonical_uri: self.canonical_uri,
            canonical_version_uri: self.canonical_version_uri,
            location_uris: self.location_uris,
        };

        Ok(CodeListTable::new(
            ident,
            self.columns,
            self.column_index_map,
            keys_to_check,
            primary_key_id,
            self.rows,
            primary_row_index,
            column_row_indexes,
        ))
    }
}

fn unprefixed_attr<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str())
}
