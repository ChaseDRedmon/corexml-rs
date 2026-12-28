//! Immutable OASIS genericode 1.0 code-list table models and indexed lookups.

use std::collections::{HashMap, HashSet};

/// Specifies whether a genericode column is required or optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeListColumnUse {
    /// Optional column.
    Optional,
    /// Required column.
    Required,
}

/// Identification metadata extracted from a genericode `<Identification>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeListIdentification {
    /// Short name of the code list, if present.
    pub short_name: Option<String>,
    /// Long name of the code list, if present.
    pub long_name: Option<String>,
    /// Version identifier, if present.
    pub version: Option<String>,
    /// Canonical URI, if present.
    pub canonical_uri: Option<String>,
    /// Canonical version URI, if present.
    pub canonical_version_uri: Option<String>,
    /// Declared location URIs.
    pub location_uris: Vec<String>,
}

/// Metadata describing a single column in a genericode [`CodeListTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeListColumn {
    /// Unique column identifier (`Id`).
    pub id: String,
    /// Whether the column is required or optional.
    pub use_kind: CodeListColumnUse,
    /// Column short name, if present.
    pub short_name: Option<String>,
    /// Column long name, if present.
    pub long_name: Option<String>,
    /// Declared datatype name, if present.
    pub data_type: Option<String>,
    /// Declared datatype library URI, if present.
    pub data_type_library: Option<String>,
    /// Declared language tag, if present.
    pub language: Option<String>,
}

/// Immutable row in a [`CodeListTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeListRow {
    index: usize,
    values: Vec<Option<String>>,
}

impl CodeListRow {
    pub(crate) fn new(index: usize, values: Vec<Option<String>>) -> Self {
        Self { index, values }
    }

    /// Returns the zero-based row index within the owning table.
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Returns the column-aligned cell values for this row.
    #[must_use]
    pub fn values(&self) -> &[Option<String>] {
        &self.values
    }

    pub(crate) fn value_at(&self, col_index: usize) -> Option<&str> {
        self.values.get(col_index).and_then(Option::as_deref)
    }
}

/// Immutable OASIS genericode 1.0 code-list table with O(1) primary-key and keyed-column indexes.
#[derive(Debug, Clone)]
pub struct CodeListTable {
    identification: CodeListIdentification,
    columns: Vec<CodeListColumn>,
    column_indexes: HashMap<String, usize>,
    key_column_ids: Vec<String>,
    primary_key_column_id: String,
    rows: Vec<CodeListRow>,
    primary_codes: HashSet<String>,
    primary_row_index: HashMap<String, usize>,
    column_row_indexes: HashMap<String, HashMap<String, usize>>,
}

impl CodeListTable {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        identification: CodeListIdentification,
        columns: Vec<CodeListColumn>,
        column_indexes: HashMap<String, usize>,
        key_column_ids: Vec<String>,
        primary_key_column_id: String,
        rows: Vec<CodeListRow>,
        primary_row_index: HashMap<String, usize>,
        column_row_indexes: HashMap<String, HashMap<String, usize>>,
    ) -> Self {
        let primary_codes = primary_row_index.keys().cloned().collect();
        Self {
            identification,
            columns,
            column_indexes,
            key_column_ids,
            primary_key_column_id,
            rows,
            primary_codes,
            primary_row_index,
            column_row_indexes,
        }
    }

    /// Returns identification metadata for this code list.
    #[must_use]
    pub const fn identification(&self) -> &CodeListIdentification {
        &self.identification
    }

    /// Returns ordered column definitions.
    #[must_use]
    pub fn columns(&self) -> &[CodeListColumn] {
        &self.columns
    }

    /// Returns column identifiers declared in single-column keys.
    #[must_use]
    pub fn key_column_ids(&self) -> &[String] {
        &self.key_column_ids
    }

    /// Returns the primary key column identifier indexed for default lookups.
    #[must_use]
    pub fn primary_key_column_id(&self) -> &str {
        &self.primary_key_column_id
    }

    /// Returns the number of rows in the table.
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns the immutable slice of rows.
    #[must_use]
    pub fn rows(&self) -> &[CodeListRow] {
        &self.rows
    }

    /// Returns the zero-based column index for `column_id`, if declared.
    #[must_use]
    pub fn column_index(&self, column_id: &str) -> Option<usize> {
        self.column_indexes.get(column_id).copied()
    }

    /// Looks up a cell value by column identifier on `row`.
    #[must_use]
    pub fn row_value<'a>(&self, row: &'a CodeListRow, column_id: &str) -> Option<&'a str> {
        let idx = self.column_index(column_id)?;
        row.value_at(idx)
    }

    /// Returns `true` when the primary key index contains `code`.
    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.primary_codes.contains(code)
    }

    /// Returns the row whose primary key equals `code`, if present.
    #[must_use]
    pub fn get_row(&self, code: &str) -> Option<&CodeListRow> {
        let idx = self.primary_row_index.get(code).copied()?;
        self.rows.get(idx)
    }

    /// Returns `true` when the indexed key column `column_id` contains `value`.
    #[must_use]
    pub fn contains_code_in_column(&self, column_id: &str, value: &str) -> bool {
        self.column_row_indexes
            .get(column_id)
            .is_some_and(|map| map.contains_key(value))
    }

    /// Returns the row whose indexed key column `column_id` matches `value`, if present.
    #[must_use]
    pub fn get_row_by_column(&self, column_id: &str, value: &str) -> Option<&CodeListRow> {
        let idx = self
            .column_row_indexes
            .get(column_id)
            .and_then(|map| map.get(value))
            .copied()?;
        self.rows.get(idx)
    }
}
