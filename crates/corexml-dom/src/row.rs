//! Compact 28-byte flat preorder row representation mirroring CoreXml's `XmlDocument.Row`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use zeroize::Zeroize;

/// Sentinel node index indicating the absence of a parent or owner element.
pub(crate) const NO_NODE: u32 = u32::MAX;

/// Maximum prefix byte length representable in the lower 24 bits of `prefix_and_flags`.
pub(crate) const MAX_PREFIX_BYTE_LEN: usize = 0x00FF_FFFF;

/// Flag set on [`RowKind::Element`] rows that carry at least one non-declaration attribute.
pub(crate) const FLAG_HAS_ORDINARY_ATTRS: u8 = 1 << 0;

/// Flag set on [`RowKind::Element`] rows parsed from a self-closing tag (`<elem/>`).
pub(crate) const FLAG_IS_EMPTY_ELEMENT: u8 = 1 << 1;

/// Flag indicating this row's name/target slice lives in `XmlDocument::raw_utf8` instead of `text_arena`.
pub(crate) const FLAG_NAME_IN_RAW_UTF8: u8 = 1 << 2;

/// Flag indicating this row's value/text/URI slice lives in `XmlDocument::raw_utf8` instead of `text_arena`.
pub(crate) const FLAG_VALUE_IN_RAW_UTF8: u8 = 1 << 3;

/// 4-bit node tag stored in bits `28..=31` of [`Row::prefix_and_flags`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(crate) enum RowKind {
    Element = 1,
    Attribute = 2,
    NamespaceDecl = 3,
    Text = 4,
    CData = 5,
    Comment = 6,
    ProcessingInstruction = 7,
    Whitespace = 8,
}

impl RowKind {
    #[must_use]
    pub(crate) const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Element),
            2 => Some(Self::Attribute),
            3 => Some(Self::NamespaceDecl),
            4 => Some(Self::Text),
            5 => Some(Self::CData),
            6 => Some(Self::Comment),
            7 => Some(Self::ProcessingInstruction),
            8 => Some(Self::Whitespace),
            _ => None,
        }
    }
}

/// Flat 28-byte preorder arena row containing zero heap pointers or references.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub(crate) struct Row {
    /// `Element`: `'<'` offset in `raw_utf8`; `Attribute`/`NamespaceDecl`/`PI`: name/target
    /// offset in `text_arena`; `Text`/`CData`/`Comment`/`Whitespace`: value offset in `text_arena`.
    pub(crate) offset: u32,
    /// `Element`: raw UTF-8 subtree byte length in `raw_utf8`; others: value/data byte length
    /// in `text_arena`.
    pub(crate) length: u32,
    /// `Element`: parent row index (`NO_NODE` for root); `Attribute`/`NamespaceDecl`/`PI`:
    /// value/URI/data byte offset in `text_arena`; others: `0`.
    pub(crate) aux: u32,
    /// `Element`: exclusive preorder `subtree_end` row index; non-element rows: owner/parent
    /// element row index (`NO_NODE` for document-level comments/PIs).
    pub(crate) next: u32,
    /// `Element`: QName byte length in `raw_utf8` starting at `offset + 1`;
    /// `Attribute`/`NamespaceDecl`/`PI`: QName/target byte length in `text_arena`; others: `0`.
    pub(crate) name_len: u32,
    /// Index into `XmlDocument::namespaces` (`0=""`, `1=xml`, `2=xmlns`, `3+=document URIs`).
    pub(crate) namespace_id: u32,
    /// Bit-packed field: `[0..23]` prefix byte len, `[24..27]` flags, `[28..31]` [`RowKind`].
    pub(crate) prefix_and_flags: u32,
}

const _: () = assert!(std::mem::size_of::<Row>() == 28);

impl Row {
    /// Packs `kind`, 4-bit `flags`, and `prefix_byte_len` into a single `u32`.
    pub(crate) fn pack_prefix_and_flags(
        kind: RowKind,
        flags: u8,
        prefix_byte_len: usize,
    ) -> Result<u32, XmlProcessingError> {
        if prefix_byte_len > MAX_PREFIX_BYTE_LEN {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MaxNameLengthExceeded,
                "XML prefix byte length exceeds 24-bit row limit.",
            ));
        }
        let prefix_u32 = u32::try_from(prefix_byte_len).map_err(|_| {
            XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
        })?;
        let kind_bits = u32::from(kind as u8) << 28;
        let flag_bits = u32::from(flags & 0x0F) << 24;
        Ok(kind_bits | flag_bits | prefix_u32)
    }

    #[must_use]
    pub(crate) const fn kind(self) -> Option<RowKind> {
        let tag = (self.prefix_and_flags >> 28) as u8;
        RowKind::from_u8(tag)
    }

    #[must_use]
    pub(crate) const fn flags(self) -> u8 {
        ((self.prefix_and_flags >> 24) & 0x0F) as u8
    }

    #[must_use]
    pub(crate) const fn prefix_byte_len(self) -> usize {
        (self.prefix_and_flags & 0x00FF_FFFF) as usize
    }

    #[must_use]
    pub(crate) const fn has_ordinary_attrs(self) -> bool {
        (self.flags() & FLAG_HAS_ORDINARY_ATTRS) != 0
    }

    #[must_use]
    pub(crate) const fn is_empty_element(self) -> bool {
        (self.flags() & FLAG_IS_EMPTY_ELEMENT) != 0
    }

    #[must_use]
    pub(crate) const fn name_in_raw_utf8(self) -> bool {
        (self.flags() & FLAG_NAME_IN_RAW_UTF8) != 0
    }

    #[must_use]
    pub(crate) const fn value_in_raw_utf8(self) -> bool {
        (self.flags() & FLAG_VALUE_IN_RAW_UTF8) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_is_exactly_28_bytes_and_roundtrips_packed_fields() {
        assert_eq!(std::mem::size_of::<Row>(), 28);
        let packed = Row::pack_prefix_and_flags(
            RowKind::Element,
            FLAG_HAS_ORDINARY_ATTRS | FLAG_IS_EMPTY_ELEMENT,
            12,
        );
        assert!(packed.is_ok());
        let row = Row {
            offset: 0,
            length: 0,
            aux: NO_NODE,
            next: 1,
            name_len: 16,
            namespace_id: 3,
            prefix_and_flags: packed.unwrap_or(0),
        };
        assert_eq!(row.kind(), Some(RowKind::Element));
        assert!(row.has_ordinary_attrs());
        assert!(row.is_empty_element());
        assert_eq!(row.prefix_byte_len(), 12);
    }

    #[test]
    fn pack_rejects_prefix_exceeding_24_bits() {
        let res = Row::pack_prefix_and_flags(RowKind::Element, 0, MAX_PREFIX_BYTE_LEN + 1);
        assert_eq!(
            res.err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxNameLengthExceeded)
        );
    }
}
