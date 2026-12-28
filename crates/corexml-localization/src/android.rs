//! Minimal-diff Android resource XML editor (`strings.xml`) with binary AXML rejection and
//! Android escaping / `<xliff:g>` placeholder handling.

use corexml_core::ScrubbedBuf;
use corexml_trivia::{
    XmlSpanPatcher, XmlTriviaAttr, XmlTriviaDocument, XmlTriviaElement, XmlTriviaOptions,
};
use thiserror::Error;

use crate::resx::{attr_val, inner_text};

/// Little-endian magic header word identifying compiled binary Android AXML (`03 00 08 00`).
pub const AXML_MAGIC_HEADER: u32 = 0x0008_0003;
/// Standard Android `android:` namespace URI.
pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";
/// Standard Android `tools:` namespace URI.
pub const TOOLS_NS: &str = "http://schemas.android.com/tools";
/// Standard Android `app:` namespace URI.
pub const RES_AUTO_NS: &str = "http://schemas.android.com/apk/res-auto";
/// Standard XLIFF 1.2 namespace URI used by `<xliff:g>`.
pub const XLIFF_NS: &str = "urn:oasis:names:tc:xliff:document:1.2";

/// Error returned when compiled binary AXML or malformed Android resource XML is supplied.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct AndroidBinaryXmlError {
    /// Detected magic header word (equals [`AXML_MAGIC_HEADER`] for binary AXML).
    pub magic_header: Option<u32>,
    /// Human-readable message.
    pub message: String,
}

impl AndroidBinaryXmlError {
    fn axml(magic: u32) -> Self {
        Self {
            magic_header: Some(magic),
            message: format!(
                "Input is compiled binary Android AXML (magic header 0x{magic:08X}, bytes 03 00 08 00), not text XML."
            ),
        }
    }

    fn other(message: impl Into<String>) -> Self {
        Self {
            magic_header: None,
            message: message.into(),
        }
    }
}

/// Extracted `<xliff:g>` placeholder inside an Android `<string>` resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidXliffPlaceholder {
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@example`.
    pub example: Option<String>,
    /// Placeholder inner content (e.g., `"%1$s"`).
    pub content: String,
    /// Exact raw `<xliff:g ...>...</xliff:g>` XML slice.
    pub raw_xml: String,
}

/// Extracted Android `<string>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidStringEntry {
    /// Resource `@name`.
    pub name: String,
    /// Exact raw inner XML.
    pub raw_inner_xml: String,
    /// Unescaped plain string text.
    pub unescaped_text: String,
    /// `@translatable` flag (defaults to `true`).
    pub translatable: bool,
    /// `<xliff:g>` placeholders found in the entry.
    pub placeholders: Vec<AndroidXliffPlaceholder>,
    /// Underlying element index.
    pub element_index: usize,
}

/// Minimal-diff editor for Android `strings.xml` / resource XML files.
#[derive(Debug)]
pub struct AndroidResourceXmlEditor {
    doc: XmlTriviaDocument,
    edits: Vec<AndroidEdit>,
}

#[derive(Debug, Clone)]
enum AndroidEdit {
    ReplaceText {
        elem_idx: usize,
        text: String,
    },
    ReplaceInnerRaw {
        elem_idx: usize,
        xml: String,
    },
    SetAttr {
        elem_idx: usize,
        name: String,
        value: String,
    },
    InsertChild {
        elem_idx: usize,
        xml: String,
    },
    Remove {
        elem_idx: usize,
    },
}

impl AndroidResourceXmlEditor {
    /// Rejects compiled binary Android AXML (`0x0008_0003`, bytes `03 00 08 00`).
    pub fn reject_binary_axml(data: &[u8]) -> Result<(), AndroidBinaryXmlError> {
        let Some(head) = data.get(..4) else {
            return Ok(());
        };
        if let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
            (head.first(), head.get(1), head.get(2), head.get(3))
        {
            let word = u32::from_le_bytes([b0, b1, b2, b3]);
            if word == AXML_MAGIC_HEADER {
                return Err(AndroidBinaryXmlError::axml(word));
            }
        }
        Ok(())
    }

    /// Parses UTF-8 Android resource XML bytes strictly (binary AXML and DTDs rejected).
    pub fn parse_utf8(
        utf8_xml: &[u8],
        options: XmlTriviaOptions,
    ) -> Result<Self, AndroidBinaryXmlError> {
        Self::reject_binary_axml(utf8_xml)?;
        let doc = XmlTriviaDocument::parse(utf8_xml, options)
            .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
        Ok(Self {
            doc,
            edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Queued minimal-diff edit count.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// Enumerates all `<string>` entries beneath `<resources>`.
    #[must_use]
    pub fn strings(&self) -> Vec<AndroidStringEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        if root.local_name != "resources" {
            return out;
        }
        for &cid in &root.children {
            let Some(el) = self.doc.element(cid) else {
                continue;
            };
            if el.local_name != "string" {
                continue;
            }
            let name = attr_val(&self.doc, el, "name").unwrap_or_default();
            let translatable = !attr_val(&self.doc, el, "translatable")
                .is_some_and(|v| v.eq_ignore_ascii_case("false"));
            let raw_inner_xml = inner_text(&self.doc, el);
            let mut placeholders = Vec::new();
            for &pid in &el.children {
                if let Some(pel) = self.doc.element(pid)
                    && pel.local_name == "g"
                {
                    let raw_xml = std::str::from_utf8(self.doc.slice(pel.full_span).unwrap_or(&[]))
                        .unwrap_or("")
                        .to_owned();
                    placeholders.push(AndroidXliffPlaceholder {
                        id: attr_val(&self.doc, pel, "id"),
                        example: attr_val(&self.doc, pel, "example"),
                        content: inner_text(&self.doc, pel),
                        raw_xml,
                    });
                }
            }
            out.push(AndroidStringEntry {
                name,
                unescaped_text: Self::unescape_android_string(&raw_inner_xml),
                raw_inner_xml,
                translatable,
                placeholders,
                element_index: cid,
            });
        }
        out
    }

    /// Returns attributes on `elem` whose QName starts with `{prefix}:`.
    #[must_use]
    pub fn get_attributes_by_prefix<'a>(
        elem: &'a XmlTriviaElement,
        prefix: &str,
    ) -> Vec<&'a XmlTriviaAttr> {
        let pfx = format!("{prefix}:");
        elem.attributes
            .iter()
            .filter(|a| a.name.starts_with(&pfx))
            .collect()
    }

    /// Escapes apostrophes, quotes, leading `@`/`?`, newlines, tabs, and backslashes per Android
    /// resource string rules.
    #[must_use]
    pub fn escape_android_string(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for (idx, ch) in text.chars().enumerate() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '@' | '?' if idx == 0 => {
                    out.push('\\');
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
        out
    }

    /// Unescapes Android escape sequences (`\'`, `\"`, `\n`, `\t`, `\\`, `\@`, `\?`).
    #[must_use]
    pub fn unescape_android_string(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(esc) => out.push(esc),
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    /// Updates an existing `<string name="...">` value with optional Android escaping.
    pub fn set_string(
        &mut self,
        name: &str,
        text: &str,
        escape: bool,
        translatable: Option<bool>,
    ) -> Result<&mut Self, AndroidBinaryXmlError> {
        let Some(entry) = self.strings().into_iter().find(|s| s.name == name) else {
            return Err(AndroidBinaryXmlError::other(format!(
                "Android <string name='{name}'> not found."
            )));
        };
        let body = if escape {
            Self::escape_android_string(text)
        } else {
            text.to_owned()
        };
        if let Some(t) = translatable {
            self.edits.push(AndroidEdit::SetAttr {
                elem_idx: entry.element_index,
                name: "translatable".to_owned(),
                value: if t { "true" } else { "false" }.to_owned(),
            });
        }
        self.edits.push(AndroidEdit::ReplaceText {
            elem_idx: entry.element_index,
            text: body,
        });
        Ok(self)
    }

    /// Updates an existing `<string>` with validated DTD-free raw inner XML (preserving `<xliff:g>`).
    pub fn set_string_with_placeholders(
        &mut self,
        name: &str,
        raw_inner_xml: &str,
        translatable: Option<bool>,
    ) -> Result<&mut Self, AndroidBinaryXmlError> {
        let Some(entry) = self.strings().into_iter().find(|s| s.name == name) else {
            return Err(AndroidBinaryXmlError::other(format!(
                "Android <string name='{name}'> not found."
            )));
        };
        if let Some(t) = translatable {
            self.edits.push(AndroidEdit::SetAttr {
                elem_idx: entry.element_index,
                name: "translatable".to_owned(),
                value: if t { "true" } else { "false" }.to_owned(),
            });
        }
        self.edits.push(AndroidEdit::ReplaceInnerRaw {
            elem_idx: entry.element_index,
            xml: raw_inner_xml.to_owned(),
        });
        Ok(self)
    }

    /// Adds a `<string>` entry beneath `<resources>`.
    pub fn add_string(
        &mut self,
        name: &str,
        text: &str,
        translatable: bool,
        escape: bool,
    ) -> Result<&mut Self, AndroidBinaryXmlError> {
        let body = if escape {
            Self::escape_android_string(text)
        } else {
            text.to_owned()
        };
        let t_attr = if translatable {
            ""
        } else {
            " translatable=\"false\""
        };
        let snippet = format!(
            "<string name=\"{}\"{t_attr}>{}</string>",
            escape_xml(name),
            escape_xml(&body)
        );
        self.edits.push(AndroidEdit::InsertChild {
            elem_idx: self.doc.root_index(),
            xml: snippet,
        });
        Ok(self)
    }

    /// Removes matching `<string name="...">` entries.
    pub fn remove_string(&mut self, name: &str) -> Result<&mut Self, AndroidBinaryXmlError> {
        let ids: Vec<usize> = self
            .strings()
            .into_iter()
            .filter(|s| s.name == name)
            .map(|s| s.element_index)
            .collect();
        for elem_idx in ids {
            self.edits.push(AndroidEdit::Remove { elem_idx });
        }
        Ok(self)
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, AndroidBinaryXmlError> {
        let mut patcher = XmlSpanPatcher::new(&self.doc);
        for edit in &self.edits {
            match edit {
                AndroidEdit::ReplaceText { elem_idx, text } => {
                    patcher
                        .replace_element_text(*elem_idx, text)
                        .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
                }
                AndroidEdit::ReplaceInnerRaw { elem_idx, xml } => {
                    patcher
                        .replace_element_inner_raw_xml(*elem_idx, xml)
                        .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
                }
                AndroidEdit::SetAttr {
                    elem_idx,
                    name,
                    value,
                } => {
                    patcher
                        .set_attribute(*elem_idx, name, value)
                        .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
                }
                AndroidEdit::InsertChild { elem_idx, xml } => {
                    patcher
                        .insert_child_xml(*elem_idx, xml)
                        .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
                }
                AndroidEdit::Remove { elem_idx } => {
                    patcher
                        .remove_element(*elem_idx)
                        .map_err(|e| AndroidBinaryXmlError::other(e.code))?;
                }
            }
        }
        patcher
            .apply()
            .map_err(|e| AndroidBinaryXmlError::other(e.code))
    }
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}
