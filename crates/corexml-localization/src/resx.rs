//! Fail-closed, zero-reflection `.resx` safe reader and minimal-diff writer.

use std::path::PathBuf;

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_trivia::{
    TriviaFailureKind, XmlSpanPatcher, XmlTriviaDocument, XmlTriviaElement, XmlTriviaOptions,
};
use thiserror::Error;

use crate::containment::try_validate_file_ref_path;

const RESX_MIME_TYPE: &str = "text/microsoft-resx";
const BINARY_MIME_TYPE: &str = "application/x-microsoft.net.object.binary.base64";
const SOAP_MIME_TYPE: &str = "application/x-microsoft.net.object.soap.base64";
const BYTE_ARRAY_MIME_TYPE: &str = "application/x-microsoft.net.object.bytearray.base64";
const FILE_REF_TYPE_NAME: &str = "System.Resources.ResXFileRef";

const ALLOWED_PRIMITIVE_TYPES: &[&str] = &[
    "System.String",
    "System.Boolean",
    "System.Byte",
    "System.SByte",
    "System.Int16",
    "System.UInt16",
    "System.Int32",
    "System.UInt32",
    "System.Int64",
    "System.UInt64",
    "System.Single",
    "System.Double",
    "System.Decimal",
    "System.Char",
    "System.Guid",
    "System.TimeSpan",
    "System.DateTime",
    "System.DateTimeOffset",
];

const ALLOWED_PRIMITIVE_ASSEMBLIES: &[&str] =
    &["mscorlib", "System.Private.CoreLib", "System.Runtime"];

/// Safe entry kinds permitted by [`ResxSafeReader`] and [`ResxSafeWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResxEntryKind {
    /// Plain string entry.
    Text,
    /// Repository-contained `System.Resources.ResXFileRef` entry.
    FileRef,
    /// Allowlisted primitive entry (zero `TypeConverter` deserialization).
    Primitive,
}

/// Parsed `System.Resources.ResXFileRef` (`relativePath;targetType;encoding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResxFileRef {
    /// Normalized contained relative path.
    pub relative_path: String,
    /// Optional target type string.
    pub target_type: Option<String>,
    /// Optional encoding name.
    pub encoding_name: Option<String>,
}

/// Validated safe `.resx` `<data>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResxEntry {
    /// Entry `@name`.
    pub name: String,
    /// Validated entry kind.
    pub kind: ResxEntryKind,
    /// Entry `<value>` text.
    pub value: String,
    /// Optional `<comment>` text.
    pub comment: Option<String>,
    /// Optional allowlisted `@type` string.
    pub type_name: Option<String>,
    /// Parsed `ResXFileRef` when `kind == ResxEntryKind::FileRef`.
    pub file_ref: Option<ResxFileRef>,
    /// Whether `xml:space="preserve"` should be emitted.
    pub preserve_whitespace: bool,
}

/// Security failure classification emitted by `.resx` parsing and writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResxSecurityFailureKind {
    /// Prohibited or unknown `mimetype` (binary, soap, bytearray, etc.).
    UnsafeMimeType,
    /// Non-allowlisted `@type` or assembly name.
    UnsafeType,
    /// Traversal, absolute, URI scheme, or symlink `ResXFileRef` path.
    UnsafeFileRefPath,
    /// DTD declaration prohibited in `.resx`.
    DtdProhibited,
    /// Invalid `.resx` header value.
    InvalidHeader,
    /// Malformed `.resx` root or entry.
    MalformedEntry,
}

/// Error returned by [`ResxSafeReader`] and [`ResxSafeWriter`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{failure_kind:?}] {message}")]
pub struct ResxSecurityError {
    /// Specific failure kind.
    pub failure_kind: ResxSecurityFailureKind,
    /// Entry name if applicable.
    pub entry_name: Option<String>,
    /// Offending mimetype, type, or path value.
    pub value_or_type: Option<String>,
    /// Human-readable message.
    pub message: String,
}

impl ResxSecurityError {
    /// Constructs a new [`ResxSecurityError`].
    #[must_use]
    pub fn new(
        failure_kind: ResxSecurityFailureKind,
        entry_name: Option<String>,
        value_or_type: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            failure_kind,
            entry_name,
            value_or_type,
            message: message.into(),
        }
    }
}

/// Bounded options for [`ResxSafeReader`] and [`ResxSafeWriter::update_entry_minimal_diff`].
#[derive(Debug, Clone)]
pub struct ResxReaderOptions {
    /// Optional repository root confining `ResXFileRef` entries.
    pub repository_root: Option<PathBuf>,
    /// Reject symlinks along `ResXFileRef` paths (default `true`).
    pub check_filesystem_symlinks: bool,
    /// Allow contained `ResXFileRef` entries (default `true`).
    pub allow_file_refs: bool,
    /// Allow allowlisted primitive entries (default `true`).
    pub allow_primitives: bool,
    /// Underlying [`XmlTriviaOptions`] (DTDs remain permanently disabled).
    pub xml_options: XmlTriviaOptions,
}

impl Default for ResxReaderOptions {
    fn default() -> Self {
        Self {
            repository_root: None,
            check_filesystem_symlinks: true,
            allow_file_refs: true,
            allow_primitives: true,
            xml_options: XmlTriviaOptions::default(),
        }
    }
}

/// Fail-closed, zero-reflection `.resx` reader.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResxSafeReader;

impl ResxSafeReader {
    /// Parses UTF-8 `.resx` bytes into validated safe entries.
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &ResxReaderOptions,
    ) -> Result<Vec<ResxEntry>, ResxSecurityError> {
        let doc = XmlTriviaDocument::parse(utf8_xml, options.xml_options).map_err(|err| {
            if err.kind == TriviaFailureKind::DtdProhibited {
                ResxSecurityError::new(
                    ResxSecurityFailureKind::DtdProhibited,
                    None,
                    None,
                    "DTD declarations are prohibited in .resx files.",
                )
            } else {
                ResxSecurityError::new(
                    ResxSecurityFailureKind::MalformedEntry,
                    None,
                    None,
                    "Malformed .resx XML document.",
                )
            }
        })?;
        Self::read_document(&doc, options)
    }

    /// Validates and extracts safe entries from an already-parsed [`XmlTriviaDocument`].
    pub fn read_document(
        document: &XmlTriviaDocument,
        options: &ResxReaderOptions,
    ) -> Result<Vec<ResxEntry>, ResxSecurityError> {
        let Some(root) = document.root() else {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                None,
                None,
                "Missing .resx <root> element.",
            ));
        };
        if root.local_name != "root" {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                None,
                Some(root.qname.clone()),
                format!("Expected .resx root <root>, found <{}>.", root.qname),
            ));
        }

        let mut entries = Vec::new();
        for &cid in &root.children {
            let Some(child) = document.element(cid) else {
                continue;
            };
            match child.local_name.as_str() {
                "resheader" => validate_header(document, child)?,
                "metadata" => {
                    let name = attr_val(document, child, "name");
                    Self::ensure_safe_mime_type(
                        name.as_deref(),
                        attr_val(document, child, "mimetype").as_deref(),
                    )?;
                    let kind = validate_type_attribute(
                        name.as_deref(),
                        attr_val(document, child, "type").as_deref(),
                        options,
                    )?;
                    if kind == ResxEntryKind::FileRef {
                        let value = document
                            .find_child(child.index, "value")
                            .map(|v| inner_text(document, v))
                            .unwrap_or_default();
                        let _ = Self::parse_and_validate_file_ref(
                            name.as_deref(),
                            &value,
                            options.repository_root.as_deref(),
                            options.check_filesystem_symlinks,
                        )?;
                    }
                }
                "data" => entries.push(parse_entry(document, child, options)?),
                _ => {}
            }
        }
        Ok(entries)
    }

    /// Ensures `mimetype` is absent/empty; permanently rejects binary, SOAP, bytearray, and
    /// any unknown serialized-object mimetypes.
    pub fn ensure_safe_mime_type(
        entry_name: Option<&str>,
        mime_type: Option<&str>,
    ) -> Result<(), ResxSecurityError> {
        let Some(raw) = mime_type else {
            return Ok(());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case(BINARY_MIME_TYPE)
            || trimmed.eq_ignore_ascii_case(SOAP_MIME_TYPE)
            || trimmed.eq_ignore_ascii_case(BYTE_ARRAY_MIME_TYPE)
        {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::UnsafeMimeType,
                entry_name.map(str::to_owned),
                Some(trimmed.to_owned()),
                format!(
                    "Prohibited .resx mimetype '{trimmed}'. Object deserialization is permanently disabled."
                ),
            ));
        }
        Err(ResxSecurityError::new(
            ResxSecurityFailureKind::UnsafeMimeType,
            entry_name.map(str::to_owned),
            Some(trimmed.to_owned()),
            format!("Disallowed .resx mimetype '{trimmed}'."),
        ))
    }

    /// Parses and validates a `ResXFileRef` value (`path;targetType;encoding`).
    pub fn parse_and_validate_file_ref(
        entry_name: Option<&str>,
        raw_value: &str,
        repository_root: Option<&std::path::Path>,
        check_filesystem_symlinks: bool,
    ) -> Result<ResxFileRef, ResxSecurityError> {
        let mut parts = raw_value.splitn(3, ';');
        let raw_path = parts.next().unwrap_or("").trim();
        let target_type = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let encoding_name = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let normalized =
            try_validate_file_ref_path(raw_path, repository_root, check_filesystem_symlinks)
                .map_err(|msg| {
                    ResxSecurityError::new(
                        ResxSecurityFailureKind::UnsafeFileRefPath,
                        entry_name.map(str::to_owned),
                        Some(raw_path.to_owned()),
                        msg,
                    )
                })?;
        Ok(ResxFileRef {
            relative_path: normalized,
            target_type,
            encoding_name,
        })
    }
}

/// Safe `.resx` serializer and minimal-diff updater.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResxSafeWriter;

impl ResxSafeWriter {
    /// Writes validated safe `.resx` entries to UTF-8 XML inside a zero-on-drop [`ScrubbedBuf`].
    pub fn write_utf8(
        entries: &[ResxEntry],
        repository_root: Option<&std::path::Path>,
        check_filesystem_symlinks: bool,
    ) -> Result<ScrubbedBuf, ResxSecurityError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let we = |e: corexml_core::XmlProcessingError| {
            ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                None,
                None,
                e.message,
            )
        };
        w.write_start_element("root").map_err(we)?;
        write_resheader(&mut w, "resmimetype", RESX_MIME_TYPE).map_err(we)?;
        write_resheader(&mut w, "version", "2.0").map_err(we)?;

        for entry in entries {
            if entry.kind == ResxEntryKind::FileRef {
                let _ = ResxSafeReader::parse_and_validate_file_ref(
                    Some(&entry.name),
                    &entry.value,
                    repository_root,
                    check_filesystem_symlinks,
                )?;
            }
            if entry.kind == ResxEntryKind::Primitive {
                let _ = validate_type_attribute(
                    Some(&entry.name),
                    entry.type_name.as_deref(),
                    &ResxReaderOptions::default(),
                )?;
            }
            w.write_start_element("data").map_err(we)?;
            w.write_attribute("name", &entry.name).map_err(we)?;
            if let Some(ref ty) = entry.type_name {
                w.write_attribute("type", ty).map_err(we)?;
            }
            if entry.preserve_whitespace {
                w.write_attribute("xml:space", "preserve").map_err(we)?;
            }
            w.write_start_element("value").map_err(we)?;
            w.write_text(&entry.value).map_err(we)?;
            w.write_end_element().map_err(we)?;
            if let Some(ref comment) = entry.comment {
                w.write_start_element("comment").map_err(we)?;
                w.write_text(comment).map_err(we)?;
                w.write_end_element().map_err(we)?;
            }
            w.write_end_element().map_err(we)?;
        }
        w.write_end_element().map_err(we)?;
        w.finish().map_err(we)
    }

    /// Updates a single `<data name="...">` entry in place preserving untouched bytes verbatim.
    pub fn update_entry_minimal_diff(
        existing_utf8_resx: &[u8],
        name: &str,
        value: &str,
        comment: Option<&str>,
        options: &ResxReaderOptions,
    ) -> Result<ScrubbedBuf, ResxSecurityError> {
        let doc =
            XmlTriviaDocument::parse(existing_utf8_resx, options.xml_options).map_err(|err| {
                if err.kind == TriviaFailureKind::DtdProhibited {
                    ResxSecurityError::new(
                        ResxSecurityFailureKind::DtdProhibited,
                        None,
                        None,
                        "DTD declarations are prohibited in .resx files.",
                    )
                } else {
                    ResxSecurityError::new(
                        ResxSecurityFailureKind::MalformedEntry,
                        None,
                        None,
                        "Malformed .resx XML document.",
                    )
                }
            })?;
        // Validate existing file fail-closed before editing.
        let _ = ResxSafeReader::read_document(&doc, options)?;

        let Some(root) = doc.root() else {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                None,
                None,
                "Missing .resx <root>.",
            ));
        };
        let mut patcher = XmlSpanPatcher::new(&doc);
        let found = root.children.iter().copied().find(|&cid| {
            doc.element(cid).is_some_and(|e| {
                e.local_name == "data" && attr_val(&doc, e, "name").as_deref() == Some(name)
            })
        });

        let te = |e: corexml_trivia::TriviaError| {
            ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                Some(name.to_owned()),
                None,
                e.code,
            )
        };
        let invalid_char = |_| {
            ResxSecurityError::new(
                ResxSecurityFailureKind::MalformedEntry,
                Some(name.to_owned()),
                None,
                "RESX_XML_ILLEGAL_CHAR",
            )
        };
        if let Some(data_idx) = found {
            if let Some(val_el) = doc.find_child(data_idx, "value") {
                patcher
                    .replace_element_text(val_el.index, value)
                    .map_err(te)?;
            } else {
                let esc_val = corexml_core::escape_xml_text(value).map_err(invalid_char)?;
                patcher
                    .insert_child_xml(data_idx, &format!("<value>{esc_val}</value>"))
                    .map_err(te)?;
            }
            if let Some(c) = comment {
                if let Some(cel) = doc.find_child(data_idx, "comment") {
                    patcher.replace_element_text(cel.index, c).map_err(te)?;
                } else {
                    let esc_c = corexml_core::escape_xml_text(c).map_err(invalid_char)?;
                    patcher
                        .insert_child_xml(data_idx, &format!("<comment>{esc_c}</comment>"))
                        .map_err(te)?;
                }
            }
        } else {
            let cxml = match comment {
                Some(c) => {
                    let esc_c = corexml_core::escape_xml_text(c).map_err(invalid_char)?;
                    format!("<comment>{esc_c}</comment>")
                }
                None => String::new(),
            };
            let esc_name = corexml_core::escape_xml_attr(name).map_err(invalid_char)?;
            let esc_val = corexml_core::escape_xml_text(value).map_err(invalid_char)?;
            let snippet = format!(
                "<data name=\"{esc_name}\" xml:space=\"preserve\"><value>{esc_val}</value>{cxml}</data>"
            );
            patcher.insert_child_xml(root.index, &snippet).map_err(te)?;
        }
        patcher.apply().map_err(te)
    }
}

fn validate_header(
    doc: &XmlTriviaDocument,
    header: &XmlTriviaElement,
) -> Result<(), ResxSecurityError> {
    let name = attr_val(doc, header, "name");
    if name
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case("resmimetype"))
    {
        let val = doc
            .find_child(header.index, "value")
            .map(|v| inner_text(doc, v))
            .unwrap_or_default();
        if !val.trim().eq_ignore_ascii_case(RESX_MIME_TYPE) {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::InvalidHeader,
                name,
                Some(val),
                "Invalid resmimetype header in .resx file.",
            ));
        }
    }
    Ok(())
}

fn parse_entry(
    doc: &XmlTriviaDocument,
    data: &XmlTriviaElement,
    options: &ResxReaderOptions,
) -> Result<ResxEntry, ResxSecurityError> {
    let name = attr_val(doc, data, "name").unwrap_or_default();
    if name.is_empty() {
        return Err(ResxSecurityError::new(
            ResxSecurityFailureKind::MalformedEntry,
            None,
            None,
            ".resx <data> element is missing @name.",
        ));
    }
    ResxSafeReader::ensure_safe_mime_type(Some(&name), attr_val(doc, data, "mimetype").as_deref())?;
    let type_name = attr_val(doc, data, "type");
    let kind = validate_type_attribute(Some(&name), type_name.as_deref(), options)?;
    let value = doc
        .find_child(data.index, "value")
        .map(|v| inner_text(doc, v))
        .unwrap_or_default();
    let comment = doc
        .find_child(data.index, "comment")
        .map(|c| inner_text(doc, c));
    let preserve_whitespace =
        attr_val(doc, data, "xml:space").is_none_or(|s| s.eq_ignore_ascii_case("preserve"));
    let file_ref = if kind == ResxEntryKind::FileRef {
        Some(ResxSafeReader::parse_and_validate_file_ref(
            Some(&name),
            &value,
            options.repository_root.as_deref(),
            options.check_filesystem_symlinks,
        )?)
    } else {
        None
    };
    Ok(ResxEntry {
        name,
        kind,
        value,
        comment,
        type_name,
        file_ref,
        preserve_whitespace,
    })
}

fn validate_type_attribute(
    entry_name: Option<&str>,
    type_attr: Option<&str>,
    options: &ResxReaderOptions,
) -> Result<ResxEntryKind, ResxSecurityError> {
    let Some(raw) = type_attr else {
        return Ok(ResxEntryKind::Text);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ResxEntryKind::Text);
    }
    let (type_name, assembly_opt) = match trimmed.split_once(',') {
        Some((t, rest)) => (t.trim(), Some(rest.trim())),
        None => (trimmed, None),
    };
    if type_name == FILE_REF_TYPE_NAME {
        if !options.allow_file_refs {
            return Err(ResxSecurityError::new(
                ResxSecurityFailureKind::UnsafeType,
                entry_name.map(str::to_owned),
                Some(trimmed.to_owned()),
                "ResXFileRef entries are disabled by options.",
            ));
        }
        return Ok(ResxEntryKind::FileRef);
    }
    let assembly_ok = assembly_opt.is_none_or(|asm| {
        let simple = asm.split(',').next().unwrap_or("").trim();
        ALLOWED_PRIMITIVE_ASSEMBLIES
            .iter()
            .any(|a| a.eq_ignore_ascii_case(simple))
    });
    if options.allow_primitives && assembly_ok && ALLOWED_PRIMITIVE_TYPES.contains(&type_name) {
        return Ok(ResxEntryKind::Primitive);
    }
    Err(ResxSecurityError::new(
        ResxSecurityFailureKind::UnsafeType,
        entry_name.map(str::to_owned),
        Some(trimmed.to_owned()),
        format!(
            "Disallowed .resx type '{trimmed}'. Arbitrary TypeConverter deserialization is disabled."
        ),
    ))
}

fn write_resheader(
    w: &mut Utf8XmlWriter,
    name: &str,
    value: &str,
) -> Result<(), corexml_core::XmlProcessingError> {
    w.write_start_element("resheader")?;
    w.write_attribute("name", name)?;
    w.write_start_element("value")?;
    w.write_text(value)?;
    w.write_end_element()?;
    w.write_end_element()
}

pub(crate) fn attr_val(
    doc: &XmlTriviaDocument,
    el: &XmlTriviaElement,
    name: &str,
) -> Option<String> {
    let a = el.attributes.iter().find(|at| at.name == name)?;
    std::str::from_utf8(doc.slice(a.value_span)?)
        .ok()
        .map(str::to_owned)
}

pub(crate) fn inner_text(doc: &XmlTriviaDocument, el: &XmlTriviaElement) -> String {
    let Some(span) = el.content_span else {
        return String::new();
    };
    std::str::from_utf8(doc.slice(span).unwrap_or(&[]))
        .unwrap_or("")
        .to_owned()
}
