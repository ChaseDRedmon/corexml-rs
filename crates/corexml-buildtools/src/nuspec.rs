//! Minimal-diff `.nuspec` editor supporting `2013/05` namespaced and unnamespaced packages.

use corexml_core::ScrubbedBuf;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};

use crate::containment::{BuildPathContainmentPolicy, BuildPathValidationResult};
use crate::msbuild::{BuildXmlError, attr_value, escape_attr, escape_text, inner_text};

/// Normative NuSpec 2013/05 XML namespace URI.
pub const NUSPEC_201305_NS: &str = "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd";

/// Extracted `<file>` entry inside a `.nuspec` `<files>` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NuspecFileEntry {
    /// `@src` path or glob pattern.
    pub src: String,
    /// Optional `@target`.
    pub target: Option<String>,
    /// Optional `@exclude`.
    pub exclude: Option<String>,
    /// Element index inside [`XmlTriviaDocument`].
    pub element_index: usize,
}

/// Minimal-diff editor for NuGet `.nuspec` manifests.
#[derive(Debug)]
pub struct NuspecDocument {
    doc: XmlTriviaDocument,
    namespace_uri: String,
    edits: Vec<NuspecEdit>,
}

#[derive(Debug, Clone)]
enum NuspecEdit {
    ReplaceText { elem_idx: usize, text: String },
    InsertChild { elem_idx: usize, xml: String },
    Remove { elem_idx: usize },
}

impl NuspecDocument {
    /// Parses UTF-8 `.nuspec` XML bytes strictly (DTDs refused).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, BuildXmlError> {
        let doc =
            XmlTriviaDocument::parse(utf8_xml, options).map_err(BuildXmlError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(BuildXmlError::new("NUSPEC_EMPTY", "Missing root element."));
        };
        if root.local_name != "package" {
            return Err(BuildXmlError::new(
                "NUSPEC_INVALID_ROOT",
                format!("Expected <package>, found <{}>.", root.local_name),
            ));
        }
        let namespace_uri = attr_value(&doc, root, "xmlns").unwrap_or_default();
        Ok(Self {
            doc,
            namespace_uri,
            edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Detected root default namespace URI (empty when unnamespaced).
    #[must_use]
    pub fn namespace_uri(&self) -> &str {
        &self.namespace_uri
    }

    /// Number of queued minimal-diff edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// Package `<id>` text, if present.
    #[must_use]
    pub fn id(&self) -> Option<String> {
        self.metadata_value("id")
    }

    /// Package `<version>` text, if present.
    #[must_use]
    pub fn version(&self) -> Option<String> {
        self.metadata_value("version")
    }

    /// Package `<authors>` text, if present.
    #[must_use]
    pub fn authors(&self) -> Option<String> {
        self.metadata_value("authors")
    }

    /// Package `<description>` text, if present.
    #[must_use]
    pub fn description(&self) -> Option<String> {
        self.metadata_value("description")
    }

    /// Enumerates all `<files>/<file>` entries.
    #[must_use]
    pub fn files(&self) -> Vec<NuspecFileEntry> {
        let mut out = Vec::new();
        let Some(files_el) = self.doc.find_child(self.doc.root_index(), "files") else {
            return out;
        };
        for &cid in &files_el.children {
            if let Some(f) = self.doc.element(cid)
                && f.local_name == "file"
            {
                out.push(NuspecFileEntry {
                    src: attr_value(&self.doc, f, "src").unwrap_or_default(),
                    target: attr_value(&self.doc, f, "target"),
                    exclude: attr_value(&self.doc, f, "exclude"),
                    element_index: cid,
                });
            }
        }
        out
    }

    /// Updates `<metadata>/<version>`.
    pub fn set_version(&mut self, version: &str) -> Result<&mut Self, BuildXmlError> {
        self.set_metadata_value("version", version)
    }

    /// Updates `<metadata>/<description>`.
    pub fn set_description(&mut self, description: &str) -> Result<&mut Self, BuildXmlError> {
        self.set_metadata_value("description", description)
    }

    /// Updates or inserts a direct child under `<metadata>`.
    pub fn set_metadata_value(
        &mut self,
        element_name: &str,
        value: &str,
    ) -> Result<&mut Self, BuildXmlError> {
        let Some(meta) = self.doc.find_child(self.doc.root_index(), "metadata") else {
            return Err(BuildXmlError::new(
                "NUSPEC_MISSING_METADATA",
                "NuSpec document is missing <metadata>.",
            ));
        };
        if !corexml_core::is_valid_xml_name(element_name, corexml_core::Xml10Edition::Fifth) {
            return Err(BuildXmlError::new(
                "NUSPEC_INVALID_ELEMENT_NAME",
                "Invalid XML element name for NuSpec metadata.",
            ));
        }
        if let Some(existing) = self.doc.find_child(meta.index, element_name) {
            self.edits.push(NuspecEdit::ReplaceText {
                elem_idx: existing.index,
                text: value.to_owned(),
            });
        } else {
            self.edits.push(NuspecEdit::InsertChild {
                elem_idx: meta.index,
                xml: format!("<{element_name}>{}</{element_name}>", escape_text(value)?),
            });
        }
        Ok(self)
    }

    /// Adds a `<file src="..." target="..."/>` entry, optionally checking glob containment.
    pub fn add_file(
        &mut self,
        src: &str,
        target: &str,
        exclude: Option<&str>,
        containment: Option<&BuildPathContainmentPolicy>,
        nuspec_relative_directory: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        if let Some(policy) = containment {
            let res = policy.evaluate_glob_pattern(src, nuspec_relative_directory);
            if !res.is_allowed {
                return Err(BuildXmlError::new(
                    "BUILD_PATH_DENIED",
                    res.diagnostic
                        .unwrap_or_else(|| "NuSpec file src violated containment.".to_owned()),
                ));
            }
        }
        let ex_attr = match exclude {
            Some(e) => format!(" exclude=\"{}\"", escape_attr(e)?),
            None => String::new(),
        };
        let snippet = format!(
            "<file src=\"{}\" target=\"{}\"{ex_attr} />",
            escape_attr(src)?,
            escape_attr(target)?
        );
        if let Some(files_el) = self.doc.find_child(self.doc.root_index(), "files") {
            self.edits.push(NuspecEdit::InsertChild {
                elem_idx: files_el.index,
                xml: snippet,
            });
        } else {
            self.edits.push(NuspecEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: format!("<files>{snippet}</files>"),
            });
        }
        Ok(self)
    }

    /// Removes matching `<file src="..."/>` entries.
    pub fn remove_file(&mut self, src: &str) -> Result<&mut Self, BuildXmlError> {
        let targets: Vec<usize> = self
            .files()
            .into_iter()
            .filter(|f| f.src == src)
            .map(|f| f.element_index)
            .collect();
        for elem_idx in targets {
            self.edits.push(NuspecEdit::Remove { elem_idx });
        }
        Ok(self)
    }

    /// Validates all `<file @src>` patterns against `containment`.
    #[must_use]
    pub fn validate_files(
        &self,
        containment: &BuildPathContainmentPolicy,
        nuspec_relative_directory: Option<&str>,
    ) -> Vec<BuildPathValidationResult> {
        self.files()
            .into_iter()
            .map(|f| containment.evaluate_glob_pattern(&f.src, nuspec_relative_directory))
            .collect()
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, BuildXmlError> {
        let mut patcher = XmlSpanPatcher::new(&self.doc);
        for edit in &self.edits {
            match edit {
                NuspecEdit::ReplaceText { elem_idx, text } => {
                    patcher
                        .replace_element_text(*elem_idx, text)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                NuspecEdit::InsertChild { elem_idx, xml } => {
                    patcher
                        .insert_child_xml(*elem_idx, xml)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                NuspecEdit::Remove { elem_idx } => {
                    patcher
                        .remove_element(*elem_idx)
                        .map_err(BuildXmlError::from_trivia)?;
                }
            }
        }
        patcher.apply().map_err(BuildXmlError::from_trivia)
    }

    fn metadata_value(&self, local: &str) -> Option<String> {
        let meta = self.doc.find_child(self.doc.root_index(), "metadata")?;
        let el = self.doc.find_child(meta.index, local)?;
        Some(inner_text(&self.doc, el))
    }
}
