//! Minimal-diff `.slnx` solution editor with repository path containment.

use corexml_core::ScrubbedBuf;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};

use crate::containment::{BuildPathContainmentPolicy, BuildPathValidationResult};
use crate::msbuild::{BuildXmlError, attr_value, escape_attr};

/// Extracted `<Project>` entry inside a `.slnx` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlnxProjectEntry {
    /// `@Path` attribute value.
    pub path: String,
    /// Enclosing `<Folder @Name>`, if nested.
    pub folder_name: Option<String>,
    /// Optional `@Type` GUID string.
    pub type_id: Option<String>,
    /// Element index inside [`XmlTriviaDocument`].
    pub element_index: usize,
}

/// Extracted `<Folder>` entry inside a `.slnx` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlnxFolderEntry {
    /// `@Name` attribute value.
    pub name: String,
    /// Nested `<Project>` entries.
    pub projects: Vec<SlnxProjectEntry>,
    /// Nested `<File @Path>` values.
    pub files: Vec<String>,
    /// Element index inside [`XmlTriviaDocument`].
    pub element_index: usize,
}

/// Minimal-diff editor for Visual Studio `.slnx` XML solution files.
#[derive(Debug)]
pub struct SlnxDocument {
    doc: XmlTriviaDocument,
    edits: Vec<SlnxEdit>,
}

#[derive(Debug, Clone)]
enum SlnxEdit {
    InsertChild {
        elem_idx: usize,
        xml: String,
    },
    SetAttr {
        elem_idx: usize,
        name: String,
        value: String,
    },
    Remove {
        elem_idx: usize,
    },
}

impl SlnxDocument {
    /// Parses UTF-8 `.slnx` XML bytes strictly (DTDs refused).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, BuildXmlError> {
        let doc =
            XmlTriviaDocument::parse(utf8_xml, options).map_err(BuildXmlError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(BuildXmlError::new("SLNX_EMPTY", "Missing root element."));
        };
        if root.local_name != "Solution" {
            return Err(BuildXmlError::new(
                "SLNX_INVALID_ROOT",
                format!("Expected <Solution>, found <{}>.", root.local_name),
            ));
        }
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

    /// Returns all `<Folder>` entries in source order.
    #[must_use]
    pub fn folders(&self) -> Vec<SlnxFolderEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        for &cid in &root.children {
            let Some(el) = self.doc.element(cid) else {
                continue;
            };
            if el.local_name != "Folder" {
                continue;
            }
            let name = attr_value(&self.doc, el, "Name").unwrap_or_default();
            let mut projects = Vec::new();
            let mut files = Vec::new();
            for &sub_id in &el.children {
                let Some(sub) = self.doc.element(sub_id) else {
                    continue;
                };
                if sub.local_name == "Project" {
                    projects.push(SlnxProjectEntry {
                        path: attr_value(&self.doc, sub, "Path").unwrap_or_default(),
                        folder_name: Some(name.clone()),
                        type_id: attr_value(&self.doc, sub, "Type"),
                        element_index: sub_id,
                    });
                } else if sub.local_name == "File"
                    && let Some(p) = attr_value(&self.doc, sub, "Path")
                {
                    files.push(p);
                }
            }
            out.push(SlnxFolderEntry {
                name,
                projects,
                files,
                element_index: cid,
            });
        }
        out
    }

    /// Returns all `<Project>` entries across root and folders.
    #[must_use]
    pub fn projects(&self) -> Vec<SlnxProjectEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        for &cid in &root.children {
            let Some(el) = self.doc.element(cid) else {
                continue;
            };
            if el.local_name == "Project" {
                out.push(SlnxProjectEntry {
                    path: attr_value(&self.doc, el, "Path").unwrap_or_default(),
                    folder_name: None,
                    type_id: attr_value(&self.doc, el, "Type"),
                    element_index: cid,
                });
            } else if el.local_name == "Folder" {
                let fname = attr_value(&self.doc, el, "Name");
                for &sub_id in &el.children {
                    if let Some(sub) = self.doc.element(sub_id)
                        && sub.local_name == "Project"
                    {
                        out.push(SlnxProjectEntry {
                            path: attr_value(&self.doc, sub, "Path").unwrap_or_default(),
                            folder_name: fname.clone(),
                            type_id: attr_value(&self.doc, sub, "Type"),
                            element_index: sub_id,
                        });
                    }
                }
            }
        }
        out
    }

    /// Adds a `<Project Path="..."/>`, optionally inside `folder_name` and validated by `containment`.
    pub fn add_project(
        &mut self,
        project_path: &str,
        folder_name: Option<&str>,
        type_id: Option<&str>,
        containment: Option<&BuildPathContainmentPolicy>,
    ) -> Result<&mut Self, BuildXmlError> {
        if let Some(policy) = containment {
            let _ = policy
                .resolve_and_ensure_contained(project_path, None)
                .map_err(BuildXmlError::from_containment)?;
        }
        let type_attr = match type_id {
            Some(t) => format!(" Type=\"{}\"", escape_attr(t)?),
            None => String::new(),
        };
        let proj_xml = format!(
            "<Project Path=\"{}\"{type_attr} />",
            escape_attr(project_path)?
        );
        if let Some(fname) = folder_name {
            if let Some(folder) = self.folders().into_iter().find(|f| f.name == fname) {
                self.edits.push(SlnxEdit::InsertChild {
                    elem_idx: folder.element_index,
                    xml: proj_xml,
                });
            } else {
                self.edits.push(SlnxEdit::InsertChild {
                    elem_idx: self.doc.root_index(),
                    xml: format!(
                        "<Folder Name=\"{}\">{proj_xml}</Folder>",
                        escape_attr(fname)?
                    ),
                });
            }
        } else {
            self.edits.push(SlnxEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: proj_xml,
            });
        }
        Ok(self)
    }

    /// Removes matching `<Project>` entries.
    pub fn remove_project(&mut self, project_path: &str) -> Result<&mut Self, BuildXmlError> {
        let targets: Vec<usize> = self
            .projects()
            .into_iter()
            .filter(|p| p.path == project_path)
            .map(|p| p.element_index)
            .collect();
        for elem_idx in targets {
            self.edits.push(SlnxEdit::Remove { elem_idx });
        }
        Ok(self)
    }

    /// Replaces `@Path` on a matching `<Project>` entry.
    pub fn replace_project_path(
        &mut self,
        old_path: &str,
        new_path: &str,
        containment: Option<&BuildPathContainmentPolicy>,
    ) -> Result<&mut Self, BuildXmlError> {
        if let Some(policy) = containment {
            let _ = policy
                .resolve_and_ensure_contained(new_path, None)
                .map_err(BuildXmlError::from_containment)?;
        }
        let Some(entry) = self.projects().into_iter().find(|p| p.path == old_path) else {
            return Err(BuildXmlError::new(
                "SLNX_PROJECT_NOT_FOUND",
                format!("Project '{old_path}' was not found."),
            ));
        };
        self.edits.push(SlnxEdit::SetAttr {
            elem_idx: entry.element_index,
            name: "Path".to_owned(),
            value: new_path.to_owned(),
        });
        Ok(self)
    }

    /// Validates all `<Project @Path>` values against `containment`.
    #[must_use]
    pub fn validate_project_paths(
        &self,
        containment: &BuildPathContainmentPolicy,
    ) -> Vec<BuildPathValidationResult> {
        self.projects()
            .into_iter()
            .map(|p| containment.evaluate(&p.path, None))
            .collect()
    }

    /// Validates all `<Folder>/<File @Path>` values against `containment`.
    #[must_use]
    pub fn validate_file_paths(
        &self,
        containment: &BuildPathContainmentPolicy,
    ) -> Vec<BuildPathValidationResult> {
        self.folders()
            .into_iter()
            .flat_map(|f| f.files)
            .map(|path| containment.evaluate(&path, None))
            .collect()
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, BuildXmlError> {
        let mut patcher = XmlSpanPatcher::new(&self.doc);
        for edit in &self.edits {
            match edit {
                SlnxEdit::InsertChild { elem_idx, xml } => {
                    patcher
                        .insert_child_xml(*elem_idx, xml)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                SlnxEdit::SetAttr {
                    elem_idx,
                    name,
                    value,
                } => {
                    patcher
                        .set_attribute(*elem_idx, name, value)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                SlnxEdit::Remove { elem_idx } => {
                    patcher
                        .remove_element(*elem_idx)
                        .map_err(BuildXmlError::from_trivia)?;
                }
            }
        }
        patcher.apply().map_err(BuildXmlError::from_trivia)
    }
}
