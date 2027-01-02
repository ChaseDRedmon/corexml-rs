//! Minimal-diff MSBuild project editor (`.csproj`, `.props`, `.targets`, `Directory.Packages.props`).

use corexml_core::ScrubbedBuf;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaElement, XmlTriviaOptions};
use thiserror::Error;

use crate::containment::{
    BuildPathContainmentError, BuildPathContainmentPolicy, BuildPathValidationResult,
};

/// Error returned by MSBuild, `.slnx`, NuSpec, or Maven editors backed by `corexml-trivia`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct BuildXmlError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

impl BuildXmlError {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub(crate) fn from_trivia(err: corexml_trivia::TriviaError) -> Self {
        Self::new(err.code, "Trivia XML operation failed.")
    }

    pub(crate) fn from_containment(err: BuildPathContainmentError) -> Self {
        Self::new("BUILD_PATH_DENIED", err.message)
    }
}

/// Extracted MSBuild `<PropertyGroup>` child entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsBuildPropertyEntry {
    /// Property element local name.
    pub name: String,
    /// Raw inner text value.
    pub value: String,
    /// Optional property `@Condition`.
    pub condition: Option<String>,
    /// Optional enclosing `<PropertyGroup @Condition>`.
    pub parent_condition: Option<String>,
    /// Element index inside the underlying [`XmlTriviaDocument`].
    pub element_index: usize,
    /// Document encounter order.
    pub order: usize,
}

/// Extracted MSBuild `<ItemGroup>` child entry (`PackageReference`, `PackageVersion`, `ProjectReference`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsBuildItemEntry {
    /// Item element local name.
    pub item_type: String,
    /// Optional `@Include`.
    pub include: Option<String>,
    /// Optional `@Update`.
    pub update: Option<String>,
    /// Optional `@Remove`.
    pub remove: Option<String>,
    /// Optional `@Version` attribute or `<Version>` child text.
    pub version: Option<String>,
    /// Optional item `@Condition`.
    pub condition: Option<String>,
    /// Optional enclosing `<ItemGroup @Condition>`.
    pub parent_condition: Option<String>,
    /// Element index inside the underlying [`XmlTriviaDocument`].
    pub element_index: usize,
    /// Document encounter order.
    pub order: usize,
}

/// Extracted MSBuild `<Import>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsBuildImportEntry {
    /// `@Project` path expression.
    pub project: String,
    /// Optional `@Sdk`.
    pub sdk: Option<String>,
    /// Optional `@Condition`.
    pub condition: Option<String>,
    /// Optional parent `<ImportGroup @Condition>`.
    pub parent_condition: Option<String>,
    /// Element index inside the underlying [`XmlTriviaDocument`].
    pub element_index: usize,
    /// Document encounter order.
    pub order: usize,
}

/// Minimal-diff static editor for MSBuild XML files preserving comments, quoting, conditions,
/// `$(Property)` expressions, and untouched byte spans verbatim.
#[derive(Debug)]
pub struct MsBuildProjectEditor {
    doc: XmlTriviaDocument,
    pending_edits: Vec<MsBuildEdit>,
}

#[derive(Debug, Clone)]
enum MsBuildEdit {
    SetAttr {
        elem_idx: usize,
        name: String,
        value: String,
    },
    ReplaceText {
        elem_idx: usize,
        text: String,
    },
    InsertChild {
        elem_idx: usize,
        xml: String,
    },
    RemoveElement {
        elem_idx: usize,
    },
}

impl MsBuildProjectEditor {
    /// Parses UTF-8 MSBuild XML bytes strictly (DTDs refused).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, BuildXmlError> {
        let doc =
            XmlTriviaDocument::parse(utf8_xml, options).map_err(BuildXmlError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(BuildXmlError::new("MSBUILD_EMPTY", "Missing root element."));
        };
        if root.local_name != "Project" {
            return Err(BuildXmlError::new(
                "MSBUILD_INVALID_ROOT",
                format!("Expected <Project>, found <{}>.", root.local_name),
            ));
        }
        Ok(Self {
            doc,
            pending_edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Number of queued minimal-diff edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.pending_edits.len()
    }

    /// Returns `true` when `ManagePackageVersionsCentrally` is set to `true`.
    #[must_use]
    pub fn is_directory_packages_props(&self) -> bool {
        self.get_properties().iter().any(|p| {
            p.name == "ManagePackageVersionsCentrally"
                && p.value.trim().eq_ignore_ascii_case("true")
        })
    }

    /// Enumerates all properties across `<PropertyGroup>` elements in document order.
    #[must_use]
    pub fn get_properties(&self) -> Vec<MsBuildPropertyEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        let mut order = 0usize;
        for &cid in &root.children {
            let Some(group) = self.doc.element(cid) else {
                continue;
            };
            if group.local_name != "PropertyGroup" {
                continue;
            }
            let parent_cond = attr_value(&self.doc, group, "Condition");
            for &pid in &group.children {
                let Some(prop) = self.doc.element(pid) else {
                    continue;
                };
                out.push(MsBuildPropertyEntry {
                    name: prop.local_name.clone(),
                    value: inner_text(&self.doc, prop),
                    condition: attr_value(&self.doc, prop, "Condition"),
                    parent_condition: parent_cond.clone(),
                    element_index: pid,
                    order,
                });
                order = order.saturating_add(1);
            }
        }
        out
    }

    /// Enumerates all `<ItemGroup>` entries matching `item_type`.
    #[must_use]
    pub fn get_items(&self, item_type: &str) -> Vec<MsBuildItemEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        let mut order = 0usize;
        for &cid in &root.children {
            let Some(group) = self.doc.element(cid) else {
                continue;
            };
            if group.local_name != "ItemGroup" {
                continue;
            }
            let parent_cond = attr_value(&self.doc, group, "Condition");
            for &iid in &group.children {
                let Some(item) = self.doc.element(iid) else {
                    continue;
                };
                if item.local_name != item_type {
                    continue;
                }
                let version = attr_value(&self.doc, item, "Version").or_else(|| {
                    self.doc
                        .find_child(iid, "Version")
                        .map(|v| inner_text(&self.doc, v))
                });
                out.push(MsBuildItemEntry {
                    item_type: item.local_name.clone(),
                    include: attr_value(&self.doc, item, "Include"),
                    update: attr_value(&self.doc, item, "Update"),
                    remove: attr_value(&self.doc, item, "Remove"),
                    version,
                    condition: attr_value(&self.doc, item, "Condition"),
                    parent_condition: parent_cond.clone(),
                    element_index: iid,
                    order,
                });
                order = order.saturating_add(1);
            }
        }
        out
    }

    /// Enumerates all `<PackageReference>` items.
    #[must_use]
    pub fn get_package_references(&self) -> Vec<MsBuildItemEntry> {
        self.get_items("PackageReference")
    }

    /// Enumerates all `<PackageVersion>` items (Central Package Management).
    #[must_use]
    pub fn get_package_versions(&self) -> Vec<MsBuildItemEntry> {
        self.get_items("PackageVersion")
    }

    /// Enumerates all `<ProjectReference>` items.
    #[must_use]
    pub fn get_project_references(&self) -> Vec<MsBuildItemEntry> {
        self.get_items("ProjectReference")
    }

    /// Enumerates all `<Import>` elements (top-level and inside `<ImportGroup>`).
    #[must_use]
    pub fn get_imports(&self) -> Vec<MsBuildImportEntry> {
        let mut out = Vec::new();
        let Some(root) = self.doc.root() else {
            return out;
        };
        let mut order = 0usize;
        for &cid in &root.children {
            let Some(el) = self.doc.element(cid) else {
                continue;
            };
            if el.local_name == "Import" {
                out.push(MsBuildImportEntry {
                    project: attr_value(&self.doc, el, "Project").unwrap_or_default(),
                    sdk: attr_value(&self.doc, el, "Sdk"),
                    condition: attr_value(&self.doc, el, "Condition"),
                    parent_condition: None,
                    element_index: cid,
                    order,
                });
                order = order.saturating_add(1);
            } else if el.local_name == "ImportGroup" {
                let pcond = attr_value(&self.doc, el, "Condition");
                for &iid in &el.children {
                    if let Some(imp) = self.doc.element(iid)
                        && imp.local_name == "Import"
                    {
                        out.push(MsBuildImportEntry {
                            project: attr_value(&self.doc, imp, "Project").unwrap_or_default(),
                            sdk: attr_value(&self.doc, imp, "Sdk"),
                            condition: attr_value(&self.doc, imp, "Condition"),
                            parent_condition: pcond.clone(),
                            element_index: iid,
                            order,
                        });
                        order = order.saturating_add(1);
                    }
                }
            }
        }
        out
    }

    /// Updates an existing property matching `(name, condition)` or appends it to the first
    /// matching `<PropertyGroup>`.
    pub fn set_property(
        &mut self,
        name: &str,
        value: &str,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        if !corexml_core::is_valid_xml_name(name, corexml_core::Xml10Edition::Fifth) {
            return Err(BuildXmlError::new(
                "MSBUILD_INVALID_NAME",
                "Invalid XML element name for MSBuild property.",
            ));
        }
        if let Some(entry) = self.get_properties().into_iter().find(|p| {
            p.name == name && (condition.is_none() || p.condition.as_deref() == condition)
        }) {
            self.pending_edits.push(MsBuildEdit::ReplaceText {
                elem_idx: entry.element_index,
                text: value.to_owned(),
            });
            return Ok(self);
        }
        let root_idx = self.doc.root_index();
        let target_group = self.doc.root().and_then(|r| {
            r.children.iter().copied().find(|&cid| {
                self.doc
                    .element(cid)
                    .is_some_and(|e| e.local_name == "PropertyGroup")
            })
        });
        let cond_attr = match condition {
            Some(c) => format!(" Condition=\"{}\"", escape_attr(c)?),
            None => String::new(),
        };
        let snippet = format!("<{name}{cond_attr}>{}</{name}>", escape_text(value)?);
        if let Some(gid) = target_group {
            self.pending_edits.push(MsBuildEdit::InsertChild {
                elem_idx: gid,
                xml: snippet,
            });
        } else {
            self.pending_edits.push(MsBuildEdit::InsertChild {
                elem_idx: root_idx,
                xml: format!("<PropertyGroup>{snippet}</PropertyGroup>"),
            });
        }
        Ok(self)
    }

    /// Updates `@Version` (or child `<Version>`) on a `<PackageReference>`.
    pub fn set_package_reference_version(
        &mut self,
        package_id: &str,
        version: &str,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        self.set_item_version("PackageReference", package_id, version, condition)
    }

    /// Updates `@Version` (or child `<Version>`) on a `<PackageVersion>`.
    pub fn set_package_version(
        &mut self,
        package_id: &str,
        version: &str,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        self.set_item_version("PackageVersion", package_id, version, condition)
    }

    fn set_item_version(
        &mut self,
        item_type: &str,
        package_id: &str,
        version: &str,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        let Some(entry) = self.get_items(item_type).into_iter().find(|it| {
            it.include.as_deref() == Some(package_id)
                && (condition.is_none() || it.condition.as_deref() == condition)
        }) else {
            return Err(BuildXmlError::new(
                "MSBUILD_ITEM_NOT_FOUND",
                format!("{item_type} '{package_id}' was not found."),
            ));
        };
        if let Some(child_ver) = self.doc.find_child(entry.element_index, "Version") {
            self.pending_edits.push(MsBuildEdit::ReplaceText {
                elem_idx: child_ver.index,
                text: version.to_owned(),
            });
        } else {
            self.pending_edits.push(MsBuildEdit::SetAttr {
                elem_idx: entry.element_index,
                name: "Version".to_owned(),
                value: version.to_owned(),
            });
        }
        Ok(self)
    }

    /// Appends a `<PackageReference>` to the first `<ItemGroup>` (or creates one).
    pub fn add_package_reference(
        &mut self,
        package_id: &str,
        version: Option<&str>,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        let ver_attr = match version {
            Some(v) => format!(" Version=\"{}\"", escape_attr(v)?),
            None => String::new(),
        };
        let cond_attr = match condition {
            Some(c) => format!(" Condition=\"{}\"", escape_attr(c)?),
            None => String::new(),
        };
        let snippet = format!(
            "<PackageReference Include=\"{}\"{ver_attr}{cond_attr} />",
            escape_attr(package_id)?
        );
        let target_group = self.doc.root().and_then(|r| {
            r.children.iter().copied().find(|&cid| {
                self.doc
                    .element(cid)
                    .is_some_and(|e| e.local_name == "ItemGroup")
            })
        });
        if let Some(gid) = target_group {
            self.pending_edits.push(MsBuildEdit::InsertChild {
                elem_idx: gid,
                xml: snippet,
            });
        } else {
            self.pending_edits.push(MsBuildEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: format!("<ItemGroup>{snippet}</ItemGroup>"),
            });
        }
        Ok(self)
    }

    /// Removes matching `<PackageReference>` element(s).
    pub fn remove_package_reference(
        &mut self,
        package_id: &str,
        condition: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        let matches: Vec<usize> = self
            .get_package_references()
            .into_iter()
            .filter(|it| {
                it.include.as_deref() == Some(package_id)
                    && (condition.is_none() || it.condition.as_deref() == condition)
            })
            .map(|it| it.element_index)
            .collect();
        for elem_idx in matches {
            self.pending_edits
                .push(MsBuildEdit::RemoveElement { elem_idx });
        }
        Ok(self)
    }

    /// Updates an `<Import Project="..."/>` path, optionally enforcing repository containment.
    pub fn set_import_project(
        &mut self,
        existing_project: &str,
        new_project: &str,
        containment: Option<&BuildPathContainmentPolicy>,
        project_relative_directory: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        if let Some(policy) = containment {
            let _ = policy
                .resolve_and_ensure_contained(new_project, project_relative_directory)
                .map_err(BuildXmlError::from_containment)?;
        }
        let Some(entry) = self
            .get_imports()
            .into_iter()
            .find(|imp| imp.project == existing_project)
        else {
            return Err(BuildXmlError::new(
                "MSBUILD_IMPORT_NOT_FOUND",
                format!("Import '{existing_project}' was not found."),
            ));
        };
        self.pending_edits.push(MsBuildEdit::SetAttr {
            elem_idx: entry.element_index,
            name: "Project".to_owned(),
            value: new_project.to_owned(),
        });
        Ok(self)
    }

    /// Validates all `<Import Project="..."/>` paths against `containment`.
    #[must_use]
    pub fn validate_imports(
        &self,
        containment: &BuildPathContainmentPolicy,
        project_relative_directory: Option<&str>,
    ) -> Vec<BuildPathValidationResult> {
        self.get_imports()
            .into_iter()
            .map(|imp| containment.evaluate(&imp.project, project_relative_directory))
            .collect()
    }

    /// Validates all `<ProjectReference Include="..."/>` paths against `containment`.
    #[must_use]
    pub fn validate_project_references(
        &self,
        containment: &BuildPathContainmentPolicy,
        project_relative_directory: Option<&str>,
    ) -> Vec<BuildPathValidationResult> {
        self.get_project_references()
            .into_iter()
            .filter_map(|pr| pr.include)
            .map(|path| containment.evaluate(&path, project_relative_directory))
            .collect()
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, BuildXmlError> {
        let mut patcher = XmlSpanPatcher::new(&self.doc);
        for edit in &self.pending_edits {
            match edit {
                MsBuildEdit::SetAttr {
                    elem_idx,
                    name,
                    value,
                } => {
                    patcher
                        .set_attribute(*elem_idx, name, value)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                MsBuildEdit::ReplaceText { elem_idx, text } => {
                    patcher
                        .replace_element_text(*elem_idx, text)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                MsBuildEdit::InsertChild { elem_idx, xml } => {
                    patcher
                        .insert_child_xml(*elem_idx, xml)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                MsBuildEdit::RemoveElement { elem_idx } => {
                    patcher
                        .remove_element(*elem_idx)
                        .map_err(BuildXmlError::from_trivia)?;
                }
            }
        }
        patcher.apply().map_err(BuildXmlError::from_trivia)
    }
}

pub(crate) fn attr_value(
    doc: &XmlTriviaDocument,
    el: &XmlTriviaElement,
    name: &str,
) -> Option<String> {
    let attr = el.attributes.iter().find(|a| a.name == name)?;
    let bytes = doc.slice(attr.value_span)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

pub(crate) fn inner_text(doc: &XmlTriviaDocument, el: &XmlTriviaElement) -> String {
    let Some(span) = el.content_span else {
        return String::new();
    };
    let Some(bytes) = doc.slice(span) else {
        return String::new();
    };
    std::str::from_utf8(bytes).unwrap_or("").to_owned()
}

pub(crate) fn escape_attr(s: &str) -> Result<String, BuildXmlError> {
    corexml_core::escape_xml_attr(s).map_err(|_| {
        BuildXmlError::new(
            "BUILD_INVALID_XML_CHAR",
            "Attribute value contains an illegal XML 1.0 character.",
        )
    })
}

pub(crate) fn escape_text(s: &str) -> Result<String, BuildXmlError> {
    corexml_core::escape_xml_text(s).map_err(|_| {
        BuildXmlError::new(
            "BUILD_INVALID_XML_CHAR",
            "Element text contains an illegal XML 1.0 character.",
        )
    })
}
