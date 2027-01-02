//! Minimal-diff Maven POM (`4.0.0` / `4.1.0`) editor and bounded `${property}` interpolator.

use std::collections::{BTreeMap, HashSet};

use corexml_core::ScrubbedBuf;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};
use thiserror::Error;

use crate::containment::{BuildPathContainmentPolicy, BuildPathValidationResult};
use crate::msbuild::{BuildXmlError, attr_value, escape_text, inner_text};

/// Maven POM 4.0.0 namespace URI.
pub const POM_400_NS: &str = "http://maven.apache.org/POM/4.0.0";
/// Maven POM 4.1.0 namespace URI.
pub const POM_410_NS: &str = "http://maven.apache.org/POM/4.1.0";

/// Extracted `<dependency>` entry from a Maven POM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenDependency {
    /// `<groupId>`.
    pub group_id: Option<String>,
    /// `<artifactId>`.
    pub artifact_id: Option<String>,
    /// `<version>`.
    pub version: Option<String>,
    /// `<scope>`.
    pub scope: Option<String>,
    /// Element index inside [`XmlTriviaDocument`].
    pub element_index: usize,
}

/// Extracted `<parent>` entry from a Maven POM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenParentReference {
    /// `<groupId>`.
    pub group_id: Option<String>,
    /// `<artifactId>`.
    pub artifact_id: Option<String>,
    /// `<version>`.
    pub version: Option<String>,
    /// `<relativePath>`.
    pub relative_path: Option<String>,
    /// Element index inside [`XmlTriviaDocument`].
    pub element_index: usize,
}

/// Failure category for [`MavenPropertyInterpolator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MavenInterpolationFailureKind {
    /// Circular `${a}` -> `${b}` -> `${a}` reference detected.
    CycleDetected,
    /// Recursion depth exceeded `max_depth`.
    MaxDepthExceeded,
    /// Total substitutions exceeded `max_expansions`.
    MaxExpansionsExceeded,
    /// Expanded output exceeded `max_output_length`.
    MaxOutputLengthExceeded,
    /// Referenced property missing while `fail_on_unresolved == true`.
    UnresolvedProperty,
    /// Unclosed `${...` expression.
    MalformedExpression,
}

/// Error returned by [`MavenPropertyInterpolator::interpolate`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct MavenInterpolationError {
    /// Failure classification.
    pub kind: MavenInterpolationFailureKind,
    /// Offending property name, when known.
    pub property_name: Option<String>,
    /// Human-readable message.
    pub message: String,
}

/// Bounds controlling [`MavenPropertyInterpolator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MavenInterpolationOptions {
    /// Maximum nesting depth (default `16`).
    pub max_depth: usize,
    /// Maximum total property expansions (default `256`).
    pub max_expansions: usize,
    /// Maximum expanded UTF-8 byte length (default `16_384`).
    pub max_output_length: usize,
    /// Return an error on missing properties instead of leaving `${...}` verbatim.
    pub fail_on_unresolved: bool,
}

impl Default for MavenInterpolationOptions {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_expansions: 256,
            max_output_length: 16_384,
            fail_on_unresolved: false,
        }
    }
}

/// Bounded read-only `${property}` interpolator with cycle, depth, expansion, and length caps.
#[derive(Debug, Clone)]
pub struct MavenPropertyInterpolator {
    properties: BTreeMap<String, String>,
    options: MavenInterpolationOptions,
}

impl MavenPropertyInterpolator {
    /// Creates an interpolator from an explicit property map.
    #[must_use]
    pub const fn new(
        properties: BTreeMap<String, String>,
        options: MavenInterpolationOptions,
    ) -> Self {
        Self {
            properties,
            options,
        }
    }

    /// Creates an interpolator populated from a [`MavenPomEditor`].
    #[must_use]
    pub fn from_pom(pom: &MavenPomEditor, options: MavenInterpolationOptions) -> Self {
        let mut map = pom.properties();
        if let Some(v) = pom.group_id() {
            map.entry("project.groupId".to_owned()).or_insert(v);
        }
        if let Some(v) = pom.artifact_id() {
            map.entry("project.artifactId".to_owned()).or_insert(v);
        }
        if let Some(v) = pom.version() {
            map.entry("project.version".to_owned()).or_insert(v);
        }
        Self::new(map, options)
    }

    /// Returns the configured [`MavenInterpolationOptions`].
    #[must_use]
    pub const fn options(&self) -> MavenInterpolationOptions {
        self.options
    }

    /// Interpolates `${name}` references in `input` within configured safety caps.
    pub fn interpolate(&self, input: &str) -> Result<String, MavenInterpolationError> {
        let mut expansions = 0usize;
        let mut active = HashSet::new();
        self.expand_str(input, 0, &mut expansions, &mut active)
    }

    fn expand_str(
        &self,
        input: &str,
        depth: usize,
        expansions: &mut usize,
        active: &mut HashSet<String>,
    ) -> Result<String, MavenInterpolationError> {
        if depth > self.options.max_depth {
            return Err(MavenInterpolationError {
                kind: MavenInterpolationFailureKind::MaxDepthExceeded,
                property_name: None,
                message: "Maven property interpolation exceeded max_depth.".to_owned(),
            });
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(start) = rest.find("${") {
            let Some(prefix) = rest.get(..start) else {
                break;
            };
            push_bounded(&mut out, prefix, self.options.max_output_length)?;
            let after_open = rest.get(start.saturating_add(2)..).unwrap_or("");
            let Some(close) = after_open.find('}') else {
                return Err(MavenInterpolationError {
                    kind: MavenInterpolationFailureKind::MalformedExpression,
                    property_name: None,
                    message: "Unclosed '${' property expression.".to_owned(),
                });
            };
            let prop_name = after_open.get(..close).unwrap_or("");
            if prop_name.is_empty() {
                return Err(MavenInterpolationError {
                    kind: MavenInterpolationFailureKind::MalformedExpression,
                    property_name: None,
                    message: "Empty '${}' property expression.".to_owned(),
                });
            }
            if active.contains(prop_name) {
                return Err(MavenInterpolationError {
                    kind: MavenInterpolationFailureKind::CycleDetected,
                    property_name: Some(prop_name.to_owned()),
                    message: format!("Cyclic Maven property reference '{prop_name}'."),
                });
            }
            *expansions = expansions.saturating_add(1);
            if *expansions > self.options.max_expansions {
                return Err(MavenInterpolationError {
                    kind: MavenInterpolationFailureKind::MaxExpansionsExceeded,
                    property_name: Some(prop_name.to_owned()),
                    message: "Maven property interpolation exceeded max_expansions.".to_owned(),
                });
            }
            match self.properties.get(prop_name) {
                Some(raw_val) => {
                    active.insert(prop_name.to_owned());
                    let resolved =
                        self.expand_str(raw_val, depth.saturating_add(1), expansions, active)?;
                    let _ = active.remove(prop_name);
                    push_bounded(&mut out, &resolved, self.options.max_output_length)?;
                }
                None if self.options.fail_on_unresolved => {
                    return Err(MavenInterpolationError {
                        kind: MavenInterpolationFailureKind::UnresolvedProperty,
                        property_name: Some(prop_name.to_owned()),
                        message: format!("Unresolved Maven property '{prop_name}'."),
                    });
                }
                None => {
                    let literal = format!("${{{prop_name}}}");
                    push_bounded(&mut out, &literal, self.options.max_output_length)?;
                }
            }
            rest = after_open.get(close.saturating_add(1)..).unwrap_or("");
        }
        push_bounded(&mut out, rest, self.options.max_output_length)?;
        Ok(out)
    }
}

fn push_bounded(dest: &mut String, s: &str, max_len: usize) -> Result<(), MavenInterpolationError> {
    if dest.len().saturating_add(s.len()) > max_len {
        return Err(MavenInterpolationError {
            kind: MavenInterpolationFailureKind::MaxOutputLengthExceeded,
            property_name: None,
            message: "Maven property interpolation exceeded max_output_length.".to_owned(),
        });
    }
    dest.push_str(s);
    Ok(())
}

/// Minimal-diff static editor for Maven `pom.xml` (`4.0.0` / `4.1.0`) documents.
#[derive(Debug)]
pub struct MavenPomEditor {
    doc: XmlTriviaDocument,
    namespace_uri: String,
    model_version: String,
    edits: Vec<PomEdit>,
}

#[derive(Debug, Clone)]
enum PomEdit {
    ReplaceText { elem_idx: usize, text: String },
    InsertChild { elem_idx: usize, xml: String },
    Remove { elem_idx: usize },
}

impl MavenPomEditor {
    /// Parses UTF-8 Maven `pom.xml` bytes strictly (DTDs refused).
    pub fn parse_utf8(utf8_xml: &[u8], options: XmlTriviaOptions) -> Result<Self, BuildXmlError> {
        let doc =
            XmlTriviaDocument::parse(utf8_xml, options).map_err(BuildXmlError::from_trivia)?;
        let Some(root) = doc.root() else {
            return Err(BuildXmlError::new("POM_EMPTY", "Missing root element."));
        };
        if root.local_name != "project" {
            return Err(BuildXmlError::new(
                "POM_INVALID_ROOT",
                format!("Expected <project>, found <{}>.", root.local_name),
            ));
        }
        let namespace_uri =
            attr_value(&doc, root, "xmlns").unwrap_or_else(|| POM_400_NS.to_owned());
        let model_version = doc
            .find_child(doc.root_index(), "modelVersion")
            .map(|el| inner_text(&doc, el))
            .unwrap_or_else(|| "4.0.0".to_owned());
        Ok(Self {
            doc,
            namespace_uri,
            model_version,
            edits: Vec::new(),
        })
    }

    /// Underlying immutable [`XmlTriviaDocument`].
    #[must_use]
    pub const fn document(&self) -> &XmlTriviaDocument {
        &self.doc
    }

    /// Detected POM namespace URI.
    #[must_use]
    pub fn namespace_uri(&self) -> &str {
        &self.namespace_uri
    }

    /// `<modelVersion>` value (e.g. `"4.0.0"` or `"4.1.0"`).
    #[must_use]
    pub fn model_version(&self) -> &str {
        &self.model_version
    }

    /// Number of queued minimal-diff edits.
    #[must_use]
    pub const fn edit_count(&self) -> usize {
        self.edits.len()
    }

    /// `<groupId>` value.
    #[must_use]
    pub fn group_id(&self) -> Option<String> {
        self.doc
            .find_child(self.doc.root_index(), "groupId")
            .map(|e| inner_text(&self.doc, e))
    }

    /// `<artifactId>` value.
    #[must_use]
    pub fn artifact_id(&self) -> Option<String> {
        self.doc
            .find_child(self.doc.root_index(), "artifactId")
            .map(|e| inner_text(&self.doc, e))
    }

    /// `<version>` value.
    #[must_use]
    pub fn version(&self) -> Option<String> {
        self.doc
            .find_child(self.doc.root_index(), "version")
            .map(|e| inner_text(&self.doc, e))
    }

    /// `<parent>` reference, if declared.
    #[must_use]
    pub fn parent(&self) -> Option<MavenParentReference> {
        let p = self.doc.find_child(self.doc.root_index(), "parent")?;
        Some(MavenParentReference {
            group_id: self
                .doc
                .find_child(p.index, "groupId")
                .map(|e| inner_text(&self.doc, e)),
            artifact_id: self
                .doc
                .find_child(p.index, "artifactId")
                .map(|e| inner_text(&self.doc, e)),
            version: self
                .doc
                .find_child(p.index, "version")
                .map(|e| inner_text(&self.doc, e)),
            relative_path: self
                .doc
                .find_child(p.index, "relativePath")
                .map(|e| inner_text(&self.doc, e)),
            element_index: p.index,
        })
    }

    /// `<properties>` key/value map.
    #[must_use]
    pub fn properties(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let Some(props) = self.doc.find_child(self.doc.root_index(), "properties") else {
            return map;
        };
        for &cid in &props.children {
            if let Some(el) = self.doc.element(cid) {
                map.insert(el.local_name.clone(), inner_text(&self.doc, el));
            }
        }
        map
    }

    /// `<modules>/<module>` entries.
    #[must_use]
    pub fn modules(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Some(mods) = self.doc.find_child(self.doc.root_index(), "modules") else {
            return out;
        };
        for &cid in &mods.children {
            if let Some(el) = self.doc.element(cid)
                && el.local_name == "module"
            {
                out.push(inner_text(&self.doc, el));
            }
        }
        out
    }

    /// `<dependencies>/<dependency>` entries.
    #[must_use]
    pub fn dependencies(&self) -> Vec<MavenDependency> {
        let mut out = Vec::new();
        let Some(deps) = self.doc.find_child(self.doc.root_index(), "dependencies") else {
            return out;
        };
        for &cid in &deps.children {
            if let Some(el) = self.doc.element(cid)
                && el.local_name == "dependency"
            {
                out.push(MavenDependency {
                    group_id: self
                        .doc
                        .find_child(cid, "groupId")
                        .map(|e| inner_text(&self.doc, e)),
                    artifact_id: self
                        .doc
                        .find_child(cid, "artifactId")
                        .map(|e| inner_text(&self.doc, e)),
                    version: self
                        .doc
                        .find_child(cid, "version")
                        .map(|e| inner_text(&self.doc, e)),
                    scope: self
                        .doc
                        .find_child(cid, "scope")
                        .map(|e| inner_text(&self.doc, e)),
                    element_index: cid,
                });
            }
        }
        out
    }

    /// Updates or inserts `<version>` on `<project>`.
    pub fn set_version(&mut self, version: &str) -> Result<&mut Self, BuildXmlError> {
        if let Some(el) = self.doc.find_child(self.doc.root_index(), "version") {
            self.edits.push(PomEdit::ReplaceText {
                elem_idx: el.index,
                text: version.to_owned(),
            });
        } else {
            self.edits.push(PomEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: format!("<version>{}</version>", escape_text(version)?),
            });
        }
        Ok(self)
    }

    /// Updates or inserts a `<properties>` entry.
    pub fn set_property(
        &mut self,
        property_name: &str,
        value: &str,
    ) -> Result<&mut Self, BuildXmlError> {
        if !corexml_core::is_valid_xml_name(property_name, corexml_core::Xml10Edition::Fifth) {
            return Err(BuildXmlError::new(
                "POM_INVALID_PROPERTY_NAME",
                "Invalid XML element name for Maven property.",
            ));
        }
        let snippet = format!("<{property_name}>{}</{property_name}>", escape_text(value)?);
        if let Some(props) = self.doc.find_child(self.doc.root_index(), "properties") {
            if let Some(existing) = self.doc.find_child(props.index, property_name) {
                self.edits.push(PomEdit::ReplaceText {
                    elem_idx: existing.index,
                    text: value.to_owned(),
                });
            } else {
                self.edits.push(PomEdit::InsertChild {
                    elem_idx: props.index,
                    xml: snippet,
                });
            }
        } else {
            self.edits.push(PomEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: format!("<properties>{snippet}</properties>"),
            });
        }
        Ok(self)
    }

    /// Updates `<version>` on a dependency matching `(group_id, artifact_id)`.
    pub fn set_dependency_version(
        &mut self,
        group_id: &str,
        artifact_id: &str,
        version: &str,
    ) -> Result<&mut Self, BuildXmlError> {
        let Some(dep) = self.dependencies().into_iter().find(|d| {
            d.group_id.as_deref() == Some(group_id) && d.artifact_id.as_deref() == Some(artifact_id)
        }) else {
            return Err(BuildXmlError::new(
                "POM_DEPENDENCY_NOT_FOUND",
                format!("Dependency '{group_id}:{artifact_id}' was not found."),
            ));
        };
        if let Some(ver) = self.doc.find_child(dep.element_index, "version") {
            self.edits.push(PomEdit::ReplaceText {
                elem_idx: ver.index,
                text: version.to_owned(),
            });
        } else {
            self.edits.push(PomEdit::InsertChild {
                elem_idx: dep.element_index,
                xml: format!("<version>{}</version>", escape_text(version)?),
            });
        }
        Ok(self)
    }

    /// Adds a `<module>` entry, optionally enforcing repository containment.
    pub fn add_module(
        &mut self,
        module_path: &str,
        containment: Option<&BuildPathContainmentPolicy>,
        pom_relative_directory: Option<&str>,
    ) -> Result<&mut Self, BuildXmlError> {
        if let Some(policy) = containment {
            let _ = policy
                .resolve_and_ensure_contained(module_path, pom_relative_directory)
                .map_err(BuildXmlError::from_containment)?;
        }
        let snippet = format!("<module>{}</module>", escape_text(module_path)?);
        if let Some(mods) = self.doc.find_child(self.doc.root_index(), "modules") {
            self.edits.push(PomEdit::InsertChild {
                elem_idx: mods.index,
                xml: snippet,
            });
        } else {
            self.edits.push(PomEdit::InsertChild {
                elem_idx: self.doc.root_index(),
                xml: format!("<modules>{snippet}</modules>"),
            });
        }
        Ok(self)
    }

    /// Removes matching `<module>` entries.
    pub fn remove_module(&mut self, module_path: &str) -> Result<&mut Self, BuildXmlError> {
        let Some(mods) = self.doc.find_child(self.doc.root_index(), "modules") else {
            return Ok(self);
        };
        let targets: Vec<usize> = mods
            .children
            .iter()
            .copied()
            .filter(|&cid| {
                self.doc.element(cid).is_some_and(|e| {
                    e.local_name == "module" && inner_text(&self.doc, e) == module_path
                })
            })
            .collect();
        for elem_idx in targets {
            self.edits.push(PomEdit::Remove { elem_idx });
        }
        Ok(self)
    }

    /// Validates `<parent>/<relativePath>` and all `<modules>/<module>` entries against `containment`.
    #[must_use]
    pub fn validate_paths(
        &self,
        containment: &BuildPathContainmentPolicy,
        pom_relative_directory: Option<&str>,
    ) -> Vec<BuildPathValidationResult> {
        let mut results = Vec::new();
        if let Some(parent) = self.parent()
            && let Some(rel) = parent.relative_path
            && !rel.is_empty()
        {
            results.push(containment.evaluate(&rel, pom_relative_directory));
        }
        for m in self.modules() {
            results.push(containment.evaluate(&m, pom_relative_directory));
        }
        results
    }

    /// Applies queued minimal-diff edits into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_utf8_bytes(&self) -> Result<ScrubbedBuf, BuildXmlError> {
        let mut patcher = XmlSpanPatcher::new(&self.doc);
        for edit in &self.edits {
            match edit {
                PomEdit::ReplaceText { elem_idx, text } => {
                    patcher
                        .replace_element_text(*elem_idx, text)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                PomEdit::InsertChild { elem_idx, xml } => {
                    patcher
                        .insert_child_xml(*elem_idx, xml)
                        .map_err(BuildXmlError::from_trivia)?;
                }
                PomEdit::Remove { elem_idx } => {
                    patcher
                        .remove_element(*elem_idx)
                        .map_err(BuildXmlError::from_trivia)?;
                }
            }
        }
        patcher.apply().map_err(BuildXmlError::from_trivia)
    }
}
