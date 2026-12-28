//! Streaming STEP-XML AP242 (`<uos>`) reader over `.stpx` and hardened `.stpxz` archives with a
//! spill-to-disk hash-partitioned `id`/`ref` graph index that cleans up deterministically on drop.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, ZipFailureKind};

use crate::error::{ManufacturingError, ManufacturingFailureKind};

const SPILL_BUCKETS: usize = 16;
static SPILL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Parsed STEP-XML AP242 header metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepXmlHeader {
    /// Logical file name.
    pub name: Option<String>,
    /// ISO timestamp string.
    pub time_stamp: Option<String>,
    /// Author name.
    pub author: Option<String>,
    /// Organization name.
    pub organization: Option<String>,
    /// Preprocessor version.
    pub preprocessor_version: Option<String>,
    /// Originating CAD system.
    pub originating_system: Option<String>,
    /// Authorization note.
    pub authorization: Option<String>,
}

/// Streamed STEP-XML entity record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepEntityInfo {
    /// Entity `id` attribute.
    pub id: String,
    /// Entity element local name.
    pub entity_type: String,
    /// Outgoing `ref`/`refs` target entity IDs.
    pub references: Vec<String>,
}

/// Telemetry returned by [`StepXmlIndex::traverse_references`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepGraphTraversalResult {
    /// Total entity nodes visited.
    pub nodes_visited: usize,
    /// Total reference edges traversed.
    pub edges_traversed: usize,
    /// Maximum DFS depth reached.
    pub max_depth_reached: usize,
}

/// Configuration and safety quotas for [`StepXmlReader`].
#[derive(Debug, Clone)]
pub struct StepXmlReaderOptions {
    /// Maximum entities kept in memory before spilling buckets to temp files.
    pub in_memory_ref_threshold: usize,
    /// Optional parent directory for spill files (defaults to OS temp dir).
    pub spill_directory: Option<PathBuf>,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum UTF-8 input bytes (default 64 MiB).
    pub max_buffer_bytes: usize,
    /// Maximum entity count (default 5,000,000).
    pub max_entities: u64,
    /// Maximum cumulative bytes written to spill files (default 1 GiB).
    pub max_spill_bytes: u64,
    /// Maximum outgoing reference IDs per entity (default 65,536).
    pub max_references_per_entity: usize,
    /// Maximum header field length in bytes (default 65,536).
    pub max_header_field_length: usize,
    /// ZIP limits applied to `.stpxz` containers.
    pub zip_limits: XmlZipPackageLimits,
    /// Whether to populate the lookup/graph index (default `true`).
    pub build_reference_index: bool,
}

impl Default for StepXmlReaderOptions {
    fn default() -> Self {
        Self {
            in_memory_ref_threshold: 10_000,
            spill_directory: None,
            max_depth: 64,
            max_buffer_bytes: 64 * 1024 * 1024,
            max_entities: 5_000_000,
            max_spill_bytes: 1024 * 1024 * 1024,
            max_references_per_entity: 65_536,
            max_header_field_length: 65_536,
            zip_limits: XmlZipPackageLimits {
                max_entries: 64,
                max_entry_bytes: 64 * 1024 * 1024,
                max_total_bytes: 256 * 1024 * 1024,
                max_compression_ratio: 100.0,
                allow_nested_archives: false,
                ..XmlZipPackageLimits::default()
            },
            build_reference_index: true,
        }
    }
}

/// Spill-backed STEP-XML AP242 `id`/`ref` index with deterministic temp-file cleanup on drop.
#[derive(Debug)]
pub struct StepXmlIndex {
    uos_namespace_uri: String,
    header: Option<StepXmlHeader>,
    entity_count: u64,
    reference_count: u64,
    in_memory: HashMap<String, StepEntityInfo>,
    spill_dir: Option<PathBuf>,
    spill_files: [Option<PathBuf>; SPILL_BUCKETS],
    spill_bytes_written: u64,
    spill_file_count: usize,
    threshold: usize,
    max_spill_bytes: u64,
    spill_parent: Option<PathBuf>,
}

impl StepXmlIndex {
    fn new(threshold: usize, spill_parent: Option<PathBuf>, max_spill_bytes: u64) -> Self {
        Self {
            uos_namespace_uri: String::new(),
            header: None,
            entity_count: 0,
            reference_count: 0,
            in_memory: HashMap::new(),
            spill_dir: None,
            spill_files: [const { None }; SPILL_BUCKETS],
            spill_bytes_written: 0,
            spill_file_count: 0,
            threshold,
            max_spill_bytes,
            spill_parent,
        }
    }

    /// Returns the `<uos>` namespace URI observed.
    #[must_use]
    pub fn uos_namespace_uri(&self) -> &str {
        &self.uos_namespace_uri
    }

    /// Returns the parsed STEP-XML header, if present.
    #[must_use]
    pub const fn header(&self) -> Option<&StepXmlHeader> {
        self.header.as_ref()
    }

    /// Returns the total entity count processed.
    #[must_use]
    pub const fn entity_count(&self) -> u64 {
        self.entity_count
    }

    /// Returns the total outgoing reference count processed.
    #[must_use]
    pub const fn reference_count(&self) -> u64 {
        self.reference_count
    }

    /// Returns `true` when the index spilled entities to temporary bucket files.
    #[must_use]
    pub const fn has_spilled(&self) -> bool {
        self.spill_dir.is_some()
    }

    /// Returns total bytes written to spill files.
    #[must_use]
    pub const fn spill_bytes_written(&self) -> u64 {
        self.spill_bytes_written
    }

    /// Returns number of spill bucket files created.
    #[must_use]
    pub const fn spill_file_count(&self) -> usize {
        self.spill_file_count
    }

    /// Returns the temporary spill directory path, if spilled (removed automatically on drop).
    #[must_use]
    pub fn spill_dir(&self) -> Option<&PathBuf> {
        self.spill_dir.as_ref()
    }

    fn insert_entity(&mut self, entity: StepEntityInfo) -> Result<(), ManufacturingError> {
        self.entity_count = self.entity_count.saturating_add(1);
        self.reference_count = self
            .reference_count
            .saturating_add(entity.references.len() as u64);

        if self.spill_dir.is_none() && self.in_memory.len() >= self.threshold {
            self.spill_all_to_disk()?;
        }

        if self.spill_dir.is_some() {
            self.append_spilled(&entity)
        } else {
            if self.in_memory.insert(entity.id.clone(), entity).is_some() {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::DuplicateElement,
                    "MFG_STEP_DUP_ID",
                    "Duplicate entity id in STEP-XML document.",
                ));
            }
            Ok(())
        }
    }

    fn ensure_spill_dir(&mut self) -> Result<PathBuf, ManufacturingError> {
        if let Some(dir) = &self.spill_dir {
            return Ok(dir.clone());
        }
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = self.spill_parent.clone().unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("corexml_step_spill_{nanos}_{seq}"));
        fs::create_dir_all(&dir).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_DIR",
                "Failed to create STEP-XML spill directory.",
            )
        })?;
        self.spill_dir = Some(dir.clone());
        Ok(dir)
    }

    fn spill_all_to_disk(&mut self) -> Result<(), ManufacturingError> {
        let _ = self.ensure_spill_dir()?;
        let drained: Vec<StepEntityInfo> = self.in_memory.drain().map(|(_, v)| v).collect();
        for ent in drained {
            self.append_spilled(&ent)?;
        }
        Ok(())
    }

    fn append_spilled(&mut self, entity: &StepEntityInfo) -> Result<(), ManufacturingError> {
        let dir = self.ensure_spill_dir()?;
        let bucket = fnv1a_hash(&entity.id) % SPILL_BUCKETS;
        let path = match self.spill_files.get(bucket).and_then(Option::as_ref) {
            Some(p) => p.clone(),
            None => {
                let p = dir.join(format!("bucket_{bucket:02}.tsv"));
                if let Some(slot) = self.spill_files.get_mut(bucket) {
                    *slot = Some(p.clone());
                    self.spill_file_count = self.spill_file_count.saturating_add(1);
                }
                p
            }
        };
        let line = format!(
            "{}\t{}\t{}\n",
            entity.id,
            entity.entity_type,
            entity.references.join(",")
        );
        let next_bytes = self
            .spill_bytes_written
            .checked_add(line.len() as u64)
            .ok_or_else(|| {
                ManufacturingError::new(
                    ManufacturingFailureKind::LimitExceeded,
                    "MFG_STEP_SPILL_LIMIT",
                    "STEP-XML spill byte count overflowed.",
                )
            })?;
        if next_bytes > self.max_spill_bytes {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_SPILL_LIMIT",
                "STEP-XML spill files exceeded max_spill_bytes.",
            ));
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_OPEN",
                    "Failed to open STEP-XML spill bucket file.",
                )
            })?;
        f.write_all(line.as_bytes()).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_WRITE",
                "Failed to write STEP-XML spill bucket file.",
            )
        })?;
        self.spill_bytes_written = next_bytes;
        Ok(())
    }

    /// Looks up a STEP entity by `id` from memory or its spilled hash bucket.
    #[must_use]
    pub fn try_get_entity(&self, id: &str) -> Option<StepEntityInfo> {
        if self.spill_dir.is_none() {
            return self.in_memory.get(id).cloned();
        }
        let bucket = fnv1a_hash(id) % SPILL_BUCKETS;
        let path = self.spill_files.get(bucket)?.as_ref()?;
        let file = File::open(path).ok()?;
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let mut parts = line.splitn(3, '\t');
            let e_id = parts.next()?;
            if e_id == id {
                let entity_type = parts.next().unwrap_or("").to_owned();
                let refs_raw = parts.next().unwrap_or("");
                let references = if refs_raw.is_empty() {
                    Vec::new()
                } else {
                    refs_raw.split(',').map(str::to_owned).collect()
                };
                return Some(StepEntityInfo {
                    id: e_id.to_owned(),
                    entity_type,
                    references,
                });
            }
        }
        None
    }

    /// Traverses outgoing `ref`/`refs` edges starting at `root_id` with cycle and diamond-DAG
    /// visit-amplification protection.
    pub fn traverse_references(
        &self,
        root_id: &str,
        max_depth: usize,
        max_visits: usize,
    ) -> Result<StepGraphTraversalResult, ManufacturingError> {
        let mut on_stack = HashSet::new();
        let mut visits = 0usize;
        let mut edges = 0usize;
        let mut max_d = 0usize;
        self.dfs(
            root_id,
            0,
            max_depth,
            max_visits,
            &mut on_stack,
            &mut visits,
            &mut edges,
            &mut max_d,
        )?;
        Ok(StepGraphTraversalResult {
            nodes_visited: visits,
            edges_traversed: edges,
            max_depth_reached: max_d,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        &self,
        id: &str,
        depth: usize,
        max_depth: usize,
        max_visits: usize,
        on_stack: &mut HashSet<String>,
        visits: &mut usize,
        edges: &mut usize,
        max_d: &mut usize,
    ) -> Result<(), ManufacturingError> {
        if depth > max_depth {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::GraphAmplificationLimitExceeded,
                "MFG_STEP_MAX_DEPTH",
                "STEP-XML graph traversal exceeded max_depth.",
            ));
        }
        if on_stack.contains(id) {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::CyclicReferenceDetected,
                "MFG_STEP_CYCLE",
                "Cyclic reference detected in STEP-XML entity graph.",
            ));
        }
        *visits = visits.saturating_add(1);
        if *visits > max_visits {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::GraphAmplificationLimitExceeded,
                "MFG_STEP_AMPLIFICATION",
                "STEP-XML graph traversal exceeded max_visits amplification guard.",
            ));
        }
        if depth > *max_d {
            *max_d = depth;
        }
        let Some(ent) = self.try_get_entity(id) else {
            return Ok(());
        };
        on_stack.insert(id.to_owned());
        for target in &ent.references {
            *edges = edges.saturating_add(1);
            self.dfs(
                target,
                depth.saturating_add(1),
                max_depth,
                max_visits,
                on_stack,
                visits,
                edges,
                max_d,
            )?;
        }
        on_stack.remove(id);
        Ok(())
    }
}

impl Drop for StepXmlIndex {
    fn drop(&mut self) {
        if let Some(dir) = self.spill_dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

/// Streaming STEP-XML AP242 reader for `.stpx` and `.stpxz`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StepXmlReader;

impl StepXmlReader {
    /// Parses a STEP-XML AP242 `.stpx` UTF-8 byte slice into a [`StepXmlIndex`].
    pub fn read_stpx(
        utf8_xml: &[u8],
        options: &StepXmlReaderOptions,
    ) -> Result<StepXmlIndex, ManufacturingError> {
        if options.in_memory_ref_threshold == 0
            || options.max_depth == 0
            || options.max_buffer_bytes == 0
            || options.max_entities == 0
            || options.max_spill_bytes == 0
        {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_STEP_INVALID_OPTS",
                "StepXmlReaderOptions quotas must be positive.",
            ));
        }
        if utf8_xml.len() > options.max_buffer_bytes {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_INPUT_LIMIT",
                "STEP-XML input exceeds max_buffer_bytes.",
            ));
        }

        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_buffer_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;
        let mut index = StepXmlIndex::new(
            options.in_memory_ref_threshold,
            options.spill_directory.clone(),
            options.max_spill_bytes,
        );
        let mut seen_root = false;
        let mut in_header = false;
        let mut header = StepXmlHeader::default();
        let mut cur_field = None::<String>;
        let mut text_buf = String::new();
        let mut depth = 0usize;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    if !seen_root {
                        seen_root = true;
                        if local_name != "uos" {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_STEP_ROOT",
                                "STEP-XML root element must be <uos>.",
                            ));
                        }
                        index.uos_namespace_uri = namespace_uri.unwrap_or_default();
                        depth = 1;
                        continue;
                    }
                    depth = depth.saturating_add(1);
                    if depth == 2 && local_name == "header" {
                        in_header = true;
                        continue;
                    }
                    if in_header && depth == 3 {
                        cur_field = Some(local_name);
                        text_buf = String::new();
                        continue;
                    }
                    if !in_header && let Some(id) = attr_val(&attributes, "id") {
                        if index.entity_count >= options.max_entities {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::LimitExceeded,
                                "MFG_STEP_ENTITY_LIMIT",
                                "STEP-XML entity count exceeded max_entities.",
                            ));
                        }
                        let mut refs = Vec::new();
                        for r_attr in ["ref", "refs"] {
                            if let Some(raw_refs) = attr_val(&attributes, r_attr) {
                                for tok in raw_refs.split_whitespace() {
                                    if refs.len() >= options.max_references_per_entity {
                                        return Err(ManufacturingError::new(
                                            ManufacturingFailureKind::LimitExceeded,
                                            "MFG_STEP_REF_LIMIT",
                                            "STEP-XML entity exceeded max_references_per_entity.",
                                        ));
                                    }
                                    refs.push(tok.to_owned());
                                }
                            }
                        }
                        if options.build_reference_index {
                            index.insert_entity(StepEntityInfo {
                                id: id.to_owned(),
                                entity_type: local_name,
                                references: refs,
                            })?;
                        } else {
                            index.entity_count = index.entity_count.saturating_add(1);
                            index.reference_count =
                                index.reference_count.saturating_add(refs.len() as u64);
                        }
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if cur_field.is_some() && text_buf.len() < options.max_header_field_length {
                        let rem = options
                            .max_header_field_length
                            .saturating_sub(text_buf.len());
                        let s = t.as_str();
                        if let Some(part) = s.get(..s.len().min(rem)) {
                            text_buf.push_str(part);
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    if in_header
                        && depth == 3
                        && let Some(f) = cur_field.take()
                    {
                        let val = text_buf.trim().to_owned();
                        text_buf = String::new();
                        if !val.is_empty() {
                            match f.as_str() {
                                "name" => header.name = Some(val),
                                "time_stamp" => header.time_stamp = Some(val),
                                "author" => header.author = Some(val),
                                "organization" => header.organization = Some(val),
                                "preprocessor_version" => header.preprocessor_version = Some(val),
                                "originating_system" => header.originating_system = Some(val),
                                "authorization" => header.authorization = Some(val),
                                _ => {}
                            }
                        }
                    } else if in_header && depth == 2 && local_name == "header" {
                        in_header = false;
                        index.header = Some(header.clone());
                    }
                    depth = depth.saturating_sub(1);
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }
        if !seen_root {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidXml,
                "MFG_STEP_EMPTY",
                "STEP-XML document is empty.",
            ));
        }
        Ok(index)
    }

    /// Reads a compressed `.stpxz` STEP-XML archive via `corexml-zip`.
    pub fn read_stpxz(
        zip_bytes: &[u8],
        options: &StepXmlReaderOptions,
    ) -> Result<StepXmlIndex, ManufacturingError> {
        let mut zr =
            XmlZipPackageReader::open(zip_bytes, options.zip_limits.clone()).map_err(|e| {
                let kind = match e.kind {
                    ZipFailureKind::InvalidPath | ZipFailureKind::SymlinkProhibited => {
                        ManufacturingFailureKind::PathTraversalBlocked
                    }
                    ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                        ManufacturingFailureKind::LimitExceeded
                    }
                    _ => ManufacturingFailureKind::InvalidPackage,
                };
                ManufacturingError::new(kind, "MFG_STEP_ZIP", e.to_string())
            })?;
        let mut target: Option<String> = None;
        for info in zr.entries() {
            let lower = info.name.to_ascii_lowercase();
            if lower.ends_with(".stpx") || lower.ends_with(".xml") {
                if target.is_some() {
                    return Err(ManufacturingError::new(
                        ManufacturingFailureKind::DuplicateElement,
                        "MFG_STEP_ZIP_MULTI",
                        "Archive contains multiple STEP-XML entries.",
                    ));
                }
                target = Some(info.name.clone());
            }
        }
        let Some(entry_name) = target else {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::MissingRequiredContent,
                "MFG_STEP_ZIP_MISSING",
                "Archive contains no .stpx or .xml entry.",
            ));
        };
        let bytes = zr.read_entry_bytes(&entry_name).map_err(|e| {
            ManufacturingError::new(
                ManufacturingFailureKind::InvalidPackage,
                "MFG_STEP_ZIP_READ",
                e.to_string(),
            )
        })?;
        Self::read_stpx(bytes.as_slice(), options)
    }
}

fn fnv1a_hash(s: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h as usize
}

fn attr_val<'a>(attrs: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == name)
        .map(|a| a.value.as_str())
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> ManufacturingError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => ManufacturingFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            ManufacturingFailureKind::LimitExceeded
        }
        _ => ManufacturingFailureKind::InvalidXml,
    };
    ManufacturingError::new(kind, "MFG_STEP_XML", err.to_string())
}
