//! Streaming STEP-XML AP242 (`<uos>`) reader over `.stpx` and hardened `.stpxz` archives with a
//! spill-to-disk hash-partitioned binary `id`/`ref` graph index (`.bin` + O(1) open-addressed
//! `.idx`) that verifies exact duplicate-ID freedom and cleans up deterministically on drop.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
    parse_xsd_datetime,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, ZipFailureKind};

use crate::error::{ManufacturingError, ManufacturingFailureKind};

const BUCKET_BITS: u32 = 5;
const SPILL_BUCKETS: usize = 1 << BUCKET_BITS; // 32
const BUCKET_MASK: u64 = (SPILL_BUCKETS as u64) - 1;
const MIN_MAX_PARTITION_RECORDS: u64 = 4_096;
const MAX_SUB_PARTITION_DEPTH: u32 = 11;
const INDEX_SLOT_BYTES: usize = 16; // u64 hash64 + i64 record_offset
const EMPTY_SLOT_OFFSET: i64 = -1;
const MAX_SPILL_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_SPILL_REF_COUNT: usize = 1_000_000;
const MAX_TRAVERSAL_DEPTH: usize = 1_024;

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

#[derive(Debug)]
enum PartitionNode {
    Internal {
        children: Vec<Option<Self>>,
    },
    Leaf {
        data_path: PathBuf,
        index_path: PathBuf,
        data_length: u64,
        slot_count: usize,
        slot_mask: u64,
    },
}

struct TraversalFrame {
    id: String,
    references: Vec<String>,
    next_ref_index: usize,
    depth: usize,
}

/// Spill-backed STEP-XML AP242 `id`/`ref` index with deterministic temp-file cleanup on drop.
#[derive(Debug)]
pub struct StepXmlIndex {
    uos_namespace_uri: String,
    header: Option<StepXmlHeader>,
    entity_count: u64,
    reference_count: u64,
    hash_seed: u64,
    in_memory: HashMap<String, StepEntityInfo>,
    spill_dir: Option<PathBuf>,
    bucket_paths: [Option<PathBuf>; SPILL_BUCKETS],
    bucket_writers: [Option<BufWriter<File>>; SPILL_BUCKETS],
    bucket_counts: [u64; SPILL_BUCKETS],
    partitions: Option<Vec<Option<PartitionNode>>>,
    next_sub_file_id: u64,
    spill_bytes_written: u64,
    spill_file_count: usize,
    threshold: usize,
    max_spill_bytes: u64,
    spill_parent: Option<PathBuf>,
    completed: bool,
}

impl StepXmlIndex {
    fn new(threshold: usize, spill_parent: Option<PathBuf>, max_spill_bytes: u64) -> Self {
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let hash_seed = RandomState::new().hash_one(seq) ^ 0x9E37_79B9_7F4A_7C15;
        Self {
            uos_namespace_uri: String::new(),
            header: None,
            entity_count: 0,
            reference_count: 0,
            hash_seed,
            in_memory: HashMap::new(),
            spill_dir: None,
            bucket_paths: [const { None }; SPILL_BUCKETS],
            bucket_writers: [const { None }; SPILL_BUCKETS],
            bucket_counts: [0; SPILL_BUCKETS],
            partitions: None,
            next_sub_file_id: 0,
            spill_bytes_written: 0,
            spill_file_count: 0,
            threshold,
            max_spill_bytes,
            spill_parent,
            completed: false,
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

    /// Returns number of spill bucket/index files currently tracked.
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
        if self.spill_dir.is_none() {
            if self.in_memory.contains_key(&entity.id) {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::DuplicateElement,
                    "MFG_STEP_DUPLICATE_ID",
                    "STEP-XML document contains a duplicate entity id.",
                ));
            }
            self.entity_count = self.entity_count.saturating_add(1);
            self.reference_count = self
                .reference_count
                .saturating_add(entity.references.len() as u64);
            self.in_memory.insert(entity.id.clone(), entity);
            if self.in_memory.len() >= self.threshold {
                self.spill_all_to_disk()?;
            }
            return Ok(());
        }

        self.entity_count = self.entity_count.saturating_add(1);
        self.reference_count = self
            .reference_count
            .saturating_add(entity.references.len() as u64);
        self.append_spilled(&entity)
    }

    fn ensure_spill_dir(&mut self) -> Result<PathBuf, ManufacturingError> {
        if let Some(dir) = &self.spill_dir {
            return Ok(dir.clone());
        }
        let base = validate_spill_root_directory(self.spill_parent.as_deref())?;
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("corexml_step_spill_{nanos}_{seq}"));
        create_private_dir(&dir)?;
        self.spill_dir = Some(dir.clone());
        Ok(dir)
    }

    fn spill_all_to_disk(&mut self) -> Result<(), ManufacturingError> {
        let _ = self.ensure_spill_dir()?;
        let drained: Vec<StepEntityInfo> = self.in_memory.drain().map(|(_, v)| v).collect();
        self.in_memory.shrink_to_fit();
        for ent in drained {
            if let Err(err) = self.append_spilled(&ent) {
                self.cleanup_spill_files();
                return Err(err);
            }
        }
        Ok(())
    }

    fn append_spilled(&mut self, entity: &StepEntityInfo) -> Result<(), ManufacturingError> {
        let dir = self.ensure_spill_dir()?;
        let hash64 = compute_hash64(self.hash_seed, &entity.id);
        let bucket = (hash64 & BUCKET_MASK) as usize;
        if self
            .bucket_writers
            .get(bucket)
            .and_then(Option::as_ref)
            .is_none()
        {
            let p = dir.join(format!("b{bucket:02}.bin"));
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&p)
                .map_err(|_| {
                    ManufacturingError::new(
                        ManufacturingFailureKind::SpillIoFailure,
                        "MFG_STEP_SPILL_OPEN",
                        "Failed to create STEP-XML spill bucket file.",
                    )
                })?;
            if let Some(slot) = self.bucket_paths.get_mut(bucket) {
                *slot = Some(p);
            }
            if let Some(slot) = self.bucket_writers.get_mut(bucket) {
                *slot = Some(BufWriter::with_capacity(32 * 1024, file));
            }
            self.spill_file_count = self.spill_file_count.saturating_add(1);
        }

        let written = {
            let writer = self
                .bucket_writers
                .get_mut(bucket)
                .and_then(Option::as_mut)
                .ok_or_else(|| {
                    ManufacturingError::new(
                        ManufacturingFailureKind::SpillIoFailure,
                        "MFG_STEP_SPILL_OPEN",
                        "Missing STEP-XML spill bucket writer.",
                    )
                })?;
            write_record(writer, entity)?
        };
        self.account_spill_bytes(written)?;
        if let Some(cnt) = self.bucket_counts.get_mut(bucket) {
            *cnt = cnt.saturating_add(1);
        }
        Ok(())
    }

    fn account_spill_bytes(&mut self, bytes: u64) -> Result<(), ManufacturingError> {
        let next = self.spill_bytes_written.checked_add(bytes).ok_or_else(|| {
            ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_SPILL_LIMIT",
                "STEP-XML spill byte count overflowed.",
            )
        })?;
        if next > self.max_spill_bytes {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_SPILL_LIMIT",
                "STEP-XML spill files exceeded max_spill_bytes.",
            ));
        }
        self.spill_bytes_written = next;
        Ok(())
    }

    /// Finalizes all spilled buckets, recursively sub-partitioning oversized buckets, enforcing
    /// exact duplicate-ID freedom, and building O(1) open-addressed on-disk `.idx` tables.
    fn complete(&mut self) -> Result<(), ManufacturingError> {
        if self.completed {
            return Ok(());
        }
        if self.spill_dir.is_none() {
            self.completed = true;
            return Ok(());
        }

        for slot in &mut self.bucket_writers {
            if let Some(mut writer) = slot.take()
                && writer.flush().is_err()
            {
                self.cleanup_spill_files();
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_FLUSH",
                    "Failed to flush STEP-XML spill bucket file.",
                ));
            }
        }

        let max_partition_records = (self.threshold as u64).max(MIN_MAX_PARTITION_RECORDS);
        let mut built: Vec<Option<PartitionNode>> = Vec::with_capacity(SPILL_BUCKETS);
        for _ in 0..SPILL_BUCKETS {
            built.push(None);
        }

        for bucket in 0..SPILL_BUCKETS {
            let count = self.bucket_counts.get(bucket).copied().unwrap_or(0);
            if count == 0 {
                continue;
            }
            let Some(path) = self
                .bucket_paths
                .get(bucket)
                .and_then(Option::as_ref)
                .cloned()
            else {
                continue;
            };
            match self.finalize_partition(&path, count, 0, max_partition_records) {
                Ok(node) => {
                    if let Some(slot) = built.get_mut(bucket) {
                        *slot = Some(node);
                    }
                }
                Err(err) => {
                    self.cleanup_spill_files();
                    return Err(err);
                }
            }
        }

        self.partitions = Some(built);
        self.completed = true;
        Ok(())
    }

    fn finalize_partition(
        &mut self,
        data_path: &Path,
        record_count: u64,
        level: u32,
        max_partition_records: u64,
    ) -> Result<PartitionNode, ManufacturingError> {
        if record_count > max_partition_records && level < MAX_SUB_PARTITION_DEPTH {
            return self.sub_partition_and_finalize(data_path, level, max_partition_records);
        }
        self.build_indexed_leaf_partition(data_path, record_count)
    }

    fn sub_partition_and_finalize(
        &mut self,
        data_path: &Path,
        level: u32,
        max_partition_records: u64,
    ) -> Result<PartitionNode, ManufacturingError> {
        let next_level = level.saturating_add(1);
        let shift = next_level.saturating_mul(BUCKET_BITS);

        let mut child_writers: Vec<Option<BufWriter<File>>> = Vec::with_capacity(SPILL_BUCKETS);
        let mut child_paths: Vec<Option<PathBuf>> = Vec::with_capacity(SPILL_BUCKETS);
        let mut child_counts = [0u64; SPILL_BUCKETS];
        for _ in 0..SPILL_BUCKETS {
            child_writers.push(None);
            child_paths.push(None);
        }

        {
            let file = File::open(data_path).map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_READ_IO",
                    "Failed to open STEP-XML spill bucket for sub-partitioning.",
                )
            })?;
            let data_len = file.metadata().map(|m| m.len()).map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_READ_IO",
                    "Failed to inspect STEP-XML spill bucket length.",
                )
            })?;
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut pos = 0u64;
            let mut prev_id: Option<String> = None;

            while pos < data_len {
                let (item, consumed) = read_record(&mut reader)?;
                pos = pos.saturating_add(consumed);
                if prev_id.as_deref() == Some(item.id.as_str()) {
                    return Err(ManufacturingError::new(
                        ManufacturingFailureKind::DuplicateElement,
                        "MFG_STEP_DUPLICATE_ID",
                        "STEP-XML document contains a duplicate entity id.",
                    ));
                }
                prev_id = Some(item.id.clone());

                let hash64 = compute_hash64(self.hash_seed, &item.id);
                let sub = ((hash64 >> shift) & BUCKET_MASK) as usize;
                if child_writers.get(sub).and_then(Option::as_ref).is_none() {
                    let sub_path = self.next_sub_partition_path()?;
                    let f = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&sub_path)
                        .map_err(|_| {
                            ManufacturingError::new(
                                ManufacturingFailureKind::SpillIoFailure,
                                "MFG_STEP_SPILL_OPEN",
                                "Failed to create STEP-XML sub-partition file.",
                            )
                        })?;
                    if let Some(p_slot) = child_paths.get_mut(sub) {
                        *p_slot = Some(sub_path);
                    }
                    if let Some(w_slot) = child_writers.get_mut(sub) {
                        *w_slot = Some(BufWriter::with_capacity(32 * 1024, f));
                    }
                    self.spill_file_count = self.spill_file_count.saturating_add(1);
                }

                let written = {
                    let w = child_writers
                        .get_mut(sub)
                        .and_then(Option::as_mut)
                        .ok_or_else(|| {
                            ManufacturingError::new(
                                ManufacturingFailureKind::SpillIoFailure,
                                "MFG_STEP_SPILL_OPEN",
                                "Missing STEP-XML sub-partition writer.",
                            )
                        })?;
                    write_record(w, &item)?
                };
                self.account_spill_bytes(written)?;
                if let Some(c) = child_counts.get_mut(sub) {
                    *c = c.saturating_add(1);
                }
            }
        }

        for slot in &mut child_writers {
            if let Some(mut w) = slot.take() {
                w.flush().map_err(|_| {
                    ManufacturingError::new(
                        ManufacturingFailureKind::SpillIoFailure,
                        "MFG_STEP_SPILL_FLUSH",
                        "Failed to flush STEP-XML sub-partition file.",
                    )
                })?;
            }
        }

        if fs::remove_file(data_path).is_ok() {
            self.spill_file_count = self.spill_file_count.saturating_sub(1);
        }

        let mut children: Vec<Option<PartitionNode>> = Vec::with_capacity(SPILL_BUCKETS);
        for sub in 0..SPILL_BUCKETS {
            let count = child_counts.get(sub).copied().unwrap_or(0);
            if count == 0 {
                children.push(None);
                continue;
            }
            if let Some(p) = child_paths.get(sub).and_then(Option::as_ref) {
                let child = self.finalize_partition(p, count, next_level, max_partition_records)?;
                children.push(Some(child));
            } else {
                children.push(None);
            }
        }
        Ok(PartitionNode::Internal { children })
    }

    fn build_indexed_leaf_partition(
        &mut self,
        data_path: &Path,
        record_count: u64,
    ) -> Result<PartitionNode, ManufacturingError> {
        let min_slots = record_count
            .checked_mul(2)
            .map(|v| v.max(4))
            .ok_or_else(|| {
                ManufacturingError::new(
                    ManufacturingFailureKind::LimitExceeded,
                    "MFG_STEP_SPILL_LIMIT",
                    "STEP-XML spill partition exceeded indexable slot capacity.",
                )
            })?;
        let slot_count_u64 = min_slots.checked_next_power_of_two().ok_or_else(|| {
            ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_SPILL_LIMIT",
                "STEP-XML spill partition exceeded indexable slot capacity.",
            )
        })?;
        let slot_count = usize::try_from(slot_count_u64).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_SPILL_LIMIT",
                "STEP-XML spill partition exceeded indexable slot capacity.",
            )
        })?;
        let idx_bytes = slot_count_u64
            .checked_mul(INDEX_SLOT_BYTES as u64)
            .ok_or_else(|| {
                ManufacturingError::new(
                    ManufacturingFailureKind::LimitExceeded,
                    "MFG_STEP_SPILL_LIMIT",
                    "STEP-XML spill index byte size overflowed.",
                )
            })?;
        self.account_spill_bytes(idx_bytes)?;

        let slot_mask = slot_count_u64.saturating_sub(1);
        let mut slot_hashes = vec![0u64; slot_count];
        let mut slot_offsets = vec![EMPTY_SLOT_OFFSET; slot_count];
        let mut seen: HashSet<String> = HashSet::new();

        let file = File::open(data_path).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_READ_IO",
                "Failed to open STEP-XML spill bucket for indexing.",
            )
        })?;
        let data_length = file.metadata().map(|m| m.len()).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_READ_IO",
                "Failed to inspect STEP-XML spill bucket length.",
            )
        })?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut pos = 0u64;
        let mut records_read = 0u64;

        while pos < data_length {
            records_read = records_read.saturating_add(1);
            if records_read > record_count {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_CORRUPT",
                    "STEP-XML spill store contained more records than expected.",
                ));
            }
            let record_offset = i64::try_from(pos).map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::LimitExceeded,
                    "MFG_STEP_SPILL_LIMIT",
                    "STEP-XML spill record offset overflowed i64.",
                )
            })?;
            let (item, consumed) = read_record(&mut reader)?;
            pos = pos.saturating_add(consumed);
            if !seen.insert(item.id.clone()) {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::DuplicateElement,
                    "MFG_STEP_DUPLICATE_ID",
                    "STEP-XML document contains a duplicate entity id.",
                ));
            }

            let hash64 = compute_hash64(self.hash_seed, &item.id);
            let mut slot_idx = (compute_slot_hash(hash64) & slot_mask) as usize;
            let mut placed = false;
            for _ in 0..slot_count {
                if slot_offsets.get(slot_idx).copied() == Some(EMPTY_SLOT_OFFSET) {
                    if let Some(h) = slot_hashes.get_mut(slot_idx) {
                        *h = hash64;
                    }
                    if let Some(o) = slot_offsets.get_mut(slot_idx) {
                        *o = record_offset;
                    }
                    placed = true;
                    break;
                }
                slot_idx = (slot_idx.saturating_add(1)) & (slot_count.saturating_sub(1));
            }
            if !placed {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_CORRUPT",
                    "STEP-XML spill index table overflowed unexpectedly.",
                ));
            }
        }

        let mut idx_os = data_path.as_os_str().to_os_string();
        idx_os.push(".idx");
        let index_path = PathBuf::from(idx_os);
        let idx_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&index_path)
            .map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_OPEN",
                    "Failed to create STEP-XML spill index file.",
                )
            })?;
        let mut idx_writer = BufWriter::with_capacity(64 * 1024, idx_file);
        for (h, o) in slot_hashes.iter().zip(slot_offsets.iter()) {
            let mut slot_bytes = [0u8; INDEX_SLOT_BYTES];
            if let Some(dst) = slot_bytes.get_mut(..8) {
                dst.copy_from_slice(&h.to_le_bytes());
            }
            if let Some(dst) = slot_bytes.get_mut(8..16) {
                dst.copy_from_slice(&o.to_le_bytes());
            }
            idx_writer.write_all(&slot_bytes).map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_STEP_SPILL_WRITE",
                    "Failed to write STEP-XML spill index file.",
                )
            })?;
        }
        idx_writer.flush().map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_FLUSH",
                "Failed to flush STEP-XML spill index file.",
            )
        })?;
        self.spill_file_count = self.spill_file_count.saturating_add(1);

        Ok(PartitionNode::Leaf {
            data_path: data_path.to_path_buf(),
            index_path,
            data_length,
            slot_count,
            slot_mask,
        })
    }

    fn next_sub_partition_path(&mut self) -> Result<PathBuf, ManufacturingError> {
        let dir = self.spill_dir.as_ref().ok_or_else(|| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_DIR",
                "Missing STEP-XML spill directory.",
            )
        })?;
        self.next_sub_file_id = self.next_sub_file_id.saturating_add(1);
        Ok(dir.join(format!("p{:06}.bin", self.next_sub_file_id)))
    }

    fn cleanup_spill_files(&mut self) {
        for slot in &mut self.bucket_writers {
            let _ = slot.take();
        }
        self.partitions = None;
        if let Some(dir) = self.spill_dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
        self.spill_file_count = 0;
    }

    /// Looks up a STEP entity by `id` from memory or its spilled O(1) hash-indexed leaf bucket.
    #[must_use]
    pub fn try_get_entity(&self, id: &str) -> Option<StepEntityInfo> {
        if id.is_empty() {
            return None;
        }
        if self.spill_dir.is_none() {
            return self.in_memory.get(id).cloned();
        }
        let partitions = self.partitions.as_ref()?;
        let hash64 = compute_hash64(self.hash_seed, id);
        let mut level = 0u32;
        let mut node = partitions.get((hash64 & BUCKET_MASK) as usize)?.as_ref()?;

        loop {
            match node {
                PartitionNode::Internal { children } => {
                    level = level.saturating_add(1);
                    let sub =
                        ((hash64 >> level.saturating_mul(BUCKET_BITS)) & BUCKET_MASK) as usize;
                    node = children.get(sub)?.as_ref()?;
                }
                PartitionNode::Leaf {
                    data_path,
                    index_path,
                    data_length,
                    slot_count,
                    slot_mask,
                } => {
                    return probe_leaf_partition(
                        data_path,
                        index_path,
                        *data_length,
                        *slot_count,
                        *slot_mask,
                        hash64,
                        id,
                    );
                }
            }
        }
    }

    /// Traverses outgoing `ref`/`refs` edges starting at `root_id` using an iterative stack with
    /// cycle detection, depth limits (`1..=1024`), and diamond-DAG visit-amplification protection.
    pub fn traverse_references(
        &self,
        root_id: &str,
        max_depth: usize,
        max_visits: usize,
    ) -> Result<StepGraphTraversalResult, ManufacturingError> {
        if root_id.is_empty() {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_STEP_INVALID_ROOT_ID",
                "Traversal root_id must not be empty.",
            ));
        }
        if max_depth == 0 || max_depth > MAX_TRAVERSAL_DEPTH || max_visits == 0 {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_STEP_INVALID_TRAVERSAL",
                "max_depth must be in 1..=1024 and max_visits must be positive.",
            ));
        }

        let mut active_path: HashSet<String> = HashSet::new();
        let mut stack: Vec<TraversalFrame> =
            Vec::with_capacity(max_depth.min(64).saturating_add(1));
        let mut visits = 0usize;
        let mut edges = 0usize;
        let mut max_d = 0usize;

        self.enter_traversal_node(
            root_id,
            0,
            max_depth,
            max_visits,
            &mut active_path,
            &mut stack,
            &mut visits,
            &mut max_d,
        )?;

        while let Some(top) = stack.last_mut() {
            if let Some(child_id) = top.references.get(top.next_ref_index).cloned() {
                top.next_ref_index = top.next_ref_index.saturating_add(1);
                let next_depth = top.depth.saturating_add(1);
                edges = edges.saturating_add(1);
                self.enter_traversal_node(
                    &child_id,
                    next_depth,
                    max_depth,
                    max_visits,
                    &mut active_path,
                    &mut stack,
                    &mut visits,
                    &mut max_d,
                )?;
            } else if let Some(done) = stack.pop() {
                active_path.remove(&done.id);
            }
        }

        Ok(StepGraphTraversalResult {
            nodes_visited: visits,
            edges_traversed: edges,
            max_depth_reached: max_d,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_traversal_node(
        &self,
        id: &str,
        depth: usize,
        max_depth: usize,
        max_visits: usize,
        active_path: &mut HashSet<String>,
        stack: &mut Vec<TraversalFrame>,
        visits: &mut usize,
        max_d: &mut usize,
    ) -> Result<(), ManufacturingError> {
        if depth > max_depth {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::GraphAmplificationLimitExceeded,
                "MFG_STEP_MAX_DEPTH",
                "STEP-XML graph traversal exceeded max_depth.",
            ));
        }
        if !active_path.insert(id.to_owned()) {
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
        if let Some(ent) = self.try_get_entity(id)
            && !ent.references.is_empty()
        {
            stack.push(TraversalFrame {
                id: ent.id,
                references: ent.references,
                next_ref_index: 0,
                depth,
            });
            return Ok(());
        }
        active_path.remove(id);
        Ok(())
    }
}

impl Drop for StepXmlIndex {
    fn drop(&mut self) {
        self.cleanup_spill_files();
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
        Self::read_stpx_with_callback(utf8_xml, options, |_| {})
    }

    /// Parses a STEP-XML AP242 `.stpx` UTF-8 byte slice, invoking `on_entity` for each streamed
    /// entity in document order while optionally populating the spill-backed [`StepXmlIndex`].
    pub fn read_stpx_with_callback<F>(
        utf8_xml: &[u8],
        options: &StepXmlReaderOptions,
        mut on_entity: F,
    ) -> Result<StepXmlIndex, ManufacturingError>
    where
        F: FnMut(&StepEntityInfo),
    {
        validate_step_options(options)?;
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
        let mut saw_root_end = false;
        let mut saw_header = false;
        let mut in_header = false;
        let mut seen_header_fields: HashSet<String> = HashSet::new();
        let mut header = StepXmlHeader::default();
        let mut cur_field = None::<String>;
        let mut text_buf = String::new();

        let mut saw_data = false;
        let mut in_data = false;
        let mut data_depth = 0usize;

        let mut in_entity = false;
        let mut entity_depth = 0usize;
        let mut entity_type = String::new();
        let mut entity_id: Option<String> = None;
        let mut entity_refs: Vec<String> = Vec::new();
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
                        if saw_header {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::DuplicateElement,
                                "MFG_STEP_DUPLICATE_HEADER",
                                "STEP-XML document contains duplicate <header> elements.",
                            ));
                        }
                        saw_header = true;
                        in_header = true;
                        continue;
                    }

                    if in_header && depth == 3 {
                        if matches!(
                            local_name.as_str(),
                            "name"
                                | "time_stamp"
                                | "author"
                                | "organization"
                                | "preprocessor_version"
                                | "originating_system"
                                | "authorization"
                        ) {
                            if !seen_header_fields.insert(local_name.clone()) {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::DuplicateElement,
                                    "MFG_STEP_DUPLICATE_HEADER_FIELD",
                                    "STEP-XML header contains duplicate singleton field elements.",
                                ));
                            }
                            cur_field = Some(local_name);
                            text_buf = String::new();
                        }
                        continue;
                    }

                    if depth == 2 && local_name == "data" {
                        if saw_data {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::DuplicateElement,
                                "MFG_STEP_DUPLICATE_DATA",
                                "STEP-XML document contains duplicate <data> sections.",
                            ));
                        }
                        saw_data = true;
                        in_data = true;
                        data_depth = depth;
                        continue;
                    }

                    if !in_header
                        && !in_entity
                        && ((in_data && depth == data_depth.saturating_add(1))
                            || (!in_data && depth == 2))
                    {
                        in_entity = true;
                        entity_depth = depth;
                        entity_type = local_name;
                        entity_id = None;
                        entity_refs = Vec::new();
                        if let Some(raw_id) = attr_val(&attributes, "id") {
                            if raw_id.is_empty() {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::MissingRequiredContent,
                                    "MFG_STEP_EMPTY_ID_ATTR",
                                    "STEP-XML entity id attribute must not be empty.",
                                ));
                            }
                            entity_id = Some(raw_id.to_owned());
                        }
                        collect_ref_attrs(
                            &attributes,
                            &mut entity_refs,
                            options.max_references_per_entity,
                        )?;
                        continue;
                    }

                    if in_entity {
                        collect_ref_attrs(
                            &attributes,
                            &mut entity_refs,
                            options.max_references_per_entity,
                        )?;
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if in_header && cur_field.is_some() {
                        let s = t.as_str();
                        let next_len = text_buf.len().saturating_add(s.len());
                        if next_len > options.max_header_field_length {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::LimitExceeded,
                                "MFG_STEP_HEADER_TOO_LONG",
                                "STEP-XML header field exceeded max_header_field_length.",
                            ));
                        }
                        text_buf.push_str(s);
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
                                "time_stamp" => {
                                    if val.len() > 64 || parse_xsd_datetime(&val).is_err() {
                                        return Err(ManufacturingError::new(
                                            ManufacturingFailureKind::InvalidValue,
                                            "MFG_STEP_INVALID_TIMESTAMP",
                                            "STEP-XML header time_stamp is not a valid ISO-8601 dateTime.",
                                        ));
                                    }
                                    header.time_stamp = Some(val);
                                }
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
                    } else if in_entity && depth == entity_depth {
                        in_entity = false;
                        let etype = std::mem::take(&mut entity_type);
                        let refs = std::mem::take(&mut entity_refs);
                        if let Some(eid) = entity_id.take() {
                            if index.entity_count >= options.max_entities {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::LimitExceeded,
                                    "MFG_STEP_ENTITY_LIMIT",
                                    "STEP-XML entity count exceeded max_entities.",
                                ));
                            }
                            let info = StepEntityInfo {
                                id: eid,
                                entity_type: etype,
                                references: refs,
                            };
                            on_entity(&info);
                            if options.build_reference_index {
                                index.insert_entity(info)?;
                            } else {
                                index.entity_count = index.entity_count.saturating_add(1);
                                index.reference_count = index
                                    .reference_count
                                    .saturating_add(info.references.len() as u64);
                            }
                        }
                    } else if in_data && depth == data_depth && local_name == "data" {
                        in_data = false;
                    } else if depth == 1 && local_name == "uos" {
                        saw_root_end = true;
                    }
                    depth = depth.saturating_sub(1);
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }
        if !seen_root || !saw_root_end {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidXml,
                "MFG_STEP_EMPTY",
                "STEP-XML document is empty or missing closing <uos> element.",
            ));
        }
        if options.build_reference_index {
            index.complete()?;
        }
        Ok(index)
    }

    /// Reads a compressed `.stpxz` STEP-XML archive via `corexml-zip`.
    pub fn read_stpxz(
        zip_bytes: &[u8],
        options: &StepXmlReaderOptions,
    ) -> Result<StepXmlIndex, ManufacturingError> {
        Self::read_stpxz_with_callback(zip_bytes, options, |_| {})
    }

    /// Reads a compressed `.stpxz` STEP-XML archive via `corexml-zip`, invoking `on_entity` for
    /// each streamed entity.
    pub fn read_stpxz_with_callback<F>(
        zip_bytes: &[u8],
        options: &StepXmlReaderOptions,
        on_entity: F,
    ) -> Result<StepXmlIndex, ManufacturingError>
    where
        F: FnMut(&StepEntityInfo),
    {
        validate_step_options(options)?;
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
        Self::read_stpx_with_callback(bytes.as_slice(), options, on_entity)
    }
}

fn validate_step_options(options: &StepXmlReaderOptions) -> Result<(), ManufacturingError> {
    if options.in_memory_ref_threshold == 0
        || options.max_depth == 0
        || options.max_buffer_bytes == 0
        || options.max_entities == 0
        || options.max_spill_bytes == 0
        || options.max_references_per_entity == 0
        || options.max_header_field_length == 0
    {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::InvalidValue,
            "MFG_STEP_INVALID_OPTS",
            "StepXmlReaderOptions quotas must be positive.",
        ));
    }
    Ok(())
}

fn collect_ref_attrs(
    attributes: &[XmlAttribute],
    out: &mut Vec<String>,
    max_refs: usize,
) -> Result<(), ManufacturingError> {
    if let Some(raw_ref) = attr_val(attributes, "ref")
        && !raw_ref.is_empty()
    {
        if out.len() >= max_refs {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_STEP_REF_LIMIT",
                "STEP-XML entity exceeded max_references_per_entity.",
            ));
        }
        out.push(raw_ref.to_owned());
    }
    if let Some(raw_refs) = attr_val(attributes, "refs") {
        for tok in raw_refs.split_whitespace() {
            if out.len() >= max_refs {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::LimitExceeded,
                    "MFG_STEP_REF_LIMIT",
                    "STEP-XML entity exceeded max_references_per_entity.",
                ));
            }
            out.push(tok.to_owned());
        }
    }
    Ok(())
}

fn validate_spill_root_directory(configured: Option<&Path>) -> Result<PathBuf, ManufacturingError> {
    if let Some(raw) = configured {
        let Some(raw_str) = raw.to_str() else {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::PathTraversalBlocked,
                "MFG_SPILL_DIR_REJECTED",
                "Configured spill directory is not valid UTF-8.",
            ));
        };
        if raw_str.is_empty() || raw_str.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::PathTraversalBlocked,
                "MFG_SPILL_DIR_REJECTED",
                "Configured spill directory contains disallowed control characters.",
            ));
        }
        if raw_str.starts_with("\\\\") || raw_str.starts_with("//") {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::PathTraversalBlocked,
                "MFG_SPILL_DIR_UNC",
                "Spill directory cannot be a UNC or remote path.",
            ));
        }
        for comp in raw.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::PathTraversalBlocked,
                    "MFG_SPILL_DIR_TRAVERSAL",
                    "Parent directory traversal is prohibited in configured spill directory.",
                ));
            }
        }
        let mut prefix = PathBuf::new();
        for comp in raw.components() {
            prefix.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&prefix)
                && meta.file_type().is_symlink()
            {
                return Err(ManufacturingError::new(
                    ManufacturingFailureKind::PathTraversalBlocked,
                    "MFG_SPILL_DIR_SYMLINK",
                    "Configured spill directory or an ancestor cannot be a symbolic link.",
                ));
            }
        }
        if !raw.exists() {
            fs::create_dir_all(raw).map_err(|_| {
                ManufacturingError::new(
                    ManufacturingFailureKind::SpillIoFailure,
                    "MFG_SPILL_DIR_IO",
                    "Failed to create configured spill directory.",
                )
            })?;
        }
        return Ok(raw.to_path_buf());
    }

    let tmp = std::env::temp_dir();
    if !tmp.exists() {
        fs::create_dir_all(&tmp).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_SPILL_DIR_IO",
                "Failed to prepare OS temporary spill directory.",
            )
        })?;
    }
    Ok(fs::canonicalize(&tmp).unwrap_or(tmp))
}

fn create_private_dir(dir: &Path) -> Result<(), ManufacturingError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_DIR",
                "Failed to create private STEP-XML spill directory.",
            )
        })
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_DIR",
                "Failed to create STEP-XML spill directory.",
            )
        })
    }
}

fn compute_hash64(seed: u64, id: &str) -> u64 {
    let bytes = id.as_bytes();
    let mut h = seed ^ ((bytes.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let lane = u64::from_le_bytes(*chunk);
        h ^= mix64(lane ^ seed);
        h = h
            .rotate_left(27)
            .wrapping_mul(0x94D0_49BB_1331_11EB)
            .wrapping_add(0x52DC_E729);
    }
    if !rem.is_empty() {
        let mut tail_bytes = [0u8; 8];
        if let Some(dst) = tail_bytes.get_mut(..rem.len()) {
            dst.copy_from_slice(rem);
        }
        let tail = u64::from_le_bytes(tail_bytes);
        h ^= mix64(tail ^ seed);
        h = h
            .rotate_left(27)
            .wrapping_mul(0x94D0_49BB_1331_11EB)
            .wrapping_add(0x52DC_E729);
    }
    mix64(h ^ (bytes.len() as u64))
}

fn compute_slot_hash(hash64: u64) -> u64 {
    mix64(hash64 ^ 0xA076_1D64_78BD_642F)
}

const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn write_record<W: Write>(w: &mut W, entity: &StepEntityInfo) -> Result<u64, ManufacturingError> {
    let mut bytes = 0u64;
    bytes = bytes.saturating_add(write_lp_str(w, &entity.id)?);
    bytes = bytes.saturating_add(write_lp_str(w, &entity.entity_type)?);
    let ref_count = u32::try_from(entity.references.len()).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::LimitExceeded,
            "MFG_STEP_SPILL_LIMIT",
            "Entity reference count exceeded u32 spill format limit.",
        )
    })?;
    w.write_all(&ref_count.to_le_bytes()).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_WRITE",
            "Failed to write STEP-XML spill reference count.",
        )
    })?;
    bytes = bytes.saturating_add(4);
    for r in &entity.references {
        bytes = bytes.saturating_add(write_lp_str(w, r)?);
    }
    Ok(bytes)
}

fn write_lp_str<W: Write>(w: &mut W, s: &str) -> Result<u64, ManufacturingError> {
    let raw = s.as_bytes();
    let len = u32::try_from(raw.len()).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::LimitExceeded,
            "MFG_STEP_SPILL_LIMIT",
            "STEP-XML string exceeded u32 spill format limit.",
        )
    })?;
    w.write_all(&len.to_le_bytes()).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_WRITE",
            "Failed to write STEP-XML spill string length.",
        )
    })?;
    if !raw.is_empty() {
        w.write_all(raw).map_err(|_| {
            ManufacturingError::new(
                ManufacturingFailureKind::SpillIoFailure,
                "MFG_STEP_SPILL_WRITE",
                "Failed to write STEP-XML spill string bytes.",
            )
        })?;
    }
    Ok((raw.len() as u64).saturating_add(4))
}

fn read_record<R: Read>(r: &mut R) -> Result<(StepEntityInfo, u64), ManufacturingError> {
    let (id, c1) = read_lp_str(r)?;
    let (entity_type, c2) = read_lp_str(r)?;
    let mut count_buf = [0u8; 4];
    r.read_exact(&mut count_buf).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store ended unexpectedly reading reference count.",
        )
    })?;
    let ref_count = u32::from_le_bytes(count_buf) as usize;
    if ref_count > MAX_SPILL_REF_COUNT {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store contained an invalid reference count.",
        ));
    }
    let mut consumed = c1.saturating_add(c2).saturating_add(4);
    let mut references = Vec::with_capacity(ref_count.min(256));
    for _ in 0..ref_count {
        let (rf, cr) = read_lp_str(r)?;
        consumed = consumed.saturating_add(cr);
        references.push(rf);
    }
    Ok((
        StepEntityInfo {
            id,
            entity_type,
            references,
        },
        consumed,
    ))
}

fn read_lp_str<R: Read>(r: &mut R) -> Result<(String, u64), ManufacturingError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store ended unexpectedly reading string length.",
        )
    })?;
    let byte_len = u32::from_le_bytes(len_buf) as usize;
    if byte_len > MAX_SPILL_STRING_BYTES {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store contained an invalid string length.",
        ));
    }
    if byte_len == 0 {
        return Ok((String::new(), 4));
    }
    let mut buf = vec![0u8; byte_len];
    r.read_exact(&mut buf).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store ended unexpectedly reading string body.",
        )
    })?;
    let s = String::from_utf8(buf).map_err(|_| {
        ManufacturingError::new(
            ManufacturingFailureKind::SpillIoFailure,
            "MFG_STEP_SPILL_CORRUPT",
            "STEP-XML spill store contained invalid UTF-8.",
        )
    })?;
    Ok((s, (byte_len as u64).saturating_add(4)))
}

fn probe_leaf_partition(
    data_path: &Path,
    index_path: &Path,
    data_length: u64,
    slot_count: usize,
    slot_mask: u64,
    hash64: u64,
    target_id: &str,
) -> Option<StepEntityInfo> {
    let mut idx_file = File::open(index_path).ok()?;
    let mut data_file: Option<File> = None;
    let mut slot_idx = (compute_slot_hash(hash64) & slot_mask) as usize;
    let mut slot_buf = [0u8; INDEX_SLOT_BYTES];

    for _ in 0..slot_count {
        let idx_offset = (slot_idx as u64).checked_mul(INDEX_SLOT_BYTES as u64)?;
        idx_file.seek(SeekFrom::Start(idx_offset)).ok()?;
        idx_file.read_exact(&mut slot_buf).ok()?;
        let mut h_bytes = [0u8; 8];
        let mut o_bytes = [0u8; 8];
        h_bytes.copy_from_slice(slot_buf.get(..8)?);
        o_bytes.copy_from_slice(slot_buf.get(8..16)?);
        let entry_hash = u64::from_le_bytes(h_bytes);
        let record_offset = i64::from_le_bytes(o_bytes);

        if record_offset == EMPTY_SLOT_OFFSET {
            return None;
        }

        if entry_hash == hash64 {
            let offset_u64 = u64::try_from(record_offset).ok()?;
            if offset_u64 >= data_length {
                return None;
            }
            let df = match data_file.as_mut() {
                Some(f) => f,
                None => {
                    data_file = Some(File::open(data_path).ok()?);
                    data_file.as_mut()?
                }
            };
            df.seek(SeekFrom::Start(offset_u64)).ok()?;
            let mut reader = BufReader::with_capacity(512, df);
            let (candidate, _) = read_record(&mut reader).ok()?;
            if candidate.id == target_id {
                return Some(candidate);
            }
        }

        slot_idx = (slot_idx.saturating_add(1)) & (slot_count.saturating_sub(1));
    }
    None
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
