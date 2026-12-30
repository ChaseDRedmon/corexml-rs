//! Bounded, zero-`unsafe` pure-Rust ZIP (including ZIP64) and ECMA-376 Open Packaging
//! Conventions (OPC) XML container reader and writer ported from `CoreXml.Packaging.Zip`.
//!
//! Enforces span disjointness, path-traversal confinement, duplicate/ASCII case-collision
//! rejection, Unix symlink rejection, nested-archive guards, stored-first `mimetype` checks,
//! streaming XML part reading/writing, eager per-part `.rels` validation, and live bomb defenses.

#![forbid(unsafe_code)]

pub mod crc32;
pub mod error;
pub mod limits;
pub mod opc;
pub mod path;
pub mod xml_part;
pub mod zip_reader;
pub mod zip_writer;

pub use crc32::crc32_ieee;
pub use error::{ZipError, ZipFailureKind};
pub use limits::XmlZipPackageLimits;
pub use opc::{
    OPC_CONTENT_TYPES_NS, OPC_CONTENT_TYPES_PATH, OPC_RELATIONSHIPS_NS, OPC_ROOT_RELS_PATH,
    OpcContentTypes, OpcPackageOptions, OpcPackageReader, OpcPackageWriter, OpcRelationship,
    OpcTargetMode, get_relationships_part_path, is_interleaved_piece_part, resolve_internal_target,
};
pub use path::{validate_zip_entry_path, zip_collision_key};
pub use xml_part::{XmlZipXmlPartReader, XmlZipXmlPartWriter};
pub use zip_reader::{BoundedZipEntryReader, XmlZipPackageReader, ZipEntryInfo};
pub use zip_writer::XmlZipPackageWriter;
