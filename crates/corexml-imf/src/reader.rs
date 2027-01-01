//! Streaming `Utf8XmlReader` parser for IMF `VOLINDEX`, `ASSETMAP`, `PKL`, `CPL`, and `OPL`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use corexml_core::{
    ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent, XmlProcessingFailureKind,
};

use crate::models::{
    ImfAssetEntry, ImfAssetMap, ImfChunk, ImfCompositionPlaylist, ImfError, ImfOplMacro,
    ImfOptions, ImfOutputProfileList, ImfPackage, ImfPackingList, ImfPackingListAsset, ImfResource,
    ImfSegment, ImfSequence, ImfVolumeIndex,
};
use crate::path::resolve_asset_path;

/// Streaming SMPTE IMF package reader with DTD refusal and canonical path confinement.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImfPackageReader;

impl ImfPackageReader {
    /// Resolves `relative_path` safely beneath `imp_root`.
    pub fn resolve_asset_path(
        imp_root: &Path,
        relative_path: &str,
    ) -> Result<std::path::PathBuf, ImfError> {
        resolve_asset_path(imp_root, relative_path)
    }

    /// Parses an IMF `VOLINDEX.xml` document.
    pub fn read_volume_index(
        utf8_xml: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfVolumeIndex, ImfError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut index = 1i32;
        let mut root_path = String::new();
        let mut cur = String::new();
        let mut text = ScrubbedString::new();
        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement { local_name, .. } => {
                    cur = local_name;
                    text.scrub_clear();
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    if local_name == "Index" {
                        index = text.as_str().trim().parse::<i32>().map_err(|_| {
                            ImfError::new("IMF_INVALID_VOLINDEX", "Invalid VOLINDEX <Index>.")
                        })?;
                    } else if local_name == "RootPath" {
                        root_path = text.as_str().trim().to_owned();
                    }
                    let _ = &cur;
                    text.scrub_clear();
                }
                _ => {}
            }
        }
        Ok(ImfVolumeIndex { index, root_path })
    }

    /// Parses an IMF `ASSETMAP.xml` document.
    pub fn read_asset_map(utf8_xml: &[u8], options: &ImfOptions) -> Result<ImfAssetMap, ImfError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut id = String::new();
        let mut annotation_text = None;
        let mut creator = String::new();
        let mut volume_count = 1i32;
        let mut issue_date = None;
        let mut issuer = String::new();
        let mut assets = Vec::new();
        let mut cur_asset: Option<ImfAssetEntry> = None;
        let mut cur_chunk: Option<ImfChunk> = None;
        let mut text = ScrubbedString::new();

        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement { local_name, .. } => {
                    text.scrub_clear();
                    if local_name == "Asset" {
                        if assets.len() >= options.max_assets {
                            return Err(ImfError::new(
                                "IMF_LIMIT_ASSETS",
                                "ASSETMAP exceeded max_assets.",
                            ));
                        }
                        cur_asset = Some(ImfAssetEntry {
                            id: String::new(),
                            is_packing_list: false,
                            chunks: Vec::new(),
                        });
                    } else if local_name == "Chunk" {
                        cur_chunk = Some(ImfChunk {
                            path: String::new(),
                            volume_index: 1,
                            offset: None,
                            length: None,
                        });
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "Id" => {
                            if let Some(ref mut a) = cur_asset {
                                a.id = val.to_owned();
                            } else if id.is_empty() {
                                id = val.to_owned();
                            }
                        }
                        "AnnotationText" if cur_asset.is_none() => {
                            annotation_text = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "Creator" => creator = val.to_owned(),
                        "VolumeCount" => {
                            volume_count = val.parse::<i32>().unwrap_or(1);
                        }
                        "IssueDate" => issue_date = (!val.is_empty()).then(|| val.to_owned()),
                        "Issuer" => issuer = val.to_owned(),
                        "PackingList" => {
                            if let Some(ref mut a) = cur_asset {
                                a.is_packing_list = val.eq_ignore_ascii_case("true") || val == "1";
                            }
                        }
                        "Path" => {
                            if let Some(ref mut c) = cur_chunk {
                                c.path = val.to_owned();
                            }
                        }
                        "VolumeIndex" => {
                            if let Some(ref mut c) = cur_chunk {
                                c.volume_index = val.parse::<i32>().unwrap_or(1);
                            }
                        }
                        "Offset" => {
                            if let Some(ref mut c) = cur_chunk {
                                c.offset = val.parse::<u64>().ok();
                            }
                        }
                        "Length" => {
                            if let Some(ref mut c) = cur_chunk {
                                c.length = val.parse::<u64>().ok();
                            }
                        }
                        "Chunk" => {
                            if let Some(c) = cur_chunk.take()
                                && let Some(ref mut a) = cur_asset
                            {
                                a.chunks.push(c);
                            }
                        }
                        "Asset" => {
                            if let Some(a) = cur_asset.take() {
                                assets.push(a);
                            }
                        }
                        _ => {}
                    }
                    text.scrub_clear();
                }
                _ => {}
            }
        }

        Ok(ImfAssetMap {
            id,
            annotation_text,
            creator,
            volume_count,
            issue_date,
            issuer,
            assets,
        })
    }

    /// Parses an IMF `PKL` (`PackingList`) document.
    pub fn read_packing_list(
        utf8_xml: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfPackingList, ImfError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut pkl = ImfPackingList {
            id: String::new(),
            annotation_text: None,
            issue_date: None,
            issuer: String::new(),
            creator: String::new(),
            assets: Vec::new(),
            has_xml_signature: false,
        };
        let mut cur_asset: Option<ImfPackingListAsset> = None;
        let mut text = ScrubbedString::new();

        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    text.scrub_clear();
                    if local_name == "Signature" {
                        pkl.has_xml_signature = true;
                    } else if local_name == "Asset" {
                        if pkl.assets.len() >= options.max_assets {
                            return Err(ImfError::new(
                                "IMF_LIMIT_ASSETS",
                                "PackingList exceeded max_assets.",
                            ));
                        }
                        cur_asset = Some(ImfPackingListAsset {
                            id: String::new(),
                            annotation_text: None,
                            hash_base64: String::new(),
                            hash_algorithm_uri: String::new(),
                            size: 0,
                            mime_type: String::new(),
                            original_file_name: None,
                        });
                    } else if local_name == "HashAlgorithm"
                        && let Some(ref mut a) = cur_asset
                        && let Some(alg) = attributes
                            .iter()
                            .find(|at| at.local_name == "Algorithm")
                            .map(|at| at.value.as_str())
                    {
                        a.hash_algorithm_uri = alg.to_owned();
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "Id" => {
                            if let Some(ref mut a) = cur_asset {
                                a.id = val.to_owned();
                            } else if pkl.id.is_empty() {
                                pkl.id = val.to_owned();
                            }
                        }
                        "AnnotationText" => {
                            let opt = (!val.is_empty()).then(|| val.to_owned());
                            if let Some(ref mut a) = cur_asset {
                                a.annotation_text = opt;
                            } else {
                                pkl.annotation_text = opt;
                            }
                        }
                        "IssueDate" if cur_asset.is_none() => {
                            pkl.issue_date = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "Issuer" if cur_asset.is_none() => pkl.issuer = val.to_owned(),
                        "Creator" if cur_asset.is_none() => pkl.creator = val.to_owned(),
                        "Hash" => {
                            if let Some(ref mut a) = cur_asset {
                                a.hash_base64 = val.to_owned();
                            }
                        }
                        "Size" => {
                            if let Some(ref mut a) = cur_asset {
                                a.size = val.parse::<u64>().map_err(|_| {
                                    ImfError::new(
                                        "IMF_INVALID_ASSET_SIZE",
                                        "Invalid <Size> integer in PackingList.",
                                    )
                                })?;
                            }
                        }
                        "Type" => {
                            if let Some(ref mut a) = cur_asset {
                                a.mime_type = val.to_owned();
                            }
                        }
                        "OriginalFileName" => {
                            if let Some(ref mut a) = cur_asset {
                                a.original_file_name = (!val.is_empty()).then(|| val.to_owned());
                            }
                        }
                        "Asset" => {
                            if let Some(a) = cur_asset.take() {
                                pkl.assets.push(a);
                            }
                        }
                        _ => {}
                    }
                    text.scrub_clear();
                }
                _ => {}
            }
        }
        Ok(pkl)
    }

    /// Parses an IMF `CPL` (`CompositionPlaylist`) document.
    pub fn read_composition_playlist(
        utf8_xml: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfCompositionPlaylist, ImfError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut cpl = ImfCompositionPlaylist {
            id: String::new(),
            annotation_text: None,
            issue_date: None,
            issuer: String::new(),
            creator: String::new(),
            content_title: String::new(),
            content_originator: None,
            edit_rate: String::new(),
            segments: Vec::new(),
            has_xml_signature: false,
        };
        let mut cur_seg: Option<ImfSegment> = None;
        let mut cur_seq: Option<ImfSequence> = None;
        let mut cur_res: Option<ImfResource> = None;
        let mut text = ScrubbedString::new();

        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement { local_name, .. } => {
                    text.scrub_clear();
                    if local_name == "Signature" {
                        cpl.has_xml_signature = true;
                    } else if local_name == "Segment" {
                        cur_seg = Some(ImfSegment {
                            id: String::new(),
                            sequences: Vec::new(),
                        });
                    } else if local_name.ends_with("Sequence") {
                        cur_seq = Some(ImfSequence {
                            track_id: String::new(),
                            kind: local_name,
                            resources: Vec::new(),
                        });
                    } else if local_name == "Resource" {
                        cur_res = Some(ImfResource {
                            id: String::new(),
                            track_file_id: None,
                            intrinsic_duration: 0,
                            entry_point: 0,
                            source_duration: 0,
                            edit_rate: None,
                        });
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "Id" => {
                            if let Some(ref mut r) = cur_res {
                                r.id = val.to_owned();
                            } else if let Some(ref mut s) = cur_seg
                                && cur_seq.is_none()
                            {
                                s.id = val.to_owned();
                            } else if cpl.id.is_empty() {
                                cpl.id = val.to_owned();
                            }
                        }
                        "AnnotationText" if cur_seg.is_none() => {
                            cpl.annotation_text = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "IssueDate" if cur_seg.is_none() => {
                            cpl.issue_date = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "Issuer" if cur_seg.is_none() => cpl.issuer = val.to_owned(),
                        "Creator" if cur_seg.is_none() => cpl.creator = val.to_owned(),
                        "ContentTitle" => cpl.content_title = val.to_owned(),
                        "ContentOriginator" => {
                            cpl.content_originator = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "EditRate" => {
                            if let Some(ref mut r) = cur_res {
                                r.edit_rate = Some(val.to_owned());
                            } else {
                                cpl.edit_rate = val.to_owned();
                            }
                        }
                        "TrackId" => {
                            if let Some(ref mut seq) = cur_seq {
                                seq.track_id = val.to_owned();
                            }
                        }
                        "TrackFileId" => {
                            if let Some(ref mut r) = cur_res {
                                r.track_file_id = (!val.is_empty()).then(|| val.to_owned());
                            }
                        }
                        "IntrinsicDuration" => {
                            if let Some(ref mut r) = cur_res {
                                r.intrinsic_duration = val.parse::<i64>().unwrap_or(0);
                            }
                        }
                        "EntryPoint" => {
                            if let Some(ref mut r) = cur_res {
                                r.entry_point = val.parse::<i64>().unwrap_or(0);
                            }
                        }
                        "SourceDuration" => {
                            if let Some(ref mut r) = cur_res {
                                r.source_duration = val.parse::<i64>().unwrap_or(0);
                            }
                        }
                        "Resource" => {
                            if let Some(r) = cur_res.take()
                                && let Some(ref mut seq) = cur_seq
                            {
                                seq.resources.push(r);
                            }
                        }
                        name if name.ends_with("Sequence") => {
                            if let Some(seq) = cur_seq.take()
                                && let Some(ref mut seg) = cur_seg
                            {
                                seg.sequences.push(seq);
                            }
                        }
                        "Segment" => {
                            if let Some(seg) = cur_seg.take() {
                                cpl.segments.push(seg);
                            }
                        }
                        _ => {}
                    }
                    text.scrub_clear();
                }
                _ => {}
            }
        }
        Ok(cpl)
    }

    /// Parses an IMF `OPL` (`OutputProfileList`) document.
    pub fn read_output_profile_list(
        utf8_xml: &[u8],
        options: &ImfOptions,
    ) -> Result<ImfOutputProfileList, ImfError> {
        let mut reader = make_reader(utf8_xml, options)?;
        let mut opl = ImfOutputProfileList {
            id: String::new(),
            annotation_text: None,
            composition_playlist_id: String::new(),
            issue_date: None,
            issuer: String::new(),
            creator: String::new(),
            macros: Vec::new(),
        };
        let mut cur_macro: Option<ImfOplMacro> = None;
        let mut text = ScrubbedString::new();

        while let Some(ev) = reader.read_event().map_err(map_xml_err)? {
            match ev {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    text.scrub_clear();
                    if local_name == "Macro" {
                        let name = attributes
                            .iter()
                            .find(|a| a.local_name == "name")
                            .map(|a| a.value.as_str().to_owned())
                            .unwrap_or_default();
                        let kind = attributes
                            .iter()
                            .find(|a| a.local_name == "type")
                            .map(|a| a.value.as_str().to_owned())
                            .unwrap_or_default();
                        cur_macro = Some(ImfOplMacro {
                            name,
                            kind,
                            parameters: BTreeMap::new(),
                        });
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => text.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text.as_str().trim();
                    match local_name.as_str() {
                        "Id" if cur_macro.is_none() => opl.id = val.to_owned(),
                        "AnnotationText" if cur_macro.is_none() => {
                            opl.annotation_text = (!val.is_empty()).then(|| val.to_owned());
                        }
                        "CompositionPlaylistId" => opl.composition_playlist_id = val.to_owned(),
                        "IssueDate" => opl.issue_date = (!val.is_empty()).then(|| val.to_owned()),
                        "Issuer" => opl.issuer = val.to_owned(),
                        "Creator" => opl.creator = val.to_owned(),
                        "Name" => {
                            if let Some(ref mut m) = cur_macro {
                                m.name = val.to_owned();
                            }
                        }
                        "Macro" => {
                            if let Some(m) = cur_macro.take() {
                                opl.macros.push(m);
                            }
                        }
                        other => {
                            if let Some(ref mut m) = cur_macro
                                && !val.is_empty()
                            {
                                m.parameters.insert(other.to_owned(), val.to_owned());
                            }
                        }
                    }
                    text.scrub_clear();
                }
                _ => {}
            }
        }
        Ok(opl)
    }

    /// Loads an entire IMP directory strictly confined to `imp_root_directory`.
    pub fn read_package(
        imp_root_directory: &Path,
        options: &ImfOptions,
    ) -> Result<ImfPackage, ImfError> {
        let root = fs::canonicalize(imp_root_directory).map_err(|_| {
            ImfError::new("IMF_ROOT_UNAVAILABLE", "Failed to open IMP root directory.")
        })?;
        let vol_path = resolve_asset_path(&root, "VOLINDEX.xml")?;
        let vol_bytes = read_bounded(&vol_path, options.max_xml_bytes)?;
        let volume_index = Self::read_volume_index(&vol_bytes, options)?;

        let am_path = resolve_asset_path(&root, "ASSETMAP.xml")?;
        let am_bytes = read_bounded(&am_path, options.max_xml_bytes)?;
        let asset_map = Self::read_asset_map(&am_bytes, options)?;

        let mut packing_lists = Vec::new();
        let mut composition_playlists = Vec::new();
        let mut output_profile_lists = Vec::new();

        for asset in &asset_map.assets {
            let Some(chunk) = asset.chunks.first() else {
                continue;
            };
            let asset_path = resolve_asset_path(&root, &chunk.path)?;
            if asset.is_packing_list {
                let bytes = read_bounded(&asset_path, options.max_xml_bytes)?;
                packing_lists.push(Self::read_packing_list(&bytes, options)?);
            } else if chunk.path.to_ascii_lowercase().ends_with(".xml")
                && let Ok(bytes) = read_bounded(&asset_path, options.max_xml_bytes)
            {
                let text = std::str::from_utf8(&bytes).unwrap_or("");
                if text.contains("<CompositionPlaylist") || text.contains(":CompositionPlaylist") {
                    composition_playlists.push(Self::read_composition_playlist(&bytes, options)?);
                } else if text.contains("<OutputProfileList") || text.contains(":OutputProfileList")
                {
                    output_profile_lists.push(Self::read_output_profile_list(&bytes, options)?);
                }
            }
        }

        Ok(ImfPackage {
            root_directory: root,
            volume_index,
            asset_map,
            packing_lists,
            composition_playlists,
            output_profile_lists,
        })
    }
}

pub(crate) fn make_reader<'a>(
    utf8_xml: &'a [u8],
    options: &ImfOptions,
) -> Result<Utf8XmlReader<'a>, ImfError> {
    if utf8_xml.len() > options.max_xml_bytes {
        return Err(ImfError::new(
            "IMF_LIMIT_XML_BYTES",
            "IMF XML document exceeds max_xml_bytes.",
        ));
    }
    Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_xml_bytes,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(map_xml_err)
}

pub(crate) fn map_xml_err(err: corexml_core::XmlProcessingError) -> ImfError {
    let code = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => "IMF_DTD_PROHIBITED",
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded => "IMF_LIMIT_EXCEEDED",
        _ => "IMF_INVALID_XML",
    };
    ImfError::new(code, err.message)
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ImfError> {
    use std::io::Read as _;

    let meta = fs::symlink_metadata(path)
        .map_err(|_| ImfError::new("IMF_FILE_MISSING", "Referenced IMF file was not found."))?;
    if meta.file_type().is_symlink() {
        return Err(ImfError::new(
            "IMF_PATH_SYMLINK_REJECTED",
            "Symlinks are prohibited inside IMP packages.",
        ));
    }
    if meta.len() > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(ImfError::new(
            "IMF_LIMIT_XML_BYTES",
            "IMF XML file exceeds max_xml_bytes.",
        ));
    }
    let file = fs::File::open(path)
        .map_err(|_| ImfError::new("IMF_FILE_READ_FAILED", "Failed to open IMF file."))?;
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max_bytes));
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| ImfError::new("IMF_FILE_READ_FAILED", "Failed to read IMF file."))?;
    if buf.len() > max_bytes {
        return Err(ImfError::new(
            "IMF_LIMIT_XML_BYTES",
            "IMF XML file exceeds max_xml_bytes.",
        ));
    }
    Ok(buf)
}
