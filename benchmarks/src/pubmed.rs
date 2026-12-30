use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::time::Instant;

use corexml_core::scan::is_all_xml_whitespace_bytes;
use corexml_core::{
    ScrubbedString, Utf8TokenReader, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent, XmlToken,
    XmlVersion, is_xml_whitespace, normalize_eol_into, unescape_attr_into, unescape_text_into,
};
use rayon::prelude::*;

const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

// Locked PubMed 2026 baseline ground truth (`pubmed26n0653.xml`, 198,794,071 bytes)
const PUBMED_BYTES: usize = 198_794_071;
const PUBMED_ELEMENTS: u64 = 3_662_800;
const PUBMED_ATTRS: u64 = 1_454_880;
const PUBMED_Q1: u64 = 211_451;
const PUBMED_Q2: u64 = 48_993;
const PUBMED_Q3_COUNT: u64 = 22_731;
const PUBMED_Q3_BYTES: u64 = 15_304_674;
const PUBMED_Q3_FNV1A: u64 = 0x7211_6f63_628e_4d12;

// Locked Attr-Heavy 10 MB ground truth (`attr-heavy-10mb.xml`, 10,489,332 bytes)
const ATTR_BYTES: usize = 10_489_332;
const ATTR_ELEMENTS: u64 = 61_025;
const ATTR_ATTRS: u64 = 621_686;
const ATTR_Q1: u64 = 11_442;
const ATTR_Q2: u64 = 5_708;
const ATTR_Q3_COUNT: u64 = 11_442;
const ATTR_Q3_BYTES: u64 = 164_021;
const ATTR_Q3_FNV1A: u64 = 0xaaba_a5f5_723d_c791;

fn slice_past_external_doctype_prolog(utf8: &[u8]) -> (&[u8], bool) {
    let mut pos = 0usize;
    if utf8.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }
    if utf8.get(pos..).is_some_and(|s| s.starts_with(b"<?xml"))
        && utf8.get(pos + 5).is_some_and(|&b| is_xml_whitespace(b) || b == b'?')
    {
        let Some(end) = memchr::memmem::find(&utf8[pos + 5..], b"?>") else {
            return (utf8, false);
        };
        pos += 5 + end + 2;
    }
    if !skip_misc(utf8, &mut pos) {
        return (utf8, false);
    }
    if !utf8.get(pos..).is_some_and(|s| s.starts_with(b"<!DOCTYPE"))
        || !utf8.get(pos + 9).is_some_and(|&b| is_xml_whitespace(b))
    {
        return (utf8, false);
    }
    pos += 10;
    let mut closed = false;
    while pos < utf8.len() {
        let b = utf8[pos];
        pos += 1;
        if b == b'>' {
            closed = true;
            break;
        }
        assert!(b != b'[', "Internal DTD subset prohibited.");
        assert!(b != b'<', "Unexpected '<' in DOCTYPE.");
        if b == b'"' || b == b'\'' {
            let rel = memchr::memchr(b, &utf8[pos..]).expect("Unterminated literal in DOCTYPE");
            pos += rel + 1;
        }
    }
    assert!(closed && skip_misc(utf8, &mut pos) && utf8.get(pos) == Some(&b'<'));
    (&utf8[pos..], true)
}

fn skip_misc(utf8: &[u8], pos: &mut usize) -> bool {
    while *pos < utf8.len() {
        while utf8.get(*pos).is_some_and(|&b| is_xml_whitespace(b)) {
            *pos += 1;
        }
        if *pos + 1 >= utf8.len() || utf8[*pos] != b'<' {
            return true;
        }
        let next = utf8[*pos + 1];
        if next == b'?' {
            let Some(end) = memchr::memmem::find(&utf8[*pos + 2..], b"?>") else {
                return false;
            };
            *pos += 2 + end + 2;
        } else if next == b'!' && utf8.get(*pos + 2..*pos + 4) == Some(b"--") {
            let Some(end) = memchr::memmem::find(&utf8[*pos + 4..], b"-->") else {
                return false;
            };
            *pos += 4 + end + 3;
        } else {
            return true;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, Default)]
struct ScanResult {
    elements: u64,
    attrs: u64,
    text_nodes: u64,
    total_text_bytes: u64,
    non_ws_nodes: u64,
    non_ws_bytes: u64,
}

impl ScanResult {
    fn add_assign(&mut self, other: ScanResult) {
        self.elements += other.elements;
        self.attrs += other.attrs;
        self.text_nodes += other.text_nodes;
        self.total_text_bytes += other.total_text_bytes;
        self.non_ws_nodes += other.non_ws_nodes;
        self.non_ws_bytes += other.non_ws_bytes;
    }
}

fn reader_opts(zero_buffers_on_drop: bool) -> Utf8XmlReaderOptions {
    Utf8XmlReaderOptions {
        max_document_bytes: 256 * 1024 * 1024,
        max_depth: 1024,
        max_attributes_per_element: 1024,
        max_namespace_declarations: 1024,
        allow_dtd: false,
        zero_buffers_on_drop,
        ..Utf8XmlReaderOptions::default()
    }
}

#[inline]
fn is_all_ws(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| is_xml_whitespace(b))
}

#[inline]
fn fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn scan_slice_tokens(slice: &[u8], opts: Utf8XmlReaderOptions) -> ScanResult {
    let mut reader = Utf8TokenReader::new(slice, opts).expect("token reader init");
    let mut r = ScanResult::default();
    while let Some(tok) = reader.read_token().expect("read token") {
        match tok {
            XmlToken::StartElement { .. } => r.elements += 1,
            XmlToken::Attribute { .. } => r.attrs += 1,
            XmlToken::Text { raw, .. } | XmlToken::CData { raw, .. } => {
                let bytes = raw.as_bytes();
                r.text_nodes += 1;
                r.total_text_bytes += bytes.len() as u64;
                if !is_all_xml_whitespace_bytes(bytes) {
                    r.non_ws_nodes += 1;
                    r.non_ws_bytes += bytes.len() as u64;
                }
            }
            _ => {}
        }
    }
    r
}

fn scan_slice_owned(slice: &[u8], opts: Utf8XmlReaderOptions) -> ScanResult {
    let mut reader = Utf8XmlReader::new(slice, opts).expect("reader init");
    let mut r = ScanResult::default();
    while let Some(ev) = reader.read_event().expect("read event") {
        match ev {
            XmlEvent::StartElement { attributes, .. } => {
                r.elements += 1;
                r.attrs += attributes.len() as u64;
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                let bytes = t.as_str().as_bytes();
                r.text_nodes += 1;
                r.total_text_bytes += bytes.len() as u64;
                if !is_all_ws(bytes) {
                    r.non_ws_nodes += 1;
                    r.non_ws_bytes += bytes.len() as u64;
                }
            }
            _ => {}
        }
    }
    r
}

fn run_q1(buf: &[u8], opts: Utf8XmlReaderOptions) -> (u64, bool) {
    let (doc, skipped) = slice_past_external_doctype_prolog(buf);
    let mut reader = Utf8TokenReader::new(doc, opts).expect("token reader init");
    let mut count = 0u64;
    while let Some(tok) = reader.read_token().expect("read token") {
        if let XmlToken::StartElement { local_name, .. } = tok
            && local_name == "MeshHeading"
        {
            count += 1;
        }
    }
    (count, skipped)
}

fn run_q2(buf: &[u8], opts: Utf8XmlReaderOptions) -> (u64, bool) {
    let (doc, skipped) = slice_past_external_doctype_prolog(buf);
    let mut reader = Utf8TokenReader::new(doc, opts).expect("token reader init");
    let mut count = 0u64;
    let mut in_descriptor = false;
    let mut scratch = ScrubbedString::new();
    while let Some(tok) = reader.read_token().expect("read token") {
        match tok {
            XmlToken::StartElement { local_name, .. } => {
                in_descriptor = local_name == "DescriptorName";
            }
            XmlToken::Attribute {
                local_name,
                raw_value,
                is_escaped,
                ..
            } if in_descriptor && local_name == "MajorTopicYN" => {
                let is_y = if !is_escaped {
                    raw_value == "Y"
                } else {
                    scratch.scrub_clear();
                    unescape_attr_into(raw_value, XmlVersion::Xml10, &mut scratch)
                        .expect("unescape attr");
                    scratch.as_str() == "Y"
                };
                if is_y {
                    count += 1;
                    in_descriptor = false;
                }
            }
            XmlToken::EndElement { .. } => in_descriptor = false,
            _ => {}
        }
    }
    (count, skipped)
}

fn run_q3(buf: &[u8], opts: Utf8XmlReaderOptions) -> (u64, u64, u64, bool) {
    let (doc, skipped) = slice_past_external_doctype_prolog(buf);
    let mut reader = Utf8TokenReader::new(doc, opts).expect("token reader init");
    let mut count = 0u64;
    let mut text_bytes = 0u64;
    let mut hash = FNV1A_OFFSET;
    let mut depth = 0u32;
    let mut scratch = ScrubbedString::new();
    while let Some(tok) = reader.read_token().expect("read token") {
        match tok {
            XmlToken::StartElement { local_name, .. } => {
                if local_name == "AbstractText" {
                    count += 1;
                    depth += 1;
                }
            }
            XmlToken::EndElement { local_name, .. } => {
                if depth > 0 && local_name == "AbstractText" {
                    depth -= 1;
                }
            }
            XmlToken::Text { raw, is_escaped } if depth > 0 => {
                let bytes = if !is_escaped {
                    raw.as_bytes()
                } else {
                    scratch.scrub_clear();
                    unescape_text_into(raw, XmlVersion::Xml10, &mut scratch)
                        .expect("unescape text");
                    scratch.as_str().as_bytes()
                };
                text_bytes += bytes.len() as u64;
                hash = fnv_update(hash, bytes);
            }
            XmlToken::CData { raw, is_escaped } if depth > 0 => {
                let bytes = if !is_escaped {
                    raw.as_bytes()
                } else {
                    scratch.scrub_clear();
                    normalize_eol_into(raw, XmlVersion::Xml10, &mut scratch);
                    scratch.as_str().as_bytes()
                };
                text_bytes += bytes.len() as u64;
                hash = fnv_update(hash, bytes);
            }
            _ => {}
        }
    }
    (count, text_bytes, hash, skipped)
}

fn compute_pubmed_chunks(inner: &[u8], threads: usize) -> Vec<(usize, usize)> {
    let mut cuts = Vec::with_capacity(threads + 1);
    cuts.push(0usize);
    let mut prev = 0usize;
    for k in 1..threads {
        let target = (k * inner.len()) / threads;
        let search_from = target.max(prev);
        if search_from >= inner.len() {
            break;
        }
        let tail = &inner[search_from..];
        let m1 = memchr::memmem::find(tail, b"</PubmedArticle>");
        let book_haystack = match m1 {
            Some(r1) => &tail[..r1],
            None => tail,
        };
        let m2 = memchr::memmem::find(book_haystack, b"</PubmedBookArticle>");
        let cut = if let Some(r2) = m2 {
            search_from + r2 + b"</PubmedBookArticle>".len()
        } else if let Some(r1) = m1 {
            search_from + r1 + b"</PubmedArticle>".len()
        } else {
            inner.len()
        };
        if cut > prev && cut < inner.len() {
            cuts.push(cut);
            prev = cut;
        }
        if cut >= inner.len() {
            break;
        }
    }
    if prev < inner.len() {
        cuts.push(inner.len());
    }
    cuts.windows(2).map(|w| (w[0], w[1])).collect()
}

fn scan_parallel_pubmed(
    buf: &[u8],
    threads: usize,
    opts: Utf8XmlReaderOptions,
    pool: &rayon::ThreadPool,
) -> (ScanResult, bool) {
    let (doc, skipped) = slice_past_external_doctype_prolog(buf);
    if threads <= 1 {
        return (scan_slice_tokens(doc, opts), skipped);
    }
    let Some(root_open_end) = memchr::memchr(b'>', doc) else {
        return (scan_slice_tokens(doc, opts), skipped);
    };
    let root_close = b"</PubmedArticleSet>";
    let Some(root_close_pos) = memchr::memrchr_iter(b'<', &doc[..=doc.len() - root_close.len()])
        .find(|&p| &doc[p..p + root_close.len()] == root_close)
    else {
        return (scan_slice_tokens(doc, opts), skipped);
    };

    let inner = &doc[root_open_end + 1..root_close_pos];
    let chunks = compute_pubmed_chunks(inner, threads);
    let mut frag_opts = opts;
    frag_opts.fragment_mode = true;

    let mut total = ScanResult {
        elements: 1,
        attrs: 0,
        text_nodes: 0,
        total_text_bytes: 0,
        non_ws_nodes: 0,
        non_ws_bytes: 0,
    };
    let partial: Vec<ScanResult> = pool.install(|| {
        chunks
            .par_iter()
            .map(|&(s, e)| scan_slice_tokens(&inner[s..e], frag_opts))
            .collect()
    });
    for p in partial {
        total.add_assign(p);
    }
    (total, skipped)
}

fn read_peak_rss_kb() -> u64 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(kb) = tok.parse::<u64>()
            {
                return kb;
            }
        }
    }
    0
}

fn check_scan_ground_truth(file_bytes: usize, r: ScanResult) {
    if file_bytes == PUBMED_BYTES {
        assert_eq!(r.elements, PUBMED_ELEMENTS, "PubMed element_count mismatch");
        assert_eq!(r.attrs, PUBMED_ATTRS, "PubMed attribute_count mismatch");
    } else if file_bytes == ATTR_BYTES {
        assert_eq!(r.elements, ATTR_ELEMENTS, "Attr-heavy element_count mismatch");
        assert_eq!(r.attrs, ATTR_ATTRS, "Attr-heavy attribute_count mismatch");
    }
}

fn check_q1_ground_truth(file_bytes: usize, c: u64) {
    if file_bytes == PUBMED_BYTES {
        assert_eq!(c, PUBMED_Q1, "PubMed Q1 mismatch");
    } else if file_bytes == ATTR_BYTES {
        assert_eq!(c, ATTR_Q1, "Attr-heavy Q1 mismatch");
    }
}

fn check_q2_ground_truth(file_bytes: usize, c: u64) {
    if file_bytes == PUBMED_BYTES {
        assert_eq!(c, PUBMED_Q2, "PubMed Q2 mismatch");
    } else if file_bytes == ATTR_BYTES {
        assert_eq!(c, ATTR_Q2, "Attr-heavy Q2 mismatch");
    }
}

fn check_q3_ground_truth(file_bytes: usize, c: u64, b: u64, h: u64) {
    if file_bytes == PUBMED_BYTES {
        assert_eq!(c, PUBMED_Q3_COUNT, "PubMed Q3 count mismatch");
        assert_eq!(b, PUBMED_Q3_BYTES, "PubMed Q3 bytes mismatch");
        assert_eq!(h, PUBMED_Q3_FNV1A, "PubMed Q3 FNV-1a mismatch");
    } else if file_bytes == ATTR_BYTES {
        assert_eq!(c, ATTR_Q3_COUNT, "Attr-heavy Q3 count mismatch");
        assert_eq!(b, ATTR_Q3_BYTES, "Attr-heavy Q3 bytes mismatch");
        assert_eq!(h, ATTR_Q3_FNV1A, "Attr-heavy Q3 FNV-1a mismatch");
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_pubmed<T>(
    engine: &str,
    tier: u32,
    workload: &str,
    threads: usize,
    file_bytes: usize,
    warmup: usize,
    iters: usize,
    mut f: impl FnMut() -> (T, bool),
    fmt_verify: impl Fn(&T) -> String,
) {
    let mut last: Option<T> = None;
    let mut skipped = false;
    for _ in 0..warmup {
        let (r, sk) = f();
        black_box(&r);
        last = Some(r);
        skipped = sk;
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let (r, sk) = f();
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        black_box(&r);
        last = Some(r);
        skipped = sk;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let min_ms = samples[0];
    let med_ms = if iters % 2 == 1 {
        samples[iters / 2]
    } else {
        (samples[iters / 2 - 1] + samples[iters / 2]) * 0.5
    };
    let p95_idx = ((0.95 * iters as f64).ceil() as usize)
        .saturating_sub(1)
        .min(iters - 1);
    let p95_ms = samples[p95_idx];
    let gib = (file_bytes as f64 / 1_073_741_824.0) / (med_ms / 1000.0);
    let gb = (file_bytes as f64 / 1_000_000_000.0) / (med_ms / 1000.0);
    let rss = read_peak_rss_kb();
    let v = fmt_verify(last.as_ref().expect("at least one iteration"));
    println!(
        "{{\"lang\":\"rust\",\"engine\":\"{engine}\",\"tier\":{tier},\"workload\":\"{workload}\",\"threads\":{threads},\"file_bytes\":{file_bytes},\"median_ms\":{med_ms:.3},\"min_ms\":{min_ms:.3},\"p95_ms\":{p95_ms:.3},\"gib_per_s\":{gib:.4},\"gb_per_s\":{gb:.4},\"peak_rss_kb\":{rss},\"doctype_skipped\":{skipped},\"verify\":{v}}}"
    );
}

#[allow(clippy::too_many_arguments)]
pub fn run_pubmed(
    file: &str,
    tier: u32,
    workload: &str,
    warmup: usize,
    iters: usize,
    threads: usize,
    verify: bool,
    zero_off: bool,
    owned_reader: bool,
) {
    let (warmup, iters) = if verify { (0, 1) } else { (warmup, iters) };
    let buf = fs::read(file).expect("read input xml");
    let opts = reader_opts(!zero_off);
    let engine = if owned_reader {
        "corexml-rs-owned"
    } else if zero_off {
        "corexml-rs-no-zero"
    } else {
        "corexml-rs"
    };

    match tier {
        1 => emit_pubmed(
            engine,
            1,
            "scan",
            1,
            buf.len(),
            warmup,
            iters,
            || {
                let (doc, sk) = slice_past_external_doctype_prolog(&buf);
                let res = if owned_reader {
                    scan_slice_owned(doc, opts)
                } else {
                    scan_slice_tokens(doc, opts)
                };
                check_scan_ground_truth(buf.len(), res);
                (res, sk)
            },
            |r| {
                format!(
                    "{{\"elements\":{},\"attrs\":{},\"text_nodes\":{},\"total_text_bytes\":{},\"non_ws_nodes\":{},\"non_ws_bytes\":{}}}",
                    r.elements, r.attrs, r.text_nodes, r.total_text_bytes, r.non_ws_nodes, r.non_ws_bytes
                )
            },
        ),
        2 => {
            if workload == "q1" || workload == "all" {
                emit_pubmed(
                    engine,
                    2,
                    "q1",
                    1,
                    buf.len(),
                    warmup,
                    iters,
                    || {
                        let (c, sk) = run_q1(&buf, opts);
                        check_q1_ground_truth(buf.len(), c);
                        (c, sk)
                    },
                    |c| format!("{{\"q1\":{c}}}"),
                );
            }
            if workload == "q2" || workload == "all" {
                emit_pubmed(
                    engine,
                    2,
                    "q2",
                    1,
                    buf.len(),
                    warmup,
                    iters,
                    || {
                        let (c, sk) = run_q2(&buf, opts);
                        check_q2_ground_truth(buf.len(), c);
                        (c, sk)
                    },
                    |c| format!("{{\"q2\":{c}}}"),
                );
            }
            if workload == "q3" || workload == "all" {
                emit_pubmed(
                    engine,
                    2,
                    "q3",
                    1,
                    buf.len(),
                    warmup,
                    iters,
                    || {
                        let (c, b, h, sk) = run_q3(&buf, opts);
                        check_q3_ground_truth(buf.len(), c, b, h);
                        ((c, b, h), sk)
                    },
                    |&(c, b, h)| {
                        format!(
                            "{{\"q3_count\":{c},\"q3_bytes\":{b},\"q3_fnv1a\":\"0x{h:016x}\"}}"
                        )
                    },
                );
            }
        }
        3 => {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .expect("rayon pool");
            emit_pubmed(
                engine,
                3,
                "scan",
                threads,
                buf.len(),
                warmup,
                iters,
                || {
                    let (r, sk) = scan_parallel_pubmed(&buf, threads, opts, &pool);
                    check_scan_ground_truth(buf.len(), r);
                    (r, sk)
                },
                |r| {
                    format!(
                        "{{\"elements\":{},\"attrs\":{},\"text_nodes\":{},\"total_text_bytes\":{},\"non_ws_nodes\":{},\"non_ws_bytes\":{}}}",
                        r.elements, r.attrs, r.text_nodes, r.total_text_bytes, r.non_ws_nodes, r.non_ws_bytes
                    )
                },
            );
        }
        _ => panic!("Unsupported tier: {tier}"),
    }
}

pub fn generate_attr_heavy(out_path: &str, target_mb: usize) {
    let target_bytes = target_mb * 1024 * 1024;
    if let Some(parent) = std::path::Path::new(out_path).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).expect("create output directory");
    }
    let mut f = fs::File::create(out_path).expect("create attr-heavy file");
    let header = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PubmedArticleSet>\n";
    f.write_all(header).expect("write header");
    let mut written = header.len();
    let mut idx = 0u64;
    while written < target_bytes {
        let major = if idx % 2 == 0 { "Y" } else { "N" };
        let rec = format!(
            "  <PubmedArticle id=\"{idx}\" status=\"MEDLINE\" lang=\"eng\" version=\"1\" source=\"synthetic\" region=\"us\" rev=\"0\" tag=\"bench\" flag=\"true\" hash=\"a1b2c3\">\n\
             \x20   <MeshHeading idx=\"{idx}\" tree=\"C14.280\" code=\"D006331\" weight=\"10\" rank=\"1\" cur=\"1\" cat=\"A\" grp=\"G1\" src=\"NIH\" mod=\"0\">\n\
             \x20     <DescriptorName UI=\"D006331\" MajorTopicYN=\"{major}\" Type=\"Geographic\" AutoExplode=\"Y\" Lang=\"en\" Ver=\"2026\" Src=\"M\" Class=\"1\" Tier=\"A\" Ref=\"{idx}\"/>\n\
             \x20   </MeshHeading>\n\
             \x20   <AbstractText Label=\"RESULTS\" NlmCategory=\"RESULTS\" idx=\"{idx}\" enc=\"utf8\" p=\"1\" q=\"2\" r=\"3\" s=\"4\" t=\"5\" u=\"6\">Patient &amp; cohort {idx} &lt;normal&gt;.</AbstractText>\n\
             \x20 </PubmedArticle>\n"
        );
        f.write_all(rec.as_bytes()).expect("write record");
        written += rec.len();
        idx += 1;
    }
    f.write_all(b"</PubmedArticleSet>\n").expect("write footer");
    eprintln!("Generated {out_path} ({written} bytes, {idx} records)");
}
