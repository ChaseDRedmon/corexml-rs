//! Suite 2A: Physical spare-capacity, reallocation-slab, and `BytesMut` consumed-prefix
//! zeroization canary tests for `corexml-core` (`ScrubbedBuf`) and `corexml-http` (`BytesMut`).
//!
//! All 53 library crates in `corexml-rs` retain `#![forbid(unsafe_code)]` in `src/`. This
//! dedicated integration test in the non-publishable `corexml-fuzz` harness crate uses a sound,
//! pre-zeroed `SpyAllocator` (`core::alloc::Allocator`) and `spare_capacity_mut()` inspection to
//! prove at the physical byte level that no PHI canary survives `scrub_clear()`,
//! `scrub_truncate()`, `DropGuard` rollback, `grow_scrubbed()` reallocation, `Drop`, or
//! `BytesMut` scrub-before-advance/reclaim.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{AllocError, Allocator, Layout, System};
use std::collections::HashMap;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

use bytes::{Buf as _, BytesMut};
use corexml_core::ScrubbedBuf;
use zeroize::Zeroize as _;

const PHI_CANARY: &[u8] = b"PATIENT_A_SSN_999001234_SAML_ASSERTION_SECRET";

#[derive(Default)]
struct SpyState {
    live: HashMap<usize, usize>,
    dealloc_count: usize,
    dealloc_non_zero_bytes: usize,
    dealloc_canary_hits: usize,
}

#[derive(Clone, Default)]
struct SpyAllocator {
    state: Arc<Mutex<SpyState>>,
}

impl SpyAllocator {
    fn new() -> Self {
        Self::default()
    }

    /// Reads the initialized spare tail (`active_len..cap`) of a live allocation owned by this
    /// allocator. Safe because every allocation is created via `System.allocate_zeroed`.
    fn inspect_live_tail(&self, ptr: *const u8, active_len: usize, cap: usize) -> Vec<u8> {
        let guard = self.state.lock().unwrap();
        let addr = ptr as usize;
        let alloc_size = *guard
            .live
            .get(&addr)
            .expect("pointer must belong to a live SpyAllocator allocation");
        assert!(
            cap <= alloc_size,
            "cap {cap} exceeds allocation {alloc_size}"
        );
        assert!(
            active_len <= cap,
            "active_len {active_len} exceeds cap {cap}"
        );
        // SAFETY: `ptr` is live inside `SpyAllocator`, was zero-initialized on allocation via
        // `allocate_zeroed`, and `cap <= alloc_size`.
        let full = unsafe { std::slice::from_raw_parts(ptr, cap) };
        full[active_len..cap].to_vec()
    }

    fn dealloc_stats(&self) -> (usize, usize, usize) {
        let guard = self.state.lock().unwrap();
        (
            guard.dealloc_count,
            guard.dealloc_non_zero_bytes,
            guard.dealloc_canary_hits,
        )
    }
}

unsafe impl Allocator for SpyAllocator {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        // Zero-initialize every byte up front so inspecting spare/deallocated bytes is always
        // reading initialized memory (zero UB).
        let ptr = System.allocate_zeroed(layout)?;
        if layout.size() > 0 {
            let mut guard = self.state.lock().unwrap();
            guard
                .live
                .insert(ptr.as_ptr() as *const u8 as usize, layout.size());
        }
        Ok(ptr)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() > 0 {
            // SAFETY: Caller guarantees `ptr` is valid for `layout.size()` bytes and every byte
            // was initialized via `allocate_zeroed` in `allocate`.
            let slab = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), layout.size()) };
            let non_zero = slab.iter().filter(|&&b| b != 0).count();
            let has_canary = slab.windows(9).any(|w| w == b"999001234");
            let mut guard = self.state.lock().unwrap();
            guard.live.remove(&(ptr.as_ptr() as usize));
            guard.dealloc_count += 1;
            guard.dealloc_non_zero_bytes += non_zero;
            if has_canary {
                guard.dealloc_canary_hits += 1;
            }
        }
        // SAFETY: Delegating directly to `System` with the exact `ptr` and `layout` allocated by
        // `System.allocate_zeroed`.
        unsafe { System.deallocate(ptr, layout) };
    }
}

#[test]
fn scrubbed_buf_scrub_clear_zeroes_spare_tail_before_request_b() {
    let spy = SpyAllocator::new();
    let mut scratch = ScrubbedBuf::with_capacity_in(4096, spy.clone());
    let orig_ptr = scratch.as_slice().as_ptr();
    let orig_cap = scratch.capacity();

    // Request A writes sensitive PHI into the scratch buffer.
    scratch.extend_from_slice(PHI_CANARY);
    assert_eq!(scratch.len(), PHI_CANARY.len());

    // Scrub before reusing for Request B.
    scratch.scrub_clear();

    // Request B writes a much shorter payload (10 bytes).
    scratch.extend_from_slice(b"<ok>b</ok>");
    assert_eq!(scratch.as_slice().as_ptr(), orig_ptr);
    assert_eq!(scratch.capacity(), orig_cap);

    let tail = spy.inspect_live_tail(orig_ptr, scratch.len(), orig_cap);
    for (idx, &byte) in tail.iter().enumerate() {
        assert_eq!(
            byte,
            0x00,
            "stale PHI byte leaked at spare offset {} (active len={})",
            scratch.len() + idx,
            scratch.len()
        );
    }

    drop(scratch);
    let (deallocs, non_zero, canary_hits) = spy.dealloc_stats();
    assert_eq!(deallocs, 1);
    assert_eq!(non_zero, 0, "freed slab retained non-zero bytes");
    assert_eq!(canary_hits, 0, "freed slab retained PHI canary");
}

#[test]
fn scrubbed_buf_scrub_truncate_and_drop_guard_zero_aborted_bytes() {
    let spy = SpyAllocator::new();
    let mut scratch = ScrubbedBuf::with_capacity_in(256, spy.clone());
    let ptr = scratch.as_slice().as_ptr();
    let cap = scratch.capacity();

    scratch.extend_from_slice(b"hdr:");
    scratch.extend_from_slice(PHI_CANARY);
    scratch.scrub_truncate(4);
    assert_eq!(scratch.as_slice(), b"hdr:");

    let tail = spy.inspect_live_tail(ptr, scratch.len(), cap);
    assert!(
        tail.iter().all(|&b| b == 0),
        "scrub_truncate left non-zero tail bytes"
    );

    // Early-exit rollback via DropGuard (`scoped_scrub`).
    fn simulated_parse_error(buf: &mut ScrubbedBuf<SpyAllocator>) -> Result<(), &'static str> {
        let mut guard = buf.scoped_scrub();
        guard.extend_from_slice(PHI_CANARY);
        Err("simulated_parse_error")
    }
    let aborted = simulated_parse_error(&mut scratch);
    assert!(aborted.is_err());
    assert!(scratch.is_empty());

    let tail_after_guard = spy.inspect_live_tail(ptr, scratch.len(), cap);
    assert!(
        tail_after_guard.iter().all(|&b| b == 0),
        "DropGuard rollback left non-zero bytes in backing slab"
    );
}

#[test]
fn scrubbed_buf_growth_scrubs_abandoned_slab_before_deallocate() {
    let spy = SpyAllocator::new();
    let mut scratch = ScrubbedBuf::with_capacity_in(16, spy.clone());
    scratch.extend_from_slice(b"SSN_999001234_AA");
    assert_eq!(scratch.capacity(), 16);

    // Force `grow_scrubbed()` to allocate a larger slab and deallocate the 16-byte slab.
    scratch.extend_from_slice(PHI_CANARY);
    assert!(scratch.capacity() > 16);

    let (deallocs, non_zero, canary_hits) = spy.dealloc_stats();
    assert!(
        deallocs >= 1,
        "expected abandoned 16-byte slab to be deallocated on growth"
    );
    assert_eq!(
        non_zero, 0,
        "abandoned pre-growth slab contained {non_zero} non-zero bytes before free"
    );
    assert_eq!(
        canary_hits, 0,
        "abandoned pre-growth slab leaked PHI canary before free"
    );

    drop(scratch);
    let (deallocs_final, non_zero_final, canary_hits_final) = spy.dealloc_stats();
    assert!(deallocs_final >= 2);
    assert_eq!(non_zero_final, 0);
    assert_eq!(canary_hits_final, 0);
}

#[test]
fn scrubbed_buf_drop_zeroes_slab_before_os_return() {
    let spy = SpyAllocator::new();
    {
        let mut scratch = ScrubbedBuf::with_capacity_in(1024, spy.clone());
        scratch.extend_from_slice(PHI_CANARY);
        assert_eq!(scratch.as_slice(), PHI_CANARY);
    }

    let (deallocs, non_zero, canary_hits) = spy.dealloc_stats();
    assert_eq!(deallocs, 1);
    assert_eq!(non_zero, 0, "Drop failed to zeroize slab before OS return");
    assert_eq!(canary_hits, 0, "Drop leaked PHI canary before OS return");
}

#[test]
fn bytes_mut_scrub_advance_and_split_zeroes_reclaimed_prefix() {
    // Mirrors `corexml_http::streaming_mtom::parser::MultipartParser`'s `scrub_advance` and
    // `ScrubbedChunk` (`split_to` + `Drop` zeroize) invariants on a pre-zeroed `BytesMut`.
    let mut buf = BytesMut::with_capacity(1024);
    buf.resize(1024, 0x00);
    buf.clear();

    // Request A writes sensitive PHI into the framing buffer.
    buf.extend_from_slice(PHI_CANARY);
    buf.extend_from_slice(b"TAIL_MARKER");

    // 1. Scrubbed `split_to` (mirrors `ScrubbedChunk` drop):
    let mut split_part = buf.split_to(PHI_CANARY.len());
    split_part.as_mut().zeroize();
    drop(split_part);

    // 2. Scrubbed `advance` (mirrors `MultipartParser::scrub_advance`):
    let rem = buf.len();
    buf[..rem].zeroize();
    buf.advance(rem);

    // Reclaim front prefix for Request B (4 bytes).
    assert!(buf.try_reclaim(1024));
    buf.extend_from_slice(b"<b/>");
    assert_eq!(&buf[..], b"<b/>");

    // Verify the initialized spare capacity beyond `<b/>` contains zero residual PHI bytes.
    let spare = buf.spare_capacity_mut();
    for (idx, byte) in spare.iter().enumerate() {
        // SAFETY: All 1024 bytes were initialized by `resize(1024, 0x00)` above and `buf`
        // reclaimed in-place without reallocating.
        let val = unsafe { byte.assume_init_read() };
        assert_eq!(
            val,
            0x00,
            "stale Request A byte leaked at BytesMut spare offset {}",
            buf.len() + idx
        );
    }
}

#[test]
fn scrubbed_buf_io_write_scrubs_growth_slabs_and_drop() {
    use std::io::Write as _;

    let spy = SpyAllocator::new();
    let mut scratch = ScrubbedBuf::with_capacity_in(16, spy.clone());
    scratch.write_all(b"SSN_999001234_AA").unwrap();
    // Second write forces `grow_scrubbed()` via `std::io::Write::write_all`.
    scratch.write_all(PHI_CANARY).unwrap();
    scratch.flush().unwrap();

    let (deallocs, non_zero, canary_hits) = spy.dealloc_stats();
    assert!(deallocs >= 1, "expected pre-growth slab deallocation");
    assert_eq!(non_zero, 0, "abandoned growth slab leaked non-zero bytes");
    assert_eq!(canary_hits, 0, "abandoned growth slab leaked PHI canary");

    drop(scratch);
    let (deallocs_final, non_zero_final, canary_hits_final) = spy.dealloc_stats();
    assert!(deallocs_final >= 2);
    assert_eq!(non_zero_final, 0);
    assert_eq!(canary_hits_final, 0);
}
