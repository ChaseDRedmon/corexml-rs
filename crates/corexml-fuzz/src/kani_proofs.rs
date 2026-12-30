//! Formal Kani bounded model checking harnesses (`#[cfg(kani)]`) with matching unit test
//! mirrors executed under standard `cargo test`.

use corexml_core::{
    MIN_BACKOFF_BYTES, ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, XmlStreamingRetryState,
};
use corexml_crypto::{XmlSecurityAdmissionGate, XmlSecurityLimits, ecdsa_der_to_raw_rs};

fn check_scrubbed_buf_invariant(data: &[u8]) {
    let mut buf = ScrubbedBuf::with_capacity(data.len().max(16));
    buf.extend_from_slice(data);
    let cap_before = buf.capacity();
    assert_eq!(buf.len(), data.len());
    buf.scrub_clear();
    assert!(buf.is_empty());
    assert!(buf.capacity() >= cap_before);
}

fn check_reader_bounded_never_panics(data: &[u8]) {
    let opts = Utf8XmlReaderOptions {
        max_depth: 8,
        max_document_bytes: 32,
        max_attributes_per_element: 8,
        max_namespace_declarations: 8,
        max_name_length: 32,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    if let Ok(mut reader) = Utf8XmlReader::new(data, opts) {
        #[cfg(kani)]
        let max_steps = 4usize;
        #[cfg(not(kani))]
        let max_steps = 64usize;
        let mut steps = 0usize;
        while steps < max_steps {
            steps = steps.saturating_add(1);
            if !matches!(reader.read_event(), Ok(Some(_))) {
                break;
            }
        }
    }
}

fn check_retry_state_invariant(data: &[u8]) {
    let mut state = XmlStreamingRetryState::new();
    let _ = state.should_defer(data, false);
    state.update_after_pass(data, false, false, MIN_BACKOFF_BYTES * 4);
    let _ = state.should_defer(data, true);
    state.reset();
    assert!(!state.should_defer(data, false));
}

fn check_admission_gate_bound(limit: usize) {
    if limit == 0 {
        assert!(XmlSecurityAdmissionGate::new(0).is_err());
        return;
    }
    if let Ok(gate) = XmlSecurityAdmissionGate::new(limit) {
        assert_eq!(gate.in_flight(), 0);
        let p = gate.try_acquire();
        assert!(p.is_ok());
        assert_eq!(gate.in_flight(), 1);
        drop(p);
        assert_eq!(gate.in_flight(), 0);
    }
}

fn check_ecdsa_der_output_len(data: &[u8], coord_len: usize) {
    if let Ok(raw) = ecdsa_der_to_raw_rs(data, coord_len) {
        assert_eq!(raw.len(), coord_len.saturating_mul(2));
    }
}

fn check_limits_validate_invariant(max_depth: usize, max_refs: usize) {
    let limits = XmlSecurityLimits {
        max_depth,
        max_references: max_refs,
        ..XmlSecurityLimits::default()
    };
    let expected_ok = (1..=1024).contains(&max_depth) && max_refs > 0;
    assert_eq!(limits.validate().is_ok(), expected_ok);
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn kani_zeroize_barrier_stub<T: ?Sized>(val: &T) {
        core::hint::black_box(val);
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::stub(zeroize::optimization_barrier, kani_zeroize_barrier_stub)]
    fn kani_scrubbed_buf_clear_empties_and_retains_capacity() {
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let bytes: [u8; 16] = kani::any();
        if let Some(slice) = bytes.get(..len) {
            check_scrubbed_buf_invariant(slice);
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::stub(zeroize::optimization_barrier, kani_zeroize_barrier_stub)]
    fn kani_strict_utf8_reader_bounded_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 4);
        let bytes: [u8; 4] = kani::any();
        if let Some(slice) = bytes.get(..len) {
            check_reader_bounded_never_panics(slice);
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_retry_state_defer_and_reset_never_panics() {
        let bytes: [u8; 8] = kani::any();
        check_retry_state_invariant(&bytes);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_admission_gate_concurrency_bound() {
        let limit: usize = kani::any();
        kani::assume(limit <= 8);
        check_admission_gate_bound(limit);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(zeroize::optimization_barrier, kani_zeroize_barrier_stub)]
    fn kani_ecdsa_der_to_raw_rs_output_len_invariant() {
        let len: usize = kani::any();
        kani::assume(len <= 8);
        let bytes: [u8; 8] = kani::any();
        if let Some(slice) = bytes.get(..len) {
            check_ecdsa_der_output_len(slice, 2);
        }
    }

    #[kani::proof]
    fn kani_xml_security_limits_validate_invariant() {
        let max_depth: usize = kani::any();
        let max_refs: usize = kani::any();
        check_limits_validate_invariant(max_depth, max_refs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_all_six_kani_invariants() {
        check_scrubbed_buf_invariant(b"phi-token");
        check_reader_bounded_never_panics(b"<a x='1'>hi</a>");
        check_reader_bounded_never_panics(b"\xFF\xFE<\x00");
        check_retry_state_invariant(b"<!--abc");
        check_admission_gate_bound(0);
        check_admission_gate_bound(1);
        check_admission_gate_bound(4);
        check_ecdsa_der_output_len(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02], 32);
        check_ecdsa_der_output_len(&[0x30, 0x00], 32);
        check_limits_validate_invariant(0, 1);
        check_limits_validate_invariant(64, 0);
        check_limits_validate_invariant(64, 8);
        check_limits_validate_invariant(1025, 8);
    }
}
