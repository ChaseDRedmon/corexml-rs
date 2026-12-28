#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(corexml_fuzz::fuzz_c14n_idempotency(data));
});
