#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    corexml_fuzz::fuzz_xsd_compile_and_validate(data);
});
