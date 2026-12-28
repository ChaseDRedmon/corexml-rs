//! Fuzzing and property-based verification harness for `corexml-rs`.

#![forbid(unsafe_code)]

use corexml_core::validate_strict_utf8_no_bom_conflict;

/// Deterministic smoke entry point exercising UTF-8 / BOM / XML 1.0 character validation.
#[must_use]
pub fn fuzz_strict_utf8_validation(bytes: &[u8]) -> bool {
    validate_strict_utf8_no_bom_conflict(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn strict_utf8_validator_never_panics(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = fuzz_strict_utf8_validation(&data);
        }
    }
}
