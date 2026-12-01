//! Any bytes as a release record (ADR 0024). Decoding never panics, and what decodes has exactly
//! one spelling, so one root signature can never stand for two records.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::release::{RELEASE_FIXED_LEN, ReleaseRecord};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = ReleaseRecord::from_bytes(data) {
        assert_eq!(r.to_bytes(), data);
        assert!(r.version() > 0);
    }
    // With the magic and a consistent URL length patched in, so the fields are explored.
    let mut patched = data.to_vec();
    if patched.len() >= RELEASE_FIXED_LEN {
        patched[0..8].copy_from_slice(b"SN46REL1");
        let url = u16::try_from(patched.len() - RELEASE_FIXED_LEN).unwrap_or(0);
        patched[103..105].copy_from_slice(&url.to_be_bytes());
        if let Ok(r) = ReleaseRecord::from_bytes(&patched) {
            assert_eq!(r.to_bytes(), patched);
        }
    }
});
