//! Any bytes as an epoch summary: parsing never panics, and what parses is its own canonical
//! spelling, so the hash chain over summaries cannot be forked by re-spelling one. A summary
//! has a work hash exactly when its bytes have the field: the spelling from before the field is
//! never read as, or written from, a summary that has one.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::epoch::EpochSummary;

fuzz_target!(|data: &[u8]| {
    if let Ok(summary) = EpochSummary::parse(data) {
        assert_eq!(summary.to_bytes(), data);
        assert_eq!(summary.check_shape(), Ok(()));
        let field = data.windows(7).any(|window| window == b"\"work\":");
        assert_eq!(summary.work.is_some(), field);
    }
});
