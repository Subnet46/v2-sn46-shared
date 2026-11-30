//! The replay cache and envelope acceptance against a reference map with expiry.
//!
//! For any sequence of envelopes (fresh, repeated, expired, too far ahead, for another proxy,
//! badly signed, with another body, with an impossible limit), any clock (forward, backward,
//! jumping to the end of time) and any number of proxy restarts: the cache gives the reference's
//! answer; it never accepts what the reference refuses; when it refuses for room where the
//! reference has room, both buckets of that key are full; the number of live entries equals the
//! reference's and never passes the cap.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/sn46-hop/tests/common/mod.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    common::replay_model::run_replay_bytes(data);
});
