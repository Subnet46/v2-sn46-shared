//! Any 256 bytes as a spool record, with and without a valid checksum. Decoding never panics, and
//! what decodes has exactly one encoding: a record that read back differently would let a replay
//! apply a settlement the router never wrote.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::record::{RECORD_BYTES, SpoolRecord};
use xxhash_rust::xxh3::xxh3_64;

fn check(data: &[u8; RECORD_BYTES]) {
    if let Ok(record) = SpoolRecord::from_bytes(data) {
        assert_eq!(&record.to_bytes(), data);
    }
}

fuzz_target!(|data: [u8; RECORD_BYTES]| {
    check(&data);
    // With the marker, version and checksum patched in, so the fields themselves are explored.
    let mut patched = data;
    patched[0..5].copy_from_slice(b"S46R\x01");
    let sum = xxh3_64(&patched[..RECORD_BYTES - 8]);
    patched[RECORD_BYTES - 8..].copy_from_slice(&sum.to_le_bytes());
    check(&patched);
});
