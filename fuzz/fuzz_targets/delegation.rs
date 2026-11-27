//! Any bytes as a delegation and as a revocation list. Decoding never panics, and what decodes has
//! exactly one encoding: a second spelling would let one signature stand for two records.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::trust::{DELEGATION_LEN, Delegation, RevocationList};

fuzz_target!(|data: &[u8]| {
    if let Some(head) = data.first_chunk::<DELEGATION_LEN>() {
        if let Ok(d) = Delegation::from_bytes(head) {
            assert_eq!(&d.to_bytes(), head);
            assert!(d.not_before().get() < d.not_after().get());
        }
        // With the domain patched in, so the fields are explored.
        let mut patched = *head;
        patched[0..16].copy_from_slice(b"sn46/delegate/v1");
        patched[17] = 0;
        if let Ok(d) = Delegation::from_bytes(&patched) {
            assert_eq!(d.to_bytes(), patched);
        }
    }
    if let Ok(list) = RevocationList::from_bytes(data) {
        assert_eq!(list.to_bytes(), data);
        assert!(list.keys().windows(2).all(|w| w[0] < w[1]));
    }
    let mut patched = data.to_vec();
    if patched.len() >= 28 {
        patched[0..16].copy_from_slice(b"sn46/revoked/v01");
        let count = u32::try_from((patched.len() - 28) / 32).unwrap_or(0);
        patched[24..28].copy_from_slice(&count.to_be_bytes());
        patched.truncate(28 + count as usize * 32);
        if let Ok(list) = RevocationList::from_bytes(&patched) {
            assert_eq!(list.to_bytes(), patched);
        }
    }
});
