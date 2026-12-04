//! Any 120 bytes as an envelope. Decoding never panics, and one envelope has exactly one encoding:
//! if two byte strings decoded to the same envelope, a signature over one would stand for the
//! other.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::attest::{ENVELOPE_LEN, Envelope};

fn check(data: &[u8; ENVELOPE_LEN]) -> bool {
    let Ok(envelope) = Envelope::from_bytes(data) else { return false };
    assert_eq!(&envelope.to_bytes(), data);
    assert!(envelope.attempt.get() >= 1);
    assert!(envelope.slot.get() >= 1);
    true
}

fuzz_target!(|data: [u8; ENVELOPE_LEN]| {
    // As it came: almost always refused, which is the negative space.
    check(&data);
    // With a valid header patched in, so the rest of the record is explored too.
    let mut patched = data;
    patched[0..3].copy_from_slice(b"E2\x01");
    patched[6] &= 1;
    patched[7] &= 1; // hedge only: a house payee needs zero uid bytes
    let bound = u32::from_be_bytes([patched[108], patched[109], patched[110], patched[111]]) | 1;
    patched[108..112].copy_from_slice(&bound.to_be_bytes());
    patched[116] = 1 + patched[116] % 2;
    patched[117..120].copy_from_slice(&[0, 0, 0]);
    let accepted = check(&patched);
    // Then exactly three things can still refuse it: a zero attempt, a zero slot, an impossible
    // output limit.
    let limit = u32::from_be_bytes([patched[8], patched[9], patched[10], patched[11]]);
    let max = sn46_types::request::OutputLimit::MAX;
    let limit_ok = (1..=max).contains(&limit);
    assert_eq!(accepted, patched[3] != 0 && (patched[4], patched[5]) != (0, 0) && limit_ok);
    // And with a possible limit patched in as well, only attempt and slot are left.
    patched[8..12].copy_from_slice(&((limit % max) + 1).to_be_bytes());
    assert_eq!(check(&patched), patched[3] != 0 && (patched[4], patched[5]) != (0, 0));
});
