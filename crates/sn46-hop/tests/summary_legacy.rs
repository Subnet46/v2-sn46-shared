//! Summaries signed before a summary named its work set. Their bytes are stored, their hashes
//! are the `previous` of the summaries after them and their signatures and the auditor's verdicts
//! cover those bytes, so they must parse, spell and hash for ever exactly as on the day they
//! were signed.
//!
//! `fixtures/legacy-summary-{1,2}.json` are the canonical bytes of two chained epochs, written by
//! the code as it stood before the work hash (5786c2d) and never to be regenerated; the hashes
//! and signatures below were taken with that code too. v2-sn46-payout's `tests/legacy.rs` holds
//! the same two files and audits them.

use sn46_hop::crypto::{SigningKey, ed25519_valid};
use sn46_hop::signed::{open_summary, sign_summary, summary_hash};
use sn46_types::epoch::EpochSummary;

const FIRST: &[u8] = include_bytes!("fixtures/legacy-summary-1.json");
const SECOND: &[u8] = include_bytes!("fixtures/legacy-summary-2.json");
const FIRST_HASH: &str = "7210b1ebfb2d3a54c7bd01473b4a691c5f19f1fe70eac525e1a56cfad08658f1";
const SECOND_HASH: &str = "ce513cd49a6141b74a0ca3f25fb9791dfd3bdf464a80246199007b4260f5bf2b";
/// The signatures of the key with seed `[7; 32]` over the two documents.
const FIRST_SIGNATURE: &str = "7dc6acf02679173f8bdf8129af728df4da0d13c6eec9efd8a567d06d18e73aca1\
                               7bdcedf8a7bd68202d79bb2da917255c01583bd3e9c032ee666c22e0c791b0d";
const SECOND_SIGNATURE: &str = "a85d5d535d54bfbb6e4e09aa0718f3ae55147011329dc1b78ab36ad1a66ad72\
                                b8df6d391e11f748be42d92a12c45a2c21780bc927a90fd2004dd1b61933a7f07";
/// The first summary with a work hash, following the second legacy one: written by the code that
/// introduced the field, and as fixed from then on as the two before it.
const THIRD: &[u8] = include_bytes!("fixtures/work-summary-3.json");
const THIRD_HASH: &str = "69506d8d139a5f1fff3bdfee2c29738de16b5a54278f6f3b0c1d7796c5995620";

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let digit = |c: u8| u8::try_from((c as char).to_digit(16).unwrap()).unwrap();
    let bytes: Vec<u8> =
        text.as_bytes().chunks(2).map(|p| digit(p[0]) << 4 | digit(p[1])).collect();
    bytes.try_into().unwrap()
}

#[test]
fn a_legacy_summary_keeps_its_bytes_and_hash() {
    let key = SigningKey::from_seed(&[7; 32]).unwrap();
    let stored = [(FIRST, FIRST_HASH, FIRST_SIGNATURE), (SECOND, SECOND_HASH, SECOND_SIGNATURE)];
    for (bytes, hash, signature) in stored {
        let summary = EpochSummary::parse(bytes).expect("the stored bytes are a summary");
        assert_eq!(summary.to_bytes(), bytes, "parsed and written again: the same bytes");
        assert_eq!(summary_hash(&summary), unhex(hash), "so the same hash");
        let signature = unhex::<64>(signature);
        assert_eq!(sign_summary(&key, &summary), signature);
        let opened = open_summary(&key.public_key(), bytes, &signature, ed25519_valid);
        assert_eq!(opened, Some(summary), "and its signature still opens it");
    }
    let second = EpochSummary::parse(SECOND).unwrap();
    assert_eq!(second.previous, unhex(FIRST_HASH), "the second continues the first");
}

#[test]
fn a_new_summary_follows_a_legacy_one() {
    let legacy = EpochSummary::parse(SECOND).unwrap();
    let new = EpochSummary::parse(THIRD).expect("a summary with a work hash");
    assert_eq!(new.to_bytes(), THIRD);
    assert_eq!(summary_hash(&new), unhex(THIRD_HASH));
    assert_eq!((legacy.work, new.work), (None, Some([0x5a; 32])));
    assert_eq!(new.previous, summary_hash(&legacy), "its previous is the legacy summary's hash");
    assert_eq!(new.claim_epoch, legacy.pay_epoch);
    assert_eq!(new.watermarks.from_seq(), legacy.watermarks.to_seq());
    let key = SigningKey::from_seed(&[7; 32]).unwrap();
    let signature = sign_summary(&key, &new);
    assert_eq!(open_summary(&key.public_key(), THIRD, &signature, ed25519_valid), Some(new));

    // The two spellings never meet: the new document without its field is another summary with
    // another hash, and the legacy document given one is too.
    let text = std::str::from_utf8(THIRD).unwrap();
    let field = format!("\"work\":\"{}\",", "5a".repeat(32));
    let stripped = EpochSummary::parse(text.replacen(&field, "", 1).as_bytes()).unwrap();
    assert_eq!(stripped.work, None);
    assert!(summary_hash(&stripped) != unhex::<32>(THIRD_HASH));
    let given = EpochSummary { work: Some([0x5a; 32]), ..legacy };
    assert!(given.to_bytes() != SECOND && summary_hash(&given) != unhex::<32>(SECOND_HASH));
}
