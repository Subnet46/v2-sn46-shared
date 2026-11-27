//! Any entries as a weight row. An accepted row always sums to 65,535, is sorted, and never pays
//! the burn UID.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::epoch::{ConsensusMode, WEIGHT_SUM, WeightRow};
use sn46_types::ids::Uid;

fuzz_target!(|input: (Vec<(u16, u16)>, (u16, u16), bool)| {
    let (entries, burn, yuma) = input;
    let mode = if yuma { ConsensusMode::Yuma } else { ConsensusMode::Null };
    let entries: Vec<(Uid, u16)> =
        entries.into_iter().take(300).map(|(uid, w)| (Uid::new(uid), w)).collect();
    let Ok(row) = WeightRow::for_mode(mode, entries, (Uid::new(burn.0), burn.1)) else { return };
    let total: u32 =
        row.entries().iter().map(|(_, w)| u32::from(*w)).sum::<u32>() + u32::from(row.burn().1);
    let largest = row.entries().iter().map(|(_, w)| *w).max().unwrap_or(0).max(row.burn().1);
    match mode {
        // Null stores the row as sent: it must sum exactly.
        ConsensusMode::Null => assert_eq!(total, WEIGHT_SUM),
        // Yuma rescales to a largest entry of 65,535: a row already in that form is left unchanged.
        ConsensusMode::Yuma => assert_eq!(largest, u16::MAX),
    }
    assert!(total > 0, "never empty or all-zero");
    assert!(row.entries().windows(2).all(|pair| pair[0].0 < pair[1].0));
    assert!(row.entries().iter().all(|(uid, w)| *uid != row.burn().0 && *w > 0));
    row.debug_check();
    // Stored and read back, it is the same row; nothing invalid can be read.
    let json = serde_json::to_string(&row).unwrap();
    assert_eq!(serde_json::from_str::<WeightRow>(&json).unwrap(), row);
});
