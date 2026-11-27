//! Any text as an address. Parsing never panics, and an accepted address prints back as itself: one
//! spelling per key.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::ids::{Coldkey, Hotkey};

fuzz_target!(|text: &str| {
    if let Ok(hotkey) = text.parse::<Hotkey>() {
        assert_eq!(hotkey.to_string(), text);
        let cold: Coldkey = text.parse().expect("the same address is a valid coldkey");
        assert_eq!(cold.public_key(), hotkey.public_key());
        let json = serde_json::to_string(&hotkey).unwrap();
        assert_eq!(serde_json::from_str::<Hotkey>(&json).unwrap(), hotkey);
    }
});
