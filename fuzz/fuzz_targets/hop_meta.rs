//! Any bytes as a hop comment block: reading never panics, and a meta line that parses writes
//! back to a line that parses to the same meta.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_hop::format::{HopComment, Meta, hop_comment};

fuzz_target!(|data: &[u8]| {
    let mut block = b": sn46-meta v1 ".to_vec();
    block.extend_from_slice(data);
    for candidate in [data, &block[..]] {
        if let Ok(Some(HopComment::Meta(meta))) = hop_comment(candidate) {
            let line = meta.to_line().expect("a parsed meta writes back");
            assert_eq!(Meta::from_block(&line), Ok(meta));
        }
    }
});
