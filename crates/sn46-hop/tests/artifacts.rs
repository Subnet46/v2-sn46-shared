//! Every input the replay fuzzer ever saved is replayed here, so none of them can come back.
//! `sn46-shared/fuzz/artifacts/replay_model/` holds the raw inputs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::disallowed_macros)]

mod common;

fn fuzz_dir(kind: &str) -> String {
    format!("{}/../../fuzz/{kind}/replay_model", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn saved_inputs_of_the_replay_model_target_pass() {
    let Ok(entries) = std::fs::read_dir(fuzz_dir("artifacts")) else { return };
    let mut found: Vec<_> = entries.flatten().filter(|e| e.path().is_file()).collect();
    found.sort_by_key(std::fs::DirEntry::path);
    for entry in found {
        println!("{}", entry.file_name().to_string_lossy());
        common::replay_model::run_replay_bytes(&std::fs::read(entry.path()).unwrap());
    }
}

/// What the replay corpus reaches. `cargo test -p sn46-hop --test artifacts -- --ignored
/// --nocapture`
#[test]
#[ignore = "a measurement over the fuzz corpus, which is not checked in"]
fn replay_corpus_statistics() {
    let mut files = 0;
    for entry in std::fs::read_dir(fuzz_dir("corpus")).unwrap().flatten() {
        common::replay_model::run_replay_bytes(&std::fs::read(entry.path()).unwrap());
        files += 1;
    }
    let seen = common::replay_model::BUCKET_FULL_SEEN.load(std::sync::atomic::Ordering::Relaxed);
    println!("{files} corpus inputs, {seen} full-bucket refusals below the cap");
}
