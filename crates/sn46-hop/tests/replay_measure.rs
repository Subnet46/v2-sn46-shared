//! Measurements behind the replay cache's stated bounds. Ignored by default: they take a while.
//! `cargo test -p sn46-hop --release --test replay_measure -- --ignored --nocapture`
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::disallowed_macros)]
#![allow(clippy::cast_possible_truncation, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::cast_sign_loss)]

use sn46_hop::replay::{Entry, Full, Outcome, ReplayCache, ReplayConfig};
use sn46_types::ids::{AttemptNo, RequestId, UnixSecs};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn id(&mut self) -> RequestId {
        RequestId::from_random((u128::from(self.next()) << 64) | u128::from(self.next()))
    }
}

/// Steady traffic at `percent` of the table for `seconds`: returns (inserted, bucket refusals,
/// cap refusals, nanoseconds per call).
fn steady(memory: u64, lifetime: u32, percent: u64, seconds: u32) -> (u64, u64, u64, f64) {
    let config = ReplayConfig { memory_bytes: memory, lifetime_max_secs: 60, seed: 0x5eed };
    let mut cache = ReplayCache::new(config).unwrap();
    let slots = memory / 24;
    let per_second = slots * percent / 100 / u64::from(lifetime);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut fresh, mut bucket, mut cap) = (0u64, 0u64, 0u64);
    let started = std::time::Instant::now();
    for second in 0..seconds {
        let now = UnixSecs::new(1_800_000_000 + second);
        for _ in 0..per_second {
            let entry = Entry {
                request: rng.id(),
                attempt: AttemptNo::FIRST,
                expires_at: UnixSecs::new(now.get() + lifetime),
            };
            match cache.check_and_insert(entry, now) {
                Outcome::Fresh => fresh += 1,
                Outcome::Full(Full::Bucket) => bucket += 1,
                Outcome::Full(Full::Cap) => cap += 1,
                other => panic!("{other:?}"),
            }
        }
    }
    let calls = u64::from(seconds) * per_second;
    (fresh, bucket, cap, started.elapsed().as_nanos() as f64 / calls as f64)
}

/// Above `LOAD_PERCENT_MAX` the cap refuses first, so the bucket figures for 75% and more can
/// only be reproduced with that constant temporarily set to 100.
#[test]
#[ignore = "a measurement, not a check"]
fn full_buckets_by_load() {
    for (percent, seconds) in [(50, 300), (70, 1_500), (75, 1_500), (80, 300), (90, 300)] {
        let (fresh, bucket, cap, nanos) = steady(16 << 20, 30, percent, seconds);
        println!(
            "load {percent:3}%: {fresh:>10} inserted, {bucket:>8} bucket-full, {cap:>8} cap-full, {nanos:6.1} ns/call"
        );
    }
}

/// The time of every single call at the cap, with a 60-second jump of the clock in the middle
/// (the most the ring ever has to clear at once).
#[test]
#[ignore = "a measurement, not a check"]
fn single_call_latency() {
    let config = ReplayConfig { memory_bytes: 16 << 20, lifetime_max_secs: 60, seed: 7 };
    let mut cache = ReplayCache::new(config).unwrap();
    let per_second = u64::from(cache.max_rate_per_sec(30));
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut nanos = Vec::with_capacity(per_second as usize * 120);
    let mut clock = 1_800_000_000u32;
    for second in 0..120u32 {
        clock += if second == 60 { 61 } else { 1 };
        let now = UnixSecs::new(clock);
        for _ in 0..per_second {
            let entry = Entry {
                request: rng.id(),
                attempt: AttemptNo::FIRST,
                expires_at: UnixSecs::new(clock + 30),
            };
            let started = std::time::Instant::now();
            let outcome = cache.check_and_insert(entry, now);
            nanos.push(started.elapsed().as_nanos() as u64);
            assert_eq!(outcome, Outcome::Fresh);
        }
    }
    nanos.sort_unstable();
    let at = |q: f64| nanos[((nanos.len() - 1) as f64 * q) as usize];
    println!(
        "{} calls at {per_second}/s: p50 {} ns, p99 {} ns, p99.99 {} ns, max {} ns; {} bytes, cap {}",
        nanos.len(),
        at(0.5),
        at(0.99),
        at(0.9999),
        at(1.0),
        cache.memory_bytes(),
        cache.cap()
    );
}
