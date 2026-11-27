//! The proxy's memory of envelopes already used.
//!
//! The prototype kept a hash map and, when it was full, scanned all of it under one lock: pauses
//! of 15 to 39 ms and a ceiling of 1,666 requests a second (experiment H). This one never scans,
//! never grows and never rehashes:
//!
//! - **Fixed memory, allocated once.** A table of buckets, [`BUCKET_SLOTS`] entries of
//!   [`ENTRY_BYTES`] bytes each. Nothing is allocated after [`ReplayCache::new`].
//! - **Two buckets per key, both always read whole.** An entry lives in one of the two buckets its
//!   key hashes to. A lookup reads those two buckets and nothing else; there are no probe chains,
//!   so there is nothing to break when an entry expires.
//! - **Expiry costs nothing.** An entry whose expiry second is not after the clock is simply a free
//!   place. Nothing is ever deleted, swept or rotated.
//! - **The clock goes back only past nothing it forgot.** The cache judges by the latest time it
//!   was given. Otherwise an envelope that expired, and whose entry was reused, would be accepted
//!   again when the clock stepped back. It may step back to the latest expiry it ever remembered,
//!   no further: once everything remembered has expired, nothing earlier can be a replay. So a
//!   clock that jumped ahead and was put right stops envelopes for one lifetime at most, not until
//!   real time catches up with the jump.
//! - **A hard cap that fails closed.** At most `cap` live entries, counted exactly with a small
//!   ring of per-second counters. At the cap, or when both buckets of a key are full, the envelope
//!   is refused.
//!
//! The worst case of one operation is two buckets read and, when time has moved, at most
//! `lifetime_max + 1` ring counters cleared.

use sn46_types::ids::{AttemptNo, RequestId, UnixSecs};

/// Entries per bucket. Sixteen entries are 384 bytes: six cache lines, read in order.
pub const BUCKET_SLOTS: usize = 16;
/// One entry: request id (16), expiry second (4), attempt (1), padding.
pub const ENTRY_BYTES: usize = 24;
/// Live entries are capped at this share of the table, so that a full bucket below the cap is
/// rare enough not to matter. Measured with random ids in steady traffic (`replay_measure.rs`, the
/// loads above 70 with this constant raised to 100 for the measurement): no full bucket in 24
/// million insertions at 70% and in 26 million at 75%; 54 in 5.6 million at 80%; 1.4% of
/// insertions at 90%.
pub const LOAD_PERCENT_MAX: u64 = 70;
/// The longest envelope lifetime a cache can be built for. The ring has one counter per second.
pub const LIFETIME_SECS_LIMIT: u32 = 3_600;
/// The largest table: 2^28 entries, 6 GiB. Keeps every index far inside `u32`.
pub const SLOTS_LIMIT: u64 = 1 << 28;

sn46_types::static_check!(size_of::<Slot>() == ENTRY_BYTES, "an entry is 24 bytes");
sn46_types::static_check!(BUCKET_SLOTS <= 255, "a bucket's load fits in a u8");
sn46_types::static_check!(LOAD_PERCENT_MAX <= 100, "a share of the table");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayConfig {
    /// Memory for the table. The cache uses at most this much, plus the ring.
    pub memory_bytes: u64,
    /// The longest lifetime accepted: an envelope expiring further ahead than this is refused.
    pub lifetime_max_secs: u32,
    /// Random per boot, so nobody can aim keys at one bucket.
    pub seed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayConfigError {
    /// Not enough memory for one bucket.
    TooSmall,
    /// More than [`SLOTS_LIMIT`] entries.
    TooLarge,
    /// Zero, or above [`LIFETIME_SECS_LIMIT`].
    Lifetime,
}

/// What identifies a use of an envelope: the request and the attempt. Two attempts of one request
/// are two entries; the same attempt twice is a replay whatever else differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub request: RequestId,
    pub attempt: AttemptNo,
    pub expires_at: UnixSecs,
}

/// Why the cache had no room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// The cap on live entries is reached: the proxy is over its envelope rate.
    Cap,
    /// Both buckets of this key are full although the cap is not reached.
    Bucket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Never seen: remembered now.
    Fresh,
    /// Seen before and still remembered.
    Replay,
    /// Its expiry second is not after the clock.
    Expired,
    /// It expires further ahead than the longest lifetime accepted.
    TooFarAhead,
    /// No room: refused, not remembered.
    Full(Full),
}

/// `expires_at == 0` is an empty place: no accepted envelope expires at second zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Slot {
    id_high: u64,
    id_low: u64,
    expires_at: u32,
    attempt: u8,
}

#[derive(Debug)]
pub struct ReplayCache {
    slots: Vec<Slot>,
    buckets: u64,
    cap: u32,
    live: u32,
    /// The time judged by, in seconds: the latest given, unless the clock stepped back past
    /// `remembered_until` (see `advance`).
    floor: u32,
    /// The latest expiry ever remembered.
    remembered_until: u32,
    /// Live entries by expiry second, modulo the ring's length.
    ring: Vec<u32>,
    lifetime_max_secs: u32,
    seed: u64,
}

impl ReplayCache {
    pub fn new(config: ReplayConfig) -> Result<Self, ReplayConfigError> {
        if config.lifetime_max_secs == 0 || config.lifetime_max_secs > LIFETIME_SECS_LIMIT {
            return Err(ReplayConfigError::Lifetime);
        }
        let bucket_bytes = (ENTRY_BYTES * BUCKET_SLOTS) as u64;
        let buckets = config.memory_bytes.checked_div(bucket_bytes).unwrap_or(0);
        if buckets == 0 {
            return Err(ReplayConfigError::TooSmall);
        }
        let slots = buckets.saturating_mul(BUCKET_SLOTS as u64);
        if slots > SLOTS_LIMIT {
            return Err(ReplayConfigError::TooLarge);
        }
        let cap = slots.saturating_mul(LOAD_PERCENT_MAX).checked_div(100).unwrap_or(0).max(1);
        let ring_len = u64::from(config.lifetime_max_secs).saturating_add(1);
        let mut table = vec![Slot::default(); usize::try_from(slots).unwrap_or(0)];
        // Write every entry once now, so the first requests do not pay for the operating system
        // mapping the table's pages (measured: page faults were the only calls above 10 us).
        for slot in &mut table {
            slot.expires_at = std::hint::black_box(0);
        }
        let cache = Self {
            slots: table,
            buckets,
            cap: u32::try_from(cap).unwrap_or(u32::MAX),
            live: 0,
            floor: 0,
            remembered_until: 0,
            ring: vec![0; usize::try_from(ring_len).unwrap_or(0)],
            lifetime_max_secs: config.lifetime_max_secs,
            seed: config.seed,
        };
        debug_assert_eq!(cache.slots.len() as u64, slots);
        debug_assert!(u64::from(cache.cap) <= slots);
        cache.debug_check();
        Ok(cache)
    }

    /// The most entries remembered at once.
    pub const fn cap(&self) -> u32 {
        self.cap
    }
    /// Entries remembered now.
    pub const fn live(&self) -> u32 {
        self.live
    }
    /// The time the cache judges by: the latest it was given, or the latest expiry it remembered
    /// after a step back.
    pub const fn clock(&self) -> UnixSecs {
        UnixSecs::new(self.floor)
    }
    pub const fn lifetime_max_secs(&self) -> u32 {
        self.lifetime_max_secs
    }
    /// Bytes held: the table and the ring. Fixed for the life of the cache.
    pub fn memory_bytes(&self) -> u64 {
        let table = (self.slots.len() as u64).saturating_mul(ENTRY_BYTES as u64);
        table.saturating_add((self.ring.len() as u64).saturating_mul(4))
    }
    /// The steady rate of envelopes, each living `lifetime_secs`, that stays under the cap.
    pub fn max_rate_per_sec(&self, lifetime_secs: u32) -> u32 {
        debug_assert!(lifetime_secs >= 1);
        debug_assert!(lifetime_secs <= self.lifetime_max_secs);
        self.cap.checked_div(lifetime_secs).unwrap_or(0)
    }

    /// Moves the clock forward to `now` and forgets what has expired. At most one ring counter per
    /// second moved, and never more than the ring holds. A `now` behind the clock moves it back
    /// only to the latest expiry ever remembered: everything up to there has been forgotten and
    /// could be a replay, everything after it was never seen.
    fn advance(&mut self, now: UnixSecs) {
        let now = now.get();
        if now < self.floor {
            let back_to = now.max(self.remembered_until);
            if back_to < self.floor {
                // Everything remembered expired before the clock: nothing is live, every counter
                // is zero, every place is free, at the old clock and at the new one.
                debug_assert_eq!(self.live, 0, "all remembered expired by the clock");
                self.floor = back_to;
            }
            return;
        }
        if now == self.floor {
            return;
        }
        let ring_len = self.ring.len() as u64;
        let seconds = u64::from(now).saturating_sub(u64::from(self.floor)).min(ring_len);
        debug_assert!(seconds >= 1);
        for step in 1..=seconds {
            let second = u64::from(self.floor).saturating_add(step);
            let index = usize::try_from(second.checked_rem(ring_len).unwrap_or(0)).unwrap_or(0);
            if let Some(count) = self.ring.get_mut(index) {
                debug_assert!(*count <= self.live);
                self.live = self.live.saturating_sub(*count);
                *count = 0;
            }
        }
        self.floor = now;
        debug_assert!(seconds < ring_len || self.live == 0, "a full turn forgets everything");
    }

    /// The time checks alone, after moving the clock: `None` when the expiry is acceptable.
    pub fn judge_expiry(&mut self, expires_at: UnixSecs, now: UnixSecs) -> Option<Outcome> {
        self.advance(now);
        debug_assert!(self.floor >= now.get(), "judged by a clock never behind the one given");
        let expires_at = expires_at.get();
        if expires_at <= self.floor {
            return Some(Outcome::Expired);
        }
        // No overflow: `expires_at > floor` was just checked.
        if expires_at.saturating_sub(self.floor) > self.lifetime_max_secs {
            return Some(Outcome::TooFarAhead);
        }
        None
    }

    /// Judges one envelope and, when it is fresh and there is room, remembers it. One call does
    /// both, so two uses of the same envelope can never both be told `Fresh`.
    pub fn check_and_insert(&mut self, entry: Entry, now: UnixSecs) -> Outcome {
        if let Some(refused) = self.judge_expiry(entry.expires_at, now) {
            return refused;
        }
        let outcome = self.insert(entry);
        // Pair: what was just remembered is found; what was refused for room is not.
        debug_assert_eq!(self.contains(entry), matches!(outcome, Outcome::Fresh | Outcome::Replay));
        self.debug_check();
        outcome
    }

    fn insert(&mut self, entry: Entry) -> Outcome {
        let key = Key::of(entry);
        let expires_at = entry.expires_at.get();
        debug_assert!(expires_at > self.floor);
        let (first, second) = self.buckets_of(key);
        let a = self.scan(first, key);
        let b = if second == first { Scan::SAME } else { self.scan(second, key) };
        if a.found || b.found {
            return Outcome::Replay;
        }
        if self.live >= self.cap {
            return Outcome::Full(Full::Cap);
        }
        // The emptier bucket takes it; the first on a tie.
        let place = match (a.free, b.free) {
            (Some(free), None) => free,
            (None, Some(free)) => free,
            (Some(in_a), Some(in_b)) => {
                if b.load < a.load {
                    in_b
                } else {
                    in_a
                }
            }
            (None, None) => return Outcome::Full(Full::Bucket),
        };
        let ring_len = self.ring.len() as u64;
        let ring_second = u64::from(expires_at).checked_rem(ring_len).unwrap_or(0);
        let ring_index = usize::try_from(ring_second).unwrap_or(0);
        let (Some(slot), Some(count)) = (self.slots.get_mut(place), self.ring.get_mut(ring_index))
        else {
            debug_assert!(false, "an index outside the table");
            return Outcome::Full(Full::Bucket);
        };
        debug_assert!(slot.expires_at <= self.floor, "only a free place is written");
        *slot = Slot { id_high: key.high, id_low: key.low, expires_at, attempt: key.attempt };
        *count = count.saturating_add(1);
        self.live = self.live.saturating_add(1);
        self.remembered_until = self.remembered_until.max(expires_at);
        Outcome::Fresh
    }

    /// Whether this request and attempt is remembered now.
    pub fn contains(&self, entry: Entry) -> bool {
        let key = Key::of(entry);
        let (first, second) = self.buckets_of(key);
        self.scan(first, key).found || self.scan(second, key).found
    }

    /// Live entries in each of the two buckets of a key, for tests of the full-bucket refusal.
    pub fn bucket_loads(&self, entry: Entry) -> (u8, u8) {
        let key = Key::of(entry);
        let (first, second) = self.buckets_of(key);
        (self.scan(first, key).load, self.scan(second, key).load)
    }

    /// Reads one whole bucket: always all of it, so the cost does not depend on its contents.
    fn scan(&self, bucket: u64, key: Key) -> Scan {
        debug_assert!(bucket < self.buckets);
        let start = usize::try_from(bucket).unwrap_or(0).saturating_mul(BUCKET_SLOTS);
        let mut scan = Scan { found: false, free: None, load: 0 };
        for (offset, slot) in self.slots.iter().skip(start).take(BUCKET_SLOTS).enumerate() {
            if slot.expires_at <= self.floor {
                if scan.free.is_none() {
                    scan.free = Some(start.saturating_add(offset));
                }
                continue;
            }
            scan.load = scan.load.saturating_add(1);
            let same_id = slot.id_high == key.high && slot.id_low == key.low;
            scan.found |= same_id && slot.attempt == key.attempt;
        }
        debug_assert!(usize::from(scan.load) <= BUCKET_SLOTS);
        debug_assert!(scan.free.is_some() || usize::from(scan.load) == BUCKET_SLOTS);
        scan
    }

    fn buckets_of(&self, key: Key) -> (u64, u64) {
        let low = mix(key.low ^ self.seed);
        let high = mix(key.high.wrapping_add(u64::from(key.attempt)) ^ self.seed.rotate_left(32));
        let hash = mix(low ^ high.rotate_left(29));
        // Each half of the hash scaled to the number of buckets: no modulo, no bias that matters.
        let scale = |half: u64| (half.wrapping_mul(self.buckets)) >> 32;
        let pair = (scale(hash & 0xffff_ffff), scale(hash >> 32));
        debug_assert!(pair.0 < self.buckets);
        debug_assert!(pair.1 < self.buckets);
        pair
    }

    /// What is always true. The count of the whole table is checked only for small tables: it
    /// reads every entry.
    pub fn debug_check(&self) {
        debug_assert!(self.live <= self.cap, "over the cap");
        debug_assert_eq!(
            self.ring.iter().map(|count| u64::from(*count)).sum::<u64>(),
            u64::from(self.live),
            "the ring counts every live entry once"
        );
        if self.slots.len() <= CHECKED_SLOTS_MAX {
            let live = self.slots.iter().filter(|slot| slot.expires_at > self.floor).count();
            debug_assert_eq!(live as u64, u64::from(self.live), "the table and the count agree");
            let latest = u64::from(self.floor).saturating_add(u64::from(self.lifetime_max_secs));
            debug_assert!(
                self.slots.iter().all(|slot| u64::from(slot.expires_at) <= latest),
                "nothing is remembered beyond the longest lifetime"
            );
        }
    }
}

/// Tables up to this size are counted in full by `debug_check`.
const CHECKED_SLOTS_MAX: usize = 4_096;

#[derive(Debug, Clone, Copy)]
struct Key {
    high: u64,
    low: u64,
    attempt: u8,
}

impl Key {
    fn of(entry: Entry) -> Self {
        let bytes = entry.request.to_bytes();
        let (mut high, mut low) = ([0u8; 8], [0u8; 8]);
        for (target, source) in high.iter_mut().zip(bytes.iter()) {
            *target = *source;
        }
        for (target, source) in low.iter_mut().zip(bytes.iter().skip(8)) {
            *target = *source;
        }
        let key = Self {
            high: u64::from_be_bytes(high),
            low: u64::from_be_bytes(low),
            attempt: entry.attempt.get(),
        };
        debug_assert!(key.attempt >= 1);
        debug_assert_eq!(
            (u128::from(key.high) << 64) | u128::from(key.low),
            u128::from_be_bytes(bytes),
            "the two halves are the whole id"
        );
        key
    }
}

#[derive(Debug, Clone, Copy)]
struct Scan {
    found: bool,
    /// Index of the first free place in the bucket.
    free: Option<usize>,
    load: u8,
}

impl Scan {
    /// The second bucket is the first one: nothing more to find, no second place to offer.
    const SAME: Self = Self { found: false, free: None, load: u8::MAX };
}

/// The 64-bit finaliser of MurmurHash3: every input bit reaches every output bit.
const fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}
