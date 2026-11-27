//! The replay cache against the simplest thing that could be right: a map from (request,
//! attempt) to its expiry and a clock that goes back only to the latest expiry ever recorded. Every
//! answer of the cache must be the map's answer, with one allowance: the cache may say "full" where
//! the map has room, but only when both buckets of that key really are full.

use std::collections::HashMap;

use sn46_hop::accept::{Acceptor, Checked, Refusal};
use sn46_hop::replay::{Entry, Full, Outcome, ReplayCache, ReplayConfig};
use sn46_types::attest::{Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, ProxyIdentity, RateVersion, RequestId, RouterInstance, SlotNo,
    Uid, UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

const BUCKET_BYTES: u64 = 16 * 24;

/// How often the allowance for a full bucket was used, for the corpus statistics.
pub static BUCKET_FULL_SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug)]
pub struct Reference {
    seen: HashMap<(u128, u8), u32>,
    clock: u32,
    /// The latest expiry ever recorded.
    recorded_until: u32,
    cap: usize,
    lifetime_max: u32,
}

impl Reference {
    pub fn new(cap: usize, lifetime_max: u32) -> Self {
        Self { seen: HashMap::new(), clock: 0, recorded_until: 0, cap, lifetime_max }
    }

    fn tick(&mut self, now: u32) {
        // Back past what was recorded never; back to it when all of it expired.
        self.clock =
            if now >= self.clock { now } else { self.clock.min(now.max(self.recorded_until)) };
        let clock = self.clock;
        self.seen.retain(|_, expires_at| *expires_at > clock);
    }

    fn judge_time(&mut self, expires_at: u32, now: u32) -> Option<Outcome> {
        self.tick(now);
        if expires_at <= self.clock {
            return Some(Outcome::Expired);
        }
        if u64::from(expires_at) - u64::from(self.clock) > u64::from(self.lifetime_max) {
            return Some(Outcome::TooFarAhead);
        }
        None
    }

    /// What the cache must answer, before the map is changed. `Fresh` is not yet recorded: the
    /// caller records it once the cache agreed.
    pub fn judge(&mut self, id: u128, attempt: u8, expires_at: u32, now: u32) -> Outcome {
        if let Some(refused) = self.judge_time(expires_at, now) {
            return refused;
        }
        if self.seen.contains_key(&(id, attempt)) {
            return Outcome::Replay;
        }
        if self.seen.len() >= self.cap {
            return Outcome::Full(Full::Cap);
        }
        Outcome::Fresh
    }

    pub fn record(&mut self, id: u128, attempt: u8, expires_at: u32) {
        assert!(self.seen.insert((id, attempt), expires_at).is_none());
        self.recorded_until = self.recorded_until.max(expires_at);
    }
}

fn identity(generation: u8) -> ProxyIdentity {
    ProxyIdentity([generation; 32])
}

fn id_of(byte: u8) -> u128 {
    // Ids that differ in one half only, and ids that are far apart.
    let n = u128::from(byte);
    match byte % 4 {
        0 => n,
        1 => n << 64,
        2 => (n << 64) | n,
        _ => n.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835),
    }
}

const BASES: [u32; 4] = [1_000, 0, u32::MAX - 100, 1_795_000_000];
const FORWARD: [u32; 8] = [0, 0, 1, 1, 2, 30, 61, 4_000];
const AHEAD: [i64; 16] = [30, 30, 30, 1, 2, 59, 60, 61, 62, 0, -1, -30, 3_600, 3_601, 100_000, 5];

struct World {
    acceptor: Acceptor,
    reference: Reference,
    generation: u8,
    memory: u64,
    lifetime_max: u32,
    seed: u64,
    now: u32,
}

impl World {
    fn fresh_cache(&self) -> ReplayCache {
        ReplayCache::new(ReplayConfig {
            memory_bytes: self.memory,
            lifetime_max_secs: self.lifetime_max,
            seed: self.seed,
        })
        .unwrap()
    }

    /// The proxy restarts: a new identity, nothing remembered.
    fn restart(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        let cache = self.fresh_cache();
        self.reference = Reference::new(cache.cap() as usize, self.lifetime_max);
        self.acceptor = Acceptor::new(identity(self.generation), cache);
    }

    fn expiry(&self, ahead: u8) -> u32 {
        let clock = i64::from(self.acceptor.cache().clock().get().max(self.now));
        match ahead % 18 {
            16 => 0,
            17 => u32::MAX,
            index => (clock + AHEAD[usize::from(index)]).clamp(0, i64::from(u32::MAX)) as u32,
        }
    }

    /// An id chosen to fill one bucket: of 512 candidates not yet remembered, the one whose
    /// emptier bucket is fullest. Random ids almost never fill a bucket below the cap, so without
    /// this the fuzzer would never see that refusal.
    fn aimed(&self, attempt: u8) -> u128 {
        let cache = self.acceptor.cache();
        let entry = |id: u128| Entry {
            request: RequestId::from_random(id),
            attempt: AttemptNo::from_wire(attempt).unwrap(),
            expires_at: UnixSecs::new(0),
        };
        (0x5000..0x5200u128)
            .filter(|id| !cache.contains(entry(*id)))
            .max_by_key(|id| {
                let (a, b) = cache.bucket_loads(entry(*id));
                (a.min(b), std::cmp::Reverse(*id))
            })
            .unwrap_or(0x5000)
    }

    fn step(&mut self, op: [u8; 4]) {
        let [code, id, ahead, time] = op;
        self.now = match time % 12 {
            8 => self.now.saturating_sub(1),
            9 => self.now.saturating_sub(1_000),
            10 => u32::MAX,
            11 => 0,
            index => self.now.saturating_add(FORWARD[usize::from(index)]),
        };
        if code == 0xff {
            return self.restart();
        }
        let attempt = (id >> 6) % 3 + 1;
        let expires_at = self.expiry(ahead);
        let request = if code & 0x80 != 0 { self.aimed(attempt) } else { id_of(id & 0x3f) };
        let envelope = Envelope {
            destination: identity(if code & 0x10 != 0 {
                self.generation.wrapping_sub(1)
            } else {
                self.generation
            }),
            route: Route::ChatCompletions,
            request: RequestId::from_random(request),
            attempt: AttemptNo::from_wire(attempt).unwrap(),
            slot: SlotNo::new(1).unwrap(),
            limit_tokens: match code & 0x60 {
                0x20 => 0,
                0x40 => 65_537,
                _ => 64,
            },
            stream: true,
            hedge: false,
            body_sha256: [7; 32],
            expires_at: UnixSecs::new(expires_at),
            payee: Payee::Uid(Uid::new(1)),
            billing: Billing {
                customer: CustomerId::new(1),
                rate: RateVersion::new(1),
                funding: Funding::Cash,
                router: RouterInstance::new(1),
                prompt_bound: 10,
            },
        };
        let signature_valid = code & 0x08 == 0;
        let body = if code & 0x04 != 0 { [8; 32] } else { [7; 32] };
        let checked = Checked { envelope: &envelope, signature_valid, body_sha256: &body };
        let got = self.acceptor.accept(checked, UnixSecs::new(self.now));
        let want = self.want(&envelope, signature_valid, body != [7; 32]);
        self.compare(got, want, &envelope);
        let cache = self.acceptor.cache();
        cache.debug_check();
        assert_eq!(cache.live() as usize, self.reference.seen.len(), "live entries");
        assert!(cache.live() <= cache.cap(), "over the cap");
    }

    /// The acceptance rule, written out again: signature, destination, expiry, limit, body,
    /// replay.
    fn want(
        &mut self,
        envelope: &Envelope,
        signature_valid: bool,
        body_differs: bool,
    ) -> Result<(), Refusal> {
        if !signature_valid {
            return Err(Refusal::Signature);
        }
        if envelope.destination != identity(self.generation) {
            return Err(Refusal::Destination);
        }
        let expires_at = envelope.expires_at.get();
        match self.reference.judge_time(expires_at, self.now) {
            Some(Outcome::TooFarAhead) => return Err(Refusal::TooFarAhead),
            Some(_) => return Err(Refusal::Expired),
            None => {}
        }
        if envelope.limit_tokens == 0 || envelope.limit_tokens > 65_536 {
            return Err(Refusal::Limit);
        }
        if body_differs {
            return Err(Refusal::Body);
        }
        let request = u128::from_be_bytes(envelope.request.to_bytes());
        match self.reference.judge(request, envelope.attempt.get(), expires_at, self.now) {
            Outcome::Fresh => Ok(()),
            Outcome::Replay => Err(Refusal::Replay),
            Outcome::Full(full) => Err(Refusal::CacheFull(full)),
            Outcome::Expired => Err(Refusal::Expired),
            Outcome::TooFarAhead => Err(Refusal::TooFarAhead),
        }
    }

    fn compare(
        &mut self,
        got: Result<(), Refusal>,
        want: Result<(), Refusal>,
        envelope: &Envelope,
    ) {
        let request = u128::from_be_bytes(envelope.request.to_bytes());
        let entry = Entry {
            request: envelope.request,
            attempt: envelope.attempt,
            expires_at: envelope.expires_at,
        };
        match (got, want) {
            (Ok(()), Ok(())) => {
                self.reference.record(request, envelope.attempt.get(), envelope.expires_at.get());
                assert!(self.acceptor.cache().contains(entry));
            }
            (Err(Refusal::CacheFull(Full::Bucket)), Ok(())) => {
                BUCKET_FULL_SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // Fail closed is allowed, but only if both buckets really have no room.
                let (a, b) = self.acceptor.cache().bucket_loads(entry);
                assert_eq!((a, b), (16, 16), "refused as full with room in a bucket");
                assert!(!self.acceptor.cache().contains(entry));
            }
            (got, want) => assert_eq!(got, want, "envelope {envelope:?} at {}", self.now),
        }
    }
}

/// Header: table size, longest lifetime, seed, starting time. Then four bytes per operation.
pub fn run_replay_bytes(data: &[u8]) {
    let header = |i: usize| data.get(i).copied().unwrap_or(0);
    let memory = BUCKET_BYTES * [1, 2, 4, 64][usize::from(header(0)) % 4];
    let lifetime_max = [60, 1, 5, 3_600][usize::from(header(1)) % 4];
    let seed = u64::from(header(2)).wrapping_mul(0x0101_0101_0101_0101);
    let cache = ReplayCache::new(ReplayConfig {
        memory_bytes: memory,
        lifetime_max_secs: lifetime_max,
        seed,
    })
    .unwrap();
    let mut world = World {
        reference: Reference::new(cache.cap() as usize, lifetime_max),
        acceptor: Acceptor::new(identity(0), cache),
        generation: 0,
        memory,
        lifetime_max,
        seed,
        now: BASES[usize::from(header(3)) % 4],
    };
    for op in data.get(4..).unwrap_or(&[]).chunks_exact(4).take(4_096) {
        world.step([op[0], op[1], op[2], op[3]]);
    }
}
