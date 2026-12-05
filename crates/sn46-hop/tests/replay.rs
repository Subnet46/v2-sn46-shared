//! Corner cases of the replay cache and of envelope acceptance, one named test each.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use sn46_hop::accept::{Acceptor, Checked, Refusal};
use sn46_hop::replay::{Entry, Full, Outcome, ReplayCache, ReplayConfig, ReplayConfigError};
use sn46_types::attest::{Envelope, EnvelopeError, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, ProxyIdentity, RateVersion, RequestId, RouterInstance, SlotNo,
    Uid, UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

const NOW: u32 = 1_800_000_000;
const BUCKET_BYTES: u64 = 16 * 24;

fn cache(buckets: u64) -> ReplayCache {
    ReplayCache::new(ReplayConfig {
        memory_bytes: buckets * BUCKET_BYTES,
        lifetime_max_secs: 60,
        seed: 0xfeed,
    })
    .unwrap()
}

fn entry(id: u128, attempt: u8, expires_at: u32) -> Entry {
    Entry {
        request: RequestId::from_random(id),
        attempt: AttemptNo::from_wire(attempt).unwrap(),
        expires_at: UnixSecs::new(expires_at),
    }
}

fn at(secs: u32) -> UnixSecs {
    UnixSecs::new(secs)
}

// ------------------------------------------------------------------ the cache

#[test]
fn the_same_envelope_twice() {
    // "Concurrently" means two calls in some order: exactly one of them is told `Fresh`.
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Replay);
    assert_eq!(c.live(), 1);
}

#[test]
fn two_attempts_of_one_request_are_both_fresh() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 2, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 255, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 2, NOW + 30), at(NOW)), Outcome::Replay);
}

#[test]
fn the_same_attempt_with_another_expiry_is_still_a_replay() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 31), at(NOW)), Outcome::Replay);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 60), at(NOW + 5)), Outcome::Replay);
}

#[test]
fn ids_that_differ_in_one_half_only_are_different() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(5, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(5 << 64, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry((5 << 64) | 5, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.live(), 3);
}

#[test]
fn expiring_exactly_now_is_expired() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW), at(NOW)), Outcome::Expired);
    assert_eq!(c.check_and_insert(entry(2, 1, NOW - 1), at(NOW)), Outcome::Expired);
    assert_eq!(c.check_and_insert(entry(3, 1, 0), at(NOW)), Outcome::Expired);
    assert_eq!(c.check_and_insert(entry(4, 1, NOW + 1), at(NOW)), Outcome::Fresh);
    assert_eq!(c.live(), 1, "a refused envelope takes no room");
}

#[test]
fn expiry_beyond_the_longest_lifetime_is_refused() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 60), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(2, 1, NOW + 61), at(NOW)), Outcome::TooFarAhead);
    assert_eq!(c.check_and_insert(entry(3, 1, u32::MAX), at(NOW)), Outcome::TooFarAhead);
    // One second later the same envelope is within reach.
    assert_eq!(c.check_and_insert(entry(2, 1, NOW + 61), at(NOW + 1)), Outcome::Fresh);
}

#[test]
fn an_entry_is_forgotten_only_when_its_envelope_can_no_longer_be_accepted() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW + 29)), Outcome::Replay);
    assert_eq!(c.live(), 1);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW + 30)), Outcome::Expired);
    assert_eq!(c.live(), 0);
}

#[test]
fn time_going_backwards_does_not_bring_an_envelope_back() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 2), at(NOW)), Outcome::Fresh);
    // The clock moves on; the entry is forgotten.
    assert_eq!(c.check_and_insert(entry(2, 1, NOW + 30), at(NOW + 3)), Outcome::Fresh);
    assert_eq!(c.live(), 1);
    // The clock steps back to before the first envelope expired. By the wall clock it would be
    // valid again, and its entry is gone: accepting it would be a replay. The cache judges by the
    // latest time it has ever seen.
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 2), at(NOW)), Outcome::Expired);
    assert_eq!(c.clock(), at(NOW + 3));
    // New envelopes are judged against that latest time too.
    assert_eq!(c.check_and_insert(entry(3, 1, NOW + 60), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(4, 1, NOW + 64), at(NOW)), Outcome::TooFarAhead);
}

#[test]
fn a_clock_that_jumped_ahead_refuses_everything_until_time_catches_up() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(2, 1, NOW + 3_630), at(NOW + 3_600)), Outcome::Fresh);
    assert_eq!(c.live(), 1);
    // Back at the true time: every real envelope looks expired. Fail closed; a restart (new
    // identity, empty cache) is the way out.
    assert_eq!(c.check_and_insert(entry(3, 1, NOW + 31), at(NOW + 1)), Outcome::Expired);
}

#[test]
fn a_clock_put_right_after_a_jump_ahead_works_again_after_one_lifetime() {
    let mut c = cache(64);
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    // The clock jumps a day ahead: real envelopes look expired, and the first is forgotten.
    assert_eq!(c.check_and_insert(entry(2, 1, NOW + 31), at(NOW + 86_400)), Outcome::Expired);
    assert_eq!(c.live(), 0);
    // Put right. The first envelope could be a replay until it expires: still refused.
    assert_eq!(c.check_and_insert(entry(1, 1, NOW + 30), at(NOW + 5)), Outcome::Expired);
    assert_eq!(c.clock(), at(NOW + 30), "back to the latest expiry remembered, no further");
    // After it, envelopes are taken again: the proxy did not wait a day.
    assert_eq!(c.check_and_insert(entry(3, 1, NOW + 35), at(NOW + 5)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(3, 1, NOW + 35), at(NOW + 6)), Outcome::Replay);
}

#[test]
fn the_end_of_time_does_not_wrap() {
    let mut c = cache(64);
    let late = u32::MAX - 10;
    assert_eq!(c.check_and_insert(entry(1, 1, u32::MAX), at(late)), Outcome::Fresh);
    assert_eq!(c.check_and_insert(entry(1, 1, u32::MAX), at(late)), Outcome::Replay);
    assert_eq!(c.check_and_insert(entry(2, 1, u32::MAX), at(u32::MAX)), Outcome::Expired);
    assert_eq!(c.live(), 0);
    // A clock that wrapped to zero is a clock that went back: nothing is accepted any more.
    assert_eq!(c.check_and_insert(entry(3, 1, 30), at(0)), Outcome::Expired);
    assert_eq!(c.clock(), at(u32::MAX));
}

#[test]
fn the_ring_survives_many_turns() {
    // Two hundred turns of a five-second ring, a few entries each second, the count exact
    // throughout (the cache checks its own count against the whole table after every call).
    let config = ReplayConfig { memory_bytes: 8 * BUCKET_BYTES, lifetime_max_secs: 5, seed: 1 };
    let mut c = ReplayCache::new(config).unwrap();
    for second in 0..1_000u32 {
        for n in 0..3u32 {
            let id = u128::from(second) * 10 + u128::from(n);
            let lifetime = 1 + (second + n) % 5;
            let e = entry(id, 1, NOW + second + lifetime);
            assert_eq!(c.check_and_insert(e, at(NOW + second)), Outcome::Fresh);
        }
        assert!(c.live() <= 15);
    }
    assert_eq!(c.check_and_insert(entry(0, 1, NOW + 2_000), at(NOW + 1_999)), Outcome::Fresh);
    assert_eq!(c.live(), 1);
}

#[test]
fn at_the_cap_it_fails_closed_and_recovers_by_itself() {
    let mut c = cache(4);
    assert_eq!(c.cap(), 44, "70% of 64 entries");
    for id in 0..44 {
        assert_eq!(c.check_and_insert(entry(id, 1, NOW + 30), at(NOW)), Outcome::Fresh);
    }
    // Full: a new envelope is refused and not remembered, a replay is still called a replay.
    assert_eq!(c.check_and_insert(entry(100, 1, NOW + 30), at(NOW)), Outcome::Full(Full::Cap));
    assert_eq!(c.check_and_insert(entry(7, 1, NOW + 30), at(NOW)), Outcome::Replay);
    assert!(!c.contains(entry(100, 1, NOW + 30)));
    assert_eq!(c.live(), 44);
    assert_eq!(c.check_and_insert(entry(100, 1, NOW + 40), at(NOW + 29)), Outcome::Full(Full::Cap));
    // When the entries expire there is room again; nothing has to sweep.
    assert_eq!(c.check_and_insert(entry(100, 1, NOW + 60), at(NOW + 30)), Outcome::Fresh);
    assert_eq!(c.live(), 1);
}

#[test]
fn a_full_bucket_below_the_cap_fails_closed() {
    // With two buckets, half of all keys have only one bucket to go to. Feed the cache only keys
    // whose one bucket is the first one used: it fills while the other stays empty, far below
    // the cap. The next such key is refused, not squeezed in where a lookup would not find it.
    let mut c = cache(2);
    let mut ids = 0u128..;
    assert_eq!(c.check_and_insert(entry(0, 1, NOW + 60), at(NOW)), Outcome::Fresh);
    let mut load = 1u8;
    let refused = loop {
        let e = entry(ids.next().unwrap() + 1, 1, NOW + 60);
        if c.bucket_loads(e) != (load, load) {
            continue; // its two buckets differ, or its one bucket is the empty one
        }
        match c.check_and_insert(e, at(NOW)) {
            Outcome::Fresh => load += 1,
            Outcome::Full(Full::Bucket) => break e,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!((load, c.live(), c.cap()), (16, 16, 22));
    assert!(!c.contains(refused), "a refused envelope is not remembered");
    assert_eq!(c.check_and_insert(refused, at(NOW + 59)), Outcome::Full(Full::Bucket));
    // Once the bucket's entries expire the request can be sent again, on a new envelope.
    let later = Entry { expires_at: at(NOW + 90), ..refused };
    assert_eq!(c.check_and_insert(later, at(NOW + 60)), Outcome::Fresh);
    assert_eq!(c.live(), 1);
}

#[test]
fn a_flood_and_legitimate_traffic_hit_the_same_cap() {
    // A flood can only be envelopes the router signed (anything else fails the signature check
    // before it reaches the cache), all valid and all different. The cache cannot tell it from
    // a busy minute: both are refused at the cap, and both stop being refused within one
    // lifetime.
    let mut c = cache(4);
    let mut refused = 0;
    for id in 0..1_000 {
        if c.check_and_insert(entry(id, 1, NOW + 60), at(NOW)) == Outcome::Full(Full::Cap) {
            refused += 1;
        }
    }
    assert_eq!((c.live(), refused), (44, 956));
    assert_eq!(c.check_and_insert(entry(5_000, 1, NOW + 90), at(NOW + 60)), Outcome::Fresh);
}

#[test]
fn memory_is_fixed_and_the_rate_follows_from_it() {
    let config = ReplayConfig { memory_bytes: 16 << 20, lifetime_max_secs: 60, seed: 0 };
    let c = ReplayCache::new(config).unwrap();
    assert!(c.memory_bytes() <= (16 << 20) + 61 * 4);
    assert_eq!(c.cap(), 489_328);
    assert_eq!(c.max_rate_per_sec(30), 16_310, "at the router's 30-second lifetime");
    assert_eq!(c.max_rate_per_sec(60), 8_155, "if every envelope lived the longest allowed");
}

#[test]
fn steady_traffic_at_the_stated_rate_is_never_refused() {
    let config = ReplayConfig { memory_bytes: 256 << 10, lifetime_max_secs: 60, seed: 3 };
    let mut c = ReplayCache::new(config).unwrap();
    let rate = c.max_rate_per_sec(30);
    let mut id = 0u128;
    for second in 0..200u32 {
        for _ in 0..rate {
            id = id.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let e = entry(id, 1, NOW + second + 30);
            assert_eq!(c.check_and_insert(e, at(NOW + second)), Outcome::Fresh, "second {second}");
        }
    }
    assert_eq!(c.live(), rate * 30);
    // One more than the stated rate in the same second is refused by the cap, not by luck.
    let over = c.cap() - c.live() + 1;
    let mut last = Outcome::Fresh;
    for n in 0..over {
        last = c.check_and_insert(entry(u128::from(n) + 1, 2, NOW + 229), at(NOW + 199));
    }
    assert_eq!(last, Outcome::Full(Full::Cap));
}

#[test]
fn a_cache_must_have_room_and_a_lifetime() {
    let config =
        |memory_bytes, lifetime_max_secs| ReplayConfig { memory_bytes, lifetime_max_secs, seed: 0 };
    assert_eq!(ReplayCache::new(config(383, 60)).unwrap_err(), ReplayConfigError::TooSmall);
    assert_eq!(ReplayCache::new(config(384, 0)).unwrap_err(), ReplayConfigError::Lifetime);
    assert_eq!(ReplayCache::new(config(384, 3_601)).unwrap_err(), ReplayConfigError::Lifetime);
    assert_eq!(ReplayCache::new(config(u64::MAX, 60)).unwrap_err(), ReplayConfigError::TooLarge);
    assert_eq!(ReplayCache::new(config(384, 60)).unwrap().cap(), 11);
}

// ------------------------------------------------------------------ acceptance

const BODY: [u8; 32] = [7; 32];

fn identity(boot: u8) -> ProxyIdentity {
    ProxyIdentity([boot; 32])
}

fn envelope(id: u128, attempt: u8, expires_at: u32) -> Envelope {
    Envelope {
        destination: identity(1),
        route: Route::ChatCompletions,
        request: RequestId::from_random(id),
        attempt: AttemptNo::from_wire(attempt).unwrap(),
        slot: SlotNo::new(1).unwrap(),
        limit_tokens: 64,
        stream: true,
        hedge: false,
        body_sha256: BODY,
        expires_at: UnixSecs::new(expires_at),
        payee: Payee::Uid(Uid::new(1)),
        billing: Billing {
            customer: CustomerId::new(1),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: RouterInstance::new(1),
            prompt_bound: 10,
        },
    }
}

fn good(envelope: &Envelope) -> Checked<'_> {
    Checked { envelope, signature_valid: true, body_sha256: &BODY }
}

fn acceptor(boot: u8) -> Acceptor {
    Acceptor::new(identity(boot), Some(Payee::Uid(Uid::new(1))), [0; 32], cache(64))
}

#[test]
fn the_same_attempt_with_another_body_hash_is_refused() {
    let mut a = acceptor(1);
    let first = envelope(1, 1, NOW + 30);
    assert_eq!(a.accept(good(&first), at(NOW)), Ok(()));
    // A second envelope for the same request and attempt, signed over a different body, with
    // that body: everything about it checks out, and it is still the same attempt.
    let other_body = [9; 32];
    let second = Envelope { body_sha256: other_body, ..first };
    let checked = Checked { envelope: &second, signature_valid: true, body_sha256: &other_body };
    assert_eq!(a.accept(checked, at(NOW)), Err(Refusal::Replay));
    // The next attempt number is a new envelope.
    assert_eq!(a.accept(good(&envelope(1, 2, NOW + 30)), at(NOW)), Ok(()));
}

#[test]
fn the_checks_run_in_the_documented_order() {
    let mut a = acceptor(1);
    let wrong_everything = Envelope { destination: identity(2), ..envelope(1, 1, NOW - 5) };
    let other = [0; 32];
    let mut checked =
        Checked { envelope: &wrong_everything, signature_valid: false, body_sha256: &other };
    assert_eq!(a.accept(checked, at(NOW)), Err(Refusal::Signature));
    checked.signature_valid = true;
    assert_eq!(a.accept(checked, at(NOW)), Err(Refusal::Destination));
    let here = Envelope { destination: identity(1), ..wrong_everything };
    checked.envelope = &here;
    assert_eq!(a.accept(checked, at(NOW)), Err(Refusal::Expired));
    let limited = Envelope { expires_at: UnixSecs::new(NOW + 30), ..here };
    checked.envelope = &limited;
    assert_eq!(a.accept(checked, at(NOW)), Err(Refusal::Body));
    assert_eq!(a.cache().live(), 0, "nothing refused was remembered");
    assert_eq!(a.accept(good(&limited), at(NOW)), Ok(()));
    assert_eq!(a.accept(good(&limited), at(NOW)), Err(Refusal::Replay));
}

#[test]
fn a_refused_envelope_can_still_be_used_properly() {
    // Remembering happens last, so a wrong body does not burn the attempt.
    let mut a = acceptor(1);
    let e = envelope(1, 1, NOW + 30);
    let wrong = [0; 32];
    let tampered = Checked { envelope: &e, signature_valid: true, body_sha256: &wrong };
    assert_eq!(a.accept(tampered, at(NOW)), Err(Refusal::Body));
    assert_eq!(a.accept(good(&e), at(NOW)), Ok(()));
}

#[test]
fn after_a_restart_old_envelopes_are_for_a_dead_proxy() {
    let mut before = acceptor(1);
    let used = envelope(1, 1, NOW + 30);
    let unused = envelope(2, 1, NOW + 30);
    assert_eq!(before.accept(good(&used), at(NOW)), Ok(()));
    // The proxy restarts: a new key, so a new identity, and an empty cache.
    let mut after = acceptor(2);
    assert_eq!(after.cache().live(), 0);
    assert_eq!(after.accept(good(&used), at(NOW + 1)), Err(Refusal::Destination), "a replay");
    assert_eq!(after.accept(good(&unused), at(NOW + 1)), Err(Refusal::Destination), "never used");
    // The router re-attests and signs for the new identity, with a new attempt number.
    let retried = Envelope { destination: identity(2), ..envelope(2, 2, NOW + 31) };
    assert_eq!(after.accept(good(&retried), at(NOW + 1)), Ok(()));
}

#[test]
fn clock_skew_in_both_directions() {
    // The router signs with a 30-second lifetime by its own clock, here `NOW`.
    let signed = |id| envelope(id, 1, NOW + 30);
    let verdict =
        |proxy_clock: u32, id: u128| acceptor(1).accept(good(&signed(id)), at(proxy_clock));
    // The proxy's clock is behind: the envelope looks further ahead than it is. Up to 30 s of
    // skew it is within the 60 s the proxy accepts; beyond that it is refused.
    assert_eq!(verdict(NOW - 30, 1), Ok(()));
    assert_eq!(verdict(NOW - 31, 2), Err(Refusal::TooFarAhead));
    // The proxy's clock is ahead: the envelope looks older than it is. Under 30 s it is still
    // alive; at 30 s it is expired on arrival.
    assert_eq!(verdict(NOW + 29, 3), Ok(()));
    assert_eq!(verdict(NOW + 30, 4), Err(Refusal::Expired));
}

#[test]
fn a_slow_clock_keeps_entries_longer_never_shorter() {
    // With the proxy 30 s behind, an envelope is remembered for 60 s of proxy time. That is the
    // worst case the cap is sized for.
    let mut a = acceptor(1);
    let e = envelope(1, 1, NOW + 30);
    assert_eq!(a.accept(good(&e), at(NOW - 30)), Ok(()));
    assert_eq!(a.accept(good(&e), at(NOW + 29)), Err(Refusal::Replay));
    assert_eq!(a.accept(good(&e), at(NOW + 30)), Err(Refusal::Expired));
}

#[test]
fn an_impossible_output_limit_never_reaches_the_acceptor() {
    // `Envelope::from_bytes` refuses such a record, and the acceptor only takes decoded ones
    // (`accept_arrival`); its own check is the debug assertion of the pair. The wire bytes are
    // built by hand: `to_bytes` on an impossible envelope fails its own pair check.
    for limit_tokens in [0, 131_073, u32::MAX] {
        let mut bytes = envelope(1, 1, NOW + 30).to_bytes();
        bytes[8..12].copy_from_slice(&limit_tokens.to_be_bytes());
        assert_eq!(Envelope::from_bytes(&bytes), Err(EnvelopeError::Malformed));
    }
    let mut a = acceptor(1);
    let e = Envelope { limit_tokens: 131_072, ..envelope(1, 1, NOW + 30) };
    assert_eq!(a.accept(good(&e), at(NOW)), Ok(()));
}

#[test]
fn the_cap_reaches_the_router_as_cache_full() {
    let mut a = Acceptor::new(identity(1), Some(Payee::Uid(Uid::new(1))), [0; 32], cache(1));
    for id in 0..11 {
        assert_eq!(a.accept(good(&envelope(id, 1, NOW + 30)), at(NOW)), Ok(()));
    }
    let refused = a.accept(good(&envelope(99, 1, NOW + 30)), at(NOW)).unwrap_err();
    assert_eq!(refused, Refusal::CacheFull(Full::Cap));
    assert_eq!(refused.as_envelope_error(), EnvelopeError::CacheFull);
    assert_eq!(Refusal::TooFarAhead.as_envelope_error(), EnvelopeError::LifetimeTooLong);
}

#[test]
fn an_envelope_for_another_payee_or_before_the_payee_is_known_is_refused() {
    let mut a = acceptor(1);
    let theirs = Envelope { payee: Payee::Uid(Uid::new(2)), ..envelope(1, 1, NOW + 30) };
    assert_eq!(a.accept(good(&theirs), at(NOW)), Err(Refusal::Payee));
    let house = Envelope { payee: Payee::House, ..envelope(1, 1, NOW + 30) };
    assert_eq!(a.accept(good(&house), at(NOW)), Err(Refusal::Payee));
    let mut unknown = Acceptor::new(identity(1), None, [0; 32], cache(64));
    assert_eq!(unknown.accept(good(&envelope(1, 1, NOW + 30)), at(NOW)), Err(Refusal::Payee));
    unknown.set_payee(Payee::Uid(Uid::new(1)));
    assert_eq!(unknown.accept(good(&envelope(1, 1, NOW + 30)), at(NOW)), Ok(()));
    // The payee is judged after the destination and before the expiry.
    let both = Envelope { destination: identity(9), ..theirs };
    assert_eq!(a.accept(good(&both), at(NOW)), Err(Refusal::Destination));
    let late = Envelope { expires_at: UnixSecs::new(NOW - 1), ..theirs };
    assert_eq!(a.accept(good(&late), at(NOW)), Err(Refusal::Payee));
}
