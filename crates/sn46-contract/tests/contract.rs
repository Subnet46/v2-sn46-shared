//! The hop contract (P0 §1-3, §6, §7), end to end between a fake router and a fake proxy.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{FakeProxy, FakeRouter, MetaShape, NOW, Read, Script, good_meta, kit, word};
use sn46_hop::accept::Refusal;
use sn46_hop::crypto::ed25519_valid;
use sn46_hop::format::{Completion, CompletionStatus, EnvelopeWord, HopUsage, Refused};
use sn46_hop::kit::House;
use sn46_hop::signed::{OpenError, SignedSnapshot, Trust};
use sn46_types::ids::{Hotkey, Model, Provider, ProxyIdentity, RateVersion, UnixMillis, UnixSecs};
use sn46_types::record::{Body, RecordError, Seq, SpoolRecord};
use sn46_types::routing::SpeedStep;
use sn46_types::trust::{DelegationError, RevocationList, SignedRevocations};
use sn46_types::units::{Charge, PerToken, Rate, RateCard, Tokens};

const SERVE: Script = Script::Serve { tokens: 3, meta: MetaShape::Good };

#[test]
fn a_served_attempt_carries_first_output_tokens_and_the_report() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    let sent = router.send(proxy.identity, 1, 1, false);
    let read = router.read(&proxy.handle(&sent, router.presented(), NOW, SERVE));
    assert_eq!(read, Read::Served { tokens: 3, meta: good_meta(3), first_seen: true });
}

#[test]
fn busy_is_a_spare_and_every_other_refusal_uses_the_attempt() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    let cases = [
        (Script::Busy, Read::Spare),
        (Script::TooLarge, Read::Refused(Refused::TooLarge { limit_bytes: 4_500_000 })),
        (Script::NoKey, Read::Refused(Refused::NoKey { provider: Provider::Surplus })),
    ];
    for (i, (script, want)) in cases.into_iter().enumerate() {
        let sent = router.send(proxy.identity, 10 + i as u128, 1, false);
        assert_eq!(router.read(&proxy.handle(&sent, router.presented(), NOW, script)), want);
    }
}

#[test]
fn an_envelope_refusal_names_its_reason() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    // For another proxy.
    let elsewhere = router.send(ProxyIdentity([9; 32]), 20, 1, false);
    let read = router.read(&proxy.handle(&elsewhere, router.presented(), NOW, SERVE));
    assert_eq!(word(&read), Some(EnvelopeWord::Destination));
    // Replayed.
    let sent = router.send(proxy.identity, 21, 1, false);
    let _ = proxy.handle(&sent, router.presented(), NOW, SERVE);
    let again = router.read(&proxy.handle(&sent, router.presented(), NOW, SERVE));
    assert_eq!(word(&again), Some(EnvelopeWord::Replay));
    // Signed by a key the chain does not name.
    let mut forged = router.send(proxy.identity, 22, 1, false);
    forged.signature = kit.control_key.sign(&forged.bytes);
    let read = router.read(&proxy.handle(&forged, router.presented(), NOW, SERVE));
    assert_eq!(word(&read), Some(EnvelopeWord::Signature));
}

#[test]
fn a_missing_or_malformed_report_is_no_report() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    let missing = router.send(proxy.identity, 30, 1, false);
    let script = Script::Serve { tokens: 2, meta: MetaShape::Missing };
    assert_eq!(
        router.read(&proxy.handle(&missing, router.presented(), NOW, script)),
        Read::ReportMissing { tokens: 2 }
    );
    let broken = router.send(proxy.identity, 31, 1, false);
    let script = Script::Serve { tokens: 2, meta: MetaShape::Malformed };
    assert_eq!(
        router.read(&proxy.handle(&broken, router.presented(), NOW, script)),
        Read::ReportBroken { tokens: 2 }
    );
}

#[test]
fn a_hedge_loser_is_cancelled_and_remembered_as_router_gone() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut slow = FakeProxy::new(&kit, 1);
    let mut fast = FakeProxy::new(&kit, 2);
    let first = router.send(slow.identity, 40, 1, false);
    let hedge = router.send(fast.identity, 40, 2, true);
    assert!(hedge.envelope.hedge && !first.envelope.hedge);
    // The slow attempt was accepted but has produced nothing when the hedge's output arrives.
    let _accepted = slow.acceptor.accept_arrival(
        sn46_hop::accept::Arrival {
            bytes: &first.bytes,
            signature: &first.signature,
            body_sha256: &sn46_hop::crypto::sha256(common::BODY),
            issuer: &kit.issuer,
            instance: &kit.router,
        },
        NOW,
        &sn46_hop::crypto::Ed25519,
    );
    let won = router.read(&fast.handle(&hedge, router.presented(), NOW, SERVE));
    assert!(matches!(won, Read::Served { first_seen: true, .. }));
    // The router cancels the loser; its proxy records it.
    slow.router_gone(&first.envelope, 0, NOW);
    let remembered = router.recover(&slow, 0).unwrap();
    assert_eq!(remembered.len(), 1);
    assert_eq!(remembered[0].status, CompletionStatus::RouterGone);
    assert_eq!(remembered[0].billing.prompt_bound, 40, "enough to pay the loser's prompt");
}

#[test]
fn a_lost_settlement_is_rebuilt_from_a_completion_page() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    let sent = router.send(proxy.identity, 41, 1, false);
    proxy.router_gone(&sent.envelope, 25, NOW);
    let remembered = router.recover(&proxy, 0).unwrap();
    let entry = &remembered[0];
    assert_eq!((entry.provider, entry.group), (common::SERVED_BY, common::SERVED_GROUP));
    // Cost-plus: the Surplus miner is paid its cost plus the bonus for its speed step.
    let cost = Rate::new(PerToken { prompt: 2, cached: 1, completion: 10 }).unwrap();
    let card = RateCard::cost_plus(
        RateVersion::new(1),
        Model::DeepSeekV41Flash,
        Rate::new(PerToken { prompt: 3, cached: 1, completion: 12 }).unwrap(),
        &[(Provider::Surplus, cost)],
    )
    .unwrap();
    let fast = Some(SpeedStep::OneAndAHalf);
    let hotkey = Hotkey::from_public_key([5; 32]);
    let record = entry.recovered(Some(hotkey), &card, fast, UnixMillis::new(9)).unwrap();
    let f = record.fields();
    assert!(f.recovered, "marked as rebuilt");
    assert_eq!(f.charged, Charge::ZERO, "our side: the customer is not charged");
    // Paid on the envelope's prompt bound and the proxy's own output count.
    let tokens = Tokens::uncached(u64::from(sent.envelope.billing.prompt_bound), 25);
    let paid = cost.priced(tokens).units().get() * 12_000 / 10_000;
    assert_eq!(f.owed.units().get(), paid, "cost plus 20% at the fastest step");
    assert_eq!(f.speed, fast, "the step is recorded for the auditor");
    assert_eq!(
        (f.request, f.provider, f.slot.map(|s| s.hotkey)),
        (sent.envelope.request, Provider::Surplus, Some(hotkey))
    );
    let spooled = SpoolRecord { seq: Seq::FIRST, body: Body::Settle(record) };
    assert_eq!(SpoolRecord::from_bytes(&spooled.to_bytes()), Ok(spooled));
    // A miner's entry without its hotkey cannot be rebuilt.
    assert!(entry.recovered(None, &card, fast, UnixMillis::new(9)).is_err());
    // Nor against a card of another version: it would reprice the miner silently.
    assert_eq!(sent.envelope.billing.rate, RateVersion::new(1));
    let newer = RateCard::new(
        RateVersion::new(2),
        Model::DeepSeekV41Flash,
        Rate::new(PerToken { prompt: 3, cached: 1, completion: 12 }).unwrap(),
        Rate::new(PerToken { prompt: 2, cached: 1, completion: 10 }).unwrap(),
    )
    .unwrap();
    assert_eq!(
        entry.recovered(Some(hotkey), &newer, fast, UnixMillis::new(9)),
        Err(RecordError::Rate)
    );
    // Whatever the proxy reports, a lost attempt is paid at most for the envelope's prompt bound
    // and output limit.
    let liar = Completion {
        usage: Some(HopUsage { prompt: u64::MAX, cached: 0, output: u64::MAX, reasoning: 0 }),
        own_output: u64::MAX,
        ..entry.clone()
    };
    let record = liar.recovered(Some(hotkey), &card, fast, UnixMillis::new(9)).unwrap();
    let bound = u64::from(sent.envelope.billing.prompt_bound);
    let ceiling = Tokens::uncached(bound, u64::from(sent.envelope.limit_tokens));
    assert_eq!(record.fields().owed, card.owed(Provider::Surplus, fast, ceiling, 0));
}

#[test]
fn completions_come_in_pages_and_only_to_their_own_router() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    for id in 0..5u128 {
        let sent = router.send(proxy.identity, 50 + id, 1, false);
        let _ = proxy.handle(&sent, router.presented(), NOW, SERVE);
    }
    let all = router.recover(&proxy, 0).unwrap();
    assert_eq!(all.len(), 5, "three pages of two, two, one");
    // A query for another router's attempts is refused even when signed by a valid router key.
    let foreign = sn46_hop::format::CompletionsQuery {
        router: sn46_types::ids::RouterInstance::new(9),
        since_ms: 0,
        after: None,
        destination: proxy.identity,
        expires_at: UnixSecs::new(NOW.get() + 30),
    }
    .to_bytes();
    let signature = kit.router_key.sign(&foreign);
    assert_eq!(
        proxy.completions(&foreign, &signature, router.presented(), NOW),
        Err(Refusal::Router)
    );
}

#[test]
fn an_expired_delegation_or_a_revoked_key_stops_the_router() {
    let kit = kit();
    let router = FakeRouter { kit: &kit };
    let mut proxy = FakeProxy::new(&kit, 1);
    let late = UnixSecs::new(kit.router.delegation.not_after().get());
    // An envelope still in time by the late clock: the cheap checks come before the chain.
    let mut sent = router.send(proxy.identity, 60, 1, false);
    sent.envelope.expires_at = UnixSecs::new(late.get() + 30);
    sent.bytes = sent.envelope.to_bytes();
    sent.signature = kit.router_key.sign(&sent.bytes);
    let read = router.read(&proxy.handle(&sent, router.presented(), late, SERVE));
    assert_eq!(word(&read), Some(EnvelopeWord::Delegation));
    // The control plane revokes the router key; any router forwards the list. (A new proxy: the
    // first one's clock is at the delegation's end.)
    let mut proxy = FakeProxy::new(&kit, 2);
    let list = RevocationList::new(2, vec![kit.router_key.public_key()]).unwrap();
    let signed = SignedRevocations { signature: kit.issuer_key.sign(&list.to_bytes()), list };
    assert!(proxy.acceptor.offer_revocations(&signed, &kit.issuer, NOW, ed25519_valid));
    let fresh = router.send(proxy.identity, 61, 1, false);
    let read = router.read(&proxy.handle(&fresh, router.presented(), NOW, SERVE));
    assert_eq!(word(&read), Some(EnvelopeWord::Delegation));
}

#[test]
fn a_snapshot_with_a_bad_signature_or_an_older_version_is_not_applied() {
    let kit = kit();
    let house = |version| House {
        version,
        now: NOW,
        endpoint: "https://house.local:8443",
        providers: &[Provider::Surplus],
        os: sn46_hop::kit::sample_os(7),
        image: [5; 32],
    };
    let root = kit.root_public();
    let trust = Trust { root: &root, revoked: &kit.revocations.list };
    let wire = kit.house_snapshot(&house(4)).unwrap().to_bytes();
    let held =
        SignedSnapshot::from_bytes(&wire).unwrap().open(trust, NOW, 0, ed25519_valid).unwrap();
    assert_eq!(held.version(), 4);
    let older = kit.house_snapshot(&house(3)).unwrap();
    assert_eq!(
        older.open(trust, NOW, 4, ed25519_valid),
        Err(OpenError::Stale { found: 3, held: 4 })
    );
    let mut tampered = kit.house_snapshot(&house(5)).unwrap();
    tampered.signature[0] ^= 1;
    assert_eq!(tampered.open(trust, NOW, 4, ed25519_valid), Err(OpenError::Signature));
    let late = UnixSecs::new(kit.control.delegation.not_after().get());
    assert_eq!(
        kit.house_snapshot(&house(5)).unwrap().open(trust, late, 4, ed25519_valid),
        Err(OpenError::Chain(DelegationError::Expired))
    );
}
