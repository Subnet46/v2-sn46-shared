//! Whether the proxy accepts an envelope. The cheap checks come first, the cryptography after
//! them, the memory last: the bytes decode; the destination, the payee, the expiry and the body
//! hash; the signer's delegation chain, valid now and not revoked (on every envelope, C11), and
//! the router it names; the signature; and the replay cache. An envelope that fails a cheap check
//! costs no signature check, and the chain's two link signatures are verified once per chain, not
//! once per envelope: the times and the revocations are still checked every time.
//!
//! [`Acceptor`] is the pure core over one replay cache. [`AcceptorShards`] is what a proxy runs:
//! one acceptor per shard behind its own lock, so concurrent requests do not wait on one another.

use std::sync::{Arc, Mutex, MutexGuard};

use sn46_types::attest::{ENVELOPE_LEN, Envelope, EnvelopeError, EnvelopeVerifier};
use sn46_types::ids::{Payee, ProxyIdentity, UnixSecs};
use sn46_types::request::OutputLimit;
use sn46_types::trust::{
    Chain, DelegationError, DelegationKind, ISSUER_VERSION_STEP_MAX, PublicKey, RevocationList,
    RevocationSigner, SignatureCheck, SignedDelegation, SignedRevocations, check_chain,
};

use crate::replay::{Entry, Full, Outcome, ReplayCache};

/// An envelope with the two facts about it that need cryptography, computed by the caller. For
/// [`Acceptor::accept`], which tests and models drive.
#[derive(Debug, Clone, Copy)]
pub struct Checked<'a> {
    pub envelope: &'a Envelope,
    /// The router's signature over the envelope's bytes verified, under a valid chain.
    pub signature_valid: bool,
    /// SHA-256 of the body that arrived with it.
    pub body_sha256: &'a [u8; 32],
}

/// Why an envelope was refused. One more reason than `EnvelopeError` has (see
/// [`Refusal::as_envelope_error`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes are not an envelope.
    Malformed,
    /// The signer's chain is not valid now: bad link, expired, or revoked.
    Delegation(DelegationError),
    Signature,
    Destination,
    /// Signed for another hotkey, or the proxy does not know its own payee yet.
    Payee,
    /// The envelope names a router other than the one whose key signed it.
    Router,
    Expired,
    /// Expires further ahead than the proxy accepts: a router bug, or the proxy's clock is behind.
    TooFarAhead,
    Body,
    Replay,
    CacheFull(Full),
}

impl Refusal {
    /// As the shared error type: a router naming another router reads as a delegation fault.
    pub const fn as_envelope_error(self) -> EnvelopeError {
        match self {
            Self::Malformed => EnvelopeError::Malformed,
            Self::Delegation(_) => EnvelopeError::Delegation,
            Self::Payee => EnvelopeError::Payee,
            Self::Router => EnvelopeError::Delegation,
            Self::Signature => EnvelopeError::Signature,
            Self::Destination => EnvelopeError::Destination,
            Self::Expired => EnvelopeError::Expired,
            Self::TooFarAhead => EnvelopeError::LifetimeTooLong,
            Self::Body => EnvelopeError::Body,
            Self::Replay => EnvelopeError::Replay,
            Self::CacheFull(_) => EnvelopeError::CacheFull,
        }
    }
}

/// Chains whose two link signatures this acceptor has verified: a proxy sees a few routers, each
/// presenting one chain for a week.
pub const CHAINS_KEPT: usize = 8;

/// One proxy's acceptance of envelopes for one boot. A restart makes a new one with a new
/// identity and an empty cache: every envelope signed for the old identity fails `Destination`,
/// so nothing has to be remembered across the restart.
#[derive(Debug)]
pub struct Acceptor {
    own: ProxyIdentity,
    /// Who this proxy is paid as: its hotkey's uid, or the house. `None` until the proxy has
    /// learnt it (from a control-signed snapshot); until then every envelope is refused.
    payee: Option<Payee>,
    /// The compiled-in fleet root.
    root: PublicKey,
    /// The newest revocation list taken; shared by every shard.
    revoked: Arc<RevocationList>,
    /// Chains already verified, oldest replaced first. Never more than [`CHAINS_KEPT`].
    chains: Vec<(SignedDelegation, SignedDelegation)>,
    chains_next: usize,
    cache: ReplayCache,
}

/// One envelope as it arrived: its bytes, the signature beside them, the hash of the body that
/// came with it, and the delegation chain its connection presented.
#[derive(Debug, Clone, Copy)]
pub struct Arrival<'a> {
    pub bytes: &'a [u8; ENVELOPE_LEN],
    pub signature: &'a [u8; 64],
    pub body_sha256: &'a [u8; 32],
    pub issuer: &'a SignedDelegation,
    pub instance: &'a SignedDelegation,
}

impl Acceptor {
    pub fn new(
        own: ProxyIdentity,
        payee: Option<Payee>,
        root: PublicKey,
        cache: ReplayCache,
    ) -> Self {
        cache.debug_check();
        let revoked = Arc::new(RevocationList::default());
        let chains = Vec::with_capacity(CHAINS_KEPT);
        Self { own, payee, root, revoked, chains, chains_next: 0, cache }
    }

    pub fn set_payee(&mut self, payee: Payee) {
        self.payee = Some(payee);
    }

    /// No payee: every envelope is refused until a snapshot names one again (fail closed).
    pub fn clear_payee(&mut self) {
        self.payee = None;
    }

    pub fn revocations(&self) -> &RevocationList {
        &self.revoked
    }

    /// Takes a revocation list if [`judge_revocations`] says it replaces the one held. Returns
    /// whether it was taken.
    pub fn offer_revocations(
        &mut self,
        signed: &SignedRevocations,
        issuer: &SignedDelegation,
        now: UnixSecs,
        verify: impl SignatureCheck,
    ) -> bool {
        match judge_revocations(&self.revoked, &self.root, (signed, issuer), now, verify) {
            Some(list) => {
                self.take_revocations(&Arc::new(list));
                true
            }
            None => false,
        }
    }

    /// A list already judged against the same held list (by another shard).
    fn take_revocations(&mut self, list: &Arc<RevocationList>) {
        debug_assert!(list.version() > self.revoked.version(), "a list only ever moves up");
        self.revoked = Arc::clone(list);
    }

    /// The chain check, with the two link signatures skipped when this very chain, byte for byte,
    /// was verified before. Expiry, kind and revocation are checked every time.
    fn chain(
        &self,
        issuer: &SignedDelegation,
        instance: &SignedDelegation,
        now: UnixSecs,
    ) -> Result<(sn46_types::trust::ValidChain, bool), Refusal> {
        let known = self.chains.iter().any(|(i, l)| i == issuer && l == instance);
        let check =
            |k: &PublicKey, m: &[u8], s: &[u8; 64]| known || crate::crypto::ed25519_valid(k, m, s);
        let chain = Chain { root: &self.root, issuer, instance };
        let valid = check_chain(chain, DelegationKind::Router, now, &self.revoked, check)
            .map_err(Refusal::Delegation)?;
        debug_assert_eq!(valid.kind, DelegationKind::Router);
        Ok((valid, known))
    }

    fn remember_chain(&mut self, issuer: &SignedDelegation, instance: &SignedDelegation) {
        let pair = (*issuer, *instance);
        if self.chains.len() < CHAINS_KEPT {
            self.chains.push(pair);
        } else if let Some(old) = self.chains.get_mut(self.chains_next) {
            *old = pair;
        }
        self.chains_next = self.chains_next.wrapping_add(1).checked_rem(CHAINS_KEPT).unwrap_or(0);
        debug_assert!(self.chains.len() <= CHAINS_KEPT);
    }

    /// Whether a router may read this proxy's completion memory (P0 §3): the query is for this
    /// proxy, has not expired and does not live too long, is signed by a router key under a valid
    /// chain, and asks only for that router's own attempts.
    pub fn authorize_query(
        &self,
        query: &[u8; crate::format::QUERY_LEN],
        signature: &[u8; 64],
        presented: (&SignedDelegation, &SignedDelegation),
        now: UnixSecs,
    ) -> Result<crate::format::CompletionsQuery, Refusal> {
        let parsed =
            crate::format::CompletionsQuery::from_bytes(query).map_err(|_| Refusal::Malformed)?;
        if parsed.destination != self.own {
            return Err(Refusal::Destination);
        }
        let expires_at = parsed.expires_at.get();
        if expires_at <= now.get() {
            return Err(Refusal::Expired);
        }
        if expires_at.saturating_sub(now.get()) > self.cache.lifetime_max_secs() {
            return Err(Refusal::TooFarAhead);
        }
        let (valid, _) = self.chain(presented.0, presented.1, now)?;
        if !crate::crypto::ed25519_valid(&valid.key, query, signature) {
            return Err(Refusal::Signature);
        }
        if valid.instance != parsed.router {
            return Err(Refusal::Router);
        }
        debug_assert!(parsed.expires_at.get() > now.get());
        Ok(parsed)
    }

    /// The whole check, cheapest first: decode, destination, payee, expiry, body; then the chain
    /// and the router it names, the signature; then the replay cache.
    pub fn accept_arrival(
        &mut self,
        arrival: Arrival<'_>,
        now: UnixSecs,
        verifier: &impl EnvelopeVerifier,
    ) -> Result<Envelope, Refusal> {
        let envelope = Envelope::from_bytes(arrival.bytes).map_err(|_| Refusal::Malformed)?;
        self.cheap_checks(&envelope, arrival.body_sha256, now)?;
        let (valid, known) = self.chain(arrival.issuer, arrival.instance, now)?;
        // The envelope names the router whose completion memory keeps it: only that router's own
        // key may sign for it.
        if envelope.billing.router != valid.instance {
            return Err(Refusal::Router);
        }
        if !known {
            self.remember_chain(arrival.issuer, arrival.instance);
        }
        if !verifier.valid(&valid.key, arrival.bytes, arrival.signature) {
            return Err(Refusal::Signature);
        }
        self.remember(&envelope, now)?;
        debug_assert_eq!(&envelope.to_bytes(), arrival.bytes, "what was accepted is what arrived");
        Ok(envelope)
    }

    pub const fn identity(&self) -> ProxyIdentity {
        self.own
    }
    pub const fn cache(&self) -> &ReplayCache {
        &self.cache
    }

    /// Signature, destination, payee, expiry, body hash and replay, in that order, on an envelope
    /// built in memory with its signature already judged. Tests and models only: a proxy runs
    /// [`Acceptor::accept_arrival`], which also checks the chain and the router binding.
    #[cfg(feature = "dev")]
    pub fn accept(&mut self, checked: Checked<'_>, now: UnixSecs) -> Result<(), Refusal> {
        if !checked.signature_valid {
            return Err(Refusal::Signature);
        }
        self.cheap_checks(checked.envelope, checked.body_sha256, now)?;
        self.remember(checked.envelope, now)
    }

    /// Destination, payee, expiry and body hash: no cryptography, no memory used. The expiry
    /// moves the cache's clock, which judging needs anyway.
    fn cheap_checks(
        &mut self,
        envelope: &Envelope,
        body_sha256: &[u8; 32],
        now: UnixSecs,
    ) -> Result<(), Refusal> {
        // Pair: `Envelope::from_bytes` refuses an impossible limit.
        debug_assert!((1..=OutputLimit::MAX).contains(&envelope.limit_tokens));
        if envelope.destination != self.own {
            return Err(Refusal::Destination);
        }
        if self.payee != Some(envelope.payee) {
            return Err(Refusal::Payee);
        }
        match self.cache.judge_expiry(envelope.expires_at, now) {
            None => {}
            Some(Outcome::TooFarAhead) => return Err(Refusal::TooFarAhead),
            Some(_) => return Err(Refusal::Expired),
        }
        if envelope.body_sha256 != *body_sha256 {
            return Err(Refusal::Body);
        }
        Ok(())
    }

    /// Only an envelope that passed everything is remembered, so a refused one costs no room and
    /// can be sent again corrected (which a router never does: a retry is a new attempt number).
    fn remember(&mut self, envelope: &Envelope, now: UnixSecs) -> Result<(), Refusal> {
        let entry = Entry {
            request: envelope.request,
            attempt: envelope.attempt,
            expires_at: envelope.expires_at,
        };
        let live_before = self.cache.live();
        let outcome = self.cache.check_and_insert(entry, now);
        debug_assert!(self.cache.live() >= live_before, "judging the same second forgets nothing");
        match outcome {
            Outcome::Fresh => {
                debug_assert_eq!(self.cache.live(), live_before.saturating_add(1));
                Ok(())
            }
            Outcome::Replay => Err(Refusal::Replay),
            Outcome::Full(full) => Err(Refusal::CacheFull(full)),
            // Already judged above against the same clock.
            Outcome::Expired => Err(Refusal::Expired),
            Outcome::TooFarAhead => Err(Refusal::TooFarAhead),
        }
    }
}

/// Whether a signed revocation list replaces `held`, and if so the list to hold. Newer only, and:
/// - signed by the root: taken whatever it says (the root may forgive);
/// - signed by a current issuer the held list does not revoke: only when it keeps every key `held`
///   revokes (an issuer forgives nothing, not even itself, and cannot drop what the root revoked)
///   and raises the version by at most [`ISSUER_VERSION_STEP_MAX`], so the root always has a newer
///   version left to sign.
pub fn judge_revocations(
    held: &RevocationList,
    root: &PublicKey,
    offer: (&SignedRevocations, &SignedDelegation),
    now: UnixSecs,
    verify: impl SignatureCheck,
) -> Option<RevocationList> {
    let (signed, issuer) = offer;
    let (version, before) = (signed.list.version(), held.version());
    if version <= before {
        return None;
    }
    match signed.signer(root, issuer, now, &verify).ok()? {
        RevocationSigner::Root => {}
        RevocationSigner::Issuer => {
            let step_ok = version.saturating_sub(before) <= ISSUER_VERSION_STEP_MAX;
            let keeps = signed.list.covers(held.keys());
            if held.contains(issuer.delegation.key()) || !step_ok || !keeps {
                return None;
            }
        }
    }
    debug_assert!(signed.list.version() > held.version());
    Some(signed.list.clone())
}

/// A shard's acceptor. A panic under the lock leaves no half-made change: every change to an
/// acceptor is made whole before anything that can panic.
fn lock(shard: &Mutex<Acceptor>) -> MutexGuard<'_, Acceptor> {
    shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One acceptor per shard, each behind its own lock: what a proxy shares between its connections.
/// A request's attempts all go to the shard its request id picks, so a replay always meets the
/// memory of the first use.
#[derive(Debug)]
pub struct AcceptorShards {
    shards: Vec<Mutex<Acceptor>>,
}

/// Most shards a proxy runs.
pub const SHARDS_MAX: usize = 256;

impl AcceptorShards {
    /// `make` builds each shard's acceptor (each with its share of the memory). At least one,
    /// at most [`SHARDS_MAX`].
    pub fn new(count: usize, mut make: impl FnMut() -> Acceptor) -> Self {
        let count = count.clamp(1, SHARDS_MAX);
        let shards: Vec<_> = (0..count).map(|_| Mutex::new(make())).collect();
        debug_assert!((1..=SHARDS_MAX).contains(&shards.len()));
        Self { shards }
    }

    /// From acceptors already made (each with its own replay cache, which may fail to build):
    /// `None` for none or more than [`SHARDS_MAX`].
    pub fn from_acceptors(acceptors: Vec<Acceptor>) -> Option<Self> {
        if !(1..=SHARDS_MAX).contains(&acceptors.len()) {
            return None;
        }
        let shards: Vec<_> = acceptors.into_iter().map(Mutex::new).collect();
        debug_assert!((1..=SHARDS_MAX).contains(&shards.len()));
        Some(Self { shards })
    }

    /// The revocation list every shard holds.
    pub fn revocations(&self) -> Arc<RevocationList> {
        self.shards.first().map_or_else(Arc::default, |first| lock(first).revoked.clone())
    }

    fn shard(&self, request: &[u8; 16]) -> Option<&Mutex<Acceptor>> {
        let pick = u64::from_le_bytes([
            request[0], request[1], request[2], request[3], request[4], request[5], request[6],
            request[7],
        ]);
        let len = u64::try_from(self.shards.len()).unwrap_or(1);
        self.shards.get(usize::try_from(pick.checked_rem(len).unwrap_or(0)).unwrap_or(0))
    }

    pub fn accept_arrival(
        &self,
        arrival: Arrival<'_>,
        now: UnixSecs,
        verifier: &impl EnvelopeVerifier,
    ) -> Result<Envelope, Refusal> {
        // The request id sits at bytes 16..32 of every envelope; a record too short or garbled
        // is refused by the shard's own decode.
        let mut request = [0u8; 16];
        request.copy_from_slice(&arrival.bytes[16..32]);
        let Some(shard) = self.shard(&request) else { return Err(Refusal::Malformed) };
        lock(shard).accept_arrival(arrival, now, verifier)
    }

    /// Sets the payee on every shard.
    pub fn set_payee(&self, payee: Payee) {
        for shard in &self.shards {
            lock(shard).set_payee(payee);
        }
    }

    /// Clears the payee on every shard: a snapshot that no longer names this proxy stops it.
    pub fn clear_payee(&self) {
        for shard in &self.shards {
            lock(shard).clear_payee();
        }
    }

    /// Offers a revocation list: judged and verified once, against the list every shard holds,
    /// then the same list is shared by all of them. Returns whether it was taken.
    pub fn offer_revocations(
        &self,
        signed: &SignedRevocations,
        issuer: &SignedDelegation,
        now: UnixSecs,
        verify: impl SignatureCheck,
    ) -> bool {
        let Some((first, rest)) = self.shards.split_first() else { return false };
        // The first shard's lock is held to the end, so two offers are judged one after the other
        // and every shard always holds the same list (locks are taken in shard order).
        let mut head = lock(first);
        let judged = judge_revocations(&head.revoked, &head.root, (signed, issuer), now, verify);
        let Some(list) = judged.map(Arc::new) else { return false };
        head.take_revocations(&list);
        for shard in rest {
            lock(shard).take_revocations(&list);
        }
        debug_assert_eq!(head.revoked.version(), list.version());
        true
    }

    /// [`Acceptor::authorize_query`] under the first shard: every shard holds the same root,
    /// identity and revocation list, and a query uses no replay memory.
    pub fn authorize_query(
        &self,
        query: &[u8; crate::format::QUERY_LEN],
        signature: &[u8; 64],
        presented: (&SignedDelegation, &SignedDelegation),
        now: UnixSecs,
    ) -> Result<crate::format::CompletionsQuery, Refusal> {
        let Some(first) = self.shards.first() else { return Err(Refusal::Malformed) };
        lock(first).authorize_query(query, signature, presented, now)
    }

    /// The version of the revocation list every shard holds.
    pub fn revocation_version(&self) -> u64 {
        self.shards.first().map_or(0, |first| lock(first).revocations().version())
    }

    /// Live replay entries over all shards.
    pub fn live(&self) -> u64 {
        self.shards.iter().map(|s| u64::from(lock(s).cache().live())).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519, ed25519_valid, sha256};
    use crate::kit::{Kit, Seeds};
    use crate::replay::ReplayConfig;
    use sn46_types::ids::{
        AttemptNo, CustomerId, RateVersion, RequestId, RouterInstance, SlotNo, Uid,
    };
    use sn46_types::money::Funding;
    use sn46_types::trust::SignedRevocations;
    use sn46_types::upstream::Billing;

    const NOW: UnixSecs = UnixSecs::new(1_800_000_000);
    const BODY: &[u8] = b"{}";

    fn kit() -> Kit {
        Kit::new(&Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] }, NOW)
            .unwrap()
    }

    fn acceptor(kit: &Kit) -> Acceptor {
        let cache = ReplayCache::new(ReplayConfig {
            memory_bytes: 1 << 16,
            lifetime_max_secs: 60,
            seed: 5,
        })
        .unwrap();
        Acceptor::new(
            ProxyIdentity([1; 32]),
            Some(Payee::Uid(Uid::new(4))),
            kit.root_public(),
            cache,
        )
    }

    fn envelope(id: u128) -> [u8; ENVELOPE_LEN] {
        Envelope {
            destination: ProxyIdentity([1; 32]),
            route: sn46_types::attest::Route::ChatCompletions,
            request: RequestId::from_random(id),
            attempt: AttemptNo::FIRST,
            slot: SlotNo::new(1).unwrap(),
            limit_tokens: 64,
            stream: true,
            hedge: false,
            body_sha256: sha256(BODY),
            expires_at: UnixSecs::new(NOW.get() + 30),
            payee: Payee::Uid(Uid::new(4)),
            billing: Billing {
                customer: CustomerId::new(1),
                rate: RateVersion::new(1),
                funding: Funding::Cash,
                router: RouterInstance::new(1),
                prompt_bound: 5,
            },
        }
        .to_bytes()
    }

    fn arrive<'a>(
        kit: &'a Kit,
        bytes: &'a [u8; ENVELOPE_LEN],
        signature: &'a [u8; 64],
        body: &'a [u8; 32],
    ) -> Arrival<'a> {
        Arrival { bytes, signature, body_sha256: body, issuer: &kit.issuer, instance: &kit.router }
    }

    #[test]
    fn a_signed_envelope_under_a_valid_chain_is_accepted_once() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let bytes = envelope(1);
        let sig = kit.router_key.sign(&bytes);
        let body = sha256(BODY);
        assert!(a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519).is_ok());
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Replay)
        );
    }

    #[test]
    fn the_chain_is_checked_on_every_envelope() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let body = sha256(BODY);
        // Signed by a key the chain does not name.
        let bytes = envelope(2);
        let sig = kit.control_key.sign(&bytes);
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Signature)
        );
        let sig = kit.router_key.sign(&bytes);
        // A control delegation cannot sign envelopes.
        let wrong = Arrival { instance: &kit.control, ..arrive(&kit, &bytes, &sig, &body) };
        assert!(matches!(a.accept_arrival(wrong, NOW, &Ed25519), Err(Refusal::Delegation(_))));
        // Garbage bytes.
        let junk = [0u8; ENVELOPE_LEN];
        assert_eq!(
            a.accept_arrival(arrive(&kit, &junk, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Malformed)
        );
        // Last, as the clock never goes back: the router's delegation has run out (for an
        // envelope still in time).
        let late = UnixSecs::new(kit.router.delegation.not_after().get());
        let mut e = Envelope::from_bytes(&bytes).unwrap();
        e.expires_at = UnixSecs::new(late.get() + 30);
        let later = e.to_bytes();
        let sig = kit.router_key.sign(&later);
        assert!(matches!(
            a.accept_arrival(arrive(&kit, &later, &sig, &body), late, &Ed25519),
            Err(Refusal::Delegation(DelegationError::Expired))
        ));
    }

    #[test]
    fn a_revoked_router_key_stops_at_once_and_older_lists_are_ignored() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let body = sha256(BODY);
        let bytes = envelope(3);
        let sig = kit.router_key.sign(&bytes);
        let list = RevocationList::new(2, vec![kit.router_key.public_key()]).unwrap();
        let signed = SignedRevocations { signature: kit.issuer_key.sign(&list.to_bytes()), list };
        assert!(a.offer_revocations(&signed, &kit.issuer, NOW, ed25519_valid));
        assert!(!a.offer_revocations(&kit.revocations, &kit.issuer, NOW, ed25519_valid), "older");
        assert_eq!(a.revocations().version(), 2);
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Delegation(DelegationError::Revoked))
        );
        // A list nobody we trust signed is not taken.
        let forged_list = RevocationList::new(9, Vec::new()).unwrap();
        let forged = SignedRevocations {
            signature: kit.router_key.sign(&forged_list.to_bytes()),
            list: forged_list,
        };
        assert!(!a.offer_revocations(&forged, &kit.issuer, NOW, ed25519_valid));
    }

    #[test]
    fn a_revoked_issuer_cannot_forgive_itself_but_the_root_can_change_the_list() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let issuer = kit.issuer_key.public_key();
        let list = RevocationList::new(2, vec![issuer]).unwrap();
        let signed = SignedRevocations { signature: kit.root.sign(&list.to_bytes()), list };
        assert!(a.offer_revocations(&signed, &kit.issuer, NOW, ed25519_valid));
        // The revoked issuer signs a newer list without itself: refused.
        let amnesty = RevocationList::new(3, Vec::new()).unwrap();
        let by_issuer = SignedRevocations {
            signature: kit.issuer_key.sign(&amnesty.to_bytes()),
            list: amnesty,
        };
        assert!(!a.offer_revocations(&by_issuer, &kit.issuer, NOW, ed25519_valid));
        assert_eq!(a.revocations().version(), 2);
        // The root may still issue any newer list.
        let amnesty = RevocationList::new(3, Vec::new()).unwrap();
        let by_root =
            SignedRevocations { signature: kit.root.sign(&amnesty.to_bytes()), list: amnesty };
        assert!(a.offer_revocations(&by_root, &kit.issuer, NOW, ed25519_valid));
        assert_eq!(a.revocations().version(), 3);
    }

    #[test]
    fn an_envelope_naming_another_router_is_refused() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let body = sha256(BODY);
        let mut e = Envelope::from_bytes(&envelope(4)).unwrap();
        e.billing.router = RouterInstance::new(2);
        let bytes = e.to_bytes();
        let sig = kit.router_key.sign(&bytes);
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Router)
        );
        assert_eq!(a.cache().live(), 0, "nothing was remembered for it");
    }

    fn query(router: RouterInstance) -> crate::format::CompletionsQuery {
        crate::format::CompletionsQuery {
            router,
            since_ms: 0,
            after: None,
            destination: ProxyIdentity([1; 32]),
            expires_at: UnixSecs::new(NOW.get() + 30),
        }
    }

    #[test]
    fn a_router_reads_only_its_own_completions() {
        let kit = kit();
        let a = acceptor(&kit);
        let own = query(crate::kit::KIT_ROUTER);
        let bytes = own.to_bytes();
        let sig = kit.router_key.sign(&bytes);
        let presented = (&kit.issuer, &kit.router);
        assert_eq!(a.authorize_query(&bytes, &sig, presented, NOW), Ok(own));
        let foreign = query(RouterInstance::new(9)).to_bytes();
        let sig_foreign = kit.router_key.sign(&foreign);
        assert_eq!(a.authorize_query(&foreign, &sig_foreign, presented, NOW), Err(Refusal::Router));
        let by_control = kit.control_key.sign(&bytes);
        assert_eq!(a.authorize_query(&bytes, &by_control, presented, NOW), Err(Refusal::Signature));
        assert!(matches!(
            a.authorize_query(&bytes, &sig, (&kit.issuer, &kit.control), NOW),
            Err(Refusal::Delegation(_))
        ));
    }

    #[test]
    fn a_completion_query_is_for_one_proxy_and_a_short_time() {
        // Seen once, a signed query must not open another proxy's memory, nor this one's later.
        let kit = kit();
        let a = acceptor(&kit);
        let presented = (&kit.issuer, &kit.router);
        let ask = |q: crate::format::CompletionsQuery, now| {
            let bytes = q.to_bytes();
            a.authorize_query(&bytes, &kit.router_key.sign(&bytes), presented, now)
        };
        let good = query(crate::kit::KIT_ROUTER);
        let elsewhere =
            crate::format::CompletionsQuery { destination: ProxyIdentity([2; 32]), ..good };
        assert_eq!(ask(elsewhere, NOW), Err(Refusal::Destination));
        assert_eq!(ask(good, UnixSecs::new(NOW.get() + 30)), Err(Refusal::Expired));
        assert_eq!(ask(good, UnixSecs::new(NOW.get() + 29)), Ok(good));
        let far =
            crate::format::CompletionsQuery { expires_at: UnixSecs::new(NOW.get() + 61), ..good };
        assert_eq!(ask(far, NOW), Err(Refusal::TooFarAhead));
    }

    fn by(key: &crate::crypto::SigningKey, list: RevocationList) -> SignedRevocations {
        SignedRevocations { signature: key.sign(&list.to_bytes()), list }
    }

    #[test]
    fn an_issuer_list_cannot_freeze_revocation_at_the_last_version() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let last = by(&kit.issuer_key, RevocationList::new(u64::MAX, Vec::new()).unwrap());
        assert!(!a.offer_revocations(&last, &kit.issuer, NOW, ed25519_valid), "too big a step");
        let step = sn46_types::trust::ISSUER_VERSION_STEP_MAX;
        let biggest = by(&kit.issuer_key, RevocationList::new(step, Vec::new()).unwrap());
        assert!(a.offer_revocations(&biggest, &kit.issuer, NOW, ed25519_valid));
        // The root still has newer versions to sign, and may jump.
        let root = by(&kit.root, RevocationList::new(u64::MAX - 1, Vec::new()).unwrap());
        assert!(a.offer_revocations(&root, &kit.issuer, NOW, ed25519_valid));
        assert_eq!(a.revocations().version(), u64::MAX - 1);
    }

    #[test]
    fn an_issuer_list_forgives_nothing_the_held_list_revokes() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let router = kit.router_key.public_key();
        let root = by(&kit.root, RevocationList::new(2, vec![router]).unwrap());
        assert!(a.offer_revocations(&root, &kit.issuer, NOW, ed25519_valid));
        // The issuer drops the key the root revoked: refused.
        let dropped = by(&kit.issuer_key, RevocationList::new(3, vec![[9; 32]]).unwrap());
        assert!(!a.offer_revocations(&dropped, &kit.issuer, NOW, ed25519_valid));
        // Keeping it and adding one is taken.
        let more = by(&kit.issuer_key, RevocationList::new(3, vec![router, [9; 32]]).unwrap());
        assert!(a.offer_revocations(&more, &kit.issuer, NOW, ed25519_valid));
        assert_eq!(a.revocations().keys().len(), 2);
        // Only the root can forgive.
        let fewer = by(&kit.issuer_key, RevocationList::new(4, vec![router]).unwrap());
        assert!(!a.offer_revocations(&fewer, &kit.issuer, NOW, ed25519_valid));
        let amnesty = by(&kit.root, RevocationList::new(4, Vec::new()).unwrap());
        assert!(a.offer_revocations(&amnesty, &kit.issuer, NOW, ed25519_valid));
    }

    #[test]
    fn a_list_offered_to_the_shards_is_verified_once_and_shared() {
        let kit = kit();
        let shards = AcceptorShards::new(8, || acceptor(&kit));
        let calls = std::cell::Cell::new(0u32);
        let counting = |k: &PublicKey, m: &[u8], s: &[u8; 64]| {
            calls.set(calls.get() + 1);
            ed25519_valid(k, m, s)
        };
        let list =
            by(&kit.root, RevocationList::new(2, vec![kit.router_key.public_key()]).unwrap());
        assert!(shards.offer_revocations(&list, &kit.issuer, NOW, counting));
        assert_eq!(calls.get(), 1, "one root signature check for eight shards");
        assert!(!shards.offer_revocations(&list, &kit.issuer, NOW, counting), "not newer");
        let body = sha256(BODY);
        for id in 0..16u128 {
            let bytes = envelope(id);
            let sig = kit.router_key.sign(&bytes);
            assert_eq!(
                shards.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
                Err(Refusal::Delegation(DelegationError::Revoked)),
                "every shard holds the list"
            );
        }
    }

    /// Counts envelope signature checks.
    struct Counting(std::sync::atomic::AtomicU32);
    impl EnvelopeVerifier for Counting {
        fn valid(&self, key: &PublicKey, envelope: &[u8; ENVELOPE_LEN], sig: &[u8; 64]) -> bool {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            ed25519_valid(key, envelope, sig)
        }
    }

    #[test]
    fn a_cheap_refusal_costs_no_signature_check() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let verifier = Counting(std::sync::atomic::AtomicU32::new(0));
        let bytes = envelope(5);
        let sig = kit.router_key.sign(&bytes);
        let wrong_body = [0u8; 32];
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &wrong_body), NOW, &verifier),
            Err(Refusal::Body)
        );
        let late = UnixSecs::new(NOW.get() + 30);
        let body = sha256(BODY);
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), late, &verifier),
            Err(Refusal::Expired)
        );
        assert_eq!(verifier.0.load(std::sync::atomic::Ordering::Relaxed), 0);
        // In time and whole: one signature check, and taken.
        assert!(a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &verifier).is_ok());
        assert_eq!(verifier.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn a_known_chain_skips_its_link_signatures_but_not_its_times_or_revocations() {
        let kit = kit();
        let mut a = acceptor(&kit);
        let body = sha256(BODY);
        let bytes = envelope(6);
        let sig = kit.router_key.sign(&bytes);
        assert!(a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519).is_ok());
        assert_eq!(a.chains.len(), 1);
        // A forged link with the same delegation is not the chain that was verified.
        let mut forged = kit.router;
        forged.signature[0] ^= 1;
        let bytes = envelope(7);
        let sig = kit.router_key.sign(&bytes);
        let arrival = Arrival { instance: &forged, ..arrive(&kit, &bytes, &sig, &body) };
        assert_eq!(
            a.accept_arrival(arrival, NOW, &Ed25519),
            Err(Refusal::Delegation(DelegationError::Signature))
        );
        // The known chain still expires and is still revoked.
        let end = UnixSecs::new(kit.router.delegation.not_after().get());
        assert_eq!(
            a.chain(&kit.issuer, &kit.router, end).map(|_| ()),
            Err(Refusal::Delegation(DelegationError::Expired))
        );
        let list =
            by(&kit.root, RevocationList::new(2, vec![kit.router_key.public_key()]).unwrap());
        assert!(a.offer_revocations(&list, &kit.issuer, NOW, ed25519_valid));
        assert_eq!(
            a.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
            Err(Refusal::Delegation(DelegationError::Revoked))
        );
    }

    #[test]
    fn at_most_a_few_chains_are_kept() {
        let kit = kit();
        let mut a = acceptor(&kit);
        for n in 0..(CHAINS_KEPT as u8 * 2) {
            let mut other = kit.router;
            other.signature[63] = n;
            a.remember_chain(&kit.issuer, &other);
            assert!(a.chains.len() <= CHAINS_KEPT);
        }
        assert_eq!(a.chains.len(), CHAINS_KEPT);
    }

    #[test]
    fn too_far_ahead_reads_as_lifetime_too_long() {
        assert_eq!(Refusal::TooFarAhead.as_envelope_error(), EnvelopeError::LifetimeTooLong);
        assert_eq!(Refusal::Expired.as_envelope_error(), EnvelopeError::Expired);
    }

    #[test]
    fn shards_keep_a_requests_attempts_together() {
        let kit = kit();
        let shards = AcceptorShards::new(8, || acceptor(&kit));
        let body = sha256(BODY);
        for id in 0..50u128 {
            let bytes = envelope(id);
            let sig = kit.router_key.sign(&bytes);
            assert!(
                shards.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519).is_ok()
            );
            assert_eq!(
                shards.accept_arrival(arrive(&kit, &bytes, &sig, &body), NOW, &Ed25519),
                Err(Refusal::Replay)
            );
        }
        assert_eq!(shards.live(), 50);
    }
}
