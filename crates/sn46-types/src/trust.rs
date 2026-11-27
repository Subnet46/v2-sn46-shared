//! Who may sign for us: the delegation chain and the revocation list (P0 §6, ADR 0016).
//!
//! The proxy image carries one root public key. The root signs a 90-day issuer delegation by hand;
//! the issuer signs 7-day router and control delegations. A proxy checks the whole chain, against
//! the newest revocation list it has seen, on every envelope (C11), so a key that expired or was
//! revoked stops working at once, not when its connection closes.
//!
//! Everything signed here is a fixed binary record, so the signed bytes are the wire bytes. The
//! signatures themselves are checked by the caller (`sn46-hop`, aws-lc-rs): the rules below take a
//! verifier function, so they stay pure.

use crate::ids::{RouterInstance, UnixSecs};

/// An ed25519 public key.
pub type PublicKey = [u8; 32];
/// An ed25519 signature.
pub type Signature = [u8; 64];

/// Checks an ed25519 signature: `(key, message, signature) -> valid`.
pub trait SignatureCheck: Fn(&PublicKey, &[u8], &Signature) -> bool {}
impl<F: Fn(&PublicKey, &[u8], &Signature) -> bool> SignatureCheck for F {}

/// What a delegated key may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegationKind {
    /// Signs router and control delegations and revocation lists. Signed by the root.
    Issuer,
    /// Signs envelopes. Signed by the issuer.
    Router,
    /// Signs snapshots. Signed by the issuer.
    Control,
}

impl DelegationKind {
    const fn code(self) -> u8 {
        match self {
            Self::Issuer => 1,
            Self::Router => 2,
            Self::Control => 3,
        }
    }
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Issuer),
            2 => Some(Self::Router),
            3 => Some(Self::Control),
            _ => None,
        }
    }
    /// The longest a delegation of this kind may last.
    pub const fn lifetime_secs_max(self) -> u32 {
        match self {
            Self::Issuer => ISSUER_LIFETIME_SECS_MAX,
            Self::Router | Self::Control => INSTANCE_LIFETIME_SECS_MAX,
        }
    }
}

/// 90 days.
pub const ISSUER_LIFETIME_SECS_MAX: u32 = 90 * DAY_SECS;
/// 7 days.
pub const INSTANCE_LIFETIME_SECS_MAX: u32 = 7 * DAY_SECS;
const DAY_SECS: u32 = 86_400;

/// One link of the chain: "this key may act as `kind` for `instance` between these times".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delegation {
    kind: DelegationKind,
    /// The router or control instance; 0 for the issuer.
    instance: RouterInstance,
    key: PublicKey,
    not_before: UnixSecs,
    not_after: UnixSecs,
}

/// Domain separation: a delegation can never be read as any other signed record.
const DELEGATION_DOMAIN: &[u8; 16] = b"sn46/delegate/v1";
/// domain(16) kind(1) zero(1) instance(2) not before(4) not after(4) key(32) = 60 bytes.
pub const DELEGATION_LEN: usize = 60;

crate::static_check!(DELEGATION_LEN == 16 + 1 + 1 + 2 + 4 + 4 + 32, "the layout adds up");

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DelegationError {
    #[error("not a delegation record")]
    Malformed,
    #[error("an issuer names no instance; a router or control key names one")]
    Instance,
    #[error("ends before it starts, or lasts longer than its kind allows")]
    Lifetime,
    #[error("the signature does not verify against its parent")]
    Signature,
    #[error("the wrong kind at this place in the chain")]
    Kind,
    #[error("not valid at this time")]
    Expired,
    #[error("outlives the key that signed it")]
    OutlivesParent,
    #[error("revoked")]
    Revoked,
}

impl Delegation {
    pub fn new(
        kind: DelegationKind,
        instance: RouterInstance,
        key: PublicKey,
        not_before: UnixSecs,
        not_after: UnixSecs,
    ) -> Result<Self, DelegationError> {
        let issuer = kind == DelegationKind::Issuer;
        if issuer != (instance.get() == 0) {
            return Err(DelegationError::Instance);
        }
        let Some(lifetime) = not_after.get().checked_sub(not_before.get()) else {
            return Err(DelegationError::Lifetime);
        };
        if lifetime == 0 || lifetime > kind.lifetime_secs_max() {
            return Err(DelegationError::Lifetime);
        }
        let d = Self { kind, instance, key, not_before, not_after };
        debug_assert!(d.not_before.get() < d.not_after.get(), "a delegation lasts a while");
        debug_assert!(lifetime <= ISSUER_LIFETIME_SECS_MAX, "no kind outlives the issuer's limit");
        Ok(d)
    }
    pub const fn kind(&self) -> DelegationKind {
        self.kind
    }
    pub const fn instance(&self) -> RouterInstance {
        self.instance
    }
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }
    pub const fn not_before(&self) -> UnixSecs {
        self.not_before
    }
    pub const fn not_after(&self) -> UnixSecs {
        self.not_after
    }
    /// Valid at `now`: `not_before <= now < not_after`.
    pub fn current(&self, now: UnixSecs) -> bool {
        debug_assert!(self.not_before.get() < self.not_after.get(), "checked at construction");
        self.not_before.get() <= now.get() && now.get() < self.not_after.get()
    }

    /// The bytes the parent signs. Big-endian integers.
    pub fn to_bytes(&self) -> [u8; DELEGATION_LEN] {
        let mut b = [0u8; DELEGATION_LEN];
        b[0..16].copy_from_slice(DELEGATION_DOMAIN);
        b[16] = self.kind.code();
        b[18..20].copy_from_slice(&self.instance.get().to_be_bytes());
        b[20..24].copy_from_slice(&self.not_before.get().to_be_bytes());
        b[24..28].copy_from_slice(&self.not_after.get().to_be_bytes());
        b[28..60].copy_from_slice(&self.key);
        debug_assert_eq!(Self::from_bytes(&b), Ok(*self), "what is written reads back");
        b
    }

    /// Every byte is checked, so one delegation has exactly one encoding.
    pub fn from_bytes(b: &[u8; DELEGATION_LEN]) -> Result<Self, DelegationError> {
        if b[0..16] != *DELEGATION_DOMAIN || b[17] != 0 {
            return Err(DelegationError::Malformed);
        }
        let kind = DelegationKind::from_code(b[16]).ok_or(DelegationError::Malformed)?;
        let instance = RouterInstance::new(u16::from_be_bytes([b[18], b[19]]));
        let not_before = UnixSecs::new(u32::from_be_bytes([b[20], b[21], b[22], b[23]]));
        let not_after = UnixSecs::new(u32::from_be_bytes([b[24], b[25], b[26], b[27]]));
        let mut key = [0u8; 32];
        key.copy_from_slice(&b[28..60]);
        let d = Self::new(kind, instance, key, not_before, not_after)?;
        debug_assert_eq!(d.kind.code(), b[16], "the kind byte names this kind");
        Ok(d)
    }
}

/// A delegation and its parent's signature over [`Delegation::to_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedDelegation {
    pub delegation: Delegation,
    pub signature: Signature,
}

/// A chain that passed [`check_chain`] at some time: the instance's key, kind and expiry. Holding
/// one proves nothing later; re-check it on every use (C11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidChain {
    pub kind: DelegationKind,
    pub instance: RouterInstance,
    pub key: PublicKey,
    /// The earlier of the two expiries.
    pub not_after: UnixSecs,
}

/// The three links a signer presents: the compiled-in root, its issuer, and the instance.
#[derive(Debug, Clone, Copy)]
pub struct Chain<'a> {
    pub root: &'a PublicKey,
    pub issuer: &'a SignedDelegation,
    pub instance: &'a SignedDelegation,
}

/// Root → issuer → instance, valid at `now` and not revoked by `revoked`. Run on every envelope
/// and every snapshot. `want` is the kind the caller accepts (`Router` for envelopes, `Control`
/// for snapshots).
pub fn check_chain(
    chain: Chain<'_>,
    want: DelegationKind,
    now: UnixSecs,
    revoked: &RevocationList,
    verify: impl SignatureCheck,
) -> Result<ValidChain, DelegationError> {
    let Chain { root, issuer, instance } = chain;
    let (top, leaf) = (issuer.delegation, instance.delegation);
    if top.kind != DelegationKind::Issuer || leaf.kind != want || want == DelegationKind::Issuer {
        return Err(DelegationError::Kind);
    }
    if !verify(root, &top.to_bytes(), &issuer.signature)
        || !verify(&top.key, &leaf.to_bytes(), &instance.signature)
    {
        return Err(DelegationError::Signature);
    }
    if !top.current(now) || !leaf.current(now) {
        return Err(DelegationError::Expired);
    }
    if leaf.not_after.get() > top.not_after.get() {
        return Err(DelegationError::OutlivesParent);
    }
    if revoked.contains(&top.key) || revoked.contains(&leaf.key) {
        return Err(DelegationError::Revoked);
    }
    debug_assert!(leaf.current(now) && top.current(now));
    debug_assert!(leaf.not_after.get() <= top.not_after.get(), "the leaf expires first");
    Ok(ValidChain {
        kind: leaf.kind,
        instance: leaf.instance,
        key: leaf.key,
        not_after: leaf.not_after,
    })
}

/// Keys we no longer trust, with a version that only goes up. Signed by the root or the issuer;
/// a proxy keeps the highest version it has seen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevocationList {
    version: u64,
    /// Sorted, no duplicates.
    keys: Vec<PublicKey>,
}

/// Most keys one list may name.
pub const REVOKED_MAX: usize = 4_096;
/// The most an issuer-signed list may raise the version by. Versions are counters; without a
/// bound one issuer list at `u64::MAX` would leave the root no newer version to sign, and
/// revocation would be frozen for the life of the proxy. At this step an issuer needs 2^48
/// lists to get there.
pub const ISSUER_VERSION_STEP_MAX: u64 = 1 << 16;
const REVOCATION_DOMAIN: &[u8; 16] = b"sn46/revoked/v01";
/// domain(16) version(8) count(4).
const REVOCATION_HEADER_LEN: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevocationError {
    #[error("not a revocation list")]
    Malformed,
    #[error("more than {REVOKED_MAX} keys")]
    TooMany,
    #[error("keys are not sorted and unique")]
    Order,
    #[error("not signed by the root or the issuer")]
    Signature,
}

impl RevocationList {
    pub fn new(version: u64, mut keys: Vec<PublicKey>) -> Result<Self, RevocationError> {
        if keys.len() > REVOKED_MAX {
            return Err(RevocationError::TooMany);
        }
        keys.sort_unstable();
        keys.dedup();
        debug_assert!(keys.windows(2).all(|w| w.first() < w.last()), "sorted and unique");
        debug_assert!(keys.len() <= REVOKED_MAX);
        Ok(Self { version, keys })
    }
    pub const fn version(&self) -> u64 {
        self.version
    }
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
    pub fn contains(&self, key: &PublicKey) -> bool {
        debug_assert!(self.keys.windows(2).all(|w| w.first() < w.last()), "search needs order");
        self.keys.binary_search(key).is_ok()
    }
    /// Every key `other` names is named here too. One pass over both sorted lists.
    pub fn covers(&self, other: &[PublicKey]) -> bool {
        debug_assert!(other.windows(2).all(|w| w.first() < w.last()), "a list's own order");
        let mut mine = self.keys.iter();
        other.iter().all(|key| mine.by_ref().any(|k| k == key))
    }

    /// The bytes the root or issuer signs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let count = u32::try_from(self.keys.len()).unwrap_or(u32::MAX);
        let mut b = Vec::with_capacity(
            REVOCATION_HEADER_LEN.saturating_add(self.keys.len().saturating_mul(32)),
        );
        b.extend_from_slice(REVOCATION_DOMAIN);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&count.to_be_bytes());
        self.keys.iter().for_each(|key| b.extend_from_slice(key));
        debug_assert_eq!(
            Some(b.len()),
            self.keys.len().checked_mul(32).and_then(|n| n.checked_add(REVOCATION_HEADER_LEN))
        );
        debug_assert_eq!(Self::from_bytes(&b).as_ref(), Ok(self), "what is written reads back");
        b
    }

    /// Strict: sorted unique keys, exact length, so one list has exactly one encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Self, RevocationError> {
        let (Some(domain), Some(version), Some(count)) =
            (b.get(0..16), b.get(16..24), b.get(24..28))
        else {
            return Err(RevocationError::Malformed);
        };
        if domain != REVOCATION_DOMAIN {
            return Err(RevocationError::Malformed);
        }
        let mut v = [0u8; 8];
        v.copy_from_slice(version);
        let mut c = [0u8; 4];
        c.copy_from_slice(count);
        let count = usize::try_from(u32::from_be_bytes(c)).map_err(|_| RevocationError::TooMany)?;
        if count > REVOKED_MAX {
            return Err(RevocationError::TooMany);
        }
        let body = b.get(REVOCATION_HEADER_LEN..).unwrap_or(&[]);
        if body.len() != count.saturating_mul(32) {
            return Err(RevocationError::Malformed);
        }
        let mut keys = Vec::with_capacity(count);
        for &key in body.as_chunks::<32>().0 {
            if keys.last().is_some_and(|last: &PublicKey| *last >= key) {
                return Err(RevocationError::Order);
            }
            keys.push(key);
        }
        debug_assert_eq!(keys.len(), count);
        Ok(Self { version: u64::from_be_bytes(v), keys })
    }
}

/// A revocation list and the signature over [`RevocationList::to_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRevocations {
    pub list: RevocationList,
    pub signature: Signature,
}

/// Who signed a revocation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationSigner {
    Root,
    Issuer,
}

impl SignedRevocations {
    /// Signed by the root, or by an issuer the root delegated that is current at `now`.
    pub fn check(
        &self,
        root: &PublicKey,
        issuer: &SignedDelegation,
        now: UnixSecs,
        verify: impl SignatureCheck,
    ) -> Result<(), RevocationError> {
        self.signer(root, issuer, now, verify).map(|_| ())
    }

    /// As [`SignedRevocations::check`], and which of the two signed it: the rules for taking a
    /// list differ (`sn46_hop::accept::judge_revocations`).
    pub fn signer(
        &self,
        root: &PublicKey,
        issuer: &SignedDelegation,
        now: UnixSecs,
        verify: impl SignatureCheck,
    ) -> Result<RevocationSigner, RevocationError> {
        let bytes = self.list.to_bytes();
        if verify(root, &bytes, &self.signature) {
            return Ok(RevocationSigner::Root);
        }
        let top = issuer.delegation;
        let issuer_ok = top.kind == DelegationKind::Issuer
            && top.current(now)
            && verify(root, &top.to_bytes(), &issuer.signature);
        if issuer_ok && verify(&top.key, &bytes, &self.signature) {
            return Ok(RevocationSigner::Issuer);
        }
        Err(RevocationError::Signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: PublicKey = [1; 32];
    const ISSUER: PublicKey = [2; 32];
    const ROUTER: PublicKey = [3; 32];

    /// A stand-in signature scheme: a signature is the signer's key repeated twice.
    fn sign(key: &PublicKey) -> Signature {
        let mut s = [0u8; 64];
        s[..32].copy_from_slice(key);
        s[32..].copy_from_slice(key);
        s
    }
    fn verify(key: &PublicKey, _msg: &[u8], sig: &Signature) -> bool {
        *sig == sign(key)
    }
    fn secs(s: u32) -> UnixSecs {
        UnixSecs::new(s)
    }
    fn issuer() -> SignedDelegation {
        let d = Delegation::new(
            DelegationKind::Issuer,
            RouterInstance::new(0),
            ISSUER,
            secs(0),
            secs(90 * DAY_SECS),
        )
        .unwrap();
        SignedDelegation { delegation: d, signature: sign(&ROOT) }
    }
    fn router(not_after: u32) -> SignedDelegation {
        let d = Delegation::new(
            DelegationKind::Router,
            RouterInstance::new(4),
            ROUTER,
            secs(100),
            secs(not_after),
        )
        .unwrap();
        SignedDelegation { delegation: d, signature: sign(&ISSUER) }
    }
    fn check(
        leaf: &SignedDelegation,
        now: u32,
        revoked: &RevocationList,
    ) -> Result<ValidChain, DelegationError> {
        let chain = Chain { root: &ROOT, issuer: &issuer(), instance: leaf };
        check_chain(chain, DelegationKind::Router, secs(now), revoked, verify)
    }

    #[test]
    fn a_good_chain_passes_and_names_the_instance() {
        let chain = check(&router(1_000), 500, &RevocationList::default()).unwrap();
        assert_eq!(
            (chain.instance, chain.key, chain.not_after),
            (RouterInstance::new(4), ROUTER, secs(1_000))
        );
    }

    #[test]
    fn every_broken_rule_is_refused() {
        let none = RevocationList::default();
        assert_eq!(check(&router(1_000), 1_000, &none), Err(DelegationError::Expired));
        assert_eq!(check(&router(1_000), 99, &none), Err(DelegationError::Expired));
        let mut forged = router(1_000);
        forged.signature = sign(&ROOT);
        assert_eq!(check(&forged, 500, &none), Err(DelegationError::Signature));
        let revoked = RevocationList::new(2, vec![ROUTER]).unwrap();
        assert_eq!(check(&router(1_000), 500, &revoked), Err(DelegationError::Revoked));
        let issuer_revoked = RevocationList::new(3, vec![ISSUER]).unwrap();
        assert_eq!(check(&router(1_000), 500, &issuer_revoked), Err(DelegationError::Revoked));
        let (top, leaf) = (issuer(), router(1_000));
        let chain = Chain { root: &ROOT, issuer: &top, instance: &leaf };
        let wrong_kind = check_chain(chain, DelegationKind::Control, secs(500), &none, verify);
        assert_eq!(wrong_kind, Err(DelegationError::Kind));
    }

    #[test]
    fn lifetimes_are_bounded_by_kind() {
        let at = |kind, instance, after| {
            Delegation::new(kind, RouterInstance::new(instance), ROUTER, secs(0), secs(after))
        };
        assert!(at(DelegationKind::Router, 1, INSTANCE_LIFETIME_SECS_MAX).is_ok());
        assert_eq!(
            at(DelegationKind::Router, 1, INSTANCE_LIFETIME_SECS_MAX + 1),
            Err(DelegationError::Lifetime)
        );
        assert_eq!(at(DelegationKind::Router, 1, 0), Err(DelegationError::Lifetime));
        assert_eq!(at(DelegationKind::Router, 0, 10), Err(DelegationError::Instance));
        assert_eq!(at(DelegationKind::Issuer, 1, 10), Err(DelegationError::Instance));
    }

    #[test]
    fn records_round_trip_with_one_encoding() {
        let d = router(1_000).delegation;
        assert_eq!(Delegation::from_bytes(&d.to_bytes()), Ok(d));
        let mut bad = d.to_bytes();
        bad[17] = 1;
        assert_eq!(Delegation::from_bytes(&bad), Err(DelegationError::Malformed));
        let list = RevocationList::new(7, vec![[9; 32], [3; 32], [9; 32]]).unwrap();
        assert_eq!(list.keys(), [[3; 32], [9; 32]]);
        assert_eq!(RevocationList::from_bytes(&list.to_bytes()), Ok(list.clone()));
        let mut unsorted = list.to_bytes();
        unsorted[28..60].copy_from_slice(&[10; 32]);
        assert_eq!(RevocationList::from_bytes(&unsorted), Err(RevocationError::Order));
    }

    #[test]
    fn a_list_covers_exactly_its_subsets() {
        let list = RevocationList::new(1, vec![[1; 32], [3; 32], [5; 32]]).unwrap();
        assert!(list.covers(&[]));
        assert!(list.covers(&[[1; 32], [5; 32]]));
        assert!(list.covers(list.keys()));
        assert!(!list.covers(&[[1; 32], [4; 32]]));
        assert!(!list.covers(&[[6; 32]]));
        assert!(!RevocationList::default().covers(&[[1; 32]]));
    }

    #[test]
    fn revocations_are_signed_by_the_root_or_a_current_issuer() {
        let list = RevocationList::new(1, vec![ROUTER]).unwrap();
        let by_root = SignedRevocations { list: list.clone(), signature: sign(&ROOT) };
        assert_eq!(by_root.check(&ROOT, &issuer(), secs(5), verify), Ok(()));
        assert_eq!(by_root.signer(&ROOT, &issuer(), secs(5), verify), Ok(RevocationSigner::Root));
        let by_issuer = SignedRevocations { list: list.clone(), signature: sign(&ISSUER) };
        assert_eq!(by_issuer.check(&ROOT, &issuer(), secs(5), verify), Ok(()));
        assert_eq!(
            by_issuer.signer(&ROOT, &issuer(), secs(5), verify),
            Ok(RevocationSigner::Issuer)
        );
        assert_eq!(
            by_issuer.check(&ROOT, &issuer(), secs(90 * DAY_SECS), verify),
            Err(RevocationError::Signature)
        );
        let by_router = SignedRevocations { list, signature: sign(&ROUTER) };
        assert_eq!(
            by_router.check(&ROOT, &issuer(), secs(5), verify),
            Err(RevocationError::Signature)
        );
    }
}
