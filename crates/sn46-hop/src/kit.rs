//! A throwaway trust setup for tests, the local stack and the build steps before the control
//! plane exists (P1 item 13): a test root, an issuer, router and control delegations, a signed
//! revocation list and a signed snapshot listing only the `house` proxy. Only in tests and dev
//! builds; a release build cannot name it.

use sn46_types::attest::{Measurement, OsMeasurements};
use sn46_types::ids::{Model, Provider, RateVersion, RouterInstance, UnixSecs};
use sn46_types::request::ServingMode;
use sn46_types::snapshot::{
    Endpoint, Lacks, Policy, PolicyId, ProxyEntry, RateEntry, Snapshot, SnapshotError,
    SnapshotParts, WhitelistRow,
};
use sn46_types::trust::{
    Delegation, DelegationError, DelegationKind, PublicKey, RevocationError, RevocationList,
    SignedDelegation, SignedRevocations,
};
use sn46_types::units::{PerToken, Rate, RateCard};

use crate::crypto::{KeyError, SigningKey};
use crate::signed::SignedSnapshot;

/// Why a kit could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KitError {
    #[error("a key: {0}")]
    Key(#[from] KeyError),
    #[error("a delegation: {0}")]
    Delegation(#[from] DelegationError),
    #[error("the revocation list: {0}")]
    Revocation(#[from] RevocationError),
    #[error("the snapshot: {0}")]
    Snapshot(#[from] SnapshotError),
}

/// Seeds for every key of a kit.
#[derive(Debug, Clone, Copy)]
pub struct Seeds {
    pub root: [u8; 32],
    pub issuer: [u8; 32],
    pub router: [u8; 32],
    pub control: [u8; 32],
}

impl Seeds {
    /// Fresh random seeds.
    pub fn random() -> Result<Self, KeyError> {
        use crate::crypto::random_32;
        Ok(Self {
            root: random_32()?,
            issuer: random_32()?,
            router: random_32()?,
            control: random_32()?,
        })
    }
}

/// Every key, delegation and signed document of one throwaway setup.
#[derive(Debug)]
pub struct Kit {
    pub root: SigningKey,
    pub issuer_key: SigningKey,
    pub router_key: SigningKey,
    pub control_key: SigningKey,
    pub issuer: SignedDelegation,
    pub router: SignedDelegation,
    pub control: SignedDelegation,
    pub revocations: SignedRevocations,
}

/// The router instance a kit delegates to.
pub const KIT_ROUTER: RouterInstance = RouterInstance::new(1);
/// The control-plane instance a kit delegates to.
pub const KIT_CONTROL: RouterInstance = RouterInstance::new(1);

impl Kit {
    /// Delegations valid from `now` for their longest allowed lifetime.
    pub fn new(seeds: &Seeds, now: UnixSecs) -> Result<Self, KitError> {
        let root = SigningKey::from_seed(&seeds.root)?;
        let issuer_key = SigningKey::from_seed(&seeds.issuer)?;
        let router_key = SigningKey::from_seed(&seeds.router)?;
        let control_key = SigningKey::from_seed(&seeds.control)?;
        let issuer =
            delegate(&root, DelegationKind::Issuer, RouterInstance::new(0), &issuer_key, now)?;
        let router = delegate(&issuer_key, DelegationKind::Router, KIT_ROUTER, &router_key, now)?;
        let control =
            delegate(&issuer_key, DelegationKind::Control, KIT_CONTROL, &control_key, now)?;
        let list = RevocationList::new(1, Vec::new())?;
        let revocations = SignedRevocations { signature: issuer_key.sign(&list.to_bytes()), list };
        debug_assert!(
            revocations
                .check(&root.public_key(), &issuer, now, crate::crypto::ed25519_valid)
                .is_ok()
        );
        Ok(Self { root, issuer_key, router_key, control_key, issuer, router, control, revocations })
    }

    pub fn root_public(&self) -> PublicKey {
        self.root.public_key()
    }

    /// Another router under the kit's issuer, for a local stack with several routers: each needs
    /// an instance number of its own (leases, spools and settlements are kept per instance).
    pub fn another_router(
        &self,
        instance: RouterInstance,
        seed: &[u8; 32],
        now: UnixSecs,
    ) -> Result<SignedDelegation, KitError> {
        debug_assert!(instance != KIT_ROUTER, "the kit's own router is instance 1");
        let key = SigningKey::from_seed(seed)?;
        delegate(&self.issuer_key, DelegationKind::Router, instance, &key, now)
    }

    /// A snapshot of `version` listing only the `house` proxy at `endpoint`, whitelisting
    /// `providers` with a 10 MB body limit and an output floor of 1, under one dev policy that
    /// accepts `os` and `image`, signed by the kit's control key.
    pub fn house_snapshot(&self, house: &House<'_>) -> Result<SignedSnapshot, KitError> {
        let entry = ProxyEntry::House {
            endpoint: Endpoint::new(house.endpoint)?,
            policy: PolicyId::new(1),
        };
        self.snapshot_listing(house, entry)
    }

    /// As [`Kit::house_snapshot`], but the one proxy is a miner's: `hotkey` with `uid` (its
    /// `SN46_HOTKEY` must be `hotkey`), so its settlements owe the miner (local money checks).
    pub fn miner_snapshot(
        &self,
        house: &House<'_>,
        hotkey: sn46_types::ids::Hotkey,
        uid: sn46_types::ids::Uid,
    ) -> Result<SignedSnapshot, KitError> {
        let entry = ProxyEntry::Miner {
            hotkey,
            uid,
            coldkey: sn46_types::ids::Coldkey::from_public_key([0x5c; 32]),
            endpoint: Endpoint::new(house.endpoint)?,
            policy: PolicyId::new(1),
        };
        self.snapshot_listing(house, entry)
    }

    /// A snapshot listing several miners' proxies, each at its own endpoint (a local stack with
    /// more than one proxy); otherwise as [`Kit::miner_snapshot`].
    pub fn miners_snapshot(
        &self,
        house: &House<'_>,
        miners: &[(sn46_types::ids::Hotkey, sn46_types::ids::Uid, &str)],
    ) -> Result<SignedSnapshot, KitError> {
        debug_assert!(!miners.is_empty());
        let mut entries = Vec::with_capacity(miners.len());
        for &(hotkey, uid, endpoint) in miners {
            entries.push(ProxyEntry::Miner {
                hotkey,
                uid,
                coldkey: sn46_types::ids::Coldkey::from_public_key([0x5c; 32]),
                endpoint: Endpoint::new(endpoint)?,
                policy: PolicyId::new(1),
            });
        }
        self.snapshot_entries(house, entries)
    }

    fn snapshot_listing(
        &self,
        house: &House<'_>,
        entry: ProxyEntry,
    ) -> Result<SignedSnapshot, KitError> {
        self.snapshot_entries(house, vec![entry])
    }

    fn snapshot_entries(
        &self,
        house: &House<'_>,
        entries: Vec<ProxyEntry>,
    ) -> Result<SignedSnapshot, KitError> {
        let House { version, now, endpoint: _, providers, os, image } = *house;
        let card = RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 })
                .map_err(|_| SnapshotError::Malformed)?,
            Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 })
                .map_err(|_| SnapshotError::Malformed)?,
        )
        .map_err(|_| SnapshotError::Malformed)?;
        let parts = SnapshotParts {
            version,
            issued_at: now,
            proxies: entries,
            policies: vec![Policy {
                id: PolicyId::new(1),
                dev: true,
                os: vec![os],
                images: vec![image],
                accept_out_of_date_for_secs: 0,
                reattest_every_secs: 300,
            }],
            whitelist: providers
                .iter()
                .map(|&provider| WhitelistRow {
                    provider,
                    model: Model::DeepSeekV41Flash,
                    mode: ServingMode::ThinkingOff,
                    body_limit_bytes: 10_000_000,
                    output_floor: 1,
                    context_tokens: None,
                    lacks: Lacks::NONE,
                })
                .collect(),
            excluded: Vec::new(),
            rates: vec![RateEntry { card, provider_costs: Vec::new() }],
            speed: Vec::new(),
            revocations: self.revocations.clone(),
        };
        let bytes = Snapshot::new(parts)?.to_bytes();
        debug_assert!(Snapshot::parse(&bytes).is_ok(), "the kit's snapshot parses");
        Ok(SignedSnapshot {
            issuer: self.issuer,
            control: self.control,
            signature: self.control_key.sign(&bytes),
            bytes,
        })
    }
}

/// What a kit's snapshot says about the one `house` proxy.
#[derive(Debug, Clone, Copy)]
pub struct House<'a> {
    pub version: u64,
    pub now: UnixSecs,
    pub endpoint: &'a str,
    pub providers: &'a [Provider],
    pub os: OsMeasurements,
    pub image: [u8; 32],
}

/// The simulator's measurements stand-in: every register the same byte.
pub const fn sample_os(byte: u8) -> OsMeasurements {
    let m = Measurement([byte; 48]);
    OsMeasurements { mrtd: m, rtmr0: m, rtmr1: m, rtmr2: m }
}

fn delegate(
    parent: &SigningKey,
    kind: DelegationKind,
    instance: RouterInstance,
    child: &SigningKey,
    now: UnixSecs,
) -> Result<SignedDelegation, KitError> {
    let not_after = UnixSecs::new(now.get().saturating_add(kind.lifetime_secs_max()));
    let delegation = Delegation::new(kind, instance, child.public_key(), now, not_after)?;
    let signature = parent.sign(&delegation.to_bytes());
    debug_assert!(crate::crypto::ed25519_valid(
        &parent.public_key(),
        &delegation.to_bytes(),
        &signature
    ));
    debug_assert!(delegation.current(now));
    Ok(SignedDelegation { delegation, signature })
}
