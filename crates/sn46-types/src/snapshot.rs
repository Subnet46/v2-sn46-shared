//! The control plane's signed snapshot (P0 §7, ADR 0017): the one view of the world routers act
//! on. Proxies, attestation policies, the whitelist, slots taken out by canaries, rate cards, speed
//! factors and revocations, with a version that only goes up.
//!
//! Canonical JSON: fields in declaration order, every list sorted by its key with no duplicates,
//! no maps, and [`Snapshot::parse`] refuses any bytes that do not re-serialise to themselves. So
//! the bytes control signs are the only spelling of that snapshot. The signature is checked by
//! the caller (`sn46-hop`) against control's delegation chain.

use serde::{Deserialize, Serialize};

use crate::attest::OsMeasurements;
use crate::ids::{Coldkey, Hotkey, Model, Provider, Uid, UnixSecs};
use crate::release::{RELEASES_MAX, SignedRelease};
use crate::request::ServingMode;
use crate::trust::SignedRevocations;
use crate::units::{MinerSide, Payout, ProviderCosts, Rate, RateCard};

/// Limits on every list, so a snapshot is bounded whoever built it.
/// A full fleet with a speed factor per proxy, provider and model fits (ADR 0028).
pub const SNAPSHOT_BYTES_MAX: usize = 20 * 1024 * 1024;
pub const PROXIES_MAX: usize = 4_096;
pub const POLICIES_MAX: usize = 16;
pub const POLICY_OS_MAX: usize = 16;
pub const POLICY_IMAGES_MAX: usize = 64;
pub const WHITELIST_MAX: usize = 256;
pub const EXCLUDED_MAX: usize = 16_384;
/// Every card ever loaded is published: four models' histories (ADR 0028).
pub const RATE_CARDS_MAX: usize = 256;
/// One factor per miner, whitelisted provider and model: since 4 Dec a measured 1.0 is published
/// too (control).
pub const SPEED_MAX: usize = PROXIES_MAX * crate::ids::PROVIDERS_SERVED_MAX * Model::ALL.len();
pub const ENDPOINT_BYTES_MAX: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    #[error("larger than {SNAPSHOT_BYTES_MAX} bytes")]
    TooLarge,
    #[error("not a snapshot document")]
    Malformed,
    #[error("a list is over its limit")]
    TooMany,
    #[error("a list is not sorted by its key, or names one key twice")]
    Order,
    #[error("an endpoint is not an https URL we accept")]
    Endpoint,
    #[error("a proxy names a policy the snapshot does not carry")]
    UnknownPolicy,
    #[error("a whitelist row has a zero body limit or output floor")]
    Whitelist,
    #[error("a measurement or digest is not lowercase hex of the right length")]
    Hex,
    #[error("the revocation list does not decode")]
    Revocations,
    #[error("a release record does not decode")]
    Release,
    #[error("a rate card does not build, or a cost-plus card's costs miss a whitelisted provider")]
    Rates,
    #[error("the bytes are not the canonical spelling of the snapshot")]
    NotCanonical,
}

/// Names an attestation policy inside one snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyId(u16);

impl PolicyId {
    pub const fn new(id: u16) -> Self {
        Self(id)
    }
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// An `https://` URL a router can connect to: a host of letters, digits, `-` and `.` (no empty
/// label), an optional port 1-65535, an optional path; no userinfo, query or fragment; ASCII, at
/// most [`ENDPOINT_BYTES_MAX`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint(String);

impl Endpoint {
    pub fn new(url: &str) -> Result<Self, SnapshotError> {
        if url.len() > ENDPOINT_BYTES_MAX || !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SnapshotError::Endpoint);
        }
        let rest = url.strip_prefix("https://").ok_or(SnapshotError::Endpoint)?;
        if rest.contains(['?', '#', '@']) {
            return Err(SnapshotError::Endpoint);
        }
        let authority = rest.split('/').next().unwrap_or("");
        // Labels of letters, digits and `-`, joined by single dots.
        let host_ok = |host: &str| {
            !host.is_empty()
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        };
        // A decimal port, 1-65535, no sign and no leading zero.
        let port_ok = |port: &str| {
            // Digits only: `u16::from_str` would take a leading `+` (Codex pass 4).
            !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p > 0)
        };
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if !host_ok(host) || !port.is_none_or(port_ok) {
            return Err(SnapshotError::Endpoint);
        }
        debug_assert!(url.len() <= ENDPOINT_BYTES_MAX && url.starts_with("https://"));
        Ok(Self(url.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A proxy routers may send to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEntry {
    Miner {
        hotkey: Hotkey,
        uid: Uid,
        coldkey: Coldkey,
        endpoint: Endpoint,
        policy: PolicyId,
    },
    /// Our own keys (P3 Q1): paid nothing, serves promo and the fallback.
    House {
        endpoint: Endpoint,
        policy: PolicyId,
    },
}

impl ProxyEntry {
    pub const fn policy(&self) -> PolicyId {
        match self {
            Self::Miner { policy, .. } | Self::House { policy, .. } => *policy,
        }
    }
    pub const fn endpoint(&self) -> &Endpoint {
        match self {
            Self::Miner { endpoint, .. } | Self::House { endpoint, .. } => endpoint,
        }
    }
    pub const fn key(&self) -> ProxyKey {
        match self {
            Self::Miner { hotkey, .. } => ProxyKey::Miner(*hotkey),
            Self::House { .. } => ProxyKey::House,
        }
    }
}

/// Which proxy an exclusion or speed factor is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKey {
    Miner(Hotkey),
    House,
}

/// What a proxy's attestation must show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub id: PolicyId,
    /// The local-loop policy: simulator measurements. Only dev routers accept it (C13).
    pub dev: bool,
    pub os: Vec<OsMeasurements>,
    pub images: Vec<[u8; 32]>,
    pub accept_out_of_date_for_secs: u32,
    pub reattest_every_secs: u32,
}

/// A provider we allow for a model in one serving mode, with the limits routing needs (O13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhitelistRow {
    pub provider: Provider,
    pub model: Model,
    pub mode: ServingMode,
    /// Largest request body the provider takes, in bytes.
    pub body_limit_bytes: u32,
    /// Smallest output limit the provider honours (Surplus raises anything below 16 to 16).
    pub output_floor: u32,
    /// The provider's context window for this model when below the model's own (Engy serves GLM
    /// with 327,680): routing skips the row for a longer request. Absent: the model's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_tokens: Option<u32>,
    /// Request features this row refuses (provider check): routing skips it for a request that
    /// uses one. Absent: none.
    #[serde(default, skip_serializing_if = "Lacks::is_none")]
    pub lacks: Lacks,
}

/// Request features a whitelist row refuses, each one that changes the answer's shape (ADR 0028):
/// a request using one is never sent there, and the feature is never silently dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lacks {
    /// Image parts in messages.
    #[serde(default, skip_serializing_if = "is_false")]
    pub images: bool,
    /// The legacy `functions` / `function_call` pair.
    #[serde(default, skip_serializing_if = "is_false")]
    pub functions: bool,
    /// `logprobs` / `top_logprobs`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub logprobs: bool,
    /// `response_format`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub response_format: bool,
}

crate::static_check!(
    !Lacks::NONE.refuses(Lacks {
        images: true,
        functions: true,
        logprobs: true,
        response_format: true
    }),
    "a row that lacks nothing refuses nothing"
);

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's skip_serializing_if signature")]
fn is_false(b: &bool) -> bool {
    !*b
}

impl Lacks {
    pub const NONE: Self =
        Self { images: false, functions: false, logprobs: false, response_format: false };
    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }

    /// The features named as a request writes them, for a refusal's message.
    pub fn names(self) -> Vec<&'static str> {
        let all = [
            (self.images, "images"),
            (self.functions, "functions"),
            (self.logprobs, "logprobs"),
            (self.response_format, "response_format"),
        ];
        let names: Vec<&'static str> =
            all.iter().filter(|(on, _)| *on).map(|(_, name)| *name).collect();
        debug_assert!(names.len() <= all.len());
        names
    }

    /// Whether a row lacking `self` refuses a request that uses `uses`.
    pub const fn refuses(self, uses: Self) -> bool {
        (self.images && uses.images)
            || (self.functions && uses.functions)
            || (self.logprobs && uses.logprobs)
            || (self.response_format && uses.response_format)
    }
}

/// A slot taken out by canaries (P5): no new traffic to this provider on this proxy, for one model
/// (ADR 0028) or, when `model` is absent (the form before it), for every model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exclusion {
    pub proxy: ProxyKey,
    pub provider: Provider,
    pub model: Option<Model>,
}

/// A rate card and what each provider costs us, for the house's on-us figure (X7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateEntry {
    pub card: RateCard,
    /// Sorted by provider, one row each.
    pub provider_costs: Vec<(Provider, Rate<MinerSide>)>,
}

/// A group's share of conversations is capacity times this (R2). Coarse on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SpeedStep {
    #[serde(rename = "0.5")]
    Half,
    #[serde(rename = "0.75")]
    ThreeQuarters,
    #[serde(rename = "1.0")]
    One,
    #[serde(rename = "1.25")]
    OneAndQuarter,
    #[serde(rename = "1.5")]
    OneAndHalf,
}

impl SpeedStep {
    /// The factor in thousandths.
    pub const fn permille(self) -> u32 {
        match self {
            Self::Half => 500,
            Self::ThreeQuarters => 750,
            Self::One => 1_000,
            Self::OneAndQuarter => 1_250,
            Self::OneAndHalf => 1_500,
        }
    }
}

/// One miner's speed step on one provider, measured against one model's median (ADR 0028); absent
/// `model` (the form before it) applies to every model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeedFactor {
    pub hotkey: Hotkey,
    pub provider: Provider,
    pub model: Option<Model>,
    pub step: SpeedStep,
}

/// A checked snapshot. Fields are read-only; [`Snapshot::new`] and [`Snapshot::parse`] are the only
/// ways to get one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    version: u64,
    issued_at: UnixSecs,
    proxies: Vec<ProxyEntry>,
    policies: Vec<Policy>,
    whitelist: Vec<WhitelistRow>,
    excluded: Vec<Exclusion>,
    rates: Vec<RateEntry>,
    speed: Vec<SpeedFactor>,
    revocations: SignedRevocations,
    /// Root-signed release records for the updaters (ADR 0024), sorted by
    /// [`crate::release::ReleaseRecord::sort_key`]. Absent from the bytes when empty, so
    /// snapshots without releases keep their spelling.
    releases: Vec<SignedRelease>,
}

/// The parts of a snapshot, in any order: [`Snapshot::new`] sorts and checks them.
#[derive(Debug, Clone)]
pub struct SnapshotParts {
    pub version: u64,
    pub issued_at: UnixSecs,
    pub proxies: Vec<ProxyEntry>,
    pub policies: Vec<Policy>,
    pub whitelist: Vec<WhitelistRow>,
    pub excluded: Vec<Exclusion>,
    pub rates: Vec<RateEntry>,
    pub speed: Vec<SpeedFactor>,
    pub revocations: SignedRevocations,
}

impl Snapshot {
    /// Sorts every list into canonical order, then checks it.
    pub fn new(mut p: SnapshotParts) -> Result<Self, SnapshotError> {
        p.proxies.sort_by_key(proxy_sort_key);
        p.policies.sort_by_key(|policy| policy.id);
        p.whitelist.sort_by_key(whitelist_key);
        p.excluded.sort_by_key(exclusion_key);
        p.rates.sort_by_key(|r| (r.card.model().code(), r.card.version()));
        p.rates.iter_mut().for_each(|r| r.provider_costs.sort_by_key(|(p, _)| p.code()));
        p.speed.sort_by_key(speed_key);
        p.policies.iter_mut().for_each(|policy| policy.images.sort_unstable());
        let snapshot = Self {
            version: p.version,
            issued_at: p.issued_at,
            proxies: p.proxies,
            policies: p.policies,
            whitelist: p.whitelist,
            excluded: p.excluded,
            rates: p.rates,
            speed: p.speed,
            revocations: p.revocations,
            releases: Vec::new(),
        };
        snapshot.check()?;
        debug_assert_eq!(snapshot.check_order(), Ok(()), "sorted by construction");
        snapshot.within_bytes()
    }

    /// Refused here what every reader would refuse: a snapshot over [`SNAPSHOT_BYTES_MAX`].
    /// The lists' own limits do not add up to under it.
    fn within_bytes(self) -> Result<Self, SnapshotError> {
        let bytes = self.to_bytes().len();
        debug_assert!(bytes > 0, "a checked snapshot always serialises");
        if bytes > SNAPSHOT_BYTES_MAX {
            return Err(SnapshotError::TooLarge);
        }
        Ok(self)
    }

    pub const fn version(&self) -> u64 {
        self.version
    }
    pub const fn issued_at(&self) -> UnixSecs {
        self.issued_at
    }
    pub fn proxies(&self) -> &[ProxyEntry] {
        &self.proxies
    }
    pub fn policies(&self) -> &[Policy] {
        &self.policies
    }
    pub fn whitelist(&self) -> &[WhitelistRow] {
        &self.whitelist
    }
    pub fn excluded(&self) -> &[Exclusion] {
        &self.excluded
    }
    pub fn rates(&self) -> &[RateEntry] {
        &self.rates
    }
    pub fn speed(&self) -> &[SpeedFactor] {
        &self.speed
    }
    pub const fn revocations(&self) -> &SignedRevocations {
        &self.revocations
    }
    pub fn releases(&self) -> &[SignedRelease] {
        &self.releases
    }

    /// The same snapshot carrying these release records, sorted and checked. Signatures are
    /// the updaters' to check against the root; the snapshot only carries the records.
    pub fn with_releases(
        mut self,
        mut releases: Vec<SignedRelease>,
    ) -> Result<Self, SnapshotError> {
        releases.sort_by_key(|r| r.record.sort_key());
        self.releases = releases;
        self.check()?;
        debug_assert!(strictly_sorted(&self.releases, |r| r.record.sort_key()));
        self.within_bytes()
    }
    pub fn policy(&self, id: PolicyId) -> Option<&Policy> {
        debug_assert!(strictly_sorted(&self.policies, |p| p.id), "search needs order");
        self.policies.binary_search_by_key(&id, |p| p.id).ok().and_then(|i| self.policies.get(i))
    }
    /// Whether canaries took this proxy's provider out for `model`, or for every model.
    pub fn is_excluded(&self, proxy: ProxyKey, provider: Provider, model: Model) -> bool {
        debug_assert!(strictly_sorted(&self.excluded, exclusion_key), "search needs order");
        [None, Some(model)].into_iter().any(|model| {
            let key = exclusion_key(&Exclusion { proxy, provider, model });
            self.excluded.binary_search_by_key(&key, exclusion_key).is_ok()
        })
    }

    /// The bytes control signs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let bytes = serde_json::to_vec(&wire::Doc::from(self)).unwrap_or_default();
        debug_assert!(!bytes.is_empty(), "a checked snapshot always serialises");
        bytes
    }

    /// Strict: unknown fields, out-of-order or duplicate list entries, broken limits and any
    /// non-canonical spelling are refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.len() > SNAPSHOT_BYTES_MAX {
            return Err(SnapshotError::TooLarge);
        }
        let doc: wire::Doc = serde_json::from_slice(bytes).map_err(|_| SnapshotError::Malformed)?;
        let snapshot = doc.into_snapshot()?;
        snapshot.check()?;
        if snapshot.to_bytes() != bytes {
            return Err(SnapshotError::NotCanonical);
        }
        debug_assert!(bytes.len() <= SNAPSHOT_BYTES_MAX);
        Ok(snapshot)
    }

    fn check(&self) -> Result<(), SnapshotError> {
        let limits = [
            (self.proxies.len(), PROXIES_MAX),
            (self.policies.len(), POLICIES_MAX),
            (self.whitelist.len(), WHITELIST_MAX),
            (self.excluded.len(), EXCLUDED_MAX),
            (self.rates.len(), RATE_CARDS_MAX),
            (self.speed.len(), SPEED_MAX),
            (self.releases.len(), RELEASES_MAX),
        ];
        if limits.iter().any(|(len, max)| len > max) {
            return Err(SnapshotError::TooMany);
        }
        if self
            .policies
            .iter()
            .any(|p| p.os.len() > POLICY_OS_MAX || p.images.len() > POLICY_IMAGES_MAX)
        {
            return Err(SnapshotError::TooMany);
        }
        if self.whitelist.iter().any(|w| w.body_limit_bytes == 0 || w.output_floor == 0) {
            return Err(SnapshotError::Whitelist);
        }
        // Order first: the policy lookup below is a binary search that assumes it.
        self.check_order()?;
        if self.proxies.iter().any(|p| self.policy(p.policy()).is_none()) {
            return Err(SnapshotError::UnknownPolicy);
        }
        if !self.rates.iter().enumerate().all(|(at, entry)| self.cost_plus_holds(at, entry)) {
            return Err(SnapshotError::Rates);
        }
        Ok(())
    }

    /// A cost-plus or reference card's costs are exactly the entry's `provider_costs`; and the
    /// model's newest
    /// card, the one new requests are admitted under, names every provider the whitelist carries
    /// for its model, so a miner is not routed to a provider it cannot be priced for. Older cards
    /// stay as they were stored, for requests in flight and recovery: a provider whitelisted after
    /// them is paid at their dearest cost (`RateCard::owed`). A posted card is not checked here.
    fn cost_plus_holds(&self, at: usize, entry: &RateEntry) -> bool {
        let costs = match entry.card.payout() {
            Payout::CostPlus(costs) | Payout::Reference { costs, .. } => costs,
            Payout::Posted(_) => return true,
        };
        let same = ProviderCosts::new(&entry.provider_costs).as_ref() == Ok(costs);
        let model = entry.card.model();
        // Sorted by (model, version): the newest of a model is the last of its run.
        let newest = self.rates.get(at.saturating_add(1)).is_none_or(|n| n.card.model() != model);
        debug_assert!(self.rates.get(at).is_some_and(|e| e.card == entry.card));
        let whitelisted = !newest
            || self
                .whitelist
                .iter()
                .filter(|row| row.model == entry.card.model())
                .all(|row| costs.get(row.provider).is_some());
        same && whitelisted
    }

    fn check_order(&self) -> Result<(), SnapshotError> {
        let sorted = strictly_sorted(&self.proxies, proxy_sort_key)
            && unique(self.proxies.iter().map(|p| p.endpoint().as_str()))
            && unique(self.proxies.iter().filter_map(|p| match p {
                ProxyEntry::Miner { hotkey, .. } => Some(*hotkey.public_key()),
                ProxyEntry::House { .. } => None,
            }))
            && strictly_sorted(&self.policies, |p| p.id)
            && self.policies.iter().all(|p| strictly_sorted(&p.images, |i| *i))
            && strictly_sorted(&self.whitelist, whitelist_key)
            && strictly_sorted(&self.excluded, exclusion_key)
            && strictly_sorted(&self.rates, |r| (r.card.model().code(), r.card.version()))
            && self.rates.iter().all(|r| strictly_sorted(&r.provider_costs, |(p, _)| p.code()))
            && strictly_sorted(&self.speed, speed_key)
            && strictly_sorted(&self.releases, |r| r.record.sort_key());
        debug_assert!(!sorted || self.proxies.len() <= PROXIES_MAX, "limits are checked first");
        if sorted { Ok(()) } else { Err(SnapshotError::Order) }
    }
}

fn proxy_sort_key(p: &ProxyEntry) -> (u8, u16, Endpoint) {
    match p {
        ProxyEntry::Miner { uid, endpoint, .. } => (0, uid.get(), endpoint.clone()),
        ProxyEntry::House { endpoint, .. } => (1, 0, endpoint.clone()),
    }
}

fn whitelist_key(w: &WhitelistRow) -> (u8, u8, u8) {
    let mode = match w.mode {
        ServingMode::ThinkingOff => 1,
        ServingMode::ThinkingOn => 2,
    };
    (w.provider.code(), w.model.code(), mode)
}

fn exclusion_key(e: &Exclusion) -> ([u8; 33], u8, u8) {
    let mut key = [0u8; 33];
    if let ProxyKey::Miner(hotkey) = e.proxy {
        key[0] = 1;
        key[1..].copy_from_slice(hotkey.public_key());
    }
    debug_assert_eq!(key[0] == 1, matches!(e.proxy, ProxyKey::Miner(_)), "the house sorts first");
    debug_assert!(e.model.is_none_or(|m| m.code() != 0), "0 stands for every model");
    (key, e.provider.code(), e.model.map_or(0, Model::code))
}

fn speed_key(s: &SpeedFactor) -> ([u8; 32], u8, u8) {
    debug_assert!(s.model.is_none_or(|m| m.code() != 0), "0 stands for every model");
    (*s.hotkey.public_key(), s.provider.code(), s.model.map_or(0, Model::code))
}

fn strictly_sorted<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|pair| match pair {
        [a, b] => key(a) < key(b),
        _ => true,
    })
}

fn unique<K: Ord>(keys: impl Iterator<Item = K>) -> bool {
    let mut all: Vec<K> = keys.collect();
    let before = all.len();
    debug_assert!(before <= PROXIES_MAX, "only proxy keys are checked this way, after the limits");
    all.sort_unstable();
    all.dedup();
    all.len() == before
}

/// The JSON shape. Private: the only way in or out is through [`Snapshot`]'s checks.
mod wire {
    use serde::{Deserialize, Serialize};

    use super::{
        Endpoint, Exclusion, Policy, PolicyId, ProxyEntry, ProxyKey, RateEntry, Snapshot,
        SnapshotError, SpeedFactor, SpeedStep, WhitelistRow,
    };
    use crate::attest::{Measurement, OsMeasurements};
    use crate::hex::{hex, unhex, unhex_vec};
    use crate::ids::{Coldkey, Hotkey, Provider, Uid, UnixSecs};
    use crate::ids::{Model, RateVersion};
    use crate::release::{ReleaseRecord, SignedRelease};
    use crate::trust::{RevocationList, SignedRevocations};
    use crate::units::{CustomerSide, MinerSide, Payout, Rate, RateCard};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Doc {
        version: u64,
        issued_at: UnixSecs,
        proxies: Vec<Proxy>,
        policies: Vec<PolicyDoc>,
        whitelist: Vec<WhitelistRow>,
        excluded: Vec<Excluded>,
        rates: Vec<Rates>,
        speed: Vec<Speed>,
        revocations: Revocations,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        releases: Vec<Release>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Release {
        /// [`ReleaseRecord::to_bytes`] as lowercase hex.
        record: String,
        signature: String,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields, tag = "kind", rename_all = "lowercase")]
    enum Proxy {
        Miner { hotkey: Hotkey, uid: Uid, coldkey: Coldkey, endpoint: String, policy: PolicyId },
        House { endpoint: String, policy: PolicyId },
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PolicyDoc {
        id: PolicyId,
        dev: bool,
        /// Each entry is MRTD, RTMR0, RTMR1, RTMR2 as lowercase hex.
        os: Vec<[String; 4]>,
        images: Vec<String>,
        accept_out_of_date_for_secs: u32,
        reattest_every_secs: u32,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Excluded {
        /// A hotkey, or absent for the house.
        hotkey: Option<Hotkey>,
        provider: Provider,
        /// Absent: every model (the form before ADR 0028).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<Model>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rates {
        card: Card,
        provider_costs: Vec<Cost>,
    }

    /// A rate card as every snapshot reader since launch reads it. A cost-plus card is written
    /// with a zero `payout` (a posted card never has one) and its costs are `provider_costs`, so
    /// a proxy built before cost-plus still reads the snapshot byte for byte.
    ///
    /// A reference card (ADR 0027) carries its rate as `payout` and says so in `basis`, which no
    /// other card writes: a posted card's `provider_costs` may be non-empty too, so the shape alone
    /// cannot tell them apart. A reader built before `basis` refuses a snapshot that has one (the
    /// spelling is checked), so every reader ships before control publishes a reference card.
    #[derive(Serialize, Deserialize)]
    struct Card {
        version: RateVersion,
        model: Model,
        price: Rate<CustomerSide>,
        payout: Rate<MinerSide>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        basis: Option<Basis>,
    }

    /// How a card's `payout` is read when it is not a posted rate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Basis {
        Reference,
    }

    fn card_doc(card: &RateCard) -> Card {
        let (payout, basis) = match card.payout() {
            Payout::Posted(rate) => (*rate, None),
            Payout::CostPlus(_) => (Rate::ZERO, None),
            Payout::Reference { rate, .. } => (*rate, Some(Basis::Reference)),
        };
        debug_assert!(matches!(card.payout(), Payout::CostPlus(_)) == payout.is_zero());
        let (version, model, price) = (card.version(), card.model(), *card.price());
        Card { version, model, price, payout, basis }
    }

    fn card_from(
        card: Card,
        costs: &[(Provider, Rate<MinerSide>)],
    ) -> Result<RateCard, SnapshotError> {
        let built = match card.basis {
            Some(Basis::Reference) => {
                RateCard::reference(card.version, card.model, card.price, card.payout, costs)
            }
            None if card.payout.is_zero() => {
                RateCard::cost_plus(card.version, card.model, card.price, costs)
            }
            None => RateCard::new(card.version, card.model, card.price, card.payout),
        };
        built.map_err(|_| SnapshotError::Rates)
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cost {
        provider: Provider,
        cost: Rate<MinerSide>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Speed {
        hotkey: Hotkey,
        provider: Provider,
        /// Absent: every model (the form before ADR 0028).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<Model>,
        step: SpeedStep,
    }

    impl Excluded {
        fn into_exclusion(self) -> Exclusion {
            let proxy = self.hotkey.map_or(ProxyKey::House, ProxyKey::Miner);
            Exclusion { proxy, provider: self.provider, model: self.model }
        }
    }

    impl Speed {
        fn into_factor(self) -> SpeedFactor {
            let Self { hotkey, provider, model, step } = self;
            SpeedFactor { hotkey, provider, model, step }
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Revocations {
        /// [`RevocationList::to_bytes`] as lowercase hex.
        list: String,
        signature: String,
    }

    impl From<&Snapshot> for Doc {
        fn from(s: &Snapshot) -> Self {
            Self {
                version: s.version,
                issued_at: s.issued_at,
                proxies: s.proxies.iter().map(proxy_doc).collect(),
                policies: s.policies.iter().map(policy_doc).collect(),
                whitelist: s.whitelist.clone(),
                excluded: s
                    .excluded
                    .iter()
                    .map(|e| Excluded {
                        hotkey: match e.proxy {
                            ProxyKey::Miner(hotkey) => Some(hotkey),
                            ProxyKey::House => None,
                        },
                        provider: e.provider,
                        model: e.model,
                    })
                    .collect(),
                rates: s
                    .rates
                    .iter()
                    .map(|r| Rates {
                        card: card_doc(&r.card),
                        provider_costs: r
                            .provider_costs
                            .iter()
                            .map(|&(provider, cost)| Cost { provider, cost })
                            .collect(),
                    })
                    .collect(),
                speed: s
                    .speed
                    .iter()
                    .map(|f| Speed {
                        hotkey: f.hotkey,
                        provider: f.provider,
                        model: f.model,
                        step: f.step,
                    })
                    .collect(),
                revocations: Revocations {
                    list: hex(&s.revocations.list.to_bytes()),
                    signature: hex(&s.revocations.signature),
                },
                releases: s
                    .releases
                    .iter()
                    .map(|r| Release {
                        record: hex(&r.record.to_bytes()),
                        signature: hex(&r.signature),
                    })
                    .collect(),
            }
        }
    }

    fn proxy_doc(p: &ProxyEntry) -> Proxy {
        match p {
            ProxyEntry::Miner { hotkey, uid, coldkey, endpoint, policy } => Proxy::Miner {
                hotkey: *hotkey,
                uid: *uid,
                coldkey: *coldkey,
                endpoint: endpoint.as_str().to_owned(),
                policy: *policy,
            },
            ProxyEntry::House { endpoint, policy } => {
                Proxy::House { endpoint: endpoint.as_str().to_owned(), policy: *policy }
            }
        }
    }

    fn policy_doc(p: &Policy) -> PolicyDoc {
        PolicyDoc {
            id: p.id,
            dev: p.dev,
            os: p
                .os
                .iter()
                .map(|o| [o.mrtd, o.rtmr0, o.rtmr1, o.rtmr2].map(|m| hex(&m.0)))
                .collect(),
            images: p.images.iter().map(|i| hex(i)).collect(),
            accept_out_of_date_for_secs: p.accept_out_of_date_for_secs,
            reattest_every_secs: p.reattest_every_secs,
        }
    }

    impl Doc {
        pub(super) fn into_snapshot(self) -> Result<Snapshot, SnapshotError> {
            let proxies = self
                .proxies
                .into_iter()
                .map(|p| match p {
                    Proxy::Miner { hotkey, uid, coldkey, endpoint, policy } => {
                        Ok(ProxyEntry::Miner {
                            hotkey,
                            uid,
                            coldkey,
                            endpoint: Endpoint::new(&endpoint)?,
                            policy,
                        })
                    }
                    Proxy::House { endpoint, policy } => {
                        Ok(ProxyEntry::House { endpoint: Endpoint::new(&endpoint)?, policy })
                    }
                })
                .collect::<Result<_, SnapshotError>>()?;
            let policies = self.policies.into_iter().map(policy_from).collect::<Result<_, _>>()?;
            let list = RevocationList::from_bytes(
                &unhex_vec(&self.revocations.list).ok_or(SnapshotError::Hex)?,
            )
            .map_err(|_| SnapshotError::Revocations)?;
            Ok(Snapshot {
                version: self.version,
                issued_at: self.issued_at,
                proxies,
                policies,
                whitelist: self.whitelist,
                excluded: self.excluded.into_iter().map(Excluded::into_exclusion).collect(),
                rates: self
                    .rates
                    .into_iter()
                    .map(|r| {
                        let provider_costs: Vec<_> =
                            r.provider_costs.into_iter().map(|c| (c.provider, c.cost)).collect();
                        Ok(RateEntry { card: card_from(r.card, &provider_costs)?, provider_costs })
                    })
                    .collect::<Result<_, SnapshotError>>()?,
                speed: self.speed.into_iter().map(Speed::into_factor).collect(),
                revocations: SignedRevocations {
                    list,
                    signature: unhex(&self.revocations.signature).ok_or(SnapshotError::Hex)?,
                },
                releases: self
                    .releases
                    .into_iter()
                    .map(|r| {
                        let bytes = unhex_vec(&r.record).ok_or(SnapshotError::Hex)?;
                        let record = ReleaseRecord::from_bytes(&bytes)
                            .map_err(|_| SnapshotError::Release)?;
                        let signature = unhex(&r.signature).ok_or(SnapshotError::Hex)?;
                        Ok(SignedRelease { record, signature })
                    })
                    .collect::<Result<_, SnapshotError>>()?,
            })
        }
    }

    fn policy_from(p: PolicyDoc) -> Result<Policy, SnapshotError> {
        let m = |s: &String| unhex::<48>(s).map(Measurement).ok_or(SnapshotError::Hex);
        let os = p
            .os
            .iter()
            .map(|[mrtd, r0, r1, r2]| {
                Ok(OsMeasurements { mrtd: m(mrtd)?, rtmr0: m(r0)?, rtmr1: m(r1)?, rtmr2: m(r2)? })
            })
            .collect::<Result<_, SnapshotError>>()?;
        let images = p
            .images
            .iter()
            .map(|i| unhex::<32>(i).ok_or(SnapshotError::Hex))
            .collect::<Result<_, _>>()?;
        Ok(Policy {
            id: p.id,
            dev: p.dev,
            os,
            images,
            accept_out_of_date_for_secs: p.accept_out_of_date_for_secs,
            reattest_every_secs: p.reattest_every_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::Measurement;
    use crate::ids::RateVersion;
    use crate::trust::RevocationList;
    use crate::units::PerToken;

    fn hotkey(b: u8) -> Hotkey {
        Hotkey::from_public_key([b; 32])
    }

    fn parts() -> SnapshotParts {
        let m = Measurement([7; 48]);
        let card = RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3, cached: 1, completion: 12 }).unwrap(),
            Rate::new(PerToken { prompt: 2, cached: 1, completion: 10 }).unwrap(),
        )
        .unwrap();
        let cost = Rate::new(PerToken { prompt: 1, cached: 1, completion: 5 }).unwrap();
        SnapshotParts {
            version: 9,
            issued_at: UnixSecs::new(1_764_000_000),
            proxies: vec![
                ProxyEntry::House {
                    endpoint: Endpoint::new("https://house.local:8443").unwrap(),
                    policy: PolicyId::new(1),
                },
                ProxyEntry::Miner {
                    hotkey: hotkey(2),
                    uid: Uid::new(7),
                    coldkey: Coldkey::from_public_key([3; 32]),
                    endpoint: Endpoint::new("https://m1.local:8443").unwrap(),
                    policy: PolicyId::new(1),
                },
            ],
            policies: vec![Policy {
                id: PolicyId::new(1),
                dev: true,
                os: vec![OsMeasurements { mrtd: m, rtmr0: m, rtmr1: m, rtmr2: m }],
                images: vec![[5; 32], [4; 32]],
                accept_out_of_date_for_secs: 0,
                reattest_every_secs: 300,
            }],
            whitelist: vec![WhitelistRow {
                provider: Provider::Surplus,
                model: Model::DeepSeekV41Flash,
                mode: ServingMode::ThinkingOff,
                body_limit_bytes: 10_000_000,
                output_floor: 16,
                context_tokens: None,
                lacks: Lacks::NONE,
            }],
            excluded: vec![
                Exclusion {
                    proxy: ProxyKey::Miner(hotkey(2)),
                    provider: Provider::Surplus,
                    model: None,
                },
                Exclusion { proxy: ProxyKey::House, provider: Provider::DeepInfra, model: None },
            ],
            rates: vec![RateEntry {
                card,
                provider_costs: vec![(Provider::Surplus, cost), (Provider::DeepInfra, cost)],
            }],
            speed: vec![SpeedFactor {
                hotkey: hotkey(2),
                provider: Provider::Surplus,
                model: None,
                step: SpeedStep::OneAndQuarter,
            }],
            revocations: SignedRevocations {
                list: RevocationList::new(3, vec![[8; 32]]).unwrap(),
                signature: [6; 64],
            },
        }
    }

    #[test]
    fn a_full_fleet_measured_on_every_provider_fits_one_snapshot_and_more_is_refused_when_built() {
        let mut p = parts();
        let key = |i: usize| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            Hotkey::from_public_key(k)
        };
        let long =
            |i: usize| format!("https://{i:04}{}.ex:8443", "m".repeat(ENDPOINT_BYTES_MAX - 21));
        p.proxies = (0..PROXIES_MAX)
            .map(|i| ProxyEntry::Miner {
                hotkey: key(i),
                uid: Uid::new(u16::try_from(i).unwrap()),
                coldkey: Coldkey::from_public_key([3; 32]),
                endpoint: Endpoint::new(&long(i)).unwrap(),
                policy: PolicyId::new(1),
            })
            .collect();
        p.excluded.clear();
        p.speed = (0..PROXIES_MAX)
            .flat_map(|i| {
                Provider::ALL[..crate::ids::PROVIDERS_SERVED_MAX].iter().flat_map(
                    move |&provider| {
                        Model::ALL.map(|model| SpeedFactor {
                            hotkey: key(i),
                            provider,
                            model: Some(model),
                            step: SpeedStep::OneAndQuarter,
                        })
                    },
                )
            })
            .collect();
        assert_eq!(p.speed.len(), SPEED_MAX);
        let bytes = Snapshot::new(p.clone()).unwrap().to_bytes();
        assert!(bytes.len() <= SNAPSHOT_BYTES_MAX, "{} bytes", bytes.len());
        assert!(
            bytes.len() > SNAPSHOT_BYTES_MAX * 3 / 4,
            "the limit is not loose: {}",
            bytes.len()
        );
        // Every exclusion on top: over the bytes limit, refused when built, as when read.
        p.excluded = (0..EXCLUDED_MAX)
            .map(|i| Exclusion {
                proxy: ProxyKey::Miner(key(i % PROXIES_MAX)),
                provider: Provider::ALL[i / PROXIES_MAX],
                model: Some(Model::KimiK31Pro),
            })
            .collect();
        assert_eq!(Snapshot::new(p), Err(SnapshotError::TooLarge));
    }

    #[test]
    fn a_snapshot_round_trips_through_its_one_spelling() {
        let s = Snapshot::new(parts()).unwrap();
        let bytes = s.to_bytes();
        assert_eq!(Snapshot::parse(&bytes), Ok(s.clone()));
        assert!(s.is_excluded(ProxyKey::House, Provider::DeepInfra, Model::KimiK31Pro));
        assert!(!s.is_excluded(ProxyKey::House, Provider::Surplus, Model::DeepSeekV41Flash));
        assert_eq!(
            s.policy(PolicyId::new(1)).map(|p| p.images.clone()),
            Some(vec![[4; 32], [5; 32]])
        );
    }

    #[test]
    fn a_snapshot_without_per_model_facts_is_spelled_as_before_and_one_with_them_round_trips() {
        // Readers built before ADR 0028 refuse unknown fields: until control switches, the
        // snapshot it publishes has none of the new keys.
        let text = String::from_utf8(Snapshot::new(parts()).unwrap().to_bytes()).unwrap();
        for key in [r#""model":"moonshot"#, "lacks", "context_tokens"] {
            assert!(!text.contains(key), "{key} in {text}");
        }
        assert_eq!(text.matches(r#""model":"#).count(), 2, "the whitelist row and the card only");
        let mut p = parts();
        p.whitelist[0].context_tokens = Some(327_680);
        p.whitelist[0].lacks = Lacks { images: true, ..Lacks::NONE };
        p.excluded = vec![Exclusion {
            proxy: ProxyKey::House,
            provider: Provider::Surplus,
            model: Some(Model::Qwen38_27b),
        }];
        p.speed[0].model = Some(Model::KimiK31Pro);
        let s = Snapshot::new(p).unwrap();
        assert_eq!(Snapshot::parse(&s.to_bytes()), Ok(s.clone()));
        assert!(s.is_excluded(ProxyKey::House, Provider::Surplus, Model::Qwen38_27b));
        assert!(!s.is_excluded(ProxyKey::House, Provider::Surplus, Model::KimiK31Pro));
    }

    fn cost_plus(costs: &[(Provider, Rate<MinerSide>)]) -> SnapshotParts {
        let mut p = parts();
        let price = Rate::new(PerToken { prompt: 3, cached: 1, completion: 12 }).unwrap();
        let card = RateCard::cost_plus(RateVersion::new(2), Model::DeepSeekV41Flash, price, costs)
            .unwrap();
        p.rates = vec![RateEntry { card, provider_costs: costs.to_vec() }];
        p
    }

    #[test]
    fn a_cost_plus_card_travels_as_a_zero_payout_that_older_readers_accept() {
        let cost = Rate::new(PerToken { prompt: 1, cached: 1, completion: 5 }).unwrap();
        let s = Snapshot::new(cost_plus(&[(Provider::Surplus, cost)])).unwrap();
        let bytes = s.to_bytes();
        assert_eq!(Snapshot::parse(&bytes), Ok(s.clone()));
        // The card's spelling is the launch spelling: version, model, price and a payout that is
        // at most the price (zero), so a proxy built before cost-plus reads it byte for byte.
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(r#""payout":{"prompt":0,"cached":0,"completion":0}}"#), "{text}");
        assert!(matches!(s.rates()[0].card.payout(), Payout::CostPlus(_)));
    }

    #[test]
    fn a_reference_card_says_so_and_a_posted_card_with_costs_stays_posted() {
        let cost = Rate::new(PerToken { prompt: 1, cached: 1, completion: 5 }).unwrap();
        let price = Rate::new(PerToken { prompt: 30, cached: 6, completion: 120 }).unwrap();
        let rate = Rate::new(PerToken { prompt: 15, cached: 5, completion: 70 }).unwrap();
        let (v, m) = (RateVersion::new(3), Model::DeepSeekV41Flash);
        let mut p = parts();
        let card = RateCard::reference(v, m, price, rate, &[(Provider::Surplus, cost)]).unwrap();
        p.rates = vec![RateEntry { card, provider_costs: vec![(Provider::Surplus, cost)] }];
        let s = Snapshot::new(p).unwrap();
        let bytes = s.to_bytes();
        assert_eq!(Snapshot::parse(&bytes), Ok(s.clone()));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(r#""basis":"reference""#), "{text}");
        assert!(matches!(s.rates()[0].card.payout(), Payout::Reference { .. }));
        // A posted card stored with provider costs (the launch card) is still posted, spelled as
        // before: no `basis`.
        let mut p = parts();
        let posted = RateCard::new(v, m, price, rate).unwrap();
        p.rates = vec![RateEntry { card: posted, provider_costs: vec![(Provider::Surplus, cost)] }];
        let s = Snapshot::new(p).unwrap();
        let text = String::from_utf8(s.to_bytes()).unwrap();
        assert!(!text.contains("basis"), "{text}");
        assert!(matches!(s.rates()[0].card.payout(), Payout::Posted(_)));
        // A reference card that misses a whitelisted provider's cost is refused, as cost-plus is.
        let mut p = parts();
        let short = RateCard::reference(v, m, price, rate, &[(Provider::DeepInfra, cost)]).unwrap();
        p.rates =
            vec![RateEntry { card: short, provider_costs: vec![(Provider::DeepInfra, cost)] }];
        assert_eq!(Snapshot::new(p), Err(SnapshotError::Rates));
    }

    #[test]
    fn a_cost_plus_card_must_price_every_whitelisted_provider_and_match_its_costs() {
        let cost = Rate::new(PerToken { prompt: 1, cached: 1, completion: 5 }).unwrap();
        // The whitelist carries Surplus; a card costing only DeepInfra cannot pay its miners.
        let missing = cost_plus(&[(Provider::DeepInfra, cost)]);
        assert_eq!(Snapshot::new(missing), Err(SnapshotError::Rates));
        let mut differ = cost_plus(&[(Provider::Surplus, cost)]);
        differ.rates[0].provider_costs.push((Provider::DeepInfra, cost));
        assert_eq!(Snapshot::new(differ), Err(SnapshotError::Rates));
        // Only the newest card per model must price the whitelist: an older card stored before a
        // provider was whitelisted stays as it was, and a newer complete card repairs publication.
        let mut history = cost_plus(&[(Provider::Surplus, cost)]);
        let older = history.rates[0].card.with_version(RateVersion::new(1));
        let older_costs = vec![(Provider::DeepInfra, cost)];
        let older = RateCard::cost_plus(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            *older.price(),
            &older_costs,
        )
        .unwrap();
        history.rates.push(RateEntry { card: older, provider_costs: older_costs });
        assert!(Snapshot::new(history).is_ok());
    }

    #[test]
    fn release_records_ride_in_the_snapshot_and_change_nothing_when_absent() {
        use crate::release::{Component, ReleaseKind, ReleaseParts, ReleaseRecord, SignedRelease};
        let plain = Snapshot::new(parts()).unwrap();
        assert!(!String::from_utf8(plain.to_bytes()).unwrap().contains("releases"));
        let record = |version| {
            let r = ReleaseRecord::new(ReleaseParts {
                kind: ReleaseKind::Release,
                component: Component::Proxy,
                dev: false,
                version,
                git_rev: [1; 20],
                not_before: UnixSecs::new(0),
                artifact: [2; 32],
                compose: [3; 32],
                url: String::new(),
            })
            .unwrap();
            SignedRelease { record: r, signature: [9; 64] }
        };
        let with = plain.clone().with_releases(vec![record(2), record(1)]).unwrap();
        let bytes = with.to_bytes();
        let back = Snapshot::parse(&bytes).unwrap();
        assert_eq!(back.releases().iter().map(|r| r.record.version()).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(back, with);
        assert_eq!(
            plain.with_releases(vec![record(1), record(1)]),
            Err(SnapshotError::Order),
            "one record per (component, build, version, kind)"
        );
    }

    #[test]
    fn other_spellings_are_refused() {
        let bytes = Snapshot::new(parts()).unwrap().to_bytes();
        let text = String::from_utf8(bytes).unwrap();
        let spaced = text.replacen(',', ", ", 1);
        assert_eq!(Snapshot::parse(spaced.as_bytes()), Err(SnapshotError::NotCanonical));
        let extra = text.replacen('{', "{\"extra\":1,", 1);
        assert_eq!(Snapshot::parse(extra.as_bytes()), Err(SnapshotError::Malformed));
    }

    #[test]
    fn broken_snapshots_are_refused() {
        let mut p = parts();
        p.proxies.push(p.proxies[1].clone());
        assert_eq!(Snapshot::new(p).unwrap_err(), SnapshotError::Order);
        let mut p = parts();
        p.whitelist[0].body_limit_bytes = 0;
        assert_eq!(Snapshot::new(p).unwrap_err(), SnapshotError::Whitelist);
        let mut p = parts();
        p.proxies[0] = ProxyEntry::House {
            endpoint: Endpoint::new("https://x.local").unwrap(),
            policy: PolicyId::new(2),
        };
        assert_eq!(Snapshot::new(p).unwrap_err(), SnapshotError::UnknownPolicy);
        // Unsorted or repeated policies with proxies present: refused as out of order, never
        // looked up (the lookup assumes the order).
        let mut p = parts();
        p.policies.push(p.policies[0].clone());
        assert_eq!(Snapshot::new(p).unwrap_err(), SnapshotError::Order);
        let mut p = parts();
        p.policies.reverse();
        if p.policies.len() > 1 {
            assert_eq!(Snapshot::new(p).unwrap_err(), SnapshotError::Order);
        }
        assert_eq!(Endpoint::new("http://plain.local"), Err(SnapshotError::Endpoint));
        assert_eq!(Endpoint::new("https://user@host"), Err(SnapshotError::Endpoint));
        assert_eq!(Endpoint::new("https://a b"), Err(SnapshotError::Endpoint));
        // A usable authority: a host, and a port if any (Codex pass 3).
        for bad in [
            "https://?x",
            "https://host:bad",
            "https://host:+443",
            "https://host:0",
            "https://host:65536",
            "https://host:",
            "https://:443",
            "https://a..b",
            "https://host/p?q=1",
            "https://host#f",
            "https://",
        ] {
            assert_eq!(Endpoint::new(bad), Err(SnapshotError::Endpoint), "{bad}");
        }
        for good in ["https://h", "https://m1.local:8443", "https://10.0.0.1:443/v1"] {
            assert!(Endpoint::new(good).is_ok(), "{good}");
        }
    }
}
