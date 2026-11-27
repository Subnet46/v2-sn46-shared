//! From usage to weights.

use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::ids::{EpochId, Hotkey, Model, Netuid, RateVersion, Uid};
use crate::units::{Owed, Units};

/// How the subnet reaches consensus. It changes how a row is built and who may submit it
/// (experiment B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsensusMode {
    /// The chain rescales the row so its largest entry is 65,535 and pays `pool x w / sum(w)`,
    /// exact only while we carry the majority of validating stake. An empty row, or one older
    /// than about 14 epochs, pays stakers.
    Yuma,
    /// Only the stake leader's row counts, stored raw. An empty row pays every UID equally; a new
    /// leader's old row applies at once and never expires.
    Null,
}

/// One model's traffic for one miner in one epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLine {
    pub model: Model,
    pub rate: RateVersion,
    pub requests: u64,
    pub prompt: u64,
    pub cached: u64,
    pub completion: u64,
    pub owed: Owed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinerLine {
    pub hotkey: Hotkey,
    pub uid: Uid,
    /// Carried from earlier epochs. Claims below one weight step (about $0.001 per epoch) get
    /// weight 0 and wait here, as does whatever a short pool left unpaid (experiment C). Never
    /// negative: refunds are on us.
    pub balance_before: Owed,
    pub owed: Owed,
    pub claim: Owed,
    pub weight: u16,
    pub models: Vec<ModelLine>,
}

/// The emission available to miners for one epoch. From `PendingServerEmission` and the subnet's
/// emission vector, never from the old owner-cut formula (experiment B matched this to the rao).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PoolInputs", into = "PoolInputs")]
pub struct Pool {
    alpha_rao: u64,
    units_per_alpha: u64,
    value: Units,
}

/// The two inputs of a pool, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolInputs {
    pub alpha_rao: u64,
    pub units_per_alpha: u64,
}

const RAO_PER_ALPHA: u128 = 1_000_000_000;

/// The pool's value does not fit in 64 bits of units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("pool value overflows")]
pub struct PoolOverflow;

/// A pool read from outside is rebuilt from its two inputs, so its value can never disagree with
/// them (found by the payout hunt: the derive accepted any `value`).
impl TryFrom<PoolInputs> for Pool {
    type Error = PoolOverflow;
    fn try_from(inputs: PoolInputs) -> Result<Self, PoolOverflow> {
        Self::try_new(inputs)
    }
}

impl From<Pool> for PoolInputs {
    fn from(pool: Pool) -> Self {
        Self { alpha_rao: pool.alpha_rao, units_per_alpha: pool.units_per_alpha }
    }
}

impl Pool {
    /// The pool for inputs from outside (the chain, a stored summary). Refuses a value that does
    /// not fit: `new` would silently report less than the truth, and a row built from that pays
    /// too much per weight (found by the payout hunt).
    pub fn try_new(inputs: PoolInputs) -> Result<Self, PoolOverflow> {
        let product =
            u128::from(inputs.alpha_rao).saturating_mul(u128::from(inputs.units_per_alpha));
        let value = product.checked_div(RAO_PER_ALPHA).unwrap_or(0);
        if value > u128::from(u64::MAX) {
            return Err(PoolOverflow);
        }
        let pool = Self::new(inputs);
        debug_assert_eq!(u128::from(pool.value.get()), value);
        Ok(pool)
    }
    /// `value` is derived, so a summary can never carry a pool that disagrees with its own inputs.
    /// Saturates at the top of the range: for inputs that are not already known to fit, use
    /// `try_new`.
    pub fn new(inputs: PoolInputs) -> Self {
        let PoolInputs { alpha_rao, units_per_alpha } = inputs;
        // rao x (units per whole alpha) / (rao per alpha), rounded down: we never claim a fraction
        // we do not have.
        let product = u128::from(alpha_rao).saturating_mul(u128::from(units_per_alpha));
        let value = product.checked_div(RAO_PER_ALPHA).unwrap_or(0);
        let pool = Self {
            alpha_rao,
            units_per_alpha,
            value: Units::new(u64::try_from(value).unwrap_or(u64::MAX)),
        };
        debug_assert!(alpha_rao > 0 || pool.value == Units::ZERO);
        debug_assert!(units_per_alpha > 0 || pool.value == Units::ZERO);
        pool
    }
    pub const fn alpha_rao(&self) -> u64 {
        self.alpha_rao
    }
    pub const fn units_per_alpha(&self) -> u64 {
        self.units_per_alpha
    }
    pub const fn value(&self) -> Units {
        self.value
    }
}

/// What we publish per epoch: enough for someone who does not trust our arithmetic to recompute it.
/// An auditor can check every sum, that no line is owed more than rate x tokens, and that the row
/// follows from the claims and the pool. It cannot check that the requests happened or which model
/// ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSummary {
    pub epoch: EpochId,
    pub mode: ConsensusMode,
    /// SHA-256 of the previous summary's signed bytes, so balances form a chain. All zero for the
    /// first.
    pub previous: [u8; 32],
    pub pool: Pool,
    pub miners: Vec<MinerLine>,
    pub burn_weight: u16,
}

/// The total every row sums to.
pub const WEIGHT_SUM: u32 = 65_535;
/// Most payees one row carries.
pub const ROW_PAYEES_MAX: usize = 4_096;
crate::static_check!(WEIGHT_SUM == u16::MAX as u32, "one weight can carry the whole row");

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RowError {
    #[error("more entries than a row can carry")]
    TooManyEntries,
    #[error("a raw row must sum to 65,535")]
    Sum,
    #[error("a Yuma row must have 65,535 as its largest entry")]
    NotMaxUpscaled,
    #[error("a UID appears twice")]
    Duplicate,
    #[error("the burn UID is also a payee")]
    BurnIsPayee,
}

/// A row that can be submitted. It always sums to 65,535, so it is never empty or all-zero (an
/// empty row under null consensus pays every UID equally; under Yuma it pays stakers). With nothing
/// owed it is all burn, which is also the dead-man row.
///
/// How the weights are derived from claims (experiment C): round miner weights down, hand the
/// residue out by largest remainder but never past a claim, burn the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WeightRowWire", into = "WeightRowWire")]
pub struct WeightRow {
    entries: Vec<(Uid, u16)>,
    burn: (Uid, u16),
    shape: RowShape,
}

/// What makes a row valid depends on how the chain will read it (found by the payout hunt: a row
/// summing to 65,535 sent under Yuma is rescaled with rounding and paid 1,333 against a claim of
/// 1,000).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RowShape {
    /// Null consensus stores the row as sent: weights sum to exactly 65,535.
    SumsToFull,
    /// Yuma rescales a row so its largest entry is 65,535. A row is built already in that form, so
    /// the chain's rescale changes nothing: the largest entry (burn included) is exactly
    /// 65,535.
    MaxIsFull,
}

impl RowShape {
    pub const fn for_mode(mode: ConsensusMode) -> Self {
        match mode {
            ConsensusMode::Null => Self::SumsToFull,
            ConsensusMode::Yuma => Self::MaxIsFull,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WeightRowWire {
    entries: Vec<(Uid, u16)>,
    burn: (Uid, u16),
    shape: RowShape,
}

impl TryFrom<WeightRowWire> for WeightRow {
    type Error = RowError;
    fn try_from(wire: WeightRowWire) -> Result<Self, RowError> {
        Self::with_shape(wire.shape, wire.entries, wire.burn)
    }
}

impl From<WeightRow> for WeightRowWire {
    fn from(row: WeightRow) -> Self {
        Self { entries: row.entries, burn: row.burn, shape: row.shape }
    }
}

impl WeightRow {
    /// A row for null consensus: weights sum to 65,535.
    pub fn new(entries: Vec<(Uid, u16)>, burn: (Uid, u16)) -> Result<Self, RowError> {
        Self::with_shape(RowShape::SumsToFull, entries, burn)
    }

    /// A row in the shape the given consensus mode needs.
    pub fn for_mode(
        mode: ConsensusMode,
        entries: Vec<(Uid, u16)>,
        burn: (Uid, u16),
    ) -> Result<Self, RowError> {
        Self::with_shape(RowShape::for_mode(mode), entries, burn)
    }

    pub fn with_shape(
        shape: RowShape,
        mut entries: Vec<(Uid, u16)>,
        burn: (Uid, u16),
    ) -> Result<Self, RowError> {
        entries.retain(|(_, weight)| *weight > 0);
        if entries.len() > ROW_PAYEES_MAX {
            return Err(RowError::TooManyEntries);
        }
        entries.sort_unstable_by_key(|(uid, _)| *uid);
        let mut sum = u32::from(burn.1);
        let mut largest = burn.1;
        let mut previous: Option<Uid> = None;
        for (uid, weight) in &entries {
            if previous == Some(*uid) {
                return Err(RowError::Duplicate);
            }
            if *uid == burn.0 {
                return Err(RowError::BurnIsPayee);
            }
            sum = sum.saturating_add(u32::from(*weight));
            largest = largest.max(*weight);
            previous = Some(*uid);
        }
        match shape {
            RowShape::SumsToFull if sum != WEIGHT_SUM => return Err(RowError::Sum),
            RowShape::MaxIsFull if largest != u16::MAX => return Err(RowError::NotMaxUpscaled),
            RowShape::SumsToFull | RowShape::MaxIsFull => {}
        }
        let row = Self { entries, burn, shape };
        row.debug_check();
        Ok(row)
    }
    /// Pays nobody, burns the pool. Submitted when nothing is owed and when the signer cannot trust
    /// its inputs. One entry of 65,535 has both shapes; the row is labelled for `mode`.
    pub fn all_burn(mode: ConsensusMode, burn_uid: Uid) -> Self {
        let shape = RowShape::for_mode(mode);
        let row = Self { entries: Vec::new(), burn: (burn_uid, u16::MAX), shape };
        row.debug_check();
        row
    }
    /// The invariants every row holds, checked where a row is made and again where it is used.
    pub fn debug_check(&self) {
        let total: u32 = self.entries.iter().map(|(_, weight)| u32::from(*weight)).sum();
        let total = total.saturating_add(u32::from(self.burn.1));
        let largest =
            self.entries.iter().map(|(_, weight)| *weight).max().unwrap_or(0).max(self.burn.1);
        match self.shape {
            RowShape::SumsToFull => debug_assert_eq!(total, WEIGHT_SUM, "a raw row always sums"),
            RowShape::MaxIsFull => {
                debug_assert_eq!(largest, u16::MAX, "a Yuma row is already rescaled")
            }
        }
        debug_assert!(total > 0, "a row is never empty or all-zero");
        debug_assert!(self.entries.iter().all(|(_, weight)| *weight > 0), "no zero entries");
        debug_assert!(
            self.entries.iter().all(|(uid, _)| *uid != self.burn.0),
            "burn is not a payee"
        );
        debug_assert!(self.entries.is_sorted_by(|a, b| a.0 < b.0), "sorted, no duplicates");
        debug_assert!(self.entries.len() <= ROW_PAYEES_MAX, "more payees than a row carries");
    }
    pub const fn shape(&self) -> RowShape {
        self.shape
    }
    /// The consensus mode the row is shaped for.
    pub const fn mode(&self) -> ConsensusMode {
        match self.shape {
            RowShape::SumsToFull => ConsensusMode::Null,
            RowShape::MaxIsFull => ConsensusMode::Yuma,
        }
    }
    /// All weights, burn included. At most 65,535 x 4,097, so it fits.
    pub fn sum(&self) -> u32 {
        let miners = self.entries.iter().fold(0u32, |sum, (_, w)| sum.saturating_add((*w).into()));
        miners.saturating_add(u32::from(self.burn.1))
    }
    /// The largest weight, burn included.
    pub fn largest(&self) -> u16 {
        let miners = self.entries.iter().map(|(_, weight)| *weight).max().unwrap_or(0);
        miners.max(self.burn.1)
    }
    /// The weight of one UID: zero when it is not in the row. The burn UID has the burn weight.
    pub fn weight_of(&self, uid: Uid) -> u16 {
        if uid == self.burn.0 {
            return self.burn.1;
        }
        let found = self.entries.binary_search_by_key(&uid, |(entry, _)| *entry);
        found.ok().and_then(|at| self.entries.get(at)).map_or(0, |(_, weight)| *weight)
    }
    /// The row as `Weights[netuid, validator]` reads once it has landed: every non-zero entry,
    /// burn included, sorted by UID. An audit of a summary is not complete until the row it
    /// recomputed has been compared with this read from the chain: a summary with a paid line
    /// deleted can be consistent in itself (under Yuma the burn weight is 65,535 either way).
    pub fn stored(&self) -> Vec<(Uid, u16)> {
        let mut stored = self.entries.clone();
        if self.burn.1 > 0 {
            stored.push(self.burn);
            stored.sort_unstable_by_key(|(uid, _)| *uid);
        }
        debug_assert!(stored.is_sorted_by(|a, b| a.0 < b.0), "the burn UID is not a payee");
        debug_assert!(!stored.is_empty(), "never empty");
        stored
    }
    pub fn entries(&self) -> &[(Uid, u16)] {
        &self.entries
    }
    pub const fn burn(&self) -> (Uid, u16) {
        self.burn
    }
}

/// What must be true on chain before a row is submitted (experiment B). A failed check means: do
/// not submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreSubmitCheck {
    /// The row was built for the mode the chain is in now.
    ModeMatches,
    /// Our hotkey holds the permit; under Null it is the only holder.
    HoldsPermit,
    /// Under Yuma our share of validating stake is above one half; under Null the margin to the
    /// next stake.
    StakeMargin,
    /// Every UID is still the hotkey we mean to pay, and none belongs to the owner coldkey.
    PayeesUnchanged,
    /// The emission vector and emission rate are the ones the pool was computed with.
    PoolInputsUnchanged,
    /// Commit-reveal: the commit will reveal before the epoch ends; a missing reveal event is a
    /// failed submission.
    RevealWillLand,
    /// The last successful update is far younger than the activity cutoff.
    NotStale,
}

/// What the chain actually paid for serving, in alpha rao per hotkey. Settlement is against this,
/// never against what the row predicts. Stake dividends are not pay for serving and are not
/// included (under null consensus every staked UID receives them). A hotkey appears at most once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credited {
    pub epoch: EpochId,
    pub per_miner: Vec<(Hotkey, u64)>,
    pub burned_alpha_rao: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("chain unavailable")]
    Unavailable,
    #[error("pre-submit check failed: {0:?}")]
    Check(PreSubmitCheck),
    #[error("submission was not included or not revealed")]
    NotLanded,
}

/// The chain as the epoch job needs it.
pub trait Chain: Send + Sync {
    fn mode(
        &self,
        netuid: Netuid,
    ) -> impl Future<Output = Result<ConsensusMode, ChainError>> + Send;
    /// The epoch that just ended, from finalized blocks only.
    fn last_epoch(
        &self,
        netuid: Netuid,
    ) -> impl Future<Output = Result<EpochId, ChainError>> + Send;
    fn pool(&self, epoch: EpochId) -> impl Future<Output = Result<Pool, ChainError>> + Send;
    fn check(
        &self,
        row: &WeightRow,
        epoch: EpochId,
    ) -> impl Future<Output = Result<(), ChainError>> + Send;
    fn submit(
        &self,
        row: &WeightRow,
        epoch: EpochId,
    ) -> impl Future<Output = Result<(), ChainError>> + Send;
    fn credited(&self, epoch: EpochId)
    -> impl Future<Output = Result<Credited, ChainError>> + Send;
}

/// Proof that this process owns an epoch's job. The number fences late writers: a store accepts a
/// write only with the highest token it has seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochClaim {
    pub epoch: EpochId,
    pub token: u64,
}

/// Who may run the epoch job. One holder at a time across router instances. A second, independent
/// process re-submits the burn row if the holder goes silent, because Yuma does not fail closed
/// (experiment B).
pub trait EpochLease: Send + Sync {
    fn claim(&self, epoch: EpochId) -> impl Future<Output = Option<EpochClaim>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_always_sums_and_is_never_empty() {
        let u = Uid::new;
        assert_eq!(WeightRow::new(vec![], (u(0), 0)), Err(RowError::Sum));
        assert_eq!(WeightRow::new(vec![(u(1), 10)], (u(0), 10)), Err(RowError::Sum));
        assert_eq!(
            WeightRow::new(vec![(u(1), 5), (u(1), 5)], (u(0), 65_525)),
            Err(RowError::Duplicate)
        );
        assert_eq!(WeightRow::new(vec![(u(0), 5)], (u(0), 65_530)), Err(RowError::BurnIsPayee));
        let row = WeightRow::new(vec![(u(9), 100), (u(3), 0), (u(2), 35)], (u(0), 65_400)).unwrap();
        assert_eq!(row.entries(), &[(u(2), 35), (u(9), 100)], "sorted, zero weights dropped");
        assert_eq!(WeightRow::all_burn(ConsensusMode::Null, u(0)).burn(), (u(0), 65_535));
    }

    #[test]
    fn a_pool_cannot_disagree_with_its_inputs() {
        // 147.6 alpha at $0.4544
        assert_eq!(
            Pool::new(PoolInputs { alpha_rao: 147_600_000_000, units_per_alpha: 4_544_000_000 })
                .value()
                .to_string(),
            "$67.06944"
        );
    }
}
