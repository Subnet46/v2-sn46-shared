//! From usage to weights.

use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::ids::{EpochId, Hotkey, Model, Netuid, RateVersion, Uid};
use crate::units::{Owed, Tokens, Units};

/// How the subnet reaches consensus. It changes how a row is built and who may submit it
/// (experiment B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsensusMode {
    /// The chain rescales the row so its largest entry is 65,535 and pays `pool x w / sum(w)`,
    /// exact only while we carry the majority of validating stake. An empty row, or one older
    /// than about 14 epochs, pays stakers.
    Yuma,
    /// Only the stake leader's row counts, stored as sent and paid `pool x w / sum(w)`. An empty
    /// row pays every UID equally; a new leader's old row applies at once and never expires.
    Null,
}

/// One model's traffic for one miner in one epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelLine {
    pub model: Model,
    pub rate: RateVersion,
    pub requests: u64,
    /// Checked counts (T10): the audit prices them against the line's rate card.
    pub tokens: Tokens,
    pub owed: Owed,
}

/// Whether the row may pay a line. Recomputed from the metagraph by every audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    Payable,
    /// The hotkey holds no UID now. A row naming a UID nobody holds fails as a whole, and one
    /// naming a UID somebody else holds pays the wrong miner.
    Deregistered,
    /// The chain burns what this hotkey earns.
    OwnerColdkey,
    /// The line's UID is where the burn goes.
    BurnUid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinerLine {
    pub hotkey: Hotkey,
    pub uid: Uid,
    pub standing: Standing,
    /// Carried from earlier epochs. Claims below one weight step (about $0.001 per epoch) get
    /// weight 0 and wait here, as does whatever a short pool left unpaid (experiment C). Never
    /// negative: refunds are on us.
    pub balance_before: Owed,
    pub owed: Owed,
    pub claim: Owed,
    pub weight: u16,
    pub models: Vec<ModelLine>,
}

/// Cash paid against a miner's carried balance between the previous epoch and this one. Built and
/// switched off (ADR 0003): until top-ups are on, the list is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopUp {
    pub hotkey: Hotkey,
    pub amount: Owed,
}

/// The ledger rows an epoch covers: `ledger_seq` in `(from_seq, to_seq]` (P0 §5). The next epoch
/// starts where this one ended, so no row is skipped or counted twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watermarks {
    from_seq: u64,
    to_seq: u64,
}

impl Watermarks {
    /// `None` when the range runs backwards. An empty range (`from == to`) is an epoch with no
    /// settled work.
    pub const fn new(from_seq: u64, to_seq: u64) -> Option<Self> {
        if from_seq <= to_seq { Some(Self { from_seq, to_seq }) } else { None }
    }
    pub const fn from_seq(&self) -> u64 {
        self.from_seq
    }
    pub const fn to_seq(&self) -> u64 {
        self.to_seq
    }
    /// The range that comes right after this one.
    pub const fn follows(&self, previous: &Self) -> bool {
        self.from_seq == previous.to_seq
    }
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
///
/// Its bytes are canonical JSON ([`EpochSummary::to_bytes`], [`EpochSummary::parse`]): fields in
/// declaration order, lines ascending by (UID, hotkey), model lines by (model, rate version),
/// top-ups by hotkey, no maps, every 64-bit amount a decimal string. The hash chain over summaries
/// is a SHA-256 of those bytes.
///
/// There are two spellings, told apart by the `work` field alone. A summary signed before work
/// sets were recorded has none, and is written without the field: exactly the bytes it was signed
/// with, so its hash, its signature and the auditor's verdict over it hold for ever. Every summary
/// since carries it, right after the watermarks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSummary {
    /// The epoch whose work this pays for (by watermark).
    pub claim_epoch: EpochId,
    /// The epoch during which the row is submitted: the one right after (C4).
    pub pay_epoch: EpochId,
    pub mode: ConsensusMode,
    /// SHA-256 of the previous summary's bytes, so balances form a chain. All zero for the first.
    pub previous: [u8; 32],
    pub watermarks: Watermarks,
    /// SHA-256 of the work set the close read: the settlements in `(from_seq, to_seq]` as the
    /// ledger endpoint recorded them at the boundary (ADR 0026). Validators closing one range
    /// agree on it, so another hash shows a validator was fed other inputs. `None` only in a
    /// summary signed before work sets were recorded; whether an epoch's summary must have one
    /// is the audit's to say, from whether the epoch has a recorded work set.
    pub work: Option<[u8; 32]>,
    pub pool: Pool,
    pub burn_uid: Uid,
    pub burn_weight: u16,
    pub top_ups: Vec<TopUp>,
    pub miners: Vec<MinerLine>,
}

/// Most lines one summary carries, and most model lines per line.
pub const SUMMARY_LINES_MAX: usize = 16_384;
pub const SUMMARY_MODEL_LINES_MAX: usize = 64;
/// Largest summary document, in bytes.
pub const SUMMARY_BYTES_MAX: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SummaryBytesError {
    #[error("larger than {SUMMARY_BYTES_MAX} bytes")]
    TooLarge,
    #[error("not a summary document")]
    Malformed,
    #[error("the pay epoch does not follow the claim epoch")]
    PayEpoch,
    #[error("the watermarks run backwards")]
    Watermarks,
    #[error("more lines than a summary carries")]
    TooMany,
    #[error("lines, model lines or top-ups are out of order or repeat a key")]
    Order,
    #[error("the bytes are not the canonical spelling")]
    NotCanonical,
}

impl EpochSummary {
    /// The canonical bytes: what is hashed, signed and stored.
    pub fn to_bytes(&self) -> Vec<u8> {
        let bytes = serde_json::to_vec(&summary_wire::Doc::from(self)).unwrap_or_default();
        debug_assert!(!bytes.is_empty(), "a summary always serialises");
        bytes
    }

    /// Strict: unknown fields, broken order, a pay epoch that does not follow, backwards
    /// watermarks and any non-canonical spelling are refused. The sums are the audit's to check.
    pub fn parse(bytes: &[u8]) -> Result<Self, SummaryBytesError> {
        if bytes.len() > SUMMARY_BYTES_MAX {
            return Err(SummaryBytesError::TooLarge);
        }
        let doc: summary_wire::Doc =
            serde_json::from_slice(bytes).map_err(|_| SummaryBytesError::Malformed)?;
        let summary = doc.into_summary()?;
        summary.check_shape()?;
        if summary.to_bytes() != bytes {
            return Err(SummaryBytesError::NotCanonical);
        }
        debug_assert!(summary.miners.len() <= SUMMARY_LINES_MAX);
        Ok(summary)
    }

    /// The structure every summary has, whoever built it.
    pub fn check_shape(&self) -> Result<(), SummaryBytesError> {
        if !self.pay_epoch.immediately_follows(&self.claim_epoch) {
            return Err(SummaryBytesError::PayEpoch);
        }
        if self.miners.len() > SUMMARY_LINES_MAX
            || self.top_ups.len() > SUMMARY_LINES_MAX
            || self.miners.iter().any(|m| m.models.len() > SUMMARY_MODEL_LINES_MAX)
        {
            return Err(SummaryBytesError::TooMany);
        }
        let lines = self.miners.windows(2).all(|w| match w {
            [a, b] => (a.uid, a.hotkey) < (b.uid, b.hotkey),
            _ => true,
        });
        let models = self.miners.iter().all(|m| {
            m.models.windows(2).all(|w| match w {
                [a, b] => (a.model, a.rate) < (b.model, b.rate),
                _ => true,
            })
        });
        let top_ups = self.top_ups.windows(2).all(|w| match w {
            [a, b] => a.hotkey < b.hotkey,
            _ => true,
        });
        let mut hotkeys: Vec<Hotkey> = self.miners.iter().map(|m| m.hotkey).collect();
        hotkeys.sort_unstable();
        let unique = hotkeys.windows(2).all(|w| w.first() != w.last());
        debug_assert_eq!(hotkeys.len(), self.miners.len());
        if lines && models && top_ups && unique { Ok(()) } else { Err(SummaryBytesError::Order) }
    }
}

/// The summary's JSON shape. Private: the only way in or out is through [`EpochSummary`].
mod summary_wire {
    use serde::{Deserialize, Serialize};

    use super::{
        ConsensusMode, EpochSummary, MinerLine, ModelLine, Pool, PoolInputs, Standing,
        SummaryBytesError, TopUp, Watermarks,
    };
    use crate::hex::{hex, unhex};
    use crate::ids::{EpochId, Hotkey, Model, RateVersion, Uid};
    use crate::units::{Owed, TokenCounts, Tokens, Units};

    /// A 64-bit number as a decimal string: canonical (no sign, no leading zero) and safe for any
    /// JSON reader.
    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Dec(String);

    impl Dec {
        fn of(n: u64) -> Self {
            Self(n.to_string())
        }
        fn get(&self) -> Result<u64, SummaryBytesError> {
            let canonical = self.0 == "0" || (!self.0.starts_with('0') && !self.0.is_empty());
            let digits = self.0.bytes().all(|b| b.is_ascii_digit());
            if !canonical || !digits {
                return Err(SummaryBytesError::Malformed);
            }
            self.0.parse().map_err(|_| SummaryBytesError::Malformed)
        }
        fn owed(&self) -> Result<Owed, SummaryBytesError> {
            self.get().map(|n| Owed::new(Units::new(n)))
        }
    }

    fn dec_owed(o: Owed) -> Dec {
        Dec::of(o.units().get())
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Doc {
        claim_epoch: EpochId,
        pay_epoch: EpochId,
        mode: ConsensusMode,
        previous: String,
        from_seq: Dec,
        to_seq: Dec,
        /// Left out, never `null`, when the summary has none: the spelling from before the field
        /// existed, which stored summaries keep.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        work: Option<String>,
        alpha_rao: Dec,
        units_per_alpha: Dec,
        burn_uid: Uid,
        burn_weight: u16,
        top_ups: Vec<TopUpDoc>,
        miners: Vec<LineDoc>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TopUpDoc {
        hotkey: Hotkey,
        amount: Dec,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LineDoc {
        hotkey: Hotkey,
        uid: Uid,
        standing: Standing,
        balance_before: Dec,
        owed: Dec,
        claim: Dec,
        weight: u16,
        models: Vec<ModelDoc>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ModelDoc {
        model: Model,
        rate: RateVersion,
        requests: Dec,
        prompt: Dec,
        cached: Dec,
        completion: Dec,
        reasoning: Dec,
        owed: Dec,
    }

    impl From<&EpochSummary> for Doc {
        fn from(s: &EpochSummary) -> Self {
            Self {
                claim_epoch: s.claim_epoch,
                pay_epoch: s.pay_epoch,
                mode: s.mode,
                previous: hex(&s.previous),
                from_seq: Dec::of(s.watermarks.from_seq()),
                to_seq: Dec::of(s.watermarks.to_seq()),
                work: s.work.as_ref().map(|work| hex(work)),
                alpha_rao: Dec::of(s.pool.alpha_rao()),
                units_per_alpha: Dec::of(s.pool.units_per_alpha()),
                burn_uid: s.burn_uid,
                burn_weight: s.burn_weight,
                top_ups: s
                    .top_ups
                    .iter()
                    .map(|t| TopUpDoc { hotkey: t.hotkey, amount: dec_owed(t.amount) })
                    .collect(),
                miners: s.miners.iter().map(line_doc).collect(),
            }
        }
    }

    fn line_doc(m: &MinerLine) -> LineDoc {
        LineDoc {
            hotkey: m.hotkey,
            uid: m.uid,
            standing: m.standing,
            balance_before: dec_owed(m.balance_before),
            owed: dec_owed(m.owed),
            claim: dec_owed(m.claim),
            weight: m.weight,
            models: m.models.iter().map(model_doc).collect(),
        }
    }

    fn model_doc(l: &ModelLine) -> ModelDoc {
        let t = TokenCounts::from(l.tokens);
        ModelDoc {
            model: l.model,
            rate: l.rate,
            requests: Dec::of(l.requests),
            prompt: Dec::of(t.prompt),
            cached: Dec::of(t.cached),
            completion: Dec::of(t.completion),
            reasoning: Dec::of(t.reasoning),
            owed: dec_owed(l.owed),
        }
    }

    impl Doc {
        pub(super) fn into_summary(self) -> Result<EpochSummary, SummaryBytesError> {
            let watermarks = Watermarks::new(self.from_seq.get()?, self.to_seq.get()?)
                .ok_or(SummaryBytesError::Watermarks)?;
            let inputs = PoolInputs {
                alpha_rao: self.alpha_rao.get()?,
                units_per_alpha: self.units_per_alpha.get()?,
            };
            let top_ups = self
                .top_ups
                .iter()
                .map(|t| Ok(TopUp { hotkey: t.hotkey, amount: t.amount.owed()? }))
                .collect::<Result<_, SummaryBytesError>>()?;
            let work =
                self.work.as_deref().map(unhex).map(|w| w.ok_or(SummaryBytesError::Malformed));
            Ok(EpochSummary {
                claim_epoch: self.claim_epoch,
                pay_epoch: self.pay_epoch,
                mode: self.mode,
                previous: unhex(&self.previous).ok_or(SummaryBytesError::Malformed)?,
                watermarks,
                work: work.transpose()?,
                pool: Pool::try_new(inputs).map_err(|_| SummaryBytesError::Malformed)?,
                burn_uid: self.burn_uid,
                burn_weight: self.burn_weight,
                top_ups,
                miners: self.miners.iter().map(line_from).collect::<Result<_, _>>()?,
            })
        }
    }

    fn line_from(l: &LineDoc) -> Result<MinerLine, SummaryBytesError> {
        Ok(MinerLine {
            hotkey: l.hotkey,
            uid: l.uid,
            standing: l.standing,
            balance_before: l.balance_before.owed()?,
            owed: l.owed.owed()?,
            claim: l.claim.owed()?,
            weight: l.weight,
            models: l.models.iter().map(model_from).collect::<Result<_, _>>()?,
        })
    }

    fn model_from(m: &ModelDoc) -> Result<ModelLine, SummaryBytesError> {
        let counts = TokenCounts {
            prompt: m.prompt.get()?,
            cached: m.cached.get()?,
            completion: m.completion.get()?,
            reasoning: m.reasoning.get()?,
        };
        Ok(ModelLine {
            model: m.model,
            rate: m.rate,
            requests: m.requests.get()?,
            tokens: Tokens::new(counts).map_err(|_| SummaryBytesError::Malformed)?,
            owed: m.owed.owed()?,
        })
    }
}

/// The largest entry of every row: the chain's weight scale.
pub const WEIGHT_TOP: u16 = u16::MAX;
/// Most payees one row carries.
pub const ROW_PAYEES_MAX: usize = 4_096;
crate::static_check!(WEIGHT_TOP == u16::MAX, "a weight is one u16");

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RowError {
    #[error("more entries than a row can carry")]
    TooManyEntries,
    #[error("a row must have 65,535 as its largest entry")]
    NotMaxUpscaled,
    #[error("a UID appears twice")]
    Duplicate,
    #[error("the burn UID is also a payee")]
    BurnIsPayee,
}

/// A row that can be submitted, in either consensus mode. Its largest entry, burn included, is
/// exactly 65,535, so it is never empty or all-zero (an empty row under null consensus pays every
/// UID equally; under Yuma it pays stakers). With nothing owed it is all burn, which is also the
/// dead-man row.
///
/// Why the largest entry and not the sum (decision P1, 27 Nov): Yuma rescales every row so its
/// largest entry is 65,535, so a row built in that form is stored unchanged (the payout hunt found
/// a row summing to 65,535 rescaled with rounding and paid 1,333 against a claim of 1,000). Null
/// stores the row as sent and pays `pool x w / sum(w)` either way; scaled up, the step of pay is
/// finer whenever miners and not the burn dominate the row. One shape for both modes.
///
/// How the weights are derived from claims (experiment C): round miner weights down, hand the
/// residue out by largest remainder but never past a claim, burn the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WeightRowWire", into = "WeightRowWire")]
pub struct WeightRow {
    entries: Vec<(Uid, u16)>,
    burn: (Uid, u16),
    mode: ConsensusMode,
}

#[derive(Serialize, Deserialize)]
struct WeightRowWire {
    entries: Vec<(Uid, u16)>,
    burn: (Uid, u16),
    mode: ConsensusMode,
}

impl TryFrom<WeightRowWire> for WeightRow {
    type Error = RowError;
    fn try_from(wire: WeightRowWire) -> Result<Self, RowError> {
        Self::for_mode(wire.mode, wire.entries, wire.burn)
    }
}

impl From<WeightRow> for WeightRowWire {
    fn from(row: WeightRow) -> Self {
        Self { entries: row.entries, burn: row.burn, mode: row.mode }
    }
}

impl WeightRow {
    /// A row for `mode`: entries sorted by UID with zero weights dropped, refused unless its
    /// largest entry (burn included) is 65,535.
    pub fn for_mode(
        mode: ConsensusMode,
        mut entries: Vec<(Uid, u16)>,
        burn: (Uid, u16),
    ) -> Result<Self, RowError> {
        entries.retain(|(_, weight)| *weight > 0);
        if entries.len() > ROW_PAYEES_MAX {
            return Err(RowError::TooManyEntries);
        }
        entries.sort_unstable_by_key(|(uid, _)| *uid);
        let mut largest = burn.1;
        let mut previous: Option<Uid> = None;
        for (uid, weight) in &entries {
            if previous == Some(*uid) {
                return Err(RowError::Duplicate);
            }
            if *uid == burn.0 {
                return Err(RowError::BurnIsPayee);
            }
            largest = largest.max(*weight);
            previous = Some(*uid);
        }
        if largest != u16::MAX {
            return Err(RowError::NotMaxUpscaled);
        }
        let row = Self { entries, burn, mode };
        row.debug_check();
        Ok(row)
    }
    /// Pays nobody, burns the pool. Submitted when nothing is owed and when the signer cannot trust
    /// its inputs.
    pub fn all_burn(mode: ConsensusMode, burn_uid: Uid) -> Self {
        let row = Self { entries: Vec::new(), burn: (burn_uid, u16::MAX), mode };
        row.debug_check();
        row
    }
    /// The invariants every row holds, checked where a row is made and again where it is used.
    pub fn debug_check(&self) {
        let largest =
            self.entries.iter().map(|(_, weight)| *weight).max().unwrap_or(0).max(self.burn.1);
        debug_assert_eq!(largest, u16::MAX, "a row is built in the shape the chain keeps");
        debug_assert!(self.entries.iter().all(|(_, weight)| *weight > 0), "no zero entries");
        debug_assert!(
            self.entries.iter().all(|(uid, _)| *uid != self.burn.0),
            "burn is not a payee"
        );
        debug_assert!(self.entries.is_sorted_by(|a, b| a.0 < b.0), "sorted, no duplicates");
        debug_assert!(self.entries.len() <= ROW_PAYEES_MAX, "more payees than a row carries");
    }
    /// The consensus mode the row was built for.
    pub const fn mode(&self) -> ConsensusMode {
        self.mode
    }
    /// All weights, burn included. At most 65,535 x 4,097, so it fits.
    pub fn sum(&self) -> u32 {
        let miners = self.entries.iter().fold(0u32, |sum, (_, w)| sum.saturating_add((*w).into()));
        miners.saturating_add(u32::from(self.burn.1))
    }
    /// The largest weight, burn included: always 65,535.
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
    /// deleted can be consistent in itself (the burn weight is 65,535 either way).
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

/// Alpha, in rao (10^-9 alpha): what the chain credits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AlphaRao(u64);

impl AlphaRao {
    pub const ZERO: Self = Self(0);
    pub const fn new(rao: u64) -> Self {
        Self(rao)
    }
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What the chain actually paid for serving, per hotkey. Settlement is against this, never
/// against what the row predicts. Stake dividends are not pay for serving and are not included
/// (under null consensus every staked UID receives them). A hotkey appears at most once (T8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credited {
    /// The epoch at whose end the chain paid: a summary's pay epoch, the one after the claim
    /// epoch whose work it paid for (C4). Settling matches credits to a claim through it.
    epoch: EpochId,
    /// Sorted by hotkey, no hotkey twice.
    per_miner: Vec<(Hotkey, AlphaRao)>,
    burned: AlphaRao,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CreditedError {
    #[error("more credits than a summary has lines")]
    TooMany,
    #[error("a hotkey is credited twice")]
    Duplicate,
}

impl Credited {
    pub fn new(
        epoch: EpochId,
        mut per_miner: Vec<(Hotkey, AlphaRao)>,
        burned: AlphaRao,
    ) -> Result<Self, CreditedError> {
        if per_miner.len() > SUMMARY_LINES_MAX {
            return Err(CreditedError::TooMany);
        }
        per_miner.sort_unstable_by_key(|(hotkey, _)| *hotkey);
        if per_miner.windows(2).any(|w| w.first().map(|a| a.0) == w.last().map(|b| b.0)) {
            return Err(CreditedError::Duplicate);
        }
        debug_assert!(per_miner.is_sorted_by(|a, b| a.0 < b.0));
        Ok(Self { epoch, per_miner, burned })
    }
    pub const fn epoch(&self) -> EpochId {
        self.epoch
    }
    pub fn per_miner(&self) -> &[(Hotkey, AlphaRao)] {
        &self.per_miner
    }
    pub const fn burned(&self) -> AlphaRao {
        self.burned
    }
    /// What one hotkey was credited: zero when it was not.
    pub fn of(&self, hotkey: &Hotkey) -> AlphaRao {
        debug_assert!(self.per_miner.is_sorted_by(|a, b| a.0 < b.0), "search needs order");
        let found = self.per_miner.binary_search_by_key(hotkey, |(h, _)| *h);
        found.ok().and_then(|at| self.per_miner.get(at)).map_or(AlphaRao::ZERO, |(_, r)| *r)
    }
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
    fn a_row_tops_out_at_65535_and_is_never_empty() {
        let u = Uid::new;
        for mode in [ConsensusMode::Null, ConsensusMode::Yuma] {
            assert_eq!(WeightRow::for_mode(mode, vec![], (u(0), 0)), Err(RowError::NotMaxUpscaled));
            let small = vec![(u(1), 10)];
            assert_eq!(WeightRow::for_mode(mode, small, (u(0), 10)), Err(RowError::NotMaxUpscaled));
            let twice = vec![(u(1), 5), (u(1), 5)];
            assert_eq!(WeightRow::for_mode(mode, twice, (u(0), 65_535)), Err(RowError::Duplicate));
            let burn = vec![(u(0), 5)];
            assert_eq!(WeightRow::for_mode(mode, burn, (u(0), 65_535)), Err(RowError::BurnIsPayee));
            let entries = vec![(u(9), 100), (u(3), 0), (u(2), 35)];
            let row = WeightRow::for_mode(mode, entries, (u(0), 65_535)).unwrap();
            assert_eq!(row.entries(), &[(u(2), 35), (u(9), 100)], "sorted, zero weights dropped");
            assert_eq!(row.mode(), mode);
            assert_eq!(WeightRow::all_burn(mode, u(0)).burn(), (u(0), 65_535));
        }
    }

    fn summary() -> EpochSummary {
        use crate::ids::{Block, Network};
        use crate::units::TokenCounts;
        let epoch = |start| {
            EpochId::new(
                Network::Local,
                Netuid::new(46),
                Block::new(start),
                Block::new(start + 359),
            )
            .unwrap()
        };
        let line = |uid: u16, key: u8| MinerLine {
            hotkey: Hotkey::from_public_key([key; 32]),
            uid: Uid::new(uid),
            standing: Standing::Payable,
            balance_before: Owed::new(Units::new(5)),
            owed: Owed::new(Units::new(u64::MAX - 5)),
            claim: Owed::new(Units::new(u64::MAX)),
            weight: 100,
            models: vec![ModelLine {
                model: Model::DeepSeekV41Flash,
                rate: RateVersion::new(1),
                requests: 3,
                tokens: Tokens::new(TokenCounts {
                    prompt: 10,
                    cached: 2,
                    completion: 7,
                    reasoning: 0,
                })
                .unwrap(),
                owed: Owed::new(Units::new(u64::MAX - 5)),
            }],
        };
        EpochSummary {
            claim_epoch: epoch(0),
            pay_epoch: epoch(360),
            mode: ConsensusMode::Yuma,
            previous: [0xab; 32],
            watermarks: Watermarks::new(10, 20).unwrap(),
            work: Some([0xcd; 32]),
            pool: Pool::new(PoolInputs {
                alpha_rao: 147_600_000_000,
                units_per_alpha: 4_544_000_000,
            }),
            burn_uid: Uid::new(0),
            burn_weight: 65_535,
            top_ups: vec![TopUp {
                hotkey: Hotkey::from_public_key([1; 32]),
                amount: Owed::new(Units::new(2)),
            }],
            miners: vec![line(1, 9), line(2, 3)],
        }
    }

    #[test]
    fn a_summary_round_trips_through_its_one_spelling() {
        let s = summary();
        let bytes = s.to_bytes();
        assert_eq!(EpochSummary::parse(&bytes), Ok(s));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\"claim\":\"18446744073709551615\""), "amounts are strings");
        let spaced = text.replacen(':', ": ", 1);
        assert_eq!(EpochSummary::parse(spaced.as_bytes()), Err(SummaryBytesError::NotCanonical));
        let padded = text.replacen("\"to_seq\":\"20\"", "\"to_seq\":\"020\"", 1);
        assert_eq!(EpochSummary::parse(padded.as_bytes()), Err(SummaryBytesError::Malformed));
        let extra = text.replacen('{', "{\"x\":1,", 1);
        assert_eq!(EpochSummary::parse(extra.as_bytes()), Err(SummaryBytesError::Malformed));
    }

    #[test]
    fn the_work_hash_is_spelled_one_way_and_left_out_when_there_is_none() {
        let s = summary();
        let text = String::from_utf8(s.to_bytes()).unwrap();
        let field = format!("\"to_seq\":\"20\",\"work\":\"{}\",\"alpha_rao\"", "cd".repeat(32));
        assert!(text.contains(&field), "hex, right after the watermarks: {text}");
        let parse = |text: &str| EpochSummary::parse(text.as_bytes());
        let short = text.replacen(&"cd".repeat(32), &"cd".repeat(31), 1);
        assert_eq!(parse(&short), Err(SummaryBytesError::Malformed));
        let upper = text.replacen(&"cd".repeat(32), &"CD".repeat(32), 1);
        assert_eq!(parse(&upper), Err(SummaryBytesError::Malformed));
        let twice = text.replacen(
            "\"alpha_rao\"",
            &format!("\"work\":\"{}\",\"alpha_rao\"", "cd".repeat(32)),
            1,
        );
        assert_eq!(parse(&twice), Err(SummaryBytesError::Malformed));
        let moved = text.replacen(&field, "\"to_seq\":\"20\",\"alpha_rao\"", 1).replacen(
            "\"burn_uid\"",
            &format!("\"work\":\"{}\",\"burn_uid\"", "cd".repeat(32)),
            1,
        );
        assert_eq!(parse(&moved), Err(SummaryBytesError::NotCanonical), "one place only");
        // Without the field it is the spelling from before work sets were recorded: another
        // document, with no work hash, never this one.
        let without = text.replacen(&field, "\"to_seq\":\"20\",\"alpha_rao\"", 1);
        let legacy = EpochSummary { work: None, ..s };
        assert_eq!(parse(&without), Ok(legacy.clone()));
        assert_eq!(legacy.to_bytes(), without.as_bytes());
        let null = text.replacen(&format!("\"{}\"", "cd".repeat(32)), "null", 1);
        assert_eq!(parse(&null), Err(SummaryBytesError::NotCanonical), "absent is never null");
    }

    #[test]
    fn a_summary_out_of_shape_is_refused() {
        let mut s = summary();
        s.miners.swap(0, 1);
        assert_eq!(EpochSummary::parse(&s.to_bytes()), Err(SummaryBytesError::Order));
        let mut s = summary();
        s.pay_epoch = s.claim_epoch;
        assert_eq!(EpochSummary::parse(&s.to_bytes()), Err(SummaryBytesError::PayEpoch));
        // Paid two epochs later, one skipped: refused too (N is paid in N+1).
        let mut s = summary();
        let next = s.pay_epoch;
        s.pay_epoch = EpochId::new(
            next.network(),
            next.netuid(),
            crate::ids::Block::new(next.end().get() + 1),
            crate::ids::Block::new(next.end().get() + 360),
        )
        .unwrap();
        assert!(
            s.pay_epoch.follows(&s.claim_epoch) && !s.pay_epoch.immediately_follows(&s.claim_epoch)
        );
        assert_eq!(EpochSummary::parse(&s.to_bytes()), Err(SummaryBytesError::PayEpoch));
        assert_eq!(Watermarks::new(21, 20), None);
        let h = Hotkey::from_public_key([4; 32]);
        let twice = Credited::new(
            summary().claim_epoch,
            vec![(h, AlphaRao::new(1)), (h, AlphaRao::new(2))],
            AlphaRao::ZERO,
        );
        assert_eq!(twice, Err(CreditedError::Duplicate));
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
