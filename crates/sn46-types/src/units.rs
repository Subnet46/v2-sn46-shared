//! Money and token quantities. Integer only, checked arithmetic only.

use std::fmt;
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};

use crate::ids::{Model, Provider, RateVersion};
use crate::routing::SpeedStep;

/// 10^-10 USD, as in v1. A per-token price is a whole number of these (`$0.30 / 1M tokens` is
/// 3,000). No `+` or `-`: every operation says what happens on overflow.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Units(u64);

impl Units {
    pub const ZERO: Self = Self(0);
    pub const ONE_USD: Self = Self(10_000_000_000);
    pub const fn new(units: u64) -> Self {
        Self(units)
    }
    pub const fn get(self) -> u64 {
        self.0
    }
    pub fn checked_add(self, o: Self) -> Option<Self> {
        self.0.checked_add(o.0).map(Self)
    }
    pub fn checked_sub(self, o: Self) -> Option<Self> {
        self.0.checked_sub(o.0).map(Self)
    }
    pub fn min(self, o: Self) -> Self {
        Self(self.0.min(o.0))
    }
}

impl fmt::Display for Units {
    /// USD with trailing zeros dropped: `$0.00000015`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (whole, frac) = (self.0 / Self::ONE_USD.0, self.0 % Self::ONE_USD.0);
        if frac == 0 {
            return write!(f, "${whole}");
        }
        let frac = format!("{frac:010}");
        write!(f, "${whole}.{}", frac.trim_end_matches('0'))
    }
}

mod side {
    pub trait Sealed {}
    /// Which side of the ledger an amount or a rate belongs to. Sealed: there are exactly two.
    pub trait Side: Sealed + Copy + 'static {}
    /// What a customer pays.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum CustomerSide {}
    /// What a miner is paid.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum MinerSide {}
    impl Sealed for CustomerSide {}
    impl Sealed for MinerSide {}
    impl Side for CustomerSide {}
    impl Side for MinerSide {}
}
pub use side::{CustomerSide, MinerSide, Side};

/// An amount of money that knows which side it is on. A charge cannot be added to a payout by
/// accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub struct Amount<S: Side>(Units, #[serde(skip)] PhantomData<S>);

/// Money charged to or held from a customer.
pub type Charge = Amount<CustomerSide>;
/// Money owed to a miner.
pub type Owed = Amount<MinerSide>;

impl<S: Side> Amount<S> {
    pub const ZERO: Self = Self(Units::ZERO, PhantomData);
    pub const fn new(u: Units) -> Self {
        Self(u, PhantomData)
    }
    pub const fn units(self) -> Units {
        self.0
    }
    pub fn checked_add(self, o: Self) -> Option<Self> {
        self.0.checked_add(o.0).map(Self::new)
    }
    pub fn checked_sub(self, o: Self) -> Option<Self> {
        self.0.checked_sub(o.0).map(Self::new)
    }
    pub fn min(self, o: Self) -> Self {
        Self::new(self.0.min(o.0))
    }
}

/// Token counts for one request. Always possible: `cached <= prompt` and `reasoning <= completion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "TokenCounts", into = "TokenCounts")]
pub struct Tokens {
    prompt: u64,
    cached: u64,
    completion: u64,
    reasoning: u64,
}

/// The four counts by name. Four `u64`s in a row are too easy to swap, so they are never passed
/// positionally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenCounts {
    pub prompt: u64,
    pub cached: u64,
    pub completion: u64,
    pub reasoning: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("impossible token counts: cached above prompt, or reasoning above completion")]
pub struct ImpossibleTokens;

impl Tokens {
    pub const ZERO: Self = Self { prompt: 0, cached: 0, completion: 0, reasoning: 0 };
    /// A provider reporting impossible counts gets an error here, never a silently clamped number:
    /// such a request is flagged for the slot's record (experiment C).
    pub fn new(counts: TokenCounts) -> Result<Self, ImpossibleTokens> {
        let TokenCounts { prompt, cached, completion, reasoning } = counts;
        if cached > prompt {
            return Err(ImpossibleTokens);
        }
        if reasoning > completion {
            return Err(ImpossibleTokens);
        }
        let tokens = Self { prompt, cached, completion, reasoning };
        debug_assert!(tokens.fresh() <= tokens.prompt);
        debug_assert_eq!(TokenCounts::from(tokens), counts, "construction keeps every count");
        Ok(tokens)
    }
    /// A prompt and an output with nothing cached and no reasoning: always possible, so no
    /// `Result`.
    pub const fn uncached(prompt: u64, completion: u64) -> Self {
        Self { prompt, cached: 0, completion, reasoning: 0 }
    }
    /// All prompt tokens, cached ones included.
    pub const fn prompt(&self) -> u64 {
        self.prompt
    }
    /// The part of the prompt served from the provider's prompt cache.
    pub const fn cached(&self) -> u64 {
        self.cached
    }
    /// Prompt tokens not served from cache.
    pub const fn fresh(&self) -> u64 {
        debug_assert!(self.cached <= self.prompt);
        self.prompt.saturating_sub(self.cached)
    }
    /// All output tokens, reasoning included.
    pub const fn completion(&self) -> u64 {
        self.completion
    }
    /// Hidden reasoning. Must be 0 for the launch model: non-zero means the provider ran the wrong
    /// mode.
    pub const fn reasoning(&self) -> u64 {
        self.reasoning
    }
}

impl TryFrom<TokenCounts> for Tokens {
    type Error = ImpossibleTokens;
    fn try_from(counts: TokenCounts) -> Result<Self, ImpossibleTokens> {
        Self::new(counts)
    }
}

impl From<Tokens> for TokenCounts {
    fn from(t: Tokens) -> Self {
        Self {
            prompt: t.prompt,
            cached: t.cached,
            completion: t.completion,
            reasoning: t.reasoning,
        }
    }
}

/// Units per token for the three billed kinds, on one side of the ledger. A cached token never
/// costs more than a fresh one, and no token costs more than $0.001.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "", try_from = "PerToken", into = "PerToken")]
pub struct Rate<S: Side> {
    prompt: u64,
    cached: u64,
    completion: u64,
    #[serde(skip)]
    side: PhantomData<S>,
}

impl<S: Side> TryFrom<PerToken> for Rate<S> {
    type Error = RateError;
    fn try_from(per_token: PerToken) -> Result<Self, RateError> {
        Self::new(per_token)
    }
}

impl<S: Side> From<Rate<S>> for PerToken {
    fn from(rate: Rate<S>) -> Self {
        Self { prompt: rate.prompt, cached: rate.cached, completion: rate.completion }
    }
}

/// The most one token may cost: $0.001.
pub const MAX_TOKEN_UNITS: u64 = 10_000_000;

crate::static_check!(
    MAX_TOKEN_UNITS == Units::ONE_USD.get() / 1_000,
    "the token price cap is $0.001"
);
crate::static_check!(size_of::<Units>() == 8, "money is one machine word");
crate::static_check!(size_of::<Tokens>() == 32, "token counts are four words, passed by value");

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RateError {
    #[error("a token price above $0.001")]
    TooHigh,
    #[error("a cached token priced above a fresh one")]
    CachedSurcharge,
    #[error("the miner payout exceeds the customer price")]
    PayoutAbovePrice,
    #[error("a posted payout of zero")]
    ZeroPayout,
    #[error("a cost-plus card without provider costs")]
    NoCosts,
    #[error("two costs for one provider")]
    DuplicateCost,
    #[error("a bonus band other than the one this code pays")]
    BonusBand,
    #[error("a rate file states neither, or both, a posted payout and a bonus band")]
    PayoutForm,
    #[error("a reference rate that, with the largest bonus, exceeds the customer price")]
    ReferenceAbovePrice,
}

/// Units per token, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerToken {
    pub prompt: u64,
    pub cached: u64,
    pub completion: u64,
}

impl<S: Side> Rate<S> {
    /// Nothing for any kind.
    pub const ZERO: Self = Self { prompt: 0, cached: 0, completion: 0, side: PhantomData };
    /// Every kind priced at zero.
    pub const fn is_zero(&self) -> bool {
        self.prompt == 0 && self.cached == 0 && self.completion == 0
    }
    pub fn new(per_token: PerToken) -> Result<Self, RateError> {
        let PerToken { prompt, cached, completion } = per_token;
        if prompt > MAX_TOKEN_UNITS {
            return Err(RateError::TooHigh);
        }
        if completion > MAX_TOKEN_UNITS {
            return Err(RateError::TooHigh);
        }
        if cached > prompt {
            return Err(RateError::CachedSurcharge);
        }
        debug_assert!(cached <= MAX_TOKEN_UNITS, "follows from cached <= prompt <= max");
        Ok(Self { prompt, cached, completion, side: PhantomData })
    }
    pub const fn prompt(&self) -> u64 {
        self.prompt
    }
    pub const fn cached(&self) -> u64 {
        self.cached
    }
    pub const fn completion(&self) -> u64 {
        self.completion
    }
    /// What these tokens cost on this side. Cannot overflow: counts are bounded by the context and
    /// prices by `MAX_TOKEN_UNITS`, and the sum is taken in 128 bits and saturated.
    pub fn priced(&self, tokens: Tokens) -> Amount<S> {
        debug_assert!(self.prompt <= MAX_TOKEN_UNITS);
        debug_assert!(self.completion <= MAX_TOKEN_UNITS);
        debug_assert!(self.cached <= self.prompt);
        // u64 x u64 fits in u128; the three products are added saturating.
        let fresh = u128::from(tokens.fresh()).saturating_mul(u128::from(self.prompt));
        let cached = u128::from(tokens.cached()).saturating_mul(u128::from(self.cached));
        let completion =
            u128::from(tokens.completion()).saturating_mul(u128::from(self.completion));
        let total = fresh.saturating_add(cached).saturating_add(completion);
        let amount = Amount::new(Units::new(u64::try_from(total).unwrap_or(u64::MAX)));
        // A cached token never costs more than a fresh one, so caching can only lower the amount.
        debug_assert!(
            u128::from(amount.units().get())
                <= u128::from(tokens.prompt())
                    .saturating_mul(u128::from(self.prompt))
                    .saturating_add(completion)
        );
        amount
    }
}

/// The miner's bonus over its provider's cost at the slowest speed step, and while it has no speed
/// factor yet (a new miner on probation): 10%, in basis points (ADR 0003 addendum, Niki 2 Dec).
pub const BONUS_MIN_BP: u64 = 1_000;
/// The miner's bonus over its provider's cost at the fastest speed step: 20%, in basis points.
pub const BONUS_MAX_BP: u64 = 2_000;
/// One in basis points.
const BP_ONE: u64 = 10_000;
/// Rows a cost-plus card holds: one per real provider and one for the dev build's fake.
pub const COST_ROWS: usize = crate::ids::PROVIDERS_REAL + 1;

crate::static_check!(BONUS_MIN_BP <= BONUS_MAX_BP, "the bonus band is not empty");

/// The largest reference rate per token a card may pay under the customer `price` per token, both
/// in units: with the largest bonus on top it is still at most the price,
/// `floor(price x 10_000 / (10_000 + BONUS_MAX_BP))`. The one statement of the rule
/// [`RateCard::reference`] holds every token kind to.
pub fn reference_rate_max(price: u64) -> u64 {
    let with_bonus = u128::from(BP_ONE.saturating_add(BONUS_MAX_BP));
    let max = u128::from(price)
        .saturating_mul(u128::from(BP_ONE))
        .checked_div(with_bonus)
        .map_or(0, |max| u64::try_from(max).unwrap_or(u64::MAX));
    debug_assert!(max <= price, "a bonus never lowers what a rate costs");
    max
}
crate::static_check!(BONUS_MAX_BP <= BP_ONE, "a bonus is at most 100%");

/// The bonus over cost for a speed step, in basis points: linear from `BONUS_MIN_BP` at the
/// slowest step to `BONUS_MAX_BP` at the fastest, in four equal steps. No factor pays the
/// smallest bonus.
pub const fn bonus_bp(speed: Option<SpeedStep>) -> u64 {
    const QUARTER: u64 = (BONUS_MAX_BP - BONUS_MIN_BP) / 4;
    match speed {
        None | Some(SpeedStep::Half) => BONUS_MIN_BP,
        Some(SpeedStep::ThreeQuarters) => BONUS_MIN_BP + QUARTER,
        Some(SpeedStep::One) => BONUS_MIN_BP + 2 * QUARTER,
        Some(SpeedStep::OneAndAQuarter) => BONUS_MIN_BP + 3 * QUARTER,
        Some(SpeedStep::OneAndAHalf) => BONUS_MAX_BP,
    }
}

crate::static_check!(
    (BONUS_MAX_BP - BONUS_MIN_BP).is_multiple_of(4),
    "the four bonus steps are exact"
);

/// The bonus band a rate file states, in whole percent. The snapshot carries no band, so a card
/// may state only the one this code pays (`BONUS_MIN_BP`..=`BONUS_MAX_BP`): another band is a code
/// change and an ADR, never a file edit.
pub fn check_bonus_percent(min: u64, max: u64) -> Result<(), RateError> {
    let bp = |percent: u64| percent.checked_mul(100);
    if bp(min) != Some(BONUS_MIN_BP) || bp(max) != Some(BONUS_MAX_BP) {
        return Err(RateError::BonusBand);
    }
    debug_assert!(min <= max, "the band checked is the code's own");
    Ok(())
}

/// What each provider costs a miner per token, for a cost-plus card. At most one row per provider.
/// Kept small, since a card is copied into every hold: a price fits 32 bits (`MAX_TOKEN_UNITS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCosts {
    /// Prompt, cached and completion units per token, by `cost_row`.
    rows: [[u32; 3]; COST_ROWS],
    /// Bit `cost_row(p)` set when the card names provider `p`.
    named: u16,
}

crate::static_check!(COST_ROWS <= 16, "one bit of `named` per row");
crate::static_check!(MAX_TOKEN_UNITS <= u32::MAX as u64, "a token price fits a cost row");

/// The row of `provider`: real providers by code, the fake in the last row.
fn cost_row(provider: Provider) -> usize {
    let real = usize::from(provider.code()).checked_sub(1);
    real.filter(|row| *row < crate::ids::PROVIDERS_REAL).unwrap_or(crate::ids::PROVIDERS_REAL)
}

impl ProviderCosts {
    /// Refused when empty or when a provider has two rows.
    pub fn new(costs: &[(Provider, Rate<MinerSide>)]) -> Result<Self, RateError> {
        if costs.is_empty() {
            return Err(RateError::NoCosts);
        }
        let mut out = Self { rows: [[0; 3]; COST_ROWS], named: 0 };
        for &(provider, cost) in costs {
            let row = cost_row(provider);
            let bit = 1u16.checked_shl(u32::try_from(row).map_err(|_| RateError::NoCosts)?);
            let bit = bit.ok_or(RateError::NoCosts)?;
            if out.named & bit != 0 {
                return Err(RateError::DuplicateCost);
            }
            let narrow = |units: u64| u32::try_from(units).map_err(|_| RateError::TooHigh);
            let parts = [narrow(cost.prompt)?, narrow(cost.cached)?, narrow(cost.completion)?];
            *out.rows.get_mut(row).ok_or(RateError::NoCosts)? = parts;
            out.named |= bit;
        }
        debug_assert!(out.named.count_ones() as usize == costs.len());
        Ok(out)
    }
    /// What `provider` costs, if the card names it.
    pub fn get(&self, provider: Provider) -> Option<Rate<MinerSide>> {
        let row = cost_row(provider);
        debug_assert!(row < COST_ROWS, "every provider has a row");
        let named = self.named.checked_shr(u32::try_from(row).ok()?)? & 1 == 1;
        let [prompt, cached, completion] = *self.rows.get(row)?;
        let (prompt, cached, completion) =
            (u64::from(prompt), u64::from(cached), u64::from(completion));
        named.then_some(Rate { prompt, cached, completion, side: PhantomData })
    }
    /// The dearest cost of each kind across the card: what no provider's cost exceeds.
    fn dearest(&self) -> Rate<MinerSide> {
        let mut top = PerToken { prompt: 0, cached: 0, completion: 0 };
        // Rows the card does not name are zero, so they never raise the maximum.
        for [prompt, cached, completion] in self.rows {
            top.prompt = top.prompt.max(u64::from(prompt));
            top.cached = top.cached.max(u64::from(cached));
            top.completion = top.completion.max(u64::from(completion));
        }
        // Each part is some row's, so the caps hold; and the largest cached is at most the largest
        // prompt, since each row's is at most its own prompt.
        debug_assert!(top.cached <= top.prompt);
        Rate {
            prompt: top.prompt,
            cached: top.cached,
            completion: top.completion,
            side: PhantomData,
        }
    }
}

/// How a card pays the miner who served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payout {
    /// One posted rate for every miner and provider (ADR 0003, until 2 Dec). Cards stored before
    /// cost-plus keep it, so the settlements they priced are recomputed as they were.
    Posted(Rate<MinerSide>),
    /// The provider's cost plus a bonus by speed step (ADR 0003 addendum, Niki 2 Dec). May exceed
    /// the customer price for a dear provider: emission pays first.
    CostPlus(ProviderCosts),
    /// One reference rate for every provider, plus the speed bonus on it, on a cache basis the
    /// router computes (`expected_cached`), capped at `CAP_BP` of what the tokens are priced to the
    /// customer (ADR 0027, Niki 3 Dec). The provider costs stay for the whitelist's price gate and
    /// the suggestion of the next rate; owed never reads them.
    Reference { rate: Rate<MinerSide>, costs: ProviderCosts },
}

/// What a reference card pays at most, as a share of the customer price of the same tokens: 95%,
/// in basis points. Closes the wash trade: a miner paying itself as a customer never gets back
/// more than it paid.
pub const CAP_BP: u64 = 9_500;

crate::static_check!(CAP_BP <= BP_ONE, "the cap is a share of the price");

/// One immutable line of the rate card: what the customer pays and what the miner is paid for one
/// model.
///
/// Decisions: miners set no price. A customer pays the posted price; a miner is paid its
/// provider's cost plus a bonus of 10–20% by speed (ADR 0003 addendum; older cards post one
/// payout rate). A request pins the card it was admitted under: a rate change never touches a
/// request in flight (experiment D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateCard {
    version: RateVersion,
    model: Model,
    price: Rate<CustomerSide>,
    payout: Payout,
}

impl RateCard {
    /// A card with one posted payout rate, at most the price and not zero (a zero payout marks a
    /// cost-plus card in the snapshot).
    pub fn new(
        version: RateVersion,
        model: Model,
        price: Rate<CustomerSide>,
        payout: Rate<MinerSide>,
    ) -> Result<Self, RateError> {
        if payout.prompt > price.prompt {
            return Err(RateError::PayoutAbovePrice);
        }
        if payout.cached > price.cached {
            return Err(RateError::PayoutAbovePrice);
        }
        if payout.completion > price.completion {
            return Err(RateError::PayoutAbovePrice);
        }
        if payout.is_zero() {
            return Err(RateError::ZeroPayout);
        }
        Ok(Self { version, model, price, payout: Payout::Posted(payout) })
    }
    /// A card that pays each miner its provider's cost plus the speed bonus.
    pub fn cost_plus(
        version: RateVersion,
        model: Model,
        price: Rate<CustomerSide>,
        costs: &[(Provider, Rate<MinerSide>)],
    ) -> Result<Self, RateError> {
        let rows = costs.len();
        let costs = ProviderCosts::new(costs)?;
        debug_assert!(rows > 0 && rows <= COST_ROWS, "built from at most one row per provider");
        Ok(Self { version, model, price, payout: Payout::CostPlus(costs) })
    }
    pub const fn version(&self) -> RateVersion {
        self.version
    }
    pub const fn model(&self) -> Model {
        self.model
    }
    pub const fn price(&self) -> &Rate<CustomerSide> {
        &self.price
    }
    pub const fn payout(&self) -> &Payout {
        &self.payout
    }
    /// The card a rate file states (control's `rates load`, the ledger's `rate_cards.body`): a
    /// posted `payout`, or a bonus band in whole percent (`bonus_min`, `bonus_max`) with the
    /// provider costs. Control and the validator both read files through this, so they cannot
    /// disagree on what a file means.
    pub fn from_file(file: RateFileParts<'_>) -> Result<Self, RateError> {
        let RateFileParts { version, model, price, payout, bonus, reference, costs } = file;
        let price = Rate::new(price)?;
        let rows = || -> Result<Vec<_>, RateError> {
            costs.iter().map(|&(p, cost)| Ok((p, Rate::new(cost)?))).collect()
        };
        match (payout, bonus, reference) {
            (Some(payout), None, None) => Self::new(version, model, price, Rate::new(payout)?),
            (None, Some((min, max)), None) => {
                check_bonus_percent(min, max)?;
                Self::cost_plus(version, model, price, &rows()?)
            }
            (None, Some((min, max)), Some(rate)) => {
                check_bonus_percent(min, max)?;
                Self::reference(version, model, price, Rate::new(rate)?, &rows()?)
            }
            _ => Err(RateError::PayoutForm),
        }
    }

    /// A card that pays every miner the reference `rate` plus the speed bonus, whatever its
    /// provider costs. With the largest bonus the rate stays at or below the price on every kind,
    /// so a request's payout is covered by its customer once emission no longer is.
    pub fn reference(
        version: RateVersion,
        model: Model,
        price: Rate<CustomerSide>,
        rate: Rate<MinerSide>,
        costs: &[(Provider, Rate<MinerSide>)],
    ) -> Result<Self, RateError> {
        if rate.is_zero() {
            return Err(RateError::ZeroPayout);
        }
        let within = rate.prompt <= reference_rate_max(price.prompt)
            && rate.cached <= reference_rate_max(price.cached)
            && rate.completion <= reference_rate_max(price.completion);
        if !within {
            return Err(RateError::ReferenceAbovePrice);
        }
        let costs = ProviderCosts::new(costs)?;
        Ok(Self { version, model, price, payout: Payout::Reference { rate, costs } })
    }

    /// The same card under another version number.
    #[must_use]
    pub const fn with_version(self, version: RateVersion) -> Self {
        Self { version, ..self }
    }

    /// What a miner who served `tokens` through `provider` at speed step `speed` is owed: the
    /// whole money rule for the miner side, used by the router and recomputed by the auditor.
    ///
    /// Cost-plus: `cost(provider) x tokens x (10_000 + bonus_bp(speed)) / 10_000`, computed in
    /// 128 bits for the whole request and rounded down once (at most one unit, $1e-10, below the
    /// exact figure per request). A provider without a cost row is paid at the card's dearest
    /// costs: a miner who served is never paid nothing. That happens for a request pinned to an
    /// older card that lands on a provider whitelisted after it (the snapshot requires only the
    /// newest card to price the whitelist), so it is an operating case, not a bug.
    ///
    /// Reference: `(R_c x E + R_in x (prompt - E) + R_out x completion) x (10_000 + bonus_bp) /
    /// 10_000`, where `E` is `expected_cached` (the router's count of the prompt a warm cache
    /// holds, at most the prompt), and never above `CAP_BP` of the customer price of `tokens`.
    /// The provider's own cached count only enters through the cap.
    pub fn owed(
        &self,
        provider: Provider,
        speed: Option<SpeedStep>,
        tokens: Tokens,
        expected_cached: u64,
    ) -> Owed {
        match &self.payout {
            Payout::Posted(rate) => rate.priced(tokens),
            Payout::CostPlus(costs) => {
                let cost = costs.get(provider).unwrap_or_else(|| costs.dearest());
                plus_bonus(cost.priced(tokens), bonus_bp(speed))
            }
            Payout::Reference { rate, .. } => {
                let basis = rate.priced(on_expected_cache(tokens, expected_cached));
                let owed = plus_bonus(basis, bonus_bp(speed));
                owed.min(self.cap(tokens))
            }
        }
    }

    /// `CAP_BP` of the customer price of `tokens`, rounded down.
    fn cap(&self, tokens: Tokens) -> Owed {
        let priced = u128::from(self.price.priced(tokens).units().get());
        let capped = priced.saturating_mul(u128::from(CAP_BP)).checked_div(u128::from(BP_ONE));
        let capped = capped.unwrap_or(0);
        let capped = Owed::new(Units::new(u64::try_from(capped).unwrap_or(u64::MAX)));
        debug_assert!(capped.units().get() <= self.price.priced(tokens).units().get());
        capped
    }

    /// The most any miner can be owed for `tokens` under this card: the summary's per-line cap.
    pub fn owed_ceiling(&self, tokens: Tokens) -> Owed {
        match &self.payout {
            Payout::Posted(rate) => rate.priced(tokens),
            Payout::CostPlus(costs) => plus_bonus(costs.dearest().priced(tokens), BONUS_MAX_BP),
            // No cache expected is the dearest basis: a cached token never costs more.
            Payout::Reference { rate, .. } => {
                plus_bonus(rate.priced(on_expected_cache(tokens, 0)), BONUS_MAX_BP)
                    .min(self.cap(tokens))
            }
        }
    }
}

/// `tokens` with the cached count replaced by `expected_cached`, clamped to the prompt: the basis a
/// reference card pays on, whatever the provider reported.
fn on_expected_cache(tokens: Tokens, expected_cached: u64) -> Tokens {
    let counts = TokenCounts {
        prompt: tokens.prompt(),
        cached: expected_cached.min(tokens.prompt()),
        completion: tokens.completion(),
        reasoning: tokens.reasoning(),
    };
    let basis = Tokens::new(counts).unwrap_or(tokens);
    debug_assert!(basis.cached() <= basis.prompt(), "clamped to the prompt");
    basis
}

/// What a rate file states, by name.
#[derive(Debug, Clone, Copy)]
pub struct RateFileParts<'a> {
    pub version: RateVersion,
    pub model: Model,
    pub price: PerToken,
    /// A posted payout (cards before cost-plus).
    pub payout: Option<PerToken>,
    /// `(bonus_min, bonus_max)` in whole percent (cost-plus and reference cards).
    pub bonus: Option<(u64, u64)>,
    /// The reference rate (reference cards, with a bonus band).
    pub reference: Option<PerToken>,
    /// What each provider costs; the card's rows when cost-plus.
    pub costs: &'a [(Provider, PerToken)],
}

/// `base x (10_000 + bonus_bp) / 10_000`, rounded down, saturated.
fn plus_bonus(base: Owed, bonus_bp: u64) -> Owed {
    debug_assert!(bonus_bp <= BP_ONE);
    let factor = u128::from(BP_ONE.saturating_add(bonus_bp));
    let scaled = u128::from(base.units().get()).saturating_mul(factor);
    let scaled = scaled.checked_div(u128::from(BP_ONE)).unwrap_or(u128::MAX);
    let owed = Owed::new(Units::new(u64::try_from(scaled).unwrap_or(u64::MAX)));
    debug_assert!(owed.units() >= base.units(), "a bonus never lowers the cost");
    owed
}

/// Whose token count an amount was based on.
/// Decision: keep both our count and the provider's; when they disagree, bill by the provider's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountSource {
    /// The provider's usage block.
    Provider,
    /// Our own tokenizer, because no usage block arrived (a broken or cancelled stream).
    Ours,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> RateCard {
        // list price $0.30 / $0.006 / $1.20 per 1M to the miner, 10% above for the customer
        RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 }).unwrap(),
            Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 }).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn pricing_uses_the_cached_rate_for_cached_tokens() {
        let t =
            Tokens::new(TokenCounts { prompt: 1_000, cached: 400, completion: 500, reasoning: 0 })
                .unwrap();
        assert_eq!(card().price().priced(t).units().get(), 600 * 3_300 + 400 * 66 + 500 * 13_200);
        assert_eq!(
            card().owed(Provider::Surplus, None, t, 0).units().get(),
            600 * 3_000 + 400 * 60 + 500 * 12_000,
            "a posted card pays its one rate, whatever the provider and speed"
        );
    }

    /// The launch costs (`campaigns/v2-prod-20261202/rates-launch.toml`), units per token.
    const LAUNCH_COSTS: [(Provider, u64, u64, u64); 6] = [
        (Provider::DeepInfra, 1_400, 40, 4_200),
        (Provider::CheaperInference, 660, 14, 2_640),
        (Provider::Surplus, 1_500, 51, 7_000),
        (Provider::OpenScale, 600, 30, 2_400),
        (Provider::Engy, 600, 60, 2_400),
        (Provider::RedPill, 3_000, 60, 12_000),
    ];

    fn launch_card() -> RateCard {
        let costs: Vec<_> = LAUNCH_COSTS
            .iter()
            .map(|&(p, prompt, cached, completion)| {
                (p, Rate::new(PerToken { prompt, cached, completion }).unwrap())
            })
            .collect();
        let price = Rate::new(PerToken { prompt: 3_000, cached: 54, completion: 12_000 }).unwrap();
        RateCard::cost_plus(RateVersion::new(2), Model::DeepSeekV41Flash, price, &costs).unwrap()
    }

    fn million(prompt: u64, cached: u64, completion: u64) -> Tokens {
        let m = 1_000_000;
        let counts = TokenCounts {
            prompt: (prompt + cached) * m,
            cached: cached * m,
            completion: completion * m,
            reasoning: 0,
        };
        Tokens::new(counts).unwrap()
    }

    #[test]
    fn cost_plus_pays_each_providers_cost_plus_ten_to_twenty_percent() {
        let card = launch_card();
        for (p, prompt, cached, completion) in LAUNCH_COSTS {
            for (speed, bp) in [
                (None, 1_000),
                (Some(SpeedStep::Half), 1_000),
                (Some(SpeedStep::ThreeQuarters), 1_250),
                (Some(SpeedStep::One), 1_500),
                (Some(SpeedStep::OneAndAQuarter), 1_750),
                (Some(SpeedStep::OneAndAHalf), 2_000),
            ] {
                // One million of each kind: owed is the per-million rate, exactly.
                let kinds = [(million(1, 0, 0), prompt), (million(0, 1, 0), cached)];
                for (tokens, cost) in kinds.into_iter().chain([(million(0, 0, 1), completion)]) {
                    let want = cost * 1_000_000 * (10_000 + bp) / 10_000;
                    assert_eq!(
                        card.owed(p, speed, tokens, 0).units().get(),
                        want,
                        "{p:?} {speed:?}"
                    );
                }
            }
        }
        // RedPill at the fastest step: above the customer price, accepted (emission pays first).
        let redpill =
            card.owed(Provider::RedPill, Some(SpeedStep::OneAndAHalf), million(1, 0, 0), 0);
        assert!(redpill.units().get() > card.price().priced(million(1, 0, 0)).units().get());
    }

    #[test]
    fn cost_plus_rounds_down_once_per_request() {
        let card = launch_card();
        // Surplus cached costs 51; one cached token at 10% is 56.1 units: paid 56.
        let one_cached =
            Tokens::new(TokenCounts { prompt: 1, cached: 1, completion: 0, reasoning: 0 });
        assert_eq!(card.owed(Provider::Surplus, None, one_cached.unwrap(), 0).units().get(), 56);
        // Ten of them are 561 units: rounded once for the request, not per token.
        let ten = Tokens::new(TokenCounts { prompt: 10, cached: 10, completion: 0, reasoning: 0 });
        assert_eq!(card.owed(Provider::Surplus, None, ten.unwrap(), 0).units().get(), 561);
    }

    #[test]
    fn a_provider_the_card_does_not_price_is_paid_its_dearest_cost_plus_bonus() {
        // A request pinned to an older card, served by a provider whitelisted after it.
        let card = launch_card();
        let t = million(1, 0, 1);
        let dearest = card.owed(Provider::RedPill, None, t, 0);
        assert_eq!(card.owed(Provider::Telnyx, None, t, 0), dearest);
        assert_eq!(
            card.owed(Provider::Telnyx, Some(SpeedStep::OneAndAHalf), t, 0),
            card.owed_ceiling(t)
        );
    }

    #[test]
    fn the_ceiling_bounds_every_provider_and_step() {
        let card = launch_card();
        let t = million(3, 2, 1);
        let ceiling = card.owed_ceiling(t);
        for (p, ..) in LAUNCH_COSTS {
            assert!(card.owed(p, Some(SpeedStep::OneAndAHalf), t, 0) <= ceiling);
        }
        assert_eq!(ceiling, card.owed(Provider::RedPill, Some(SpeedStep::OneAndAHalf), t, 0));
    }

    #[test]
    fn cost_plus_cards_and_bands_are_checked() {
        let price = Rate::new(PerToken { prompt: 3_000, cached: 54, completion: 12_000 }).unwrap();
        let cost = Rate::new(PerToken { prompt: 1, cached: 1, completion: 1 }).unwrap();
        let m = Model::DeepSeekV41Flash;
        let v = RateVersion::new(2);
        assert_eq!(RateCard::cost_plus(v, m, price, &[]), Err(RateError::NoCosts));
        let twice = [(Provider::Engy, cost), (Provider::Engy, cost)];
        assert_eq!(RateCard::cost_plus(v, m, price, &twice), Err(RateError::DuplicateCost));
        let zero = Rate::new(PerToken { prompt: 0, cached: 0, completion: 0 }).unwrap();
        assert_eq!(RateCard::new(v, m, price, zero), Err(RateError::ZeroPayout));
        assert_eq!(check_bonus_percent(10, 20), Ok(()));
        assert_eq!(check_bonus_percent(10, 25), Err(RateError::BonusBand));
        assert_eq!(check_bonus_percent(u64::MAX, 20), Err(RateError::BonusBand));
        let per = |prompt| PerToken { prompt, cached: 1, completion: 1 };
        let file = |payout, bonus| RateFileParts {
            version: v,
            model: m,
            price: per(3_000),
            payout,
            bonus,
            reference: None,
            costs: &[(Provider::Engy, PerToken { prompt: 600, cached: 60, completion: 2_400 })],
        };
        assert!(matches!(
            RateCard::from_file(file(None, Some((10, 20)))).map(|c| *c.payout()),
            Ok(Payout::CostPlus(_))
        ));
        assert!(matches!(
            RateCard::from_file(file(Some(per(2)), None)).map(|c| *c.payout()),
            Ok(Payout::Posted(_))
        ));
        assert_eq!(RateCard::from_file(file(None, None)), Err(RateError::PayoutForm));
        assert_eq!(
            RateCard::from_file(file(Some(per(2)), Some((10, 20)))),
            Err(RateError::PayoutForm)
        );
        assert_eq!(RateCard::from_file(file(None, Some((5, 20)))), Err(RateError::BonusBand));
    }

    /// The first reference card (ADR 0027): R = $0.15 / $0.0045 / $0.71 per million.
    fn reference_card() -> RateCard {
        let costs: Vec<_> = LAUNCH_COSTS
            .iter()
            .map(|&(p, prompt, cached, completion)| {
                (p, Rate::new(PerToken { prompt, cached, completion }).unwrap())
            })
            .collect();
        let price = Rate::new(PerToken { prompt: 3_000, cached: 54, completion: 12_000 }).unwrap();
        let rate = Rate::new(PerToken { prompt: 1_500, cached: 45, completion: 7_100 }).unwrap();
        RateCard::reference(RateVersion::new(3), Model::DeepSeekV41Flash, price, rate, &costs)
            .unwrap()
    }

    fn counts(prompt: u64, cached: u64, completion: u64) -> Tokens {
        Tokens::new(TokenCounts { prompt, cached, completion, reasoning: 0 }).unwrap()
    }

    #[test]
    fn every_rate_up_to_the_reference_maximum_makes_a_card_and_the_next_one_does_not() {
        let (v, m) = (RateVersion::new(3), Model::DeepSeekV41Flash);
        let cost = [(Provider::Engy, Rate::new(PerToken { prompt: 1, cached: 1, completion: 1 }))];
        let cost = cost.map(|(provider, rate)| (provider, rate.unwrap()));
        let card = |price: u64, rate: u64| {
            let all = |each| PerToken { prompt: each, cached: each, completion: each };
            let (price, rate) = (Rate::new(all(price)).unwrap(), Rate::new(all(rate)).unwrap());
            RateCard::reference(v, m, price, rate, &cost)
        };
        assert_eq!(reference_rate_max(3_000), 2_500, "2,500 x 1.2 = 3,000");
        assert_eq!(reference_rate_max(54), 45);
        assert_eq!(
            (reference_rate_max(0), reference_rate_max(1), reference_rate_max(2)),
            (0, 0, 1)
        );
        assert_eq!(reference_rate_max(u64::MAX), u64::MAX / 6 * 5 + 2, "no overflow at the top");
        let dearest = 10_000_000;
        for price in (1..=600).chain([2_999, 3_000, 3_001, 12_000, dearest - 1, dearest]) {
            let max = reference_rate_max(price);
            // A rate of nothing is no card at all, whatever the price.
            let rates = if price <= 600 { 1..=max } else { max.max(1)..=max };
            for rate in rates {
                assert!(card(price, rate).is_ok(), "{rate} under {price}");
            }
            assert_eq!(card(price, max + 1), Err(RateError::ReferenceAbovePrice), "{price}");
        }
    }

    #[test]
    fn a_reference_card_pays_the_rate_whatever_the_provider_costs() {
        let card = reference_card();
        // 1,000 fresh prompt tokens and 100 out at the smallest bonus: (1,500,000 + 710,000) x 1.1.
        for &(p, ..) in &LAUNCH_COSTS {
            assert_eq!(card.owed(p, None, counts(1_000, 0, 100), 0).units().get(), 2_431_000);
        }
        let fastest =
            card.owed(Provider::Engy, Some(SpeedStep::OneAndAHalf), counts(1_000, 0, 100), 0);
        assert_eq!(fastest.units().get(), 2_652_000, "x 1.2 at the fastest step");
    }

    #[test]
    fn a_cache_hit_the_router_expected_costs_the_miner_nothing() {
        let card = reference_card();
        // 800 of 1,000 prompt tokens expected warm: 800 x 45 + 200 x 1,500 + 100 x 7,100, x 1.1.
        let want = (800 * 45 + 200 * 1_500 + 100 * 7_100) * 11 / 10;
        let hit = card.owed(Provider::DeepInfra, None, counts(1_000, 800, 100), 800);
        let miss = card.owed(Provider::DeepInfra, None, counts(1_000, 0, 100), 800);
        assert_eq!(hit.units().get(), want);
        assert_eq!(miss, hit, "what the provider reports does not move the pay");
        // So the hit, which lowers the provider's bill, raises the miner's margin.
        let expected_above_prompt =
            card.owed(Provider::DeepInfra, None, counts(1_000, 0, 100), 5_000);
        let all = card.owed(Provider::DeepInfra, None, counts(1_000, 0, 100), 1_000);
        assert_eq!(expected_above_prompt, all, "clamped to the prompt");
    }

    #[test]
    fn a_reference_payout_never_exceeds_95_percent_of_the_customer_price() {
        let card = reference_card();
        // A million prompt tokens the provider served from cache while the router expected none:
        // the basis is the fresh rate, the customer pays the cached one, and the cap binds.
        let wash = card.owed(Provider::OpenScale, None, counts(1_000_000, 1_000_000, 0), 0);
        assert_eq!(wash.units().get(), 1_000_000 * 54 * 95 / 100);
        assert!(wash <= card.owed_ceiling(counts(1_000_000, 1_000_000, 0)));
        for e in [0, 500, 1_000] {
            for speed in [None, Some(SpeedStep::OneAndAHalf)] {
                let t = counts(1_000, 300, 50);
                let owed = card.owed(Provider::RedPill, speed, t, e);
                assert!(owed.units().get() <= card.price().priced(t).units().get() * 95 / 100);
                assert!(owed <= card.owed_ceiling(t), "{e} {speed:?}");
            }
        }
    }

    #[test]
    fn a_reference_rate_above_the_price_with_the_largest_bonus_is_refused() {
        let (v, m) = (RateVersion::new(3), Model::DeepSeekV41Flash);
        let price = Rate::new(PerToken { prompt: 3_000, cached: 54, completion: 12_000 }).unwrap();
        let cost = [(
            Provider::Engy,
            Rate::new(PerToken { prompt: 600, cached: 60, completion: 2_400 }).unwrap(),
        )];
        let rate =
            |prompt, cached| Rate::new(PerToken { prompt, cached, completion: 7_100 }).unwrap();
        assert!(
            RateCard::reference(v, m, price, rate(2_500, 45), &cost).is_ok(),
            "2,500 x 1.2 = 3,000"
        );
        assert_eq!(
            RateCard::reference(v, m, price, rate(2_501, 45), &cost),
            Err(RateError::ReferenceAbovePrice)
        );
        assert_eq!(
            RateCard::reference(v, m, price, rate(1_500, 46), &cost),
            Err(RateError::ReferenceAbovePrice),
            "46 x 1.2 is above the cached price of 54"
        );
        assert_eq!(RateCard::reference(v, m, price, rate(1_500, 45), &[]), Err(RateError::NoCosts));
        let per = PerToken { prompt: 1_500, cached: 45, completion: 7_100 };
        let file = |payout, bonus, reference| RateFileParts {
            version: v,
            model: m,
            price: PerToken { prompt: 3_000, cached: 54, completion: 12_000 },
            payout,
            bonus,
            reference,
            costs: &[(Provider::Engy, PerToken { prompt: 600, cached: 60, completion: 2_400 })],
        };
        assert!(matches!(
            RateCard::from_file(file(None, Some((10, 20)), Some(per))).map(|c| *c.payout()),
            Ok(Payout::Reference { .. })
        ));
        assert_eq!(RateCard::from_file(file(None, None, Some(per))), Err(RateError::PayoutForm));
        assert_eq!(
            RateCard::from_file(file(Some(per), Some((10, 20)), Some(per))),
            Err(RateError::PayoutForm)
        );
    }

    #[test]
    fn impossible_values_cannot_be_built() {
        assert_eq!(
            Tokens::new(TokenCounts { prompt: 10, cached: 11, completion: 5, reasoning: 0 }),
            Err(ImpossibleTokens)
        );
        assert_eq!(
            Tokens::new(TokenCounts { prompt: 10, cached: 0, completion: 5, reasoning: 6 }),
            Err(ImpossibleTokens)
        );
        assert!(
            serde_json::from_str::<Tokens>(
                r#"{"prompt":1,"cached":2,"completion":0,"reasoning":0}"#
            )
            .is_err()
        );
        assert_eq!(
            Rate::<CustomerSide>::new(PerToken { prompt: 100, cached: 101, completion: 100 }),
            Err(RateError::CachedSurcharge)
        );
        assert_eq!(
            Rate::<CustomerSide>::new(PerToken {
                prompt: MAX_TOKEN_UNITS + 1,
                cached: 0,
                completion: 0
            }),
            Err(RateError::TooHigh)
        );
        let (cheap, dear) = (
            Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 }).unwrap(),
            Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 }).unwrap(),
        );
        assert_eq!(
            RateCard::new(RateVersion::new(1), Model::DeepSeekV41Flash, cheap, dear),
            Err(RateError::PayoutAbovePrice)
        );
    }

    #[test]
    fn huge_counts_saturate_instead_of_wrapping() {
        let t = Tokens::new(TokenCounts {
            prompt: u64::MAX,
            cached: 0,
            completion: u64::MAX,
            reasoning: 0,
        })
        .unwrap();
        assert_eq!(card().price().priced(t).units().get(), u64::MAX);
    }

    #[test]
    fn money_prints_as_dollars_and_sides_do_not_mix() {
        assert_eq!(Units::new(1_500).to_string(), "$0.00000015");
        assert_eq!(Units::ONE_USD.to_string(), "$1");
        let charge: Charge = Amount::new(Units::new(5));
        let owed: Owed = Amount::new(Units::new(5));
        // `charge.checked_add(owed)` does not compile: different sides.
        assert_eq!(charge.units(), owed.units());
        assert_eq!(std::mem::size_of::<Charge>(), 8);
    }
}
