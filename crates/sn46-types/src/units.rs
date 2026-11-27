//! Money and token quantities. Integer only, checked arithmetic only.

use std::fmt;
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};

use crate::ids::{Model, RateVersion};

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
}

/// Units per token, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerToken {
    pub prompt: u64,
    pub cached: u64,
    pub completion: u64,
}

impl<S: Side> Rate<S> {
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

/// One immutable line of the rate card: what the customer pays and what the miner is paid for one
/// model.
///
/// Decisions: miners set no price; we post one payout rate per model, the same for every miner and
/// provider; a customer always pays at least the payout rate, so traffic above the emission pool is
/// already funded. A request pins the card it was admitted under: a rate change never touches a
/// request in flight (experiment D).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RateCardWire", into = "RateCardWire")]
pub struct RateCard {
    version: RateVersion,
    model: Model,
    price: Rate<CustomerSide>,
    payout: Rate<MinerSide>,
}

#[derive(Serialize, Deserialize)]
struct RateCardWire {
    version: RateVersion,
    model: Model,
    price: Rate<CustomerSide>,
    payout: Rate<MinerSide>,
}

impl TryFrom<RateCardWire> for RateCard {
    type Error = RateError;
    fn try_from(wire: RateCardWire) -> Result<Self, RateError> {
        Self::new(wire.version, wire.model, wire.price, wire.payout)
    }
}

impl From<RateCard> for RateCardWire {
    fn from(card: RateCard) -> Self {
        Self { version: card.version, model: card.model, price: card.price, payout: card.payout }
    }
}

impl RateCard {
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
        Ok(Self { version, model, price, payout })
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
    pub const fn payout(&self) -> &Rate<MinerSide> {
        &self.payout
    }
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
        assert_eq!(card().payout().priced(t).units().get(), 600 * 3_000 + 400 * 60 + 500 * 12_000);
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
