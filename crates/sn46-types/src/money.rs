//! Customer money. The seam whose implementation is still open.

use serde::{Deserialize, Serialize};

use crate::ids::{Model, RequestId};
use crate::request::Caller;
use crate::units::{Charge, Owed, RateCard};

/// What paid for a request. Decision: free credit is on us and miners are paid regardless, so this
/// never caps miner pay; it decides which upstream serves (promo traffic goes to our own keys) and
/// feeds reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Funding {
    Cash,
    Promo,
    /// The control plane's canary customer: on us, like promo, but served by miners so their
    /// slots are tested (P5).
    Canary,
}

impl Funding {
    /// A stable number for binary records. Never reused, never renumbered.
    pub const fn code(self) -> u8 {
        match self {
            Self::Cash => 1,
            Self::Promo => 2,
            Self::Canary => 3,
        }
    }
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Cash),
            2 => Some(Self::Promo),
            3 => Some(Self::Canary),
            _ => None,
        }
    }
}

/// The terms of money set aside for one request: who, how much, at which rate, from which pot.
/// Plain data. The hold itself, which can be settled or released only once, is
/// `sn46_wallet::book::Hold`, issued by the wallet alone (wallet T2, C17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldTerms {
    request: RequestId,
    caller: Caller,
    amount: Charge,
    rate: RateCard,
    funding: Funding,
    /// The wallet's number for this hold, unique on one router: two holds for one request id are
    /// told apart by it (G4). 0 until a wallet issues it.
    issue: u64,
}

impl HeldTerms {
    pub const fn new(
        request: RequestId,
        caller: Caller,
        amount: Charge,
        rate: RateCard,
        funding: Funding,
    ) -> Self {
        Self { request, caller, amount, rate, funding, issue: 0 }
    }
    /// The same terms with the wallet's issue number.
    #[must_use]
    pub const fn issued(self, issue: u64) -> Self {
        Self { issue, ..self }
    }
    pub const fn issue(&self) -> u64 {
        self.issue
    }
    pub const fn request(&self) -> RequestId {
        self.request
    }
    pub const fn caller(&self) -> Caller {
        self.caller
    }
    pub const fn amount(&self) -> Charge {
        self.amount
    }
    /// The card pinned for the life of the request.
    pub const fn rate(&self) -> &RateCard {
        &self.rate
    }
    pub const fn funding(&self) -> Funding {
        self.funding
    }
}

/// What a settlement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settled {
    /// Price rate x tokens, when the outcome charges the customer; else zero.
    pub priced: Charge,
    /// `min(priced, held)`.
    pub charged: Charge,
    /// `priced - charged`: the hold was too small. Recorded, never silently dropped.
    pub shortfall: Charge,
    /// What the card owes the miner for these tokens (`RateCard::owed`), when the outcome pays
    /// the miner; else zero.
    pub owed: Owed,
    /// False when this request had already been settled and the stored result was returned.
    pub fresh: bool,
}

impl Settled {
    /// What is true of every settlement against a hold of `held`. Checked where it is computed and
    /// again where it is written, so a bug in either place is caught by the other.
    pub fn debug_check(&self, held: Charge) {
        debug_assert!(self.charged.units() <= held.units(), "never charge more than was held");
        debug_assert!(
            self.charged.units() <= self.priced.units(),
            "never charge more than the price"
        );
        debug_assert_eq!(
            self.charged.checked_add(self.shortfall).map(|sum| sum.units()),
            Some(self.priced.units()),
            "charged plus shortfall is the price"
        );
        if self.priced.units() <= held.units() {
            debug_assert_eq!(
                self.shortfall,
                Charge::ZERO,
                "no shortfall when the hold covered the price"
            );
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MoneyError {
    #[error("unknown customer")]
    UnknownCustomer,
    #[error("the money store is unavailable")]
    Unavailable,
}

/// The rate card in force. Read on every request, so implementations keep it in memory (`RateCard`
/// is `Copy`).
pub trait Rates: Send + Sync {
    fn current(&self, model: Model) -> Option<RateCard>;
}

/// A slice of one customer's balance that one router may admit against without asking the ledger
/// again. The ledger has already subtracted it, so two routers can never spend the same money.
/// Unused remainder is returned on shutdown; a lease that is neither renewed nor returned expires
/// and its remainder goes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub customer: crate::ids::CustomerId,
    /// The pot it was cut from: one lease per pot (M15).
    pub funding: Funding,
    pub amount: Charge,
    /// How long the router may admit against it, in milliseconds from the moment the router
    /// receives it, on the router's monotonic clock. Never a wall-clock time, so a clock step
    /// cannot expire every lease at once (O3).
    pub lifetime_millis: u32,
    /// The ledger's id for the lease. Increases with every lease the ledger grants this router
    /// for this customer: fences a late return.
    pub token: u64,
    /// The router's id for the call that asked for it; asking again with the same id returns this
    /// grant, never a second one (O4).
    pub call_id: u64,
}
