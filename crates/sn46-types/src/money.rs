//! Customer money. The seam whose implementation is still open.

use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::ids::{Model, RequestId};
use crate::outcome::Settlement;
use crate::request::Caller;
use crate::units::{Charge, Owed, RateCard};

/// What paid for a request. Decision: free credit is on us and miners are paid regardless, so this
/// never caps miner pay; it decides which upstream serves (promo traffic goes to our own keys) and
/// feeds reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Funding {
    Cash,
    Promo,
}

/// Money set aside for one request. It is not `Clone` and has no public constructor for callers:
/// the only way to get one is [`Wallets::hold`], and the only things to do with it are
/// [`Wallets::settle`] (through a [`Settlement`]) or [`Wallets::release`]. Both take it by value,
/// so a hold cannot be settled twice, settled and released, or settled without having been taken.
#[must_use = "settle or release a hold, or the money stays locked until the sweeper runs"]
#[derive(Debug)]
pub struct Hold {
    request: RequestId,
    caller: Caller,
    amount: Charge,
    rate: RateCard,
    funding: Funding,
}

impl Hold {
    /// For `Wallets` implementations only, after the money has actually been set aside.
    pub fn issued_by_wallet(
        request: RequestId,
        caller: Caller,
        amount: Charge,
        rate: RateCard,
        funding: Funding,
    ) -> Self {
        Self { request, caller, amount, rate, funding }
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

#[derive(Debug)]
pub enum HoldOutcome {
    Held(Hold),
    Insufficient { available: Charge },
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
    /// Payout rate x tokens, when the outcome pays the miner; else zero.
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

/// Admission and settlement of customer money.
///
/// Required of every implementation (experiment D):
/// - `hold` never overdraws, however many callers race;
/// - `settle` writes the charge, the usage row and the miner's claim atomically, keyed by the
///   request id, so a retry after a lost reply returns the stored result;
/// - after a crash, holds nobody will settle are returned.
///
/// Which implementation (experiments F, G, L). The first customer is one account, so nearly every
/// hold hits the same balance, and that decides it:
/// - a database write per hold cannot work: on one hot row, throughput is about one over the commit
///   flush time, shared by holds and settles, however many routers there are (it collapsed above
///   about 60 requests a second on a disk with a 3-7 ms flush, and a 1 ms network hop alone limits
///   a transaction to about 165 a second);
/// - Redis is fast and exact for the hold but loses acknowledged charges on a crash unless every
///   write is flushed, which costs 6-15 ms;
/// - what held up: each router LEASES a slice of a balance from the durable ledger and admits
///   against it in memory (under 0.01 ms, zero overdraft, a database crash invisible to customers
///   for the life of the lease), and settlements go to a local append-only spool that is replayed
///   into the ledger in batches (two SIGKILL runs with 200,000 and 400,000 records: none lost, none
///   duplicated).
///
/// The cost of leasing is stranded money: an idle router's slice is unavailable to the others until
/// it is returned or expires, which matters only for a nearly empty wallet.
pub trait Wallets: Send + Sync {
    fn hold(
        &self,
        request: RequestId,
        caller: Caller,
        amount: Charge,
        rate: RateCard,
    ) -> impl Future<Output = Result<HoldOutcome, MoneyError>> + Send;
    fn settle(&self, s: Settlement) -> impl Future<Output = Result<Settled, MoneyError>> + Send;
    fn release(&self, hold: Hold) -> impl Future<Output = Result<(), MoneyError>> + Send;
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
    pub amount: Charge,
    pub expires_at: crate::ids::UnixMillis,
    /// Increases with every lease the ledger grants this router for this customer: fences a late
    /// return.
    pub token: u64,
}

/// The durable ledger as a router sees it: leases out, settlements in.
pub trait LeaseLedger: Send + Sync {
    /// Ask for up to `want` more. Granted less (or zero) when the balance is short.
    fn lease(
        &self,
        customer: crate::ids::CustomerId,
        want: Charge,
    ) -> impl Future<Output = Result<Lease, MoneyError>> + Send;
    /// Give back what was not used.
    fn give_back(
        &self,
        lease: Lease,
        unused: Charge,
    ) -> impl Future<Output = Result<(), MoneyError>> + Send;
    /// Write a batch of settlements. Idempotent per request id, so a spool replayed after a crash
    /// is harmless.
    fn record(
        &self,
        batch: &[SettlementRecord],
    ) -> impl Future<Output = Result<(), MoneyError>> + Send;
}

/// Everything the ledger writes for one finished request: who, what, at which rate, and the
/// amounts. This is what crosses from a router to the ledger, so it carries the request id that
/// makes the write idempotent (found by the wallet hunt: `Settled` alone has no identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRecord {
    pub request: RequestId,
    pub caller: Caller,
    pub slot: crate::ids::SlotId,
    pub provider: crate::ids::Provider,
    pub model: Model,
    pub rate: crate::ids::RateVersion,
    pub tokens: crate::units::Tokens,
    pub counted_by: crate::units::CountSource,
    pub funding: Funding,
    /// The lease this was admitted against.
    pub lease_token: u64,
    pub settled: Settled,
    pub settled_at: crate::ids::UnixMillis,
}
