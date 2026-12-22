//! How a request ended, and who pays. This file is the money rulebook; everything else follows it.

use serde::{Deserialize, Serialize};

use crate::ids::{AttemptNo, Payee, Provider, RequestId, SlotId};
use crate::money::{HeldTerms, Settled};
use crate::units::{Amount, CountSource, Tokens};

/// Whose failure broke a stream after output had begun.
/// Decision ("depends why it failed"): miner side means provider error, proxy death, key out of
/// credit or rate-limited mid-answer. A dropped proxy connection counts as the miner's unless the
/// router itself was at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultSide {
    Miner,
    Router,
}

/// How a request that produced output ended. Each variant carries exactly the counts that exist for
/// it, so a completed request cannot be recorded without the provider's usage and a cut one cannot
/// pretend to have it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Served {
    /// The whole answer was delivered and the provider reported usage. `ours` is our own count for
    /// the cross-check (decision: keep both, bill by the provider's).
    Completed { provider: Tokens, ours: Option<Tokens> },
    /// The whole answer was delivered but no usage block arrived: our count is all there is.
    CompletedUncounted { ours: Tokens },
    /// The customer went away after output began. The upstream call was cancelled.
    Cancelled { delivered: Tokens },
    /// Output began, then the stream broke. Never retried on another slot: that would splice two
    /// answers. The customer got an explicit `stream_interrupted` event.
    Interrupted { side: FaultSide, delivered: Tokens },
}

impl Served {
    /// The counts money is computed from, and whose they are.
    pub const fn billed(&self) -> (Tokens, CountSource) {
        match *self {
            Self::Completed { provider, .. } => (provider, CountSource::Provider),
            Self::CompletedUncounted { ours } => (ours, CountSource::Ours),
            Self::Cancelled { delivered } | Self::Interrupted { delivered, .. } => {
                (delivered, CountSource::Ours)
            }
        }
    }

    /// Older records included charges on cancellation. Retain that decoding contract.
    /// New settlements use the narrower completed-only rule in compute().
    pub const fn charges_customer(&self) -> bool {
        !matches!(self, Self::Interrupted { .. })
    }

    /// Decisions: a miner who served is paid whatever funded the request (free credit and refunds
    /// are on us). A miner is not paid for a stream its own side broke; if the router broke it,
    /// we cover the miner.
    pub const fn pays_miner(&self) -> bool {
        !matches!(self, Self::Interrupted { side: FaultSide::Miner, .. })
    }

    /// The miner is paid with no customer charge behind it: this one is on us.
    pub const fn on_us(&self) -> bool {
        self.pays_miner() && !self.charges_customer()
    }
}

/// Everything needed to close a served request, with the terms of the hold it closes. The wallet
/// builds one by consuming its hold, and consumes it again when it settles. Written with the
/// charge, the usage row and the miner's claim in ONE transaction (experiment D).
///
/// A request that never produced output is not a settlement: its hold is released.
#[derive(Debug)]
pub struct Settlement {
    terms: HeldTerms,
    attempt: AttemptFacts,
    served: Served,
}

/// What the settlement record needs to know about the attempt that served (P0 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptFacts {
    pub attempt: AttemptNo,
    pub payee: Payee,
    /// `None` exactly when the payee is the house.
    pub slot: Option<SlotId>,
    pub group: u16,
    pub provider: Provider,
    /// From the proxy's report; 0 when it sent none.
    pub ttft_ms: u32,
    pub tokens_per_sec: u32,
    pub hedge: crate::record::HedgeRole,
    /// The speed factor control published for this miner and provider, as the router held it
    /// when it chose the slot; `None` before control has one (a miner on probation). Sets the
    /// miner's bonus over its provider's cost (ADR 0003 addendum).
    pub speed: Option<crate::routing::SpeedStep>,
    /// The router's count of the prompt a warm provider cache holds for this attempt (ADR 0027):
    /// the messages through the last assistant turn, 0 on a first turn, a retry, a hedge, an
    /// inexact count or a recovered completion. A reference card pays on it; others ignore it.
    pub expected_cached: u64,
}

impl Settlement {
    /// Built by the wallet from the hold it consumes. A settlement for terms the wallet never held
    /// is refused there as not its own (rule R3).
    pub fn new(terms: HeldTerms, attempt: AttemptFacts, served: Served) -> Self {
        debug_assert_eq!(attempt.slot.is_none(), attempt.payee == Payee::House);
        Self { terms, attempt, served }
    }
    pub const fn terms(&self) -> &HeldTerms {
        &self.terms
    }
    pub const fn request(&self) -> RequestId {
        self.terms.request()
    }
    pub const fn attempt(&self) -> &AttemptFacts {
        &self.attempt
    }
    pub const fn provider(&self) -> Provider {
        self.attempt.provider
    }
    pub const fn served(&self) -> &Served {
        &self.served
    }

    /// The whole money rule in one place, pure, so every wallet computes the same
    /// numbers.
    pub fn compute(&self) -> Settled {
        let (tokens, _) = self.served.billed();
        let rate = self.terms.rate();
        let held = self.terms.amount();
        // A disconnect can also mean that a gateway rejected the stream. The provider
        // still earns its payout below. Only a completed response may debit a customer.
        let completed = matches!(
            self.served,
            Served::Completed { .. } | Served::CompletedUncounted { .. }
        );
        let priced = if completed { rate.price().priced(tokens) } else { Amount::ZERO };
        let charged = priced.min(held);
        let shortfall = priced.checked_sub(charged).unwrap_or(Amount::ZERO);
        // Our own keys (the house) are paid nothing: the cost is ours (P3).
        let pays = self.served.pays_miner() && self.attempt.payee != Payee::House;
        let (provider, speed) = (self.attempt.provider, self.attempt.speed);
        let expected = self.attempt.expected_cached;
        let owed = if pays { rate.owed(provider, speed, tokens, expected) } else { Amount::ZERO };
        let settled = Settled { priced, charged, shortfall, owed, fresh: true };
        settled.debug_check(held);
        // The decisions, restated as checks.
        if !completed {
            debug_assert_eq!(settled.charged, Amount::ZERO, "a broken stream is never charged");
        }
        if !self.served.pays_miner() {
            debug_assert_eq!(
                settled.owed,
                Amount::ZERO,
                "a miner is not paid for a stream it broke"
            );
        }
        debug_assert!(owed <= rate.owed_ceiling(tokens), "within the card's ceiling");
        settled
    }
}

/// Why one attempt did not produce output. Decides what happens to the slot and whether the next
/// slot is tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptFailure {
    /// A 429. Park the slot for `retry_after_secs`, or a default when the provider sends none
    /// (experiment E).
    Busy { retry_after_secs: Option<u32> },
    /// 5xx, a 200 carrying an error, a stream that ended before the first token, an unreachable
    /// proxy.
    Unavailable,
    /// The miner's provider account is out of credit. Park the slot longer and tell the miner.
    AccountRefused,
    /// No response headers or first token in time (a real 429 took 17 s to arrive).
    Timeout,
    /// The proxy's TLS key no longer matches the attested one: re-attest before any further use.
    IdentityChanged,
    /// The customer's request is at fault (a 4xx such as 413). Passed on; the slot is not blamed;
    /// no retry.
    ClientFault { status: u16 },
    /// Broken on our side before output (the router's own fault). Not the slot's doing; the next
    /// slot may be tried (G5).
    ByRouter,
    /// We dropped the attempt: the customer left, or we shut down. Not the slot's doing; nothing
    /// is retried (G5).
    Abandoned,
    /// Output had begun, then the miner's side broke the stream. Blamed; never retried, since
    /// nothing is retried after output.
    BrokeStream,
}

impl AttemptFailure {
    pub const fn try_next_slot(&self) -> bool {
        !matches!(self, Self::ClientFault { .. } | Self::Abandoned | Self::BrokeStream)
    }
    pub const fn blames_slot(&self) -> bool {
        !matches!(self, Self::ClientFault { .. } | Self::ByRouter | Self::Abandoned)
    }
}

/// One line of the attempt log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub request: RequestId,
    pub attempt: AttemptNo,
    pub slot: SlotId,
    pub failure: Option<AttemptFailure>,
    pub first_token_micros: Option<u64>,
    /// The provider answered with a different model id than the one asked for.
    pub model_mismatch: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{CustomerId, Hotkey, KeyId, Model, RateVersion, SlotNo, Uid};
    use crate::money::Funding;
    use crate::request::Caller;
    use crate::units::{PerToken, TokenCounts};
    use crate::units::{Rate, RateCard, Units};

    fn hold(amount: u64, funding: Funding) -> HeldTerms {
        let card = RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 }).unwrap(),
            Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 }).unwrap(),
        )
        .unwrap();
        HeldTerms::new(
            RequestId::from_random(9),
            Caller { customer: CustomerId::new(1), key: KeyId::new(1) },
            Amount::new(Units::new(amount)),
            card,
            funding,
        )
    }
    fn slot() -> SlotId {
        SlotId { hotkey: Hotkey::from_public_key([7; 32]), no: SlotNo::new(1).unwrap() }
    }
    fn t(prompt: u64, completion: u64) -> Tokens {
        Tokens::new(TokenCounts { prompt: prompt, cached: 0, completion: completion, reasoning: 0 })
            .unwrap()
    }
    fn settle(served: Served, held: u64, funding: Funding) -> (u64, u64, u64) {
        let facts = AttemptFacts {
            expected_cached: 0,
            attempt: AttemptNo::FIRST,
            payee: Payee::Uid(Uid::new(3)),
            slot: Some(slot()),
            group: 1,
            provider: Provider::DeepInfra,
            ttft_ms: 0,
            tokens_per_sec: 0,
            hedge: crate::record::HedgeRole::None,
            speed: None,
        };
        let s = Settlement::new(hold(held, funding), facts, served).compute();
        (s.charged.units().get(), s.owed.units().get(), s.shortfall.units().get())
    }

    #[test]
    fn the_house_is_owed_nothing() {
        let house = AttemptFacts {
            expected_cached: 0,
            attempt: AttemptNo::FIRST,
            payee: Payee::House,
            slot: None,
            group: 1,
            provider: Provider::DeepInfra,
            ttft_ms: 0,
            tokens_per_sec: 0,
            hedge: crate::record::HedgeRole::None,
            speed: None,
        };
        let served = Served::Completed { provider: t(1_000, 500), ours: None };
        let s = Settlement::new(hold(1_000_000_000, Funding::Cash), house, served).compute();
        assert_eq!(s.owed, Amount::ZERO);
        assert_eq!(s.charged.units().get(), 1_000 * 3_300 + 500 * 13_200, "the customer pays");
    }

    #[test]
    fn the_money_rules() {
        let tok = t(1_000, 500);
        let (price, pay) = (1_000 * 3_300 + 500 * 13_200, 1_000 * 3_000 + 500 * 12_000);
        let big = 1_000_000_000;
        // completed: customer pays, miner paid
        assert_eq!(
            settle(Served::Completed { provider: tok, ours: None }, big, Funding::Cash),
            (price, pay, 0)
        );
        // cancelled: customer pays nothing, miner paid
        assert_eq!(
            settle(Served::Cancelled { delivered: tok }, big, Funding::Cash),
            (0, pay, 0)
        );
        // broke on the miner's side: nobody pays, nobody is paid
        assert_eq!(
            settle(
                Served::Interrupted { side: FaultSide::Miner, delivered: tok },
                big,
                Funding::Cash
            ),
            (0, 0, 0)
        );
        // broke on our side: customer not charged, miner paid by us
        assert_eq!(
            settle(
                Served::Interrupted { side: FaultSide::Router, delivered: tok },
                big,
                Funding::Cash
            ),
            (0, pay, 0)
        );
        assert!(Served::Interrupted { side: FaultSide::Router, delivered: tok }.on_us());
        // free credit is on us: the miner is paid the same
        assert_eq!(
            settle(Served::Completed { provider: tok, ours: None }, big, Funding::Promo),
            (price, pay, 0)
        );
        // a hold that was too small: charge what was held, record the shortfall, the miner is still
        // paid in full
        assert_eq!(
            settle(Served::Completed { provider: tok, ours: None }, 1_000, Funding::Cash),
            (1_000, pay, price - 1_000)
        );
    }

    #[test]
    fn the_provider_count_bills_when_both_exist() {
        let s = Served::Completed { provider: t(38, 19), ours: Some(t(12, 3)) };
        assert_eq!(s.billed(), (t(38, 19), CountSource::Provider));
        assert_eq!(Served::CompletedUncounted { ours: t(12, 3) }.billed().1, CountSource::Ours);
    }

    #[test]
    fn only_a_customer_fault_stops_the_retry_loop() {
        assert!(AttemptFailure::Busy { retry_after_secs: None }.try_next_slot());
        assert!(AttemptFailure::IdentityChanged.try_next_slot());
        assert!(!AttemptFailure::ClientFault { status: 413 }.try_next_slot());
        assert!(!AttemptFailure::ClientFault { status: 413 }.blames_slot());
        assert!(
            AttemptFailure::ByRouter.try_next_slot() && !AttemptFailure::ByRouter.blames_slot()
        );
        assert!(!AttemptFailure::Abandoned.try_next_slot());
        assert!(!AttemptFailure::Abandoned.blames_slot());
        assert!(AttemptFailure::BrokeStream.blames_slot());
        assert!(!AttemptFailure::BrokeStream.try_next_slot());
    }
}
