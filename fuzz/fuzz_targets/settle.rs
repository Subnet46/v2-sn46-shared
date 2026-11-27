//! Any tokens, any rates, any hold, any outcome. The money rules hold for all of them.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, KeyId, Model, Payee, Provider, RateVersion, RequestId, SlotId,
    SlotNo, Uid,
};
use sn46_types::money::{Funding, Hold};
use sn46_types::outcome::{AttemptFacts, FaultSide, Served, Settlement};
use sn46_types::request::Caller;
use sn46_types::units::{Amount, PerToken, Rate, RateCard, TokenCounts, Tokens, Units};

#[derive(Arbitrary, Debug)]
struct Input {
    counts: [u64; 4],
    price: [u64; 3],
    payout: [u64; 3],
    held: u64,
    outcome: u8,
    promo: bool,
}

fuzz_target!(|input: Input| {
    let [prompt, cached, completion, reasoning] = input.counts;
    let Ok(tokens) = Tokens::new(TokenCounts { prompt, cached, completion, reasoning }) else {
        assert!(cached > prompt || reasoning > completion);
        return;
    };
    let rate = |r: [u64; 3]| PerToken { prompt: r[0], cached: r[1], completion: r[2] };
    let (Ok(price), Ok(payout)) = (Rate::new(rate(input.price)), Rate::new(rate(input.payout)))
    else {
        return;
    };
    let Ok(card) = RateCard::new(RateVersion::new(1), Model::DeepSeekV41Flash, price, payout)
    else {
        return;
    };
    let caller = Caller { customer: CustomerId::new(1), key: KeyId::new(1) };
    let funding = if input.promo { Funding::Promo } else { Funding::Cash };
    let held = Amount::new(Units::new(input.held));
    let hold = Hold::issued_by_wallet(RequestId::from_random(7), caller, held, card, funding);
    let served = match input.outcome % 5 {
        0 => Served::Completed { provider: tokens, ours: None },
        1 => Served::CompletedUncounted { ours: tokens },
        2 => Served::Cancelled { delivered: tokens },
        3 => Served::Interrupted { side: FaultSide::Miner, delivered: tokens },
        _ => Served::Interrupted { side: FaultSide::Router, delivered: tokens },
    };
    let slot = SlotId { hotkey: Hotkey::from_public_key([9; 32]), no: SlotNo::new(1).unwrap() };
    let facts = AttemptFacts {
        attempt: AttemptNo::FIRST,
        payee: Payee::Uid(Uid::new(1)),
        slot: Some(slot),
        group: 1,
        provider: Provider::DeepInfra,
        ttft_ms: 0,
        tokens_per_sec: 0,
        hedge: sn46_types::record::HedgeRole::None,
    };
    let settled = Settlement::new(hold, facts, served).compute();
    assert!(settled.charged.units() <= held.units());
    assert_eq!(
        settled.charged.units().get() + settled.shortfall.units().get(),
        settled.priced.units().get()
    );
    assert!(settled.owed.units().get() <= card.payout().priced(tokens).units().get());
    match served {
        Served::Interrupted { side: FaultSide::Miner, .. } => {
            assert_eq!((settled.charged.units().get(), settled.owed.units().get()), (0, 0));
        }
        Served::Interrupted { side: FaultSide::Router, .. } => {
            assert_eq!(settled.charged.units().get(), 0)
        }
        // Funding never changes what a miner is owed: free credit is on us.
        _ => assert_eq!(settled.owed, card.payout().priced(tokens)),
    }
});
