//! Any tokens, any rates, any hold, any outcome. The money rules hold for all of them.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, KeyId, Model, Payee, Provider, RateVersion, RequestId, SlotId,
    SlotNo, Uid,
};
use sn46_types::money::{Funding, HeldTerms};
use sn46_types::outcome::{AttemptFacts, FaultSide, Served, Settlement};
use sn46_types::request::Caller;
use sn46_types::routing::SpeedStep;
use sn46_types::units::{Amount, PerToken, Rate, RateCard, TokenCounts, Tokens, Units};

#[derive(Arbitrary, Debug)]
struct Input {
    counts: [u64; 4],
    price: [u64; 3],
    payout: [u64; 3],
    held: u64,
    outcome: u8,
    /// 0: posted; 1: cost-plus, with `payout` as the provider's cost; 2: reference, with
    /// `payout` as the rate.
    form: u8,
    expected_cached: u64,
    speed: u8,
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
    let (version, model) = (RateVersion::new(1), Model::DeepSeekV41Flash);
    let costs = [(Provider::DeepInfra, payout)];
    let card = match input.form % 3 {
        0 => RateCard::new(version, model, price, payout),
        1 => RateCard::cost_plus(version, model, price, &costs),
        _ => RateCard::reference(version, model, price, payout, &costs),
    };
    let Ok(card) = card else {
        return;
    };
    let speed = match input.speed % 6 {
        0 => None,
        1 => Some(SpeedStep::Half),
        2 => Some(SpeedStep::ThreeQuarters),
        3 => Some(SpeedStep::One),
        4 => Some(SpeedStep::OneAndAQuarter),
        _ => Some(SpeedStep::OneAndAHalf),
    };
    let caller = Caller { customer: CustomerId::new(1), key: KeyId::new(1) };
    let funding = if input.promo { Funding::Promo } else { Funding::Cash };
    let held = Amount::new(Units::new(input.held));
    let hold = HeldTerms::new(RequestId::from_random(7), caller, held, card, funding);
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
        speed,
        expected_cached: input.expected_cached,
    };
    let settled = Settlement::new(hold, facts, served).compute();
    assert!(settled.charged.units() <= held.units());
    assert_eq!(
        settled.charged.units().get() + settled.shortfall.units().get(),
        settled.priced.units().get()
    );
    assert!(settled.owed <= card.owed_ceiling(tokens));
    match served {
        Served::Interrupted { side: FaultSide::Miner, .. } => {
            assert_eq!((settled.charged.units().get(), settled.owed.units().get()), (0, 0));
        }
        Served::Interrupted { side: FaultSide::Router, .. } => {
            assert_eq!(settled.charged.units().get(), 0)
        }
        // Funding never changes what a miner is owed: free credit is on us.
        _ => assert_eq!(
            settled.owed,
            card.owed(Provider::DeepInfra, speed, tokens, input.expected_cached)
        ),
    }
    if input.form % 3 == 2 {
        // Never above 95% of what the tokens are priced to the customer, whatever was charged.
        let priced = u128::from(price.priced(tokens).units().get());
        assert!(u128::from(settled.owed.units().get()) * 100 <= priced * 95);
    }
    if input.form % 3 == 1 && settled.owed.units().get() != 0 {
        // Cost plus at least 10%, rounded down once (or saturated).
        let cost = u128::from(payout.priced(tokens).units().get());
        let owed = u128::from(settled.owed.units().get());
        assert!(owed >= cost && (owed == u128::from(u64::MAX) || owed <= cost * 12 / 10));
        assert!(owed == u128::from(u64::MAX) || owed >= cost * 11 / 10);
    }
});
