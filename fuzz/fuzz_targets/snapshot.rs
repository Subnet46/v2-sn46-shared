//! Any bytes as a snapshot: parsing never panics, and what parses is its own canonical spelling.
//! Also a snapshot built from fuzzed parts: it either is refused or round-trips exactly.
#![no_main]
use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use sn46_types::ids::{Coldkey, Hotkey, Model, Provider, Uid, UnixSecs};
use sn46_types::snapshot::{
    Endpoint, Exclusion, Lacks, Policy, PolicyId, ProxyEntry, ProxyKey, Snapshot, SnapshotParts,
    SpeedFactor, SpeedStep, WhitelistRow,
};
use sn46_types::trust::{RevocationList, SignedRevocations};

const STEPS: [SpeedStep; 5] = [
    SpeedStep::Half,
    SpeedStep::ThreeQuarters,
    SpeedStep::One,
    SpeedStep::OneAndQuarter,
    SpeedStep::OneAndHalf,
];

fn built(u: &mut Unstructured<'_>) -> arbitrary::Result<SnapshotParts> {
    let mut proxies = Vec::new();
    for _ in 0..u.int_in_range(0..=6)? {
        let n: u8 = u.arbitrary()?;
        let endpoint = Endpoint::new(&format!("https://p{}.local", u8::arbitrary(u)? % 8)).ok();
        let Some(endpoint) = endpoint else { continue };
        let policy = PolicyId::new(u16::from(u8::arbitrary(u)? % 3));
        proxies.push(if bool::arbitrary(u)? {
            ProxyEntry::House { endpoint, policy }
        } else {
            ProxyEntry::Miner {
                hotkey: Hotkey::from_public_key([n % 4; 32]),
                uid: Uid::new(u16::from(n % 5)),
                coldkey: Coldkey::from_public_key([n; 32]),
                endpoint,
                policy,
            }
        });
    }
    let pick = |u: &mut Unstructured<'_>| -> arbitrary::Result<Provider> {
        Ok(Provider::ALL[usize::from(u8::arbitrary(u)?) % Provider::ALL.len()])
    };
    // Absent (every model, the form before ADR 0028) or one model.
    let model = |u: &mut Unstructured<'_>| -> arbitrary::Result<Option<Model>> {
        let k = usize::from(u8::arbitrary(u)?) % (Model::ALL.len() + 1);
        Ok(Model::ALL.get(k).copied())
    };
    let mut excluded = Vec::new();
    let mut speed = Vec::new();
    let mut whitelist = Vec::new();
    for _ in 0..u.int_in_range(0..=6)? {
        let k: u8 = u.arbitrary()?;
        let proxy = if k % 5 == 0 {
            ProxyKey::House
        } else {
            ProxyKey::Miner(Hotkey::from_public_key([k % 4; 32]))
        };
        excluded.push(Exclusion { proxy, provider: pick(u)?, model: model(u)? });
        speed.push(SpeedFactor {
            hotkey: Hotkey::from_public_key([k % 4; 32]),
            provider: pick(u)?,
            model: model(u)?,
            step: STEPS[usize::from(k) % 5],
        });
        let m = model(u)?.unwrap_or(Model::DeepSeekV41Flash);
        whitelist.push(WhitelistRow {
            provider: pick(u)?,
            model: m,
            mode: m.mode(),
            body_limit_bytes: u.arbitrary()?,
            output_floor: u.arbitrary()?,
            context_tokens: u.arbitrary()?,
            lacks: Lacks {
                images: u.arbitrary()?,
                functions: u.arbitrary()?,
                logprobs: u.arbitrary()?,
                response_format: u.arbitrary()?,
            },
        });
    }
    let policies = (0..u.int_in_range(0..=2)?)
        .map(|id| Policy {
            id: PolicyId::new(id),
            dev: id == 0,
            os: Vec::new(),
            images: vec![[id as u8; 32]],
            accept_out_of_date_for_secs: 0,
            reattest_every_secs: 300,
        })
        .collect();
    let keys = (0..u.int_in_range(0..=3)?).map(|i| [i as u8; 32]).collect();
    Ok(SnapshotParts {
        version: u.arbitrary()?,
        issued_at: UnixSecs::new(u.arbitrary()?),
        proxies,
        policies,
        whitelist,
        excluded,
        rates: Vec::new(),
        speed,
        revocations: SignedRevocations {
            list: RevocationList::new(u.arbitrary()?, keys).unwrap(),
            signature: [7; 64],
        },
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = Snapshot::parse(data) {
        assert_eq!(s.to_bytes(), data);
    }
    let mut u = Unstructured::new(data);
    if let Ok(parts) = built(&mut u)
        && let Ok(s) = Snapshot::new(parts)
    {
        let bytes = s.to_bytes();
        assert_eq!(Snapshot::parse(&bytes), Ok(s));
    }
});
