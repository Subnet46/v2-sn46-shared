//! The hop's own formats parse strictly and round-trip.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use sn46_hop::format::{
    Completion, CompletionStatus, CompletionsPage, CompletionsQuery, EnvelopeWord, FIRST,
    FormatError, GroupNow, GroupRow, HopComment, HopUsage, Meta, ModelRow, QUERY_LEN,
    RUNWAY_FRESH_MS, Refused, State, hop_comment,
};
use sn46_log::trace::ProxyTimings;
use sn46_types::ids::{
    AttemptNo, CustomerId, Model, Payee, Provider, RateVersion, RequestId, RouterInstance, Uid,
};
use sn46_types::money::Funding;
use sn46_types::upstream::Billing;

fn meta() -> Meta {
    Meta {
        usage: Some(HopUsage { prompt: 100, cached: 10, output: 20, reasoning: 0 }),
        raw_model: Some("deepseek-ai/DeepSeek-V4.1-Flash".into()),
        complete: true,
        finish: Some("stop".into()),
        timings: ProxyTimings { ttft_ms: 300, tokens_per_sec: 90, ..ProxyTimings::default() },
        group: GroupNow { id: 3, capacity: 20, in_flight: 4 },
    }
}

#[test]
fn meta_round_trips_as_one_comment_block() {
    let line = meta().to_line().unwrap();
    assert!(line.starts_with(b": sn46-meta v1 {"));
    assert!(line.ends_with(b"}\n\n"));
    assert_eq!(hop_comment(&line), Ok(Some(HopComment::Meta(meta()))));
    assert_eq!(hop_comment(FIRST), Ok(Some(HopComment::First)));
    assert_eq!(hop_comment(b": keep-alive\n\n"), Ok(None));
}

/// serde's derived reader takes a struct's fields in order from an array; no proxy writes one, and
/// the router's reader had no JSON object to keep for a canary from it.
#[test]
fn a_meta_spelled_as_a_positional_array_is_not_a_meta() {
    let array = b": sn46-meta v1 [null,null,false,null,[0,0,0,0,0,false,0,0],[0,0,0]]\n\n";
    assert_eq!(Meta::from_block(array), Err(FormatError::Malformed));
    assert_eq!(hop_comment(array), Err(FormatError::Malformed));
    let mut reader = sn46_hop::stream::HopReader::new();
    reader.feed(array, |item| panic!("nothing reads from it: {item:?}")).unwrap();
    let end = reader.end(|item| panic!("nothing reads from it: {item:?}"));
    assert_eq!(end, Err(sn46_hop::stream::NoMeta::Incomplete));
    // Nor is one whose group, usage or timings is spelled so.
    let line = String::from_utf8(meta().to_line().unwrap()).unwrap();
    let group = serde_json::to_string(&meta().group).unwrap();
    assert!(line.contains(&group), "{line}");
    let nested = line.replace(&group, "[7,20,3]");
    assert_eq!(Meta::from_block(nested.as_bytes()), Err(FormatError::Malformed), "{nested}");
    let spaced = line.replace("v1 {", "v1  {");
    assert_eq!(Meta::from_block(spaced.as_bytes()), Ok(meta()), "an object after more space");
}

#[test]
fn meta_refuses_unknown_missing_and_impossible() {
    let json = String::from_utf8(serde_json::to_vec(&meta()).unwrap()).unwrap();
    let block = |j: &str| format!(": sn46-meta v1 {j}\n\n").into_bytes();
    let extra = json.replacen('{', r#"{"extra":1,"#, 1);
    assert_eq!(Meta::from_block(&block(&extra)), Err(FormatError::Malformed));
    let missing = json.replace(r#""finish":"stop","#, "");
    assert_eq!(
        Meta::from_block(&block(&missing)),
        Err(FormatError::Malformed),
        "a missing option is an error"
    );
    let cached_over = json.replace(r#""cached":10"#, r#""cached":101"#);
    assert_eq!(Meta::from_block(&block(&cached_over)), Err(FormatError::Range));
    let v2 = format!(": sn46-meta v2 {json}\n\n");
    assert!(hop_comment(v2.as_bytes()).is_err(), "another version is an error, not a comment");
    let odd_model = json.replace("DeepSeek-V4.1-Flash", "Deep Seek");
    assert_eq!(Meta::from_block(&block(&odd_model)), Err(FormatError::Range));
}

#[test]
fn refusals_round_trip_with_their_status() {
    for r in [
        Refused::Busy { group: GroupNow { id: 1, capacity: 4, in_flight: 4 } },
        Refused::Envelope { error: EnvelopeWord::Replay },
        Refused::TooLarge { limit_bytes: 4_500_000 },
        Refused::NoKey { provider: Provider::Surplus },
    ] {
        assert_eq!(Refused::from_body(&r.to_body()), Ok(r));
    }
    assert_eq!(
        Refused::NoKey { provider: Provider::Surplus }.to_body(),
        br#"{"refusal":"no_key","provider":"surplus"}"#
    );
    assert_eq!(
        Refused::Busy { group: GroupNow { id: 1, capacity: 1, in_flight: 1 } }.status(),
        429
    );
    assert!(Refused::from_body(br#"{"refusal":"no_key","provider":"surplus","x":1}"#).is_err());
    assert!(Refused::from_body(br#"{"refusal":"too_large"}"#).is_err());
    assert!(Refused::from_body(br#"{"refusal":"too_large","limit_bytes":1,"y":2}"#).is_err());
    assert!(Refused::from_body(br#"{"refusal":"bored"}"#).is_err());
}

#[test]
fn state_checks_its_groups() {
    let row = GroupRow {
        runway_at_ms: None,
        runway_secs: None,
        id: 1,
        provider: Provider::Surplus,
        keys: 2,
        keys_dead: 0,
        capacity: 8,
        in_flight: 1,
        closed_until_ms: 0,
        models: Vec::new(),
    };
    let state = State {
        reads_multimodel: false,
        reads_reference: false,
        boot_id: 7,
        image_version: "0.1.0".into(),
        hotkey: None,
        revocation_version: 3,
        groups: vec![row.clone()],
    };
    assert_eq!(State::from_body(&state.to_body().unwrap()), Ok(state.clone()));
    let twice = State { groups: vec![row.clone(), row.clone()], ..state.clone() };
    assert_eq!(twice.to_body(), Err(FormatError::Range));
    let dead = State { groups: vec![GroupRow { keys_dead: 3, ..row }], ..state };
    assert_eq!(dead.to_body(), Err(FormatError::Range));
}

#[test]
fn the_completion_query_has_one_spelling() {
    let q = CompletionsQuery {
        router: RouterInstance::new(2),
        since_ms: 99,
        after: Some(5),
        destination: sn46_types::ids::ProxyIdentity([7; 32]),
        expires_at: sn46_types::ids::UnixSecs::new(1_800_000_030),
    };
    let b = q.to_bytes();
    assert_eq!(b.len(), QUERY_LEN);
    assert_eq!(CompletionsQuery::from_bytes(&b), Ok(q));
    let first = CompletionsQuery { after: None, ..q };
    assert_eq!(CompletionsQuery::from_bytes(&first.to_bytes()), Ok(first));
    let mut bad = first.to_bytes();
    bad[22] = 1; // a cursor with no flag
    assert_eq!(CompletionsQuery::from_bytes(&bad), Err(FormatError::Malformed));
}

#[test]
fn a_completions_page_round_trips_and_is_bounded() {
    let entry = Completion {
        request: RequestId::from_random(5),
        attempt: AttemptNo::FIRST,
        billing: Billing {
            customer: CustomerId::new(1),
            rate: RateVersion::new(1),
            funding: Funding::Cash,
            router: RouterInstance::new(2),
            prompt_bound: 40,
        },
        payee: Payee::Uid(Uid::new(3)),
        slot: sn46_types::ids::SlotNo::new(1).unwrap(),
        limit_tokens: 64,
        provider: sn46_types::ids::Provider::Surplus,
        group: 2,
        usage: None,
        own_output: 12,
        raw_model: None,
        status: CompletionStatus::RouterGone,
        timings: ProxyTimings::default(),
        finished_at_ms: 1_000,
    };
    let page = CompletionsPage { entries: vec![entry.clone()], next: Some(1) };
    assert_eq!(CompletionsPage::from_body(&page.to_body().unwrap()), Ok(page));
    // A model id is kept and logged by the router: the same characters as in `sn46-meta`.
    for raw in ["model\nINJECTED", "m\u{1b}[31m", "a b"] {
        let odd = Completion { raw_model: Some(raw.into()), ..entry.clone() };
        let page = CompletionsPage { entries: vec![odd], next: None };
        assert_eq!(page.to_body(), Err(FormatError::Range), "{raw:?}");
    }
    // The output limit is the envelope's: 1 to the largest model's, 131,072.
    for limit_tokens in [0, 131_073] {
        let odd = Completion { limit_tokens, ..entry.clone() };
        let page = CompletionsPage { entries: vec![odd], next: None };
        assert_eq!(page.to_body(), Err(FormatError::Range));
    }
    let over = CompletionsPage { entries: vec![entry; 1_001], next: None };
    assert_eq!(over.to_body(), Err(FormatError::Range));
}

#[test]
fn a_state_with_too_many_groups_is_refused_before_the_duplicate_scan() {
    use sn46_hop::format::{GROUPS_MAX, GroupRow, State};
    use sn46_types::ids::Provider;
    let groups = (0..=GROUPS_MAX)
        .map(|i| GroupRow {
            runway_at_ms: None,
            runway_secs: None,
            id: u16::try_from(i).unwrap(),
            provider: Provider::Surplus,
            keys: 1,
            keys_dead: 0,
            capacity: 4,
            in_flight: 0,
            closed_until_ms: 0,
            models: Vec::new(),
        })
        .collect();
    let state = State {
        reads_multimodel: false,
        reads_reference: false,
        boot_id: 1,
        image_version: "v".into(),
        hotkey: None,
        revocation_version: 0,
        groups,
    };
    assert!(state.to_body().is_err(), "{} groups is one too many", GROUPS_MAX + 1);
}

#[test]
fn a_runway_is_written_only_when_known_and_goes_stale_after_six_minutes() {
    let mut row = GroupRow {
        id: 1,
        provider: Provider::Surplus,
        keys: 2,
        keys_dead: 0,
        capacity: 8,
        in_flight: 1,
        closed_until_ms: 0,
        runway_secs: None,
        runway_at_ms: None,
        models: Vec::new(),
    };
    // A proxy without a balance endpoint spells its rows as before: a router built before reads it.
    let text = serde_json::to_string(&row).unwrap();
    assert!(!text.contains("runway"), "{text}");
    assert_eq!(serde_json::from_str::<GroupRow>(&text).unwrap(), row);
    row.runway_secs = Some(900);
    row.runway_at_ms = Some(1_000_000);
    let back: GroupRow = serde_json::from_str(&serde_json::to_string(&row).unwrap()).unwrap();
    assert_eq!(back, row);
    assert_eq!(row.fresh_runway(1_000_000 + RUNWAY_FRESH_MS), Some(900));
    assert_eq!(row.fresh_runway(1_000_001 + RUNWAY_FRESH_MS), None, "stale is unknown");
    row.runway_at_ms = None;
    assert_eq!(row.fresh_runway(1_000_000), None, "a runway without a time is unknown");
}

/// A proxy that reads reference cards says so; an older one's state, without the field, reads
/// as one that does not (ADR 0027).
#[test]
fn a_proxy_that_reads_reference_cards_says_so_and_silence_means_it_does_not() {
    let old =
        br#"{"boot_id":1,"image_version":"t","hotkey":null,"revocation_version":0,"groups":[]}"#;
    let state = State::from_body(old).unwrap();
    assert!(!state.reads_reference);
    let new = State { reads_reference: true, ..state };
    let body = new.to_body().unwrap();
    assert!(String::from_utf8_lossy(&body).contains("\"reads_reference\":true"));
}

#[test]
fn a_group_lists_its_models_and_one_without_the_list_serves_the_launch_model() {
    let old = r#"{"id":1,"provider":"surplus","keys":2,"keys_dead":0,"capacity":8,"in_flight":1,"closed_until_ms":0}"#;
    let row: GroupRow = serde_json::from_str(old).unwrap();
    let served = row.served();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].model, Model::DeepSeekV41Flash);
    assert_eq!((served[0].capacity, served[0].in_flight), (8, 1));
    assert_eq!(
        serde_json::to_string(&row).unwrap(),
        old,
        "a row without models reads back as before"
    );
    let kimi = ModelRow { model: Model::KimiK31Pro, capacity: 5, in_flight: 0, closed_until_ms: 0 };
    let both = GroupRow { models: vec![served[0], kimi], ..row.clone() };
    assert_eq!(both.served(), vec![served[0], kimi]);
    let state = |groups| State {
        reads_multimodel: true,
        reads_reference: true,
        boot_id: 1,
        image_version: "v".into(),
        hotkey: None,
        revocation_version: 0,
        groups,
    };
    let good = state(vec![both]);
    assert_eq!(State::from_body(&good.to_body().unwrap()), Ok(good));
    let twice = GroupRow { models: vec![kimi, kimi], ..row };
    assert_eq!(state(vec![twice]).to_body(), Err(FormatError::Range), "a model listed twice");
}

#[test]
fn hop_usage_carries_reasoning_and_spells_none_as_before() {
    let plain = HopUsage { prompt: 10, cached: 0, output: 4, reasoning: 0 };
    let text = serde_json::to_string(&plain).unwrap();
    assert!(!text.contains("reasoning"), "{text}");
    let thinking = HopUsage { reasoning: 3, ..plain };
    let back: HopUsage = serde_json::from_str(&serde_json::to_string(&thinking).unwrap()).unwrap();
    assert_eq!(back, thinking);
}
