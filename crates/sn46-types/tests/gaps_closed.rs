//! Gaps the corner-case hunts found in this crate, each now closed. One test per gap, named for
//! what broke.

use sn46_types::attest::{ENVELOPE_LEN, Envelope, EnvelopeError};
use sn46_types::epoch::{ConsensusMode, Pool, PoolInputs, RowError, WeightRow};
use sn46_types::ids::{EpochId, Model, Provider, RateVersion, Uid, UnixMillis};
use sn46_types::request::{AffinityKey, OutputLimit};
use sn46_types::routing::{AdmissionLimits, AdmissionSpec, LimitsError};
use sn46_types::units::{CustomerSide, PerToken, Rate, RateCard};

fn uid(n: u16) -> Uid {
    Uid::new(n)
}

#[test]
fn an_output_limit_read_from_outside_obeys_its_range() {
    assert!(
        serde_json::from_str::<OutputLimit>(r#"{"tokens":4000000000,"defaulted":false}"#).is_err()
    );
    assert!(serde_json::from_str::<OutputLimit>(r#"{"tokens":0,"defaulted":false}"#).is_err());
    assert!(serde_json::from_str::<OutputLimit>(r#"{"tokens":131073,"defaulted":true}"#).is_err());
    let limit: OutputLimit = serde_json::from_str(r#"{"tokens":131072,"defaulted":true}"#).unwrap();
    assert_eq!((limit.tokens(), limit.defaulted()), (131_072, true));
    assert_eq!(serde_json::to_string(&limit).unwrap(), r#"{"tokens":131072,"defaulted":true}"#);
    assert!(OutputLimit::new(1, false).is_ok());
    assert!(OutputLimit::new(0, false).is_err());
}

#[test]
fn an_envelope_with_an_impossible_output_limit_does_not_decode() {
    let mut bytes = [0u8; ENVELOPE_LEN];
    bytes[0..3].copy_from_slice(b"E2\x01");
    bytes[3] = 1; // attempt
    bytes[5] = 1; // slot
    bytes[111] = 1; // prompt bound
    bytes[116] = 1; // cash
    for (limit, ok) in
        [(0u32, false), (1, true), (131_072, true), (131_073, false), (u32::MAX, false)]
    {
        bytes[8..12].copy_from_slice(&limit.to_be_bytes());
        let decoded = Envelope::from_bytes(&bytes);
        assert_eq!(decoded.is_ok(), ok, "limit {limit}");
        if !ok {
            assert_eq!(decoded, Err(EnvelopeError::Malformed));
        }
    }
}

#[test]
fn a_row_is_stored_in_the_shape_the_chain_keeps_in_both_modes() {
    // Claims 600,000 + 300,000 of a pool of 1,000,000: the largest entry is 65,535 and the row does
    // not sum to it. Yuma stores it unchanged; Null stores it as sent and pays the same shares
    // (P1).
    let entries = vec![(uid(1), 65_535), (uid(2), 32_767)];
    for mode in [ConsensusMode::Yuma, ConsensusMode::Null] {
        let row = WeightRow::for_mode(mode, entries.clone(), (uid(0), 10_923)).unwrap();
        assert_eq!((row.mode(), row.largest()), (mode, u16::MAX));
        // A row that sums to 65,535 but whose largest entry is smaller would be rescaled by Yuma,
        // and paid at a coarser step under Null: refused in both.
        let raw = vec![(uid(1), 20_000), (uid(2), 20_000)];
        assert_eq!(WeightRow::for_mode(mode, raw, (uid(0), 25_535)), Err(RowError::NotMaxUpscaled));
        // The dead-man row is valid in both modes.
        let burn = WeightRow::all_burn(mode, uid(0));
        assert_eq!(
            WeightRow::for_mode(mode, vec![], (uid(0), u16::MAX)).unwrap().burn(),
            burn.burn()
        );
    }
}

#[test]
fn rows_pools_rates_and_epochs_read_from_outside_are_validated() {
    assert!(
        serde_json::from_str::<WeightRow>(r#"{"entries":[],"burn":[0,0],"mode":"Null"}"#).is_err()
    );
    assert!(
        serde_json::from_str::<WeightRow>(
            r#"{"entries":[[5,0],[5,9],[0,1]],"burn":[0,65535],"mode":"Null"}"#
        )
        .is_err()
    );
    let row =
        WeightRow::for_mode(ConsensusMode::Null, vec![(uid(3), 5)], (uid(0), 65_535)).unwrap();
    assert_eq!(
        serde_json::from_str::<WeightRow>(&serde_json::to_string(&row).unwrap()).unwrap(),
        row
    );

    // A pool's value is always recomputed from its inputs; a stored `value` is not even read.
    let pool: Pool =
        serde_json::from_str(r#"{"alpha_rao":1000000000,"units_per_alpha":5}"#).unwrap();
    assert_eq!(pool.value().get(), 5);
    assert!(
        serde_json::from_str::<Pool>(
            r#"{"alpha_rao":2000000000,"units_per_alpha":18446744073709551615}"#
        )
        .is_err()
    );
    assert!(
        Pool::try_new(PoolInputs { alpha_rao: 2_000_000_000, units_per_alpha: u64::MAX }).is_err()
    );
    assert!(
        Pool::try_new(PoolInputs { alpha_rao: 147_600_000_000, units_per_alpha: 4_544_000_000 })
            .is_ok()
    );

    assert!(
        serde_json::from_str::<Rate<CustomerSide>>(
            r#"{"prompt":1,"cached":99999999999,"completion":1}"#
        )
        .is_err()
    );
    let rate = |prompt| PerToken { prompt, cached: 1, completion: 1 };
    let card = |payout| {
        RateCard::new(
            RateVersion::new(1),
            Model::DeepSeekV41Flash,
            Rate::new(rate(1)).unwrap(),
            Rate::new(rate(payout)).unwrap(),
        )
    };
    assert!(card(5).is_err(), "payout above price");
    assert!(card(1).is_ok());

    assert!(
        serde_json::from_str::<EpochId>(r#"{"network":"local","netuid":46,"start":10,"end":3}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<EpochId>(r#"{"network":"local","netuid":46,"start":3,"end":10}"#)
            .is_ok()
    );
}

#[test]
fn limits_of_zero_are_refused_and_small_helpers_exist() {
    // G8: every limit the request machine needs is in the shared limits, checked once.
    let ok = AdmissionSpec {
        global_in_flight: 1,
        per_customer_in_flight: 1,
        max_attempts: 1,
        first_token_timeout_ms: 1,
        first_token_total_ms: 2,
        write_timeout_ms: 1,
        drain_secs: 1,
        stream_idle_timeout_ms: 1,
        pending_bytes_max: 1,
        json_bytes_max: 1,
        answer_bytes_max: 1,
        header_hold_ms: 1,
        keep_alive_ms: 1,
        hedge_base_ms: 1,
    };
    assert!(AdmissionLimits::new(ok).is_ok());
    let refused = |spec| AdmissionLimits::new(spec).unwrap_err();
    assert_eq!(refused(AdmissionSpec { max_attempts: 0, ..ok }), LimitsError::NoAttempts);
    // R13: four at most; the trace keeps four.
    assert_eq!(refused(AdmissionSpec { max_attempts: 5, ..ok }), LimitsError::TooManyAttempts);
    assert!(AdmissionLimits::new(AdmissionSpec { max_attempts: 4, ..ok }).is_ok());
    assert_eq!(refused(AdmissionSpec { drain_secs: 0, ..ok }), LimitsError::Zero);
    assert_eq!(refused(AdmissionSpec { keep_alive_ms: 0, ..ok }), LimitsError::Zero);
    assert_eq!(
        refused(AdmissionSpec { answer_bytes_max: 0, ..ok }),
        LimitsError::AnswerBelowPending
    );
    assert_eq!(
        refused(AdmissionSpec { first_token_timeout_ms: 3, ..ok }),
        LimitsError::AttemptAboveTotal
    );
    assert_eq!(refused(AdmissionSpec { header_hold_ms: 2, ..ok }), LimitsError::HoldAboveTotal);

    assert_eq!(AffinityKey::from_hash(7).get(), 7);
    let t = UnixMillis::new(u64::MAX - 5);
    assert_eq!(t.saturating_add_millis(100).get(), u64::MAX);
    assert_eq!(
        UnixMillis::new(5).saturating_since(UnixMillis::new(9)),
        0,
        "a clock that stepped back"
    );
    assert_eq!(UnixMillis::new(9_999).to_secs().get(), 9);
    for provider in Provider::ALL {
        assert_eq!(Provider::from_code(provider.code()), Some(provider));
    }
    assert_eq!(Provider::from_code(0), None);
    assert_eq!(Model::from_code(Model::DeepSeekV41Flash.code()), Some(Model::DeepSeekV41Flash));
}

#[test]
fn the_interrupted_error_has_no_whole_response_status() {
    // G6: `Interrupted` only ever travels as an event inside a stream whose head said 200; as a
    // whole response it has no status at all, so nobody can write it as one by mistake.
    use sn46_types::error::PublicError;
    assert_eq!(PublicError::Interrupted.status(), None);
    assert_eq!(PublicError::Timeout.status(), Some(504));
}

#[test]
fn a_customer_who_left_is_told_nothing_and_failures_on_our_side_blame_no_slot() {
    // G5, G6.
    use sn46_types::error::Failure;
    use sn46_types::outcome::AttemptFailure;
    assert_eq!(Failure::CustomerLeft.public(), None);
    assert_eq!(Failure::CustomerLeft.label(), "customer_left");
    assert!(!AttemptFailure::ByRouter.blames_slot() && AttemptFailure::ByRouter.try_next_slot());
    assert!(!AttemptFailure::Abandoned.blames_slot() && !AttemptFailure::Abandoned.try_next_slot());
    assert!(AttemptFailure::BrokeStream.blames_slot());
}

#[test]
fn the_report_names_the_model_the_provider_used_safely_and_bounded() {
    // G9: `UpstreamReport` carries the provider's own model id for `ModelMismatch`, made safe to
    // log and at most 128 bytes, with a three-state check and the usage flaw kept.
    use sn46_types::upstream::{RAW_MODEL_BYTES_MAX, RawModel, UsageError, UsageReport};
    let odd = RawModel::from_provider("deepseek/v4 \"x\"\n\u{1b}".as_bytes());
    assert_eq!(odd.as_str(), "deepseek/v4__x___");
    let long = RawModel::from_provider(&[b'a'; 1_000]);
    assert_eq!(long.as_str().len(), RAW_MODEL_BYTES_MAX);
    assert_eq!(UsageReport::Flawed(UsageError::Duplicate).tokens(), None);
}
