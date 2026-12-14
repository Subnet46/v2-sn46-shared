//! Both ends of the hop against each other and against what was on the wire before them.
//!
//! `fixtures/hop/heads.tsv` holds every head a proxy answered with before `head.rs` existed, one
//! per line: a name, the HTTP status, the body. `fixtures/hop/*.sse` are the hop streams the
//! proxy's pump wrote then (its `answer`, `meta` and `meta_line` run on a provider's stream:
//! a streamed answer, a document, each cut at the customer's limit, each with the provider gone
//! before its end, and the meta line of an answer that could not be relayed). The tests here pin
//! those bytes to the writers that made them, so the fixtures cannot drift from the old wire.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use sn46_hop::format::{EnvelopeWord, FIRST, GroupNow, HopUsage, Meta, Refused};
use sn46_hop::http::{PROVIDER_FAULT_STATUS, ProviderFault};
use sn46_log::trace::ProxyTimings;
use sn46_types::ids::Provider;

const HEADS: &str = include_str!("fixtures/hop/heads.tsv");

/// One captured head: its name, the HTTP status it travelled with, its body.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Old {
    name: String,
    status: u16,
    body: Vec<u8>,
}

fn old_heads() -> Vec<Old> {
    let heads: Vec<Old> = HEADS
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, '\t');
            let name = parts.next().unwrap().to_owned();
            let status = parts.next().unwrap().parse().unwrap();
            Old { name, status, body: parts.next().unwrap().as_bytes().to_vec() }
        })
        .collect();
    assert!(heads.len() >= 40, "the whole table was read");
    heads
}

fn group(id: u16, capacity: u32, in_flight: u32) -> GroupNow {
    GroupNow { id, capacity, in_flight }
}

/// Every refusal the proxy writes before a provider call (`chat.rs`), by the name of its row.
fn refusals() -> Vec<(String, Refused)> {
    let busy = |name: &str, group| (format!("busy_{name}"), Refused::Busy { group });
    let mut rows = vec![
        // chat.rs `arrive`: no share of the body budget.
        busy("no_room_for_a_body", group(0, 0, 0)),
        // chat.rs `call`, `asked`: the group the slot names, or the fullest.
        busy("group_full", group(259, 20, 20)),
        busy("group_over", group(259, 20, 23)),
        busy("group_without_capacity", group(259, 0, 0)),
        busy("group_with_room", group(259, 20, 4)),
        busy("group_zero_with_room", group(0, 20, 4)),
    ];
    let words = [
        ("malformed", EnvelopeWord::Malformed),
        ("signature", EnvelopeWord::Signature),
        ("delegation", EnvelopeWord::Delegation),
        ("destination", EnvelopeWord::Destination),
        ("payee", EnvelopeWord::Payee),
        ("expired", EnvelopeWord::Expired),
        ("replay", EnvelopeWord::Replay),
        ("body", EnvelopeWord::Body),
        ("cache_full", EnvelopeWord::CacheFull),
        ("lifetime_too_long", EnvelopeWord::LifetimeTooLong),
    ];
    for (name, error) in words {
        rows.push((format!("envelope_{name}"), Refused::Envelope { error }));
    }
    // chat.rs `arrive`: every unread upload, with the most it would have read.
    let unread = u64::try_from(sn46_types::request::BODY_BYTES_MAX).unwrap();
    rows.push(("too_large_upload_unread".into(), Refused::TooLarge { limit_bytes: unread }));
    // chat.rs `chat`: the rewrite found the body over the provider's limit.
    rows.push(("too_large_provider_limit".into(), Refused::TooLarge { limit_bytes: 10 << 20 }));
    rows.push(("no_key".into(), Refused::NoKey { provider: Provider::DeepInfra }));
    rows
}

/// Every fault body the proxy writes (`chat.rs`): its own four, then a provider's status with its
/// scrubbed message.
fn faults() -> Vec<(&'static str, u16, &'static str)> {
    vec![
        ("fault_invalid_output_limit", 400, "invalid output limit"),
        ("fault_unreadable_request", 400, "unreadable request"),
        ("fault_no_key", 0, "no key"),
        ("fault_unreachable", 0, "the provider could not be reached"),
        ("provider_400_context", 400, "This model's maximum context length is 131072 tokens"),
        ("provider_400_capital_context", 400, "Context window exceeded"),
        ("provider_400_other", 400, "max_tokens must be positive"),
        ("provider_413", 413, "request entity too large"),
        ("provider_413_context", 413, "the context is too large"),
        ("provider_422", 422, "unprocessable: bad tool schema"),
        ("provider_429", 429, "rate limit reached"),
        ("provider_401", 401, "invalid api key"),
        ("provider_402", 402, "insufficient balance"),
        ("provider_403", 403, "forbidden"),
        ("provider_408", 408, ""),
        ("provider_504", 504, "upstream timed out"),
        ("provider_500", 500, "internal error"),
        ("provider_404", 404, "model not found"),
        ("provider_503", 503, "overloaded"),
    ]
}

#[test]
fn the_captured_heads_are_what_the_old_writers_write() {
    let mut written: Vec<Old> = refusals()
        .into_iter()
        .map(|(name, refused)| Old { name, status: refused.status(), body: refused.to_body() })
        .collect();
    for (name, status, message) in faults() {
        let fault = ProviderFault { status, message: message.into() };
        written.push(Old {
            name: name.into(),
            status: PROVIDER_FAULT_STATUS,
            body: fault.to_body(),
        });
    }
    let captured: Vec<Old> =
        old_heads().into_iter().filter(|old| !old.name.starts_with("unreadable_")).collect();
    assert_eq!(written.len(), captured.len());
    for (written, captured) in written.iter().zip(&captured) {
        assert_eq!(written, captured, "{}", captured.name);
    }
}

#[test]
fn the_unreadable_heads_are_read_by_neither_old_reader() {
    let unreadable: Vec<Old> =
        old_heads().into_iter().filter(|old| old.name.starts_with("unreadable_")).collect();
    assert_eq!(unreadable.len(), 7);
    for old in unreadable {
        assert!(Refused::from_body(&old.body).is_err(), "{}", old.name);
        assert!(ProviderFault::from_body(&old.body).is_err(), "{}", old.name);
    }
}

const STREAM: &[u8] = include_bytes!("fixtures/hop/stream.sse");
const DOCUMENT: &[u8] = include_bytes!("fixtures/hop/document.sse");
const CUT: &[u8] = include_bytes!("fixtures/hop/cut.sse");
const CUT_DOCUMENT: &[u8] = include_bytes!("fixtures/hop/cut-document.sse");
const BROKEN: &[u8] = include_bytes!("fixtures/hop/broken.sse");
const BROKEN_DOCUMENT: &[u8] = include_bytes!("fixtures/hop/broken-document.sse");
const FAILED: &[u8] = include_bytes!("fixtures/hop/failed.sse");

/// The timings and the group the captured answers were reported with.
fn captured_meta(usage: bool, raw_model: &str, finish: Option<&str>) -> Meta {
    Meta {
        usage: usage.then_some(HopUsage { prompt: 12, cached: 4, output: 3, reasoning: 0 }),
        raw_model: Some(raw_model.into()),
        complete: finish.is_some(),
        finish: finish.map(str::to_owned),
        timings: ProxyTimings {
            verified_micros: 1_200,
            connected_micros: 0,
            headers_micros: 250_000,
            first_token_micros: 400_000,
            provider_status: 200,
            reused_connection: false,
            ttft_ms: 398,
            tokens_per_sec: 90,
        },
        group: group(259, 20, 4),
    }
}

/// The meta of an answer the proxy could not relay (`pump.rs`): nothing known, nothing whole.
fn failed_meta() -> Meta {
    Meta {
        usage: None,
        raw_model: None,
        complete: false,
        finish: None,
        timings: ProxyTimings::default(),
        group: group(0, 0, 0),
    }
}

/// Each captured stream with the meta its last line carries.
fn captured_streams() -> Vec<(&'static str, &'static [u8], Meta)> {
    let deepseek = "deepseek-ai/DeepSeek-V4.1-Flash";
    vec![
        ("stream", STREAM, captured_meta(true, deepseek, Some("stop"))),
        ("document", DOCUMENT, captured_meta(true, deepseek, Some("stop"))),
        ("cut", CUT, captured_meta(false, "kimi-k3.1-pro", Some("length"))),
        ("cut-document", CUT_DOCUMENT, captured_meta(false, "kimi-k3.1-pro", Some("length"))),
        ("broken", BROKEN, captured_meta(false, deepseek, None)),
        ("broken-document", BROKEN_DOCUMENT, captured_meta(false, deepseek, None)),
    ]
}

#[test]
fn the_captured_streams_carry_the_old_first_comment_and_end_in_the_old_meta_line() {
    for (name, bytes, meta) in captured_streams() {
        let line = meta.to_line().unwrap();
        assert!(bytes.ends_with(&line), "{name}");
        let first = bytes.windows(FIRST.len()).filter(|window| *window == FIRST).count();
        assert_eq!(first, 1, "{name}");
    }
    assert_eq!(FAILED, failed_meta().to_line().unwrap());
}
