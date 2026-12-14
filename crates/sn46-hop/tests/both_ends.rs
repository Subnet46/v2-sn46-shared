//! Both ends of the hop against each other and against what was on the wire before them.
//!
//! `fixtures/hop/heads.tsv` holds every head a proxy answered with before `head.rs` existed, one
//! per line: a name, the HTTP status, the body. `fixtures/hop/*.sse` are the hop streams the
//! proxy's pump wrote then (its `answer`, `meta` and `meta_line` run on a provider's stream:
//! a streamed answer, a document, each cut at the customer's limit, each with the provider gone
//! before its end, and the meta line of an answer that could not be relayed). The first tests pin
//! those bytes to the writers that made them, so the fixtures cannot drift from the old wire.
//!
//! Then the heads: every [`Head`] written and read back, and every captured head read by
//! [`Head::from_legacy`] to what the router's `attempt.rs` made of it before (`refusal`,
//! `proxy_busy`, `proxy_refused`, `full_numbers`: transcribed in `common/old_router.rs` and as the
//! table in [`expected`], cited by line at the router's revision 8e0f010).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use sn46_hop::format::{EnvelopeWord, FIRST, GroupNow, HopUsage, Meta, Refused};
use sn46_hop::head::{Head, Meaning, ProxyWhy, UploadEnd};
use sn46_hop::http::{PROVIDER_FAULT_STATUS, ProviderFault};
use sn46_log::trace::ProxyTimings;
use sn46_types::error::ClientFaultKind;
use sn46_types::ids::Provider;
use sn46_types::outcome::AttemptFailure;

mod common;
use common::old_router::{
    ACCOUNT, BUSY, TIMEOUT, Today, UNAVAILABLE, old_full_numbers, old_refusal, reads, rejected,
};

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

/// Every outcome, with the status and the body it travels as.
fn new_heads() -> Vec<(Head, u16, &'static str)> {
    let full = group(259, 20, 20);
    vec![
        (Head::Full { group: None }, 429, r#"{"head":"full","group":null}"#),
        (
            Head::Full { group: Some(full) },
            429,
            r#"{"head":"full","group":{"id":259,"capacity":20,"in_flight":20}}"#,
        ),
        (
            Head::ProviderBusy { group: group(259, 20, 4) },
            429,
            r#"{"head":"provider_busy","group":{"id":259,"capacity":20,"in_flight":4}}"#,
        ),
        (
            Head::Envelope { error: EnvelopeWord::Expired },
            403,
            r#"{"head":"envelope","error":"expired"}"#,
        ),
        (
            Head::NoKey { provider: Provider::Surplus },
            503,
            r#"{"head":"no_key","provider":"surplus"}"#,
        ),
        (Head::TooLarge { limit: 10 << 20 }, 413, r#"{"head":"too_large","limit_bytes":10485760}"#),
        (
            Head::UploadUnfinished { why: UploadEnd::Deadline },
            408,
            r#"{"head":"upload_unfinished","why":"deadline"}"#,
        ),
        (
            Head::UploadUnfinished { why: UploadEnd::Reset },
            408,
            r#"{"head":"upload_unfinished","why":"reset"}"#,
        ),
        (
            Head::UploadUnfinished { why: UploadEnd::Protocol },
            408,
            r#"{"head":"upload_unfinished","why":"protocol"}"#,
        ),
        (
            Head::ProxyFault { why: ProxyWhy::RequestUnreadable },
            500,
            r#"{"head":"proxy_fault","why":"request_unreadable"}"#,
        ),
        (
            Head::ProxyFault { why: ProxyWhy::AnswerUnrelayable },
            500,
            r#"{"head":"proxy_fault","why":"answer_unrelayable"}"#,
        ),
        (
            Head::provider(0, "the provider could not be reached"),
            502,
            r#"{"head":"provider","status":0,"message":"the provider could not be reached"}"#,
        ),
        (
            Head::provider(400, "maximum context length is 8192"),
            502,
            r#"{"head":"provider","status":400,"message":"maximum context length is 8192"}"#,
        ),
        (Head::provider(429, ""), 502, r#"{"head":"provider","status":429,"message":""}"#),
    ]
}

#[test]
fn every_head_is_written_as_its_own_form_and_read_back() {
    for (head, status, body) in new_heads() {
        assert_eq!(head.to_response(), (status, body.as_bytes().to_vec()), "{head:?}");
        assert_eq!(Head::from_response(status, body.as_bytes()), Ok(head.clone()), "{head:?}");
        // No reader of the forms before reads the new one as something else.
        assert!(Head::from_legacy(status, body.as_bytes()).is_err(), "{head:?}");
        assert!(Refused::from_body(body.as_bytes()).is_err(), "{head:?}");
        assert!(ProviderFault::from_body(body.as_bytes()).is_err(), "{head:?}");
    }
}

#[test]
fn a_provider_head_of_every_status_is_read_back_with_its_meaning() {
    for status in 0..=u16::MAX {
        for message in ["", "context", "Context", "said \"no\"\n\ttwice \u{e9}\u{4e2d}"] {
            let head = Head::provider(status, message);
            let (http, body) = head.to_response();
            assert_eq!(http, 502);
            assert_eq!(Head::from_response(http, &body), Ok(head.clone()), "{status}");
            let Head::Provider { meaning, .. } = head else { panic!("a provider head") };
            assert_eq!(meaning, Meaning::of_text(status, message), "{status}");
        }
    }
}

/// What the router made of each captured head, by the arm of `attempt.rs` that decided it.
fn expected(name: &str, message: &str) -> Today {
    let context = ClientFaultKind::ContextLengthExceeded;
    let parameter = ClientFaultKind::InvalidParameter;
    match name {
        // 138-140: the sentinel, or any group carrying its capacity, is the proxy being full.
        "busy_no_room_for_a_body" | "busy_group_full" | "busy_group_over" => Today::Full,
        "busy_group_without_capacity" => Today::Full,
        // 142: a group with room is the provider being busy, an ordinary retry.
        "busy_group_with_room" | "busy_group_zero_with_room" => BUSY,
        // 168.
        _ if name.starts_with("envelope_") => Today::Refused(AttemptFailure::ByRouter),
        // 169: an unread upload and a body over the limit alike.
        "too_large_upload_unread" | "too_large_provider_limit" => {
            Today::Refused(AttemptFailure::ClientFault { status: 413 })
        }
        // 170.
        "no_key" => UNAVAILABLE,
        // 186, 190-191: the proxy's own 400s were the customer's parameter.
        "fault_invalid_output_limit" | "fault_unreadable_request" => {
            rejected(400, parameter, message)
        }
        // 198: the proxy's unreadable key and an unreachable provider were timeouts.
        "fault_no_key" | "fault_unreachable" => TIMEOUT,
        // 190: "context" in lower case only.
        "provider_400_context" => rejected(400, context, message),
        "provider_400_capital_context" | "provider_400_other" => rejected(400, parameter, message),
        // 188: a 413 is the payload's size whatever its text says.
        "provider_413" | "provider_413_context" => {
            rejected(413, ClientFaultKind::PayloadTooLarge, message)
        }
        // 189.
        "provider_422" => rejected(422, ClientFaultKind::Unprocessable, message),
        // 196.
        "provider_429" => BUSY,
        // 197: 402 with them.
        "provider_401" | "provider_402" | "provider_403" => ACCOUNT,
        // 198.
        "provider_408" | "provider_504" => TIMEOUT,
        // 200.
        "provider_500" | "provider_404" | "provider_503" => UNAVAILABLE,
        // 182-183: a body neither form reads.
        _ if name.starts_with("unreadable_") => UNAVAILABLE,
        _ => panic!("no row for {name}"),
    }
}

/// A fault's message, as the test reads it back out of its captured body.
fn message_of(body: &[u8]) -> String {
    ProviderFault::from_body(body).map(|fault| fault.message).unwrap_or_default()
}

#[test]
fn every_captured_head_reads_to_what_the_router_made_of_it() {
    for old in old_heads() {
        let was = expected(&old.name, &message_of(&old.body));
        assert_eq!(old_refusal(old.status, &old.body), was, "{}: the transcription", old.name);
        let head = Head::from_legacy(old.status, &old.body);
        assert_eq!(reads(&head), was, "{}", old.name);
        assert_eq!(Head::from_response(old.status, &old.body), head, "{}", old.name);
        // Written again in the new form, it still means the same.
        if let Ok(head) = head {
            let (status, body) = head.to_response();
            assert_eq!(Head::from_response(status, &body), Ok(head), "{}", old.name);
        }
    }
}

#[test]
fn the_old_forms_that_hide_their_cause_read_as_they_always_did() {
    let read = |name: &str| {
        let old = old_heads().into_iter().find(|old| old.name == name).unwrap();
        Head::from_legacy(old.status, &old.body).unwrap()
    };
    // The proxy's unreadable key travelled as a provider that gave no answer.
    assert_eq!(read("fault_no_key"), Head::provider(0, "no key"));
    // Its own refusals travelled as a provider's 400.
    assert_eq!(read("fault_unreadable_request"), Head::provider(400, "unreadable request"));
    assert_eq!(read("fault_invalid_output_limit"), Head::provider(400, "invalid output limit"));
    // An upload that did not arrive travelled as a body over the limit.
    let unread = u64::try_from(sn46_types::request::BODY_BYTES_MAX).unwrap();
    assert_eq!(read("too_large_upload_unread"), Head::TooLarge { limit: unread });
    // "No room for a body" travelled as a busy group that is no group.
    assert_eq!(read("busy_no_room_for_a_body"), Head::Full { group: None });
    assert_eq!(read("no_key"), Head::NoKey { provider: Provider::DeepInfra });
    assert_eq!(read("envelope_replay"), Head::Envelope { error: EnvelopeWord::Replay });
}

#[test]
fn an_unfinished_upload_and_a_proxys_own_fault_are_an_unavailable_slot_never_the_customers() {
    let unfinished = [UploadEnd::Deadline, UploadEnd::Reset, UploadEnd::Protocol];
    for why in unfinished {
        assert_eq!(reads(&Ok(Head::UploadUnfinished { why })), UNAVAILABLE, "{why:?}");
    }
    for why in [ProxyWhy::RequestUnreadable, ProxyWhy::AnswerUnrelayable] {
        assert_eq!(reads(&Ok(Head::ProxyFault { why })), UNAVAILABLE, "{why:?}");
    }
    // Their old forms were the customer's 413, the customer's parameter and a timeout.
    let old = |name: &str| expected(name, &format!("{} request", name.replace("fault_", "")));
    let too_large = Today::Refused(AttemptFailure::ClientFault { status: 413 });
    assert_eq!(old("too_large_upload_unread"), too_large);
    assert!(matches!(old("fault_unreadable_request"), Today::Rejected { status: 400, .. }));
    assert_eq!(old("fault_no_key"), TIMEOUT);
}

#[test]
fn an_old_busy_of_any_group_reads_as_the_router_read_it() {
    let numbers = [0, 1, 2, 19, 20, 21, u32::MAX];
    for id in [0u16, 1, 259] {
        for capacity in numbers {
            for in_flight in numbers {
                let group = group(id, capacity, in_flight);
                let body = Refused::Busy { group }.to_body();
                let head = Head::from_legacy(429, &body);
                assert_eq!(reads(&head), old_refusal(429, &body), "{group:?}");
                let head = head.unwrap();
                for sent_to in [0u16, 1, 259] {
                    // The router reported a group only after reading the head as full (119).
                    let was = (old_refusal(429, &body) == Today::Full)
                        .then(|| old_full_numbers(sent_to, group))
                        .flatten();
                    let now = head.full_for(sent_to).map(|g| (g.capacity, g.in_flight));
                    assert_eq!(now, was, "{group:?} sent to {sent_to}");
                }
            }
        }
    }
}

#[test]
fn an_old_fault_of_any_status_reads_as_the_router_read_it() {
    let messages = ["", "context", "Context", "the context window", "deepinfra said no"];
    for status in 0..=u16::MAX {
        for message in messages {
            let body = ProviderFault { status, message: message.into() }.to_body();
            let head = Head::from_legacy(502, &body);
            assert_eq!(reads(&head), old_refusal(502, &body), "{status} {message}");
        }
    }
}
