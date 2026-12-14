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
//!
//! Then the streams: the captured ones through [`HopReader`] against the router's reader as it
//! stood (`attempt.rs` `read_stream` and `read_event`, transcribed beside the table), whole, cut
//! at every byte and in every chunking tried; [`HopWriter`] writing the captured streams again
//! byte for byte; and the writer into the reader, split at every byte offset.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use sn46_hop::classify::{Signal, classify};
use sn46_hop::format::{EnvelopeWord, FIRST, GroupNow, HopUsage, Meta, Refused};
use sn46_hop::head::{Head, Meaning, ProxyWhy, UploadEnd};
use sn46_hop::http::{PROVIDER_FAULT_STATUS, ProviderFault};
use sn46_hop::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_hop::stream::{DONE, HopItem, HopReader, HopWriter, NoMeta};
use sn46_log::trace::ProxyTimings;
use sn46_types::error::ClientFaultKind;
use sn46_types::ids::Provider;
use sn46_types::outcome::AttemptFailure;

mod common;
use common::old_router::{
    ACCOUNT, BUSY, Did, Kind, TIMEOUT, Today, UNAVAILABLE, assert_read_as_before, new_reader,
    old_full_numbers, old_reader, old_refusal, reads, rejected, splits, wanted_reader,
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

/// `bytes` in pieces of `size`.
fn pieces(bytes: &[u8], size: usize) -> Vec<&[u8]> {
    bytes.chunks(size).collect()
}

/// Every captured stream, the unrelayable answer's lone meta line included.
fn all_streams() -> Vec<(&'static str, &'static [u8])> {
    let mut streams: Vec<_> = captured_streams().into_iter().map(|(n, b, _)| (n, b)).collect();
    streams.push(("failed", FAILED));
    streams
}

#[test]
fn the_new_reader_does_with_every_captured_stream_what_the_old_one_did() {
    for (name, bytes) in all_streams() {
        for stream in [true, false] {
            let whole = old_reader(stream, &[bytes]);
            assert!(matches!(whole.last(), Some(Did::Report { .. })), "{name}");
            assert_eq!(new_reader(stream, &[bytes]), whole, "{name}");
            // Split in two at every byte, and in pieces of a few sizes.
            for at in 0..=bytes.len() {
                let (head, tail) = bytes.split_at(at);
                assert_eq!(new_reader(stream, &[head, tail]), whole, "{name} split at {at}");
            }
            for size in [1, 2, 3, 7, 64, 1_000] {
                assert_eq!(new_reader(stream, &pieces(bytes, size)), whole, "{name} by {size}");
                assert_eq!(old_reader(stream, &pieces(bytes, size)), whole, "{name} by {size}");
            }
        }
    }
}

#[test]
fn a_captured_stream_cut_at_any_byte_is_read_as_the_old_reader_read_it() {
    for (name, bytes) in all_streams() {
        for stream in [true, false] {
            for end in 0..bytes.len() {
                let cut = &bytes[..end];
                let old = old_reader(stream, &[cut]);
                assert_eq!(new_reader(stream, &[cut]), old, "{name} cut at {end}");
                assert_eq!(new_reader(stream, &pieces(cut, 5)), old, "{name} cut at {end}");
            }
        }
    }
}

#[test]
fn a_streamed_answer_reaches_the_customer_frame_for_frame_with_its_item_before_first_output() {
    let did = new_reader(true, &[STREAM]);
    let (_, _, meta) = captured_streams().remove(0);
    let frames: Vec<&[u8]> = STREAM.split_inclusive(|b| *b == b'\n').collect();
    // Every block is one line and a blank one: the frames are the pairs of lines.
    let blocks: Vec<Vec<u8>> = frames.chunks(2).map(|pair| pair.concat()).collect();
    assert_eq!(blocks.len(), 9);
    let item = |block: usize, token: bool, estimated: u32, kind: Kind| Did::Item {
        bytes: blocks[block].clone(),
        token,
        estimated,
        kind,
    };
    let raw = String::from_utf8(blocks[8].clone()).unwrap();
    let raw = raw.trim_end().strip_prefix(": sn46-meta v1 ").unwrap().to_owned();
    let expected = vec![
        // The role chunk carries no token: sent on, no output yet.
        item(0, false, 0, Kind::Data),
        // Block 1 is `: sn46-first`: on a stream the output begins with the item after it.
        item(2, true, 2, Kind::Data),
        Did::FirstOutput,
        item(3, true, 1, Kind::Data),
        item(4, true, 2, Kind::Data),
        // ADR 0025: the end of the content and the usage are held with the end marker.
        item(5, false, 0, Kind::Final),
        item(6, false, 0, Kind::Final),
        item(7, false, 0, Kind::Done),
        Did::Report { meta, raw: Some(raw) },
    ];
    assert_eq!(did, expected);
    assert_eq!(blocks[1], FIRST);
    assert_eq!(blocks[7], DONE);
}

#[test]
fn a_document_begins_at_the_first_output_comment_and_is_the_events_payload() {
    for (name, bytes, meta) in captured_streams() {
        if !name.ends_with("document") {
            continue;
        }
        let did = new_reader(false, &[bytes]);
        let [
            Did::FirstOutput,
            Did::Item { bytes: document, token, kind, .. },
            Did::Report { meta: read, .. },
        ] = did.as_slice()
        else {
            panic!("{name}: {did:?}");
        };
        assert_eq!(*kind, Kind::Data, "{name}");
        assert!(!*token, "{name}: a document is not a token event");
        assert!(document.starts_with(b"{\"id\":\"chatcmpl-") && document.ends_with(b"}"), "{name}");
        let event = [b"data: ", document.as_slice(), b"\n\n"].concat();
        assert!(bytes.windows(event.len()).any(|window| window == event), "{name}");
        assert_eq!(read, &meta, "{name}");
    }
}

/// Writes `bytes` again with a [`HopWriter`], block by block as the pump made them: the first
/// mark, cleaned events as they are (or the document's event), the proxy's own end marker after
/// a cut, the meta line.
fn written_again(bytes: &[u8], document: bool, cut: bool) -> Vec<u8> {
    let mut writer = HopWriter::new();
    let mut out = Vec::new();
    let mut reader = HopReader::new();
    let mut splitter = Splitter::new(EVENT_BYTES_MAX);
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    splitter.feed(bytes, |event| blocks.push(event.raw.to_vec())).unwrap();
    for block in &blocks {
        let mut items = 0;
        reader
            .feed(block, |item| {
                items += 1;
                out.extend_from_slice(&match item {
                    HopItem::First => writer.first(),
                    HopItem::Data { data, .. } if document => writer.document(data).unwrap(),
                    HopItem::Data { raw, .. } if cut && raw == DONE => writer.done(),
                    HopItem::Data { raw, .. } => writer.data(raw),
                    HopItem::Meta { meta, .. } => writer.meta(&meta),
                });
            })
            .unwrap();
        assert_eq!(items, 1, "every block of a captured stream is the hop's");
    }
    assert_eq!(reader.end(|_| panic!("nothing is left")), Ok(()));
    out
}

#[test]
fn the_writer_writes_every_captured_stream_again_byte_for_byte() {
    for (name, bytes, _) in captured_streams() {
        let again = written_again(bytes, name.ends_with("document"), name.starts_with("cut"));
        assert_eq!(again, bytes, "{name}");
    }
    assert_eq!(&HopWriter::new().failed()[..], FAILED);
    assert_eq!(written_again(FAILED, false, false), FAILED);
}

/// An item with its bytes owned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    First,
    Data { raw: Vec<u8>, data: Vec<u8>, signal: Signal },
    Meta { meta: Meta, raw_json: String },
}

fn got(item: HopItem<'_>) -> Got {
    match item {
        HopItem::First => Got::First,
        HopItem::Data { raw, data, verdict } => {
            assert_eq!(verdict, classify(data));
            Got::Data { raw: raw.to_vec(), data: data.to_vec(), signal: verdict.signal }
        }
        HopItem::Meta { meta, raw_json } => Got::Meta { meta, raw_json: raw_json.to_owned() },
    }
}

/// Everything a reader gets from `chunks`, and how the stream ended.
fn read_all(chunks: &[&[u8]]) -> (Vec<Got>, Result<(), NoMeta>) {
    let mut reader = HopReader::new();
    let mut items = Vec::new();
    for chunk in chunks {
        reader.feed(chunk, |item| items.push(got(item))).unwrap();
    }
    let end = reader.end(|item| items.push(got(item)));
    (items, end)
}

fn token(text: &str) -> Vec<u8> {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
        .into_bytes()
}

fn data(raw: &[u8], signal: Signal) -> Got {
    let payload = raw.strip_prefix(b"data: ").unwrap().strip_suffix(b"\n\n").unwrap();
    Got::Data { raw: raw.to_vec(), data: payload.to_vec(), signal }
}

fn meta_got(meta: &Meta) -> Got {
    let raw_json = String::from_utf8(serde_json::to_vec(meta).unwrap()).unwrap();
    Got::Meta { meta: meta.clone(), raw_json }
}

/// A stream from `write`, read back whole and split in two at every byte offset.
fn round_trip(write: impl Fn(&mut HopWriter) -> Vec<Vec<u8>>, expected: &[Got]) {
    let sent = write(&mut HopWriter::new()).concat();
    for at in 0..=sent.len() {
        let (head, tail) = sent.split_at(at);
        assert_eq!(read_all(&[head, tail]), (expected.to_vec(), Ok(())), "split at {at}");
    }
    assert_eq!(read_all(&pieces(&sent, 1)), (expected.to_vec(), Ok(())));
}

#[test]
fn a_written_stream_with_a_cut_reads_back_at_every_split() {
    let meta = captured_meta(false, "kimi-k3.1-pro", Some("length"));
    let role = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n";
    let (one, two) = (token("Hel"), token("lo \\u00e9\\n"));
    let write = |writer: &mut HopWriter| {
        vec![
            writer.data(role).to_vec(),
            writer.first().to_vec(),
            // Two cleaned events sent as one piece.
            writer.data(&[one.clone(), two.clone()].concat()).to_vec(),
            writer.done().to_vec(),
            writer.meta(&meta).to_vec(),
        ]
    };
    let expected = [
        data(role, Signal::Other),
        Got::First,
        data(&one, Signal::Token),
        data(&two, Signal::Token),
        data(DONE, Signal::Done),
        meta_got(&meta),
    ];
    round_trip(write, &expected);
}

#[test]
fn a_written_document_reads_back_at_every_split() {
    let meta = captured_meta(true, "deepseek-ai/DeepSeek-V4.1-Flash", Some("stop"));
    let document =
        br#"{"choices":[{"index":0,"message":{"content":"Hi"},"finish_reason":"stop"}]}"#;
    let write = |writer: &mut HopWriter| {
        vec![
            writer.first().to_vec(),
            writer.document(document).unwrap().to_vec(),
            writer.meta(&meta).to_vec(),
        ]
    };
    let event = [b"data: ", &document[..], b"\n\n"].concat();
    let payload = Got::Data { raw: event, data: document.to_vec(), signal: Signal::Terminal };
    round_trip(write, &[Got::First, payload, meta_got(&meta)]);
}

#[test]
fn a_written_failure_reads_back_as_a_report_that_nothing_is_whole() {
    round_trip(|writer| vec![writer.failed().to_vec()], &[meta_got(&failed_meta())]);
    assert!(!failed_meta().complete);
}

#[test]
fn keep_alives_other_comments_and_bare_fields_are_dropped() {
    let one = token("a");
    let meta = captured_meta(false, "kimi-k3.1-pro", Some("length"));
    let line = meta.to_line().unwrap();
    let noise: [&[u8]; 5] =
        [b": keep-alive\n\n", b":\n\n", b"event: ping\n\n", b"\n", b": sn46-firstly\n\n"];
    let mut sent = Vec::new();
    for part in [&one[..], FIRST, &one[..], &line[..]] {
        for comment in noise {
            sent.extend_from_slice(comment);
        }
        sent.extend_from_slice(part);
    }
    let expected =
        vec![data(&one, Signal::Token), Got::First, data(&one, Signal::Token), meta_got(&meta)];
    for at in 0..=sent.len() {
        let (head, tail) = sent.split_at(at);
        assert_eq!(read_all(&[head, tail]), (expected.clone(), Ok(())), "split at {at}");
        for stream in [true, false] {
            assert_eq!(new_reader(stream, &[head, tail]), old_reader(stream, &[head, tail]));
        }
    }
}

#[test]
fn a_stream_without_a_meta_line_is_missing_one_and_a_cut_meta_line_is_incomplete() {
    let one = token("a");
    let meta = captured_meta(true, "deepseek-ai/DeepSeek-V4.1-Flash", Some("stop"));
    let line = meta.to_line().unwrap();
    assert_eq!(read_all(&[]), (vec![], Err(NoMeta::Missing)));
    assert_eq!(read_all(&[&one]).1, Err(NoMeta::Missing));
    let named = b": sn46-meta".len();
    for kept in 0..line.len() {
        let sent = [&one[..], &line[..kept]].concat();
        let (items, end) = read_all(&[&sent]);
        // Without its blank line, or its last line end, the whole line still reads.
        let whole = kept >= line.len() - 2;
        let expected = match kept {
            _ if whole => Ok(()),
            _ if kept >= named => Err(NoMeta::Incomplete),
            // Not yet recognisable as a meta line: a comment like any other.
            _ => Err(NoMeta::Missing),
        };
        assert_eq!(end, expected, "{kept} bytes of the meta line");
        assert_eq!(items.len(), 1 + usize::from(whole), "{kept}");
        assert_eq!(new_reader(true, &[&sent]), old_reader(true, &[&sent]), "{kept}");
    }
}

#[test]
fn a_meta_of_another_version_is_incomplete_and_the_last_readable_meta_stands() {
    let meta = captured_meta(true, "deepseek-ai/DeepSeek-V4.1-Flash", Some("stop"));
    let line = meta.to_line().unwrap();
    let other = String::from_utf8(line.clone()).unwrap().replace("sn46-meta v1", "sn46-meta v2");
    assert_eq!(read_all(&[other.as_bytes()]), (vec![], Err(NoMeta::Incomplete)));
    // An unreadable one before or after a readable one changes nothing.
    assert_eq!(read_all(&[other.as_bytes(), &line]), (vec![meta_got(&meta)], Ok(())));
    assert_eq!(read_all(&[&line, other.as_bytes()]), (vec![meta_got(&meta)], Ok(())));
    // Two that read: both are handed over, and the reader of the old code kept the last too.
    let later = Meta { complete: false, finish: None, ..meta.clone() };
    let sent = [line.clone(), later.to_line().unwrap()].concat();
    assert_eq!(read_all(&[&sent]).0, vec![meta_got(&meta), meta_got(&later)]);
    let old = old_reader(true, &[&sent]);
    assert!(matches!(old.last(), Some(Did::Report { meta, .. }) if *meta == later));
    assert_eq!(new_reader(true, &[&sent]), old);
}

/// The old reader stands here as it was, not as today's parser reads: it took a meta spelled
/// with positional arrays, and the one change made since on purpose is named beside it.
#[test]
fn a_meta_spelled_with_an_array_was_a_report_to_the_old_reader_and_is_none_now() {
    let array = b": sn46-meta v1 [null,null,false,null,[0,0,0,0,0,false,0,0],[0,0,0]]\n\n";
    let old = old_reader(true, &[array]);
    assert!(matches!(old[..], [Did::Report { raw: None, .. }]), "no object to keep: {old:?}");
    assert_eq!(wanted_reader(true, &[array]), (vec![Did::Broken], true));
    assert_eq!(new_reader(true, &[array]), vec![Did::Broken]);
    assert_read_as_before(true, array, &[array]);
    // An array inside the object, after a meta that reads: the old reader kept the last, with
    // its numbers; now the one that reads stands.
    let meta = captured_meta(true, "deepseek-ai/DeepSeek-V4.1-Flash", Some("stop"));
    let line = meta.to_line().unwrap();
    let group = serde_json::to_string(&meta.group).unwrap();
    let nested = String::from_utf8(line.clone()).unwrap().replace(&group, "[9,9,9]");
    assert_ne!(nested.as_bytes(), &line[..]);
    let sent = [&line[..], nested.as_bytes()].concat();
    let old = old_reader(true, &[&sent]);
    assert!(matches!(old.last(), Some(Did::Report { meta, .. }) if meta.group.id == 9));
    let (wanted, narrowed) = wanted_reader(true, &[&sent]);
    assert!(narrowed);
    assert!(matches!(wanted.last(), Some(Did::Report { meta: stands, .. }) if *stands == meta));
    assert_read_as_before(true, &sent, &[&line, nested.as_bytes()]);
    // Without an array the two are one.
    assert_eq!(wanted_reader(true, &[&line]), (old_reader(true, &[&line]), false));
}

/// Either reader hands on a chunk's events once the chunk is read: when an event over the limit
/// breaks the stream, what came out before goes by the chunks, so the readers are compared in
/// the same chunks and not across them.
#[test]
fn a_stream_broken_by_an_event_over_the_limit_is_read_as_before_in_the_same_chunks() {
    let one = token("a");
    let over = [b"data: ", &vec![b'x'; EVENT_BYTES_MAX][..], b"\n\n"].concat();
    let sent = [&one[..], &over[..]].concat();
    assert!(!splits(&sent) && splits(&one));
    let cut = [&one[..], &over[..]];
    for stream in [true, false] {
        let apart = new_reader(stream, &cut);
        assert!(apart.len() > 1 && apart.last() == Some(&Did::Broken), "{}", apart.len());
        assert_eq!(new_reader(stream, &[&sent]), vec![Did::Broken]);
        assert_eq!(old_reader(stream, &[&sent]), vec![Did::Broken]);
        assert_read_as_before(stream, &sent, &cut);
        assert_read_as_before(stream, &sent, &[&sent]);
    }
}
