//! The router's reading of the hop as it stood before `head.rs` and `stream.rs`, transcribed from
//! its `attempt.rs` (revision 8e0f010, cited by line) with only the result types changed: the
//! flow's own are not in reach of this crate. The tests and the fuzz targets hold the new readers
//! to it.

use sn46_hop::classify::{Signal, Verdict, classify};
use sn46_hop::format::{
    FINISH_BYTES_MAX, FIRST, FormatError, GroupNow, HopComment, META_BYTES_MAX, Meta, Refused,
    model_id_ok,
};
use sn46_hop::head::{Head, Meaning};
use sn46_hop::http::ProviderFault;
use sn46_hop::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_hop::stream::{HopItem, HopReader};
use sn46_types::error::{ClientFaultKind, Scrubbed};
use sn46_types::ids::Model;
use sn46_types::outcome::AttemptFailure;

/// What the router handed its flow for a head (`sn46-flow`'s `HeadResult` without `Accepted`),
/// the rejected request's message as the customer would see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Today {
    Full,
    Refused(AttemptFailure),
    Rejected { status: u16, kind: ClientFaultKind, message: String },
}

pub const MODEL: Model = Model::DeepSeekV41Flash;
pub const BUSY: Today = Today::Refused(AttemptFailure::Busy { retry_after_secs: None });
pub const UNAVAILABLE: Today = Today::Refused(AttemptFailure::Unavailable);
pub const TIMEOUT: Today = Today::Refused(AttemptFailure::Timeout);
pub const ACCOUNT: Today = Today::Refused(AttemptFailure::AccountRefused);

pub fn rejected(status: u16, kind: ClientFaultKind, message: &str) -> Today {
    let message = Scrubbed::from_provider(message, MODEL, "").as_str().to_owned();
    Today::Rejected { status, kind, message }
}

/// The router's `attempt.rs` `refusal` with `proxy_busy` and `proxy_refused`, as it stood before
/// `head.rs` (lines 137-143, 165-172 and 175-202), moved here unchanged but for the result type.
pub fn old_refusal(status: u16, body: &[u8]) -> Today {
    if let Ok(refused) = Refused::from_body(body) {
        return match refused {
            Refused::Busy { group } => {
                let no_group = group.id == 0 && group.capacity == 0;
                if no_group || group.in_flight >= group.capacity {
                    return Today::Full;
                }
                BUSY
            }
            Refused::Envelope { .. } => Today::Refused(AttemptFailure::ByRouter),
            Refused::TooLarge { .. } => Today::Refused(AttemptFailure::ClientFault { status: 413 }),
            Refused::NoKey { .. } => UNAVAILABLE,
        };
    }
    let Ok(fault) = ProviderFault::from_body(body) else {
        return UNAVAILABLE;
    };
    match fault.status {
        400 | 413 | 422 => {
            let kind = match fault.status {
                413 => ClientFaultKind::PayloadTooLarge,
                422 => ClientFaultKind::Unprocessable,
                _ if fault.message.contains("context") => ClientFaultKind::ContextLengthExceeded,
                _ => ClientFaultKind::InvalidParameter,
            };
            rejected(fault.status, kind, &fault.message)
        }
        429 => BUSY,
        401..=403 => ACCOUNT,
        0 | 408 | 504 => TIMEOUT,
        _ if status == 0 => UNAVAILABLE,
        _ => UNAVAILABLE,
    }
}

/// The router's `full_numbers` as it stood (lines 157-162).
pub const fn old_full_numbers(sent_to: u16, group: GroupNow) -> Option<(u32, u32)> {
    if group.id != sent_to || group.capacity == 0 {
        return None;
    }
    Some((group.capacity, group.in_flight.saturating_add(1)))
}

/// What a router hands its flow for a head now: the table of `head.rs`. (Whether the slot is
/// blamed is the router's to say beside it; the flow's result type has no place for it.)
pub fn reads(head: &Result<Head, FormatError>) -> Today {
    match head {
        Err(_) => UNAVAILABLE,
        Ok(Head::Full { .. }) => Today::Full,
        Ok(Head::ProviderBusy { .. }) => BUSY,
        Ok(Head::Envelope { .. }) => Today::Refused(AttemptFailure::ByRouter),
        Ok(Head::NoKey { .. }) => UNAVAILABLE,
        Ok(Head::TooLarge { .. }) => Today::Refused(AttemptFailure::ClientFault { status: 413 }),
        Ok(Head::Provider { meaning, status, message }) => match meaning {
            Meaning::Busy => BUSY,
            Meaning::KeyRefused | Meaning::Unpaid => ACCOUNT,
            Meaning::Timeout | Meaning::Unreachable => TIMEOUT,
            Meaning::Failed => UNAVAILABLE,
            Meaning::Request(kind) => match kind.fault() {
                Some(kind) => rejected(*status, kind, message),
                None => UNAVAILABLE,
            },
        },
        // Only a proxy with `head.rs` writes these: never the customer's fault.
        Ok(Head::UploadUnfinished { .. } | Head::ProxyFault { .. }) => UNAVAILABLE,
    }
}

/// What kind of item the router hands its flow (`sn46-flow`'s `ItemKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unreadable,
    Done,
    Error,
    Final,
    Data,
}

/// What the router's attempt reader told the flow about a stream, in order (`sn46-flow`'s
/// `Event`): the customer's bytes are the items', the settlement reads the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Did {
    FirstOutput,
    Item {
        bytes: Vec<u8>,
        token: bool,
        estimated: u32,
        kind: Kind,
    },
    /// The meta, and its JSON as kept for a canary's answer.
    Report {
        meta: Meta,
        raw: Option<String>,
    },
    Broken,
}

/// `attempt.rs` `read_event`, 274-299: the item of a data event, and whether it starts the output.
pub fn item(stream: bool, raw: &[u8], data: &[u8], verdict: &Verdict<'_>) -> (Did, bool) {
    let kind = match verdict.signal {
        _ if verdict.unreadable => Kind::Unreadable,
        Signal::Done => Kind::Done,
        Signal::Error => Kind::Error,
        Signal::TokenTerminal | Signal::Terminal if stream => Kind::Final,
        _ => Kind::Data,
    };
    let token = matches!(verdict.signal, Signal::Token | Signal::TokenTerminal);
    let starts = matches!(verdict.signal, Signal::Token | Signal::TokenTerminal | Signal::Terminal);
    let bytes = if stream { raw.to_vec() } else { data.to_vec() };
    let item = Did::Item { bytes, token, estimated: verdict.own_tokens(), kind };
    (item, starts || (!stream && kind == Kind::Data))
}

#[derive(Debug, Default)]
pub struct Reading {
    meta: Option<Meta>,
    meta_raw: Option<String>,
    output: bool,
    out: Vec<Did>,
    /// A meta the old reader took was refused under [`Metas::ObjectsOnly`].
    narrowed: bool,
}

impl Reading {
    pub fn data(&mut self, stream: bool, raw: &[u8], data: &[u8], verdict: &Verdict<'_>) {
        let (item, starts) = item(stream, raw, data, verdict);
        self.out.push(item);
        if !self.output && starts {
            self.output = true;
            self.out.push(Did::FirstOutput);
        }
    }

    pub fn first(&mut self, stream: bool) {
        if !stream && !self.output {
            self.output = true;
            self.out.push(Did::FirstOutput);
        }
    }
}

/// Whether the reading is the old one to the letter, or the old one with the one change made
/// since on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Metas {
    /// As `format.rs` read them at that revision: the JSON went straight to serde's derived
    /// reader, which also takes a struct's fields as a positional array.
    AsTheyStood,
    /// A meta whose JSON holds an array at any depth is not a meta any more: no proxy wrote one,
    /// and the router had no JSON object to keep from it. It reads as a meta line that does not
    /// read, which leaves an earlier meta standing.
    ObjectsOnly,
}

/// Whether `json` holds an array at any depth: the oracle's own reading of the change, by the
/// parsed value and not by the hop's scanner.
fn holds_array(json: &[u8]) -> bool {
    fn any(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Array(_) => true,
            serde_json::Value::Object(members) => members.values().any(any),
            _ => false,
        }
    }
    serde_json::from_slice::<serde_json::Value>(json).is_ok_and(|value| any(&value))
}

/// `format.rs` `hop_comment` with `Meta::from_block` and `Meta::check` as they stood (revision
/// 8f6e195, the one the router at 8e0f010 pinned), frozen here: the readers under test call
/// today's, and an oracle that did too would follow every change to it. `narrowed` is set when
/// [`Metas::ObjectsOnly`] refuses a meta that stood.
fn old_hop_comment(
    block: &[u8],
    metas: Metas,
    narrowed: &mut bool,
) -> Result<Option<HopComment>, FormatError> {
    if block == FIRST || FIRST.strip_suffix(b"\n") == Some(block) {
        return Ok(Some(HopComment::First));
    }
    if !block.starts_with(b": sn46-meta") {
        return Ok(None);
    }
    if block.len() > META_BYTES_MAX {
        return Err(FormatError::TooLong);
    }
    let body = block.strip_prefix(b": sn46-meta v1 ").ok_or(FormatError::Malformed)?;
    let json = body.strip_suffix(b"\n\n").or_else(|| body.strip_suffix(b"\n")).unwrap_or(body);
    if json.contains(&b'\n') {
        return Err(FormatError::Malformed);
    }
    let meta: Meta = serde_json::from_slice(json).map_err(|_| FormatError::Malformed)?;
    if let Some(usage) = meta.usage {
        usage.tokens()?;
    }
    let model_ok = meta.raw_model.as_deref().is_none_or(model_id_ok);
    let finish_ok = meta.finish.as_ref().is_none_or(|f| {
        f.len() <= FINISH_BYTES_MAX && f.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    });
    if !model_ok || !finish_ok {
        return Err(FormatError::Range);
    }
    if metas == Metas::ObjectsOnly && holds_array(json) {
        *narrowed = true;
        return Err(FormatError::Malformed);
    }
    Ok(Some(HopComment::Meta(meta)))
}

/// `attempt.rs` `read_event` as it stood (252-273): the comment branch and the brace split.
fn old_read_event(stream: bool, metas: Metas, raw: &[u8], data: Option<&[u8]>, r: &mut Reading) {
    let Some(data) = data else {
        match old_hop_comment(raw, metas, &mut r.narrowed) {
            Ok(Some(HopComment::Meta(meta))) => {
                r.meta = Some(meta);
                let text = String::from_utf8_lossy(raw);
                let json = text.trim_end().split_once('{').map(|(_, rest)| format!("{{{rest}"));
                r.meta_raw = json;
            }
            Ok(Some(HopComment::First)) => r.first(stream),
            _ => {}
        }
        return;
    };
    r.data(stream, raw, data, &classify(data));
}

/// `attempt.rs` `read_stream` as it stood (211-250), the body's frames given as `chunks`.
fn old_read_stream(stream: bool, metas: Metas, chunks: &[&[u8]]) -> (Vec<Did>, bool) {
    let mut splitter = Splitter::new(EVENT_BYTES_MAX);
    let mut reading = Reading::default();
    let mut sent = Vec::new();
    for chunk in chunks {
        let split =
            splitter.feed(chunk, |e| old_read_event(stream, metas, e.raw, e.data, &mut reading));
        if split.is_err() {
            sent.push(Did::Broken);
            return (sent, reading.narrowed);
        }
        sent.append(&mut reading.out);
    }
    let _ = splitter.finish(|e| old_read_event(stream, metas, e.raw, e.data, &mut reading));
    sent.append(&mut reading.out);
    sent.push(match reading.meta.take() {
        Some(meta) => Did::Report { meta, raw: reading.meta_raw.take() },
        None => Did::Broken,
    });
    (sent, reading.narrowed)
}

/// What the router's reader did with these chunks, to the letter.
pub fn old_reader(stream: bool, chunks: &[&[u8]]) -> Vec<Did> {
    old_read_stream(stream, Metas::AsTheyStood, chunks).0
}

/// What the new reader is held to: the old reading with the one change made on purpose
/// ([`Metas::ObjectsOnly`]), and whether that change made a difference on these chunks.
pub fn wanted_reader(stream: bool, chunks: &[&[u8]]) -> (Vec<Did>, bool) {
    old_read_stream(stream, Metas::ObjectsOnly, chunks)
}

/// Whether no event of `bytes` is over the reader's limit.
pub fn splits(bytes: &[u8]) -> bool {
    Splitter::new(EVENT_BYTES_MAX).feed(bytes, |_| {}).is_ok()
}

/// Holds the new reader to the old one on `bytes`, read in the chunks `cut` and whole.
pub fn assert_read_as_before(stream: bool, bytes: &[u8], cut: &[&[u8]]) {
    let old = old_reader(stream, cut);
    let (wanted, narrowed) = wanted_reader(stream, cut);
    assert!(narrowed || wanted == old, "only a meta with an array is read differently");
    assert_eq!(new_reader(stream, cut), wanted);
    // Read whole it is the same, unless an event over the limit breaks the stream: either reader
    // hands on what a chunk completed once that chunk is read, so what comes out before the
    // break goes by the chunks, for both alike.
    if splits(bytes) {
        assert_eq!(new_reader(stream, &[bytes]), wanted);
    }
}

pub fn on_item(stream: bool, item: HopItem<'_>, r: &mut Reading) {
    match item {
        HopItem::First => r.first(stream),
        HopItem::Data { raw, data, verdict } => r.data(stream, raw, data, &verdict),
        HopItem::Meta { meta, raw_json } => {
            r.meta = Some(meta);
            r.meta_raw = Some(raw_json.to_owned());
        }
    }
}

/// The same reader on [`HopReader`]: what is left of `read_stream` and `read_event`.
pub fn new_reader(stream: bool, chunks: &[&[u8]]) -> Vec<Did> {
    let mut reader = HopReader::new();
    let mut reading = Reading::default();
    let mut sent = Vec::new();
    for chunk in chunks {
        if reader.feed(chunk, |item| on_item(stream, item, &mut reading)).is_err() {
            sent.push(Did::Broken);
            return sent;
        }
        sent.append(&mut reading.out);
    }
    let end = reader.end(|item| on_item(stream, item, &mut reading));
    sent.append(&mut reading.out);
    assert_eq!(end.is_ok(), reading.meta.is_some(), "the end says whether a meta was read");
    sent.push(match reading.meta.take() {
        Some(meta) => Did::Report { meta, raw: reading.meta_raw.take() },
        None => Did::Broken,
    });
    sent
}
