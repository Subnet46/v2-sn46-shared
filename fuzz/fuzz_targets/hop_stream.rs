//! The two ends of a hop stream. A stream written with `HopWriter` (events, the first mark, a
//! document, the end marker, any meta or the failed one), cut into any chunks, reads back through
//! `HopReader` as exactly what was written; a meta the writer could not write at all reads as a
//! missing one. And any bytes in any chunking are read as the router's reader read them before
//! `stream.rs` (transcribed in the hop's tests), whatever the chunking.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_hop::classify::classify;
use sn46_hop::format::{GroupNow, HopUsage, Meta};
use sn46_hop::stream::{DONE, HopItem, HopReader, HopWriter, NoMeta};
use sn46_log::trace::ProxyTimings;

#[path = "../../crates/sn46-hop/tests/common/mod.rs"]
mod common;
use common::old_router::assert_read_as_before;

#[derive(Debug, Arbitrary)]
struct Report {
    usage: Option<[u64; 4]>,
    raw_model: Option<String>,
    complete: bool,
    finish: Option<String>,
    numbers: [u32; 5],
    group: (u16, u32, u32),
}

#[derive(Debug, Arbitrary)]
enum Part {
    /// One cleaned event carrying this text.
    Token(String),
    /// Two cleaned events sent as one piece.
    Tokens(String, String),
    First,
    Document(String),
    Done,
}

#[derive(Debug, Arbitrary)]
struct Input {
    parts: Vec<Part>,
    /// `None`: the proxy could not relay the answer.
    report: Option<Report>,
    /// The sizes of the chunks the stream arrives in, each one more than its byte.
    cuts: Vec<u8>,
    stream: bool,
    /// Any bytes at all, for the old reader and the new.
    raw: Vec<u8>,
}

/// An item with its bytes owned.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    First,
    Data { raw: Vec<u8>, data: Vec<u8> },
    Meta { meta: Meta, raw_json: String },
}

fn meta_of(report: &Report) -> Meta {
    let [verified_micros, headers_micros, first_token_micros, ttft_ms, tokens_per_sec] =
        report.numbers;
    Meta {
        usage: report.usage.map(|[prompt, cached, output, reasoning]| HopUsage {
            prompt,
            cached,
            output,
            reasoning,
        }),
        raw_model: report.raw_model.clone(),
        complete: report.complete,
        finish: report.finish.clone(),
        timings: ProxyTimings {
            verified_micros,
            connected_micros: 0,
            headers_micros,
            first_token_micros,
            provider_status: 200,
            reused_connection: false,
            ttft_ms,
            tokens_per_sec,
        },
        group: GroupNow { id: report.group.0, capacity: report.group.1, in_flight: report.group.2 },
    }
}

/// A chat chunk carrying `text`, as JSON.
fn chunk(text: &str) -> Vec<u8> {
    let text = serde_json::to_string(text).expect("a string is JSON");
    format!("{{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":{text}}}}}]}}").into_bytes()
}

fn event(payload: &[u8]) -> Vec<u8> {
    [b"data: ", payload, b"\n\n"].concat()
}

fn data(payload: Vec<u8>) -> Got {
    Got::Data { raw: event(&payload), data: payload }
}

/// `bytes` in the chunks `cuts` names; whole when it names none.
fn chunks<'a>(mut bytes: &'a [u8], cuts: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut sizes = cuts.iter().map(|cut| usize::from(*cut) + 1).cycle();
    while !bytes.is_empty() {
        let size = sizes.next().unwrap_or(bytes.len()).min(bytes.len());
        let (head, tail) = bytes.split_at(size);
        out.push(head);
        bytes = tail;
    }
    out
}

/// Writes the parts in the order given (one first mark at most), then the report. Returns the
/// stream, what a reader must get from it, and whether a meta line was written.
fn write(input: &Input) -> (Vec<u8>, Vec<Got>, bool) {
    let mut writer = HopWriter::new();
    let (mut sent, mut expected, mut first) = (Vec::new(), Vec::new(), false);
    for part in &input.parts {
        match part {
            Part::Token(text) => {
                sent.extend_from_slice(&writer.data(&event(&chunk(text))));
                expected.push(data(chunk(text)));
            }
            Part::Tokens(one, two) => {
                let both = [event(&chunk(one)), event(&chunk(two))].concat();
                sent.extend_from_slice(&writer.data(&both));
                expected.extend([data(chunk(one)), data(chunk(two))]);
            }
            Part::First if !first => {
                first = true;
                sent.extend_from_slice(&writer.first());
                expected.push(Got::First);
            }
            Part::First => {}
            Part::Document(text) => {
                let document = writer.document(&chunk(text)).expect("a small document fits");
                sent.extend_from_slice(&document);
                expected.push(data(chunk(text)));
            }
            Part::Done => {
                sent.extend_from_slice(&writer.done());
                expected.push(Got::Data { raw: DONE.to_vec(), data: b"[DONE]".to_vec() });
            }
        }
    }
    let (line, meta) = match input.report.as_ref().map(meta_of) {
        None => (writer.failed(), Meta::from_block(&HopWriter::new().failed()).expect("reads")),
        Some(meta) => {
            let line = writer.meta(&meta);
            // A model id the line cannot carry is left out, not the line.
            let carried =
                if meta.to_line().is_ok() { meta } else { Meta { raw_model: None, ..meta } };
            (line, carried)
        }
    };
    let written = !line.is_empty();
    if written {
        let raw_json = String::from_utf8(serde_json::to_vec(&meta).expect("a meta is JSON"));
        expected.push(Got::Meta { meta, raw_json: raw_json.expect("JSON is text") });
    }
    sent.extend_from_slice(&line);
    (sent, expected, written)
}

fuzz_target!(|input: Input| {
    let (sent, expected, written) = write(&input);
    let mut reader = HopReader::new();
    let mut items = Vec::new();
    let mut got = |item: HopItem<'_>| {
        items.push(match item {
            HopItem::First => Got::First,
            HopItem::Data { raw, data, verdict } => {
                assert_eq!(verdict, classify(data));
                Got::Data { raw: raw.to_vec(), data: data.to_vec() }
            }
            HopItem::Meta { meta, raw_json } => Got::Meta { meta, raw_json: raw_json.to_owned() },
        });
    };
    for chunk in chunks(&sent, &input.cuts) {
        reader.feed(chunk, &mut got).expect("no event is over the limit");
    }
    let end = reader.end(&mut got);
    assert_eq!(items, expected);
    assert_eq!(end, if written { Ok(()) } else { Err(NoMeta::Missing) });

    // The old reader and the new on what was written and on any bytes, in these chunks and whole.
    for bytes in [&sent[..], &input.raw[..]] {
        assert_read_as_before(input.stream, bytes, &chunks(bytes, &input.cuts));
    }
});
