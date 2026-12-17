//! The two ends of a hop stream, the body of an attempt the proxy accepted (ADR 0013).
//!
//! [`HopWriter`] is the proxy's end: it frames what the proxy sends, in order. Cleaned provider
//! events pass as they are; `: sn46-first` goes before the event that carries the first token; a
//! customer who did not stream gets one `data:` event holding the whole document; an answer the
//! proxy cut at the customer's limit gets the end marker from the proxy; `: sn46-meta v1` is the
//! last word. [`HopReader`] is the router's end: bytes in, in any chunking, and out come the
//! first-output mark, every data event with its verdict, and the meta.
//!
//! The reader drops every block that is neither: a keep-alive or any other comment, and a block of
//! fields without data. A stream that ends without a meta the reader could read is broken, and
//! [`HopReader::end`] says which way: no meta line came ([`NoMeta::Missing`]), or one came that
//! does not read ([`NoMeta::Incomplete`]: cut off on the way, or not this version). Both are the
//! miner's side to the router. A meta that reads and says `complete: false` is not the reader's
//! business: it is a report, of an answer that did not end whole.
//!
//! The bytes are the ones the proxy's pump and the router's attempt reader wrote and read before
//! this module; `tests/both_ends.rs` holds captured streams to prove it.

use bytes::Bytes;
use memchr::memchr2;
use sn46_log::trace::ProxyTimings;

use crate::classify::{Verdict, classify};
use crate::format::{FIRST, GroupNow, HopComment, Meta, hop_comment};
use crate::sse::{EVENT_BYTES_MAX, Event, SplitError, Splitter};

/// The end marker of a streamed answer, as a provider writes it and as the proxy writes it after
/// a cut.
pub const DONE: &[u8] = b"data: [DONE]\n\n";

/// A document that does not fit one hop event of [`EVENT_BYTES_MAX`] bytes with its framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a document larger than one hop event")]
pub struct DocumentTooLarge;

/// The proxy's end of one hop stream. Each call gives the bytes to send next; the calls come in
/// the stream's order, and nothing follows [`HopWriter::meta`] or [`HopWriter::failed`].
#[derive(Debug, Default)]
pub struct HopWriter {
    first: bool,
    ended: bool,
}

impl HopWriter {
    pub const fn new() -> Self {
        Self { first: false, ended: false }
    }

    /// The mark that the provider's first token came: sent once, before the event carrying it.
    pub fn first(&mut self) -> Bytes {
        debug_assert!(!self.first, "one first-output mark a stream");
        debug_assert!(!self.ended);
        self.first = true;
        Bytes::from_static(FIRST)
    }

    /// Cleaned events, each already a whole `data:` block: sent as they are.
    pub fn data(&mut self, events: &[u8]) -> Bytes {
        debug_assert!(!self.ended);
        debug_assert!(!events.is_empty(), "nothing to send is not sent");
        Bytes::copy_from_slice(events)
    }

    /// The whole answer of a customer who did not stream, as one event (C9). A document is
    /// nearly always one line; one that holds line ends (a provider's `usage` object is kept as
    /// written) gets `data: ` before each of its lines, which the reader joins again with LF, so
    /// no part of it is lost.
    ///
    /// An event over [`EVENT_BYTES_MAX`] is one the reader fails the stream at, so none is
    /// written: the proxy then has no answer to relay and ends with [`HopWriter::failed`].
    pub fn document(&mut self, document: &[u8]) -> Result<Bytes, DocumentTooLarge> {
        debug_assert!(!self.ended);
        if document.len().saturating_add(8) > EVENT_BYTES_MAX {
            return Err(DocumentTooLarge);
        }
        let mut event = Vec::with_capacity(document.len().saturating_add(8));
        let mut rest = document;
        // Bounded: every turn but the last takes at least the line end it found.
        loop {
            let (line, after) = match memchr2(b'\n', b'\r', rest) {
                None => (rest, None),
                Some(at) => {
                    let (line, end) = rest.split_at(at);
                    let ends = if end.starts_with(b"\r\n") { 2 } else { 1 };
                    (line, end.get(ends..))
                }
            };
            event.extend_from_slice(b"data: ");
            event.extend_from_slice(line);
            event.push(b'\n');
            // Each line brings its own `data: `: many short ones outgrow the event too.
            if event.len() >= EVENT_BYTES_MAX {
                return Err(DocumentTooLarge);
            }
            match after {
                Some(after) => rest = after,
                None => break,
            }
        }
        event.push(b'\n');
        debug_assert!(event.len() >= document.len().saturating_add(8));
        debug_assert!(event.len() <= EVENT_BYTES_MAX);
        Ok(Bytes::from(event))
    }

    /// The end marker of a streamed answer the proxy itself ended, at the customer's limit. A
    /// provider's own end marker is an event like any other and goes through [`HopWriter::data`].
    pub fn done(&mut self) -> Bytes {
        debug_assert!(!self.ended);
        Bytes::from_static(DONE)
    }

    /// The meta line, the stream's last block. A provider's model id the line cannot carry is
    /// left out rather than the line. Empty when no line can be written at all (a finish reason
    /// that is no word, a line over its limit): the reader then finds no meta and the attempt is
    /// broken, never misreported.
    pub fn meta(&mut self, meta: &Meta) -> Bytes {
        debug_assert!(!self.ended, "one meta line a stream");
        self.ended = true;
        let line = meta
            .to_line()
            .or_else(|_| Meta { raw_model: None, ..meta.clone() }.to_line())
            .unwrap_or_default();
        debug_assert!(line.is_empty() || line.ends_with(b"\n\n"));
        Bytes::from(line)
    }

    /// The meta line of an answer the proxy could not relay: nothing known, nothing whole, no
    /// group. The router gets a report that the attempt failed, not a bare close.
    pub fn failed(&mut self) -> Bytes {
        let line = self.meta(&Meta {
            usage: None,
            raw_model: None,
            complete: false,
            finish: None,
            timings: ProxyTimings::default(),
            group: GroupNow { id: 0, capacity: 0, in_flight: 0 },
        });
        debug_assert!(!line.is_empty(), "this meta always writes");
        line
    }
}

/// One thing a hop stream said.
#[derive(Clone, PartialEq, Eq)]
pub enum HopItem<'a> {
    /// `: sn46-first`: the provider's first token came. For a customer who did not stream it is
    /// the only sign that generation began before the document arrives.
    First,
    /// An event with data. `raw` is the block as received, blank line included: what a streaming
    /// customer is sent. `data` is its payload: the document of a customer who did not stream.
    Data { raw: &'a [u8], data: &'a [u8], verdict: Verdict<'a> },
    /// `: sn46-meta v1`: the proxy's report. `raw_json` is its JSON as the proxy wrote it. The
    /// last one of a stream stands.
    Meta { meta: Meta, raw_json: &'a str },
}

/// The data is the customer's answer, so Debug shows only its size (AGENTS.md: customer text
/// never in Debug).
impl std::fmt::Debug for HopItem<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::First => f.write_str("First"),
            Self::Data { raw, verdict, .. } => f
                .debug_struct("Data")
                .field("raw_bytes", &raw.len())
                .field("signal", &verdict.signal)
                .finish(),
            Self::Meta { meta, .. } => f.debug_struct("Meta").field("meta", meta).finish(),
        }
    }
}

/// Why a stream that ended has no report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoMeta {
    /// No meta line came: the stream stopped before the proxy's last word.
    #[error("the stream ended without a meta line")]
    Missing,
    /// A meta line came and does not read: cut off on the way, or not this version.
    #[error("the stream's meta line does not read")]
    Incomplete,
}

/// What the reader knows of the stream's meta so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetaSeen {
    None,
    Unreadable,
    Read,
}

/// The router's end of one hop stream.
#[derive(Debug)]
pub struct HopReader {
    splitter: Splitter,
    meta: MetaSeen,
}

impl Default for HopReader {
    fn default() -> Self {
        Self::new()
    }
}

impl HopReader {
    pub fn new() -> Self {
        Self { splitter: Splitter::new(EVENT_BYTES_MAX), meta: MetaSeen::None }
    }

    /// Reads a chunk; `on_item` gets what every block it completes said, in order. Any chunking
    /// of the same bytes gives the same items. An error is an event past the splitter's limit:
    /// the stream cannot be read further.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        mut on_item: impl FnMut(HopItem<'_>),
    ) -> Result<(), SplitError> {
        let Self { splitter, meta } = self;
        splitter.feed(chunk, |event| {
            if let Some(item) = read(&event, meta) {
                on_item(item);
            }
        })
    }

    /// The stream ended cleanly. A last block without its blank line is read like any other;
    /// then `Err` says why there is no report, if no meta was read.
    pub fn end(&mut self, mut on_item: impl FnMut(HopItem<'_>)) -> Result<(), NoMeta> {
        let Self { splitter, meta } = self;
        // A tail the splitter cannot complete says nothing: what was read before it stands.
        let finished = splitter.finish(|event| {
            if let Some(item) = read(&event, meta) {
                on_item(item);
            }
        });
        debug_assert!(finished.is_err() || splitter.held_len() == 0, "nothing is left unread");
        match self.meta {
            MetaSeen::Read => Ok(()),
            MetaSeen::Unreadable => Err(NoMeta::Incomplete),
            MetaSeen::None => Err(NoMeta::Missing),
        }
    }
}

/// What one block says; `None` for a block that is not the hop's and carries no data.
fn read<'a>(event: &Event<'a>, seen: &mut MetaSeen) -> Option<HopItem<'a>> {
    if let Some(data) = event.data {
        debug_assert!(data.len() <= event.raw.len(), "a block holds its payload");
        return Some(HopItem::Data { raw: event.raw, data, verdict: classify(data) });
    }
    match hop_comment(event.raw) {
        Ok(Some(HopComment::First)) => Some(HopItem::First),
        Ok(Some(HopComment::Meta(meta))) => {
            *seen = MetaSeen::Read;
            Some(HopItem::Meta { meta, raw_json: meta_json(event.raw) })
        }
        Ok(None) => None,
        Err(_) => {
            if *seen == MetaSeen::None {
                *seen = MetaSeen::Unreadable;
            }
            debug_assert_ne!(*seen, MetaSeen::None);
            None
        }
    }
}

/// The JSON of a meta block that parsed: from its first brace, without the line ends.
fn meta_json(block: &[u8]) -> &str {
    // The prefix is ASCII and the JSON parsed, so the block is text.
    let text = std::str::from_utf8(block).unwrap_or_default().trim_end();
    let json = text.find('{').and_then(|at| text.get(at..)).unwrap_or_default();
    debug_assert!(json.starts_with('{') && json.ends_with('}'));
    json
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
    use super::*;
    use crate::format::HopUsage;

    fn meta() -> Meta {
        Meta {
            usage: Some(HopUsage { prompt: 100, cached: 10, output: 20, reasoning: 0 }),
            raw_model: Some("deepseek-ai/DeepSeek-V4.1-Flash".into()),
            complete: true,
            finish: Some("stop".into()),
            timings: ProxyTimings::default(),
            group: GroupNow { id: 3, capacity: 20, in_flight: 4 },
        }
    }

    #[test]
    fn a_model_id_the_line_cannot_carry_is_left_out_not_the_line() {
        let unnamed = Meta { raw_model: None, ..meta() };
        for id in ["a model with spaces", "é", &"m".repeat(200)] {
            let named = Meta { raw_model: Some(id.to_owned()), ..meta() };
            assert!(named.to_line().is_err(), "{id}");
            assert_eq!(HopWriter::new().meta(&named), unnamed.to_line().unwrap(), "{id}");
        }
        assert_eq!(HopWriter::new().meta(&meta()), meta().to_line().unwrap());
    }

    #[test]
    fn a_meta_that_cannot_be_written_at_all_is_no_line() {
        let bad = Meta { finish: Some("Not A Word".into()), ..meta() };
        assert!(HopWriter::new().meta(&bad).is_empty());
    }

    #[test]
    fn a_document_is_one_data_event() {
        let event = HopWriter::new().document(br#"{"object":"chat.completion"}"#).unwrap();
        assert_eq!(&event[..], b"data: {\"object\":\"chat.completion\"}\n\n");
        assert_eq!(&HopWriter::new().document(b"").unwrap()[..], b"data: \n\n");
    }

    /// What the reader makes of `event`: its documents, or the split error.
    fn read_back(event: &[u8]) -> Result<Vec<usize>, SplitError> {
        let mut read = Vec::new();
        HopReader::new().feed(event, |item| match item {
            HopItem::Data { data, .. } => read.push(data.len()),
            other => panic!("only the document: {other:?}"),
        })?;
        Ok(read)
    }

    #[test]
    fn a_document_is_written_only_as_an_event_the_reader_takes() {
        // One line: the largest that fits with `data: ` and its two line ends, and one more.
        let fits = vec![b'x'; EVENT_BYTES_MAX - 8];
        let event = HopWriter::new().document(&fits).unwrap();
        assert_eq!(event.len(), EVENT_BYTES_MAX);
        assert_eq!(read_back(&event), Ok(vec![fits.len()]));
        let over = vec![b'x'; EVENT_BYTES_MAX - 7];
        assert_eq!(HopWriter::new().document(&over), Err(DocumentTooLarge));
        // The reader does fail at what the writer refuses.
        let framed = [b"data: ", &over[..], b"\n\n"].concat();
        assert_eq!(read_back(&framed), Err(SplitError::EventTooLarge));
        // Many lines: each brings its own `data: `, so far fewer bytes fill the event.
        let lines = vec![b'\n'; EVENT_BYTES_MAX / 7];
        assert_eq!(HopWriter::new().document(&lines), Err(DocumentTooLarge));
        let lines = vec![b'\n'; EVENT_BYTES_MAX / 7 - 2];
        let event = HopWriter::new().document(&lines).unwrap();
        assert!(event.len() <= EVENT_BYTES_MAX);
        assert_eq!(read_back(&event), Ok(vec![lines.len()]));
    }

    #[test]
    fn a_document_with_line_ends_reaches_the_reader_whole() {
        // A provider's usage object, kept as it was written across lines.
        let document =
            b"{\"choices\":[],\"usage\":{\n  \"prompt_tokens\": 1,\r\n\r \"total\": 2\n}}\n";
        let event = HopWriter::new().document(document).unwrap();
        let joined = b"{\"choices\":[],\"usage\":{\n  \"prompt_tokens\": 1,\n\n \"total\": 2\n}}\n";
        for at in 0..=event.len() {
            let mut reader = HopReader::new();
            let mut read = Vec::new();
            for chunk in [&event[..at], &event[at..]] {
                reader
                    .feed(chunk, |item| match item {
                        HopItem::Data { data, .. } => read.push(data.to_vec()),
                        other => read.push(format!("{other:?}").into_bytes()),
                    })
                    .unwrap();
            }
            assert_eq!(read, [joined.to_vec()], "split at {at}");
        }
    }

    #[test]
    fn an_item_shows_only_its_size_in_debug() {
        let mut shown = Vec::new();
        let mut reader = HopReader::new();
        let event = b"data: {\"choices\":[{\"delta\":{\"content\":\"a secret\"}}]}\n\n";
        reader.feed(event, |item| shown.push(format!("{item:?}"))).unwrap();
        assert_eq!(shown.len(), 1);
        assert!(!shown[0].contains("secret"), "{shown:?}");
        assert!(shown[0].contains(&event.len().to_string()), "{shown:?}");
    }
}
