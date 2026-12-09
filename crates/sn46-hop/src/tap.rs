//! The per-stream totals that settle a request, and the router's reader of a hop stream.
//!
//! [`Tap`] is the router's side: it reads the events of bytes it forwards untouched. The proxy's
//! side (`sn46-wire`'s `ProxyStream`) adds the cleaner and keeps the same [`Totals`]. Both keep
//! fixed-size state and allocate nothing per event (experiment M2, M3).

use bytes::Bytes;
use sn46_types::units::Tokens;
use sn46_types::upstream::{ModelCheck, RawModel, UpstreamReport, UsageReport};

use crate::classify::{self, Signal, UsageError, UsageSeen, Verdict};
use crate::sse::{Event, Origin, SplitError, Splitter};

/// What a stream added up to. Fixed size, `Copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    /// Blocks with data.
    pub events: u64,
    /// Events that carried a token.
    pub tokens: u64,
    /// Events whose data was neither `[DONE]` nor a chat chunk.
    pub unreadable: u64,
    /// Provider error events.
    pub errors: u64,
    /// A non-null `finish_reason` or `usage` was seen (v1's terminal signal).
    pub terminal: bool,
    /// A non-null `finish_reason` was seen: the generation itself ended.
    pub finished: bool,
    /// `[DONE]` was seen.
    pub done: bool,
    /// An event came after `[DONE]`: the provider kept talking past its own end marker.
    pub after_done: bool,
    pub visible_bytes: u64,
    pub reasoning_bytes: u64,
    pub tool_calls_bytes: u64,
    /// Our estimate of the output tokens, reasoning included ([`Verdict::own_tokens`]).
    pub own_tokens: u64,
    /// The LAST usage object of the stream. An earlier valid one does not survive a later broken
    /// one: the last word is what the provider bills by.
    pub usage: Option<Result<Tokens, UsageError>>,
    pub model: ModelCheck,
    /// The first model id the provider named.
    pub raw_model: Option<RawModel>,
}

impl Totals {
    /// Adds one event's verdict. `expected_model` is the provider's own name for the model asked
    /// for.
    pub fn note(&mut self, verdict: &Verdict<'_>, expected_model: &str) {
        debug_assert!(!expected_model.is_empty());
        self.events = self.events.saturating_add(1);
        self.after_done |= self.done;
        match verdict.signal {
            Signal::Token => self.tokens = self.tokens.saturating_add(1),
            Signal::TokenTerminal => {
                self.tokens = self.tokens.saturating_add(1);
                self.terminal = true;
            }
            Signal::Terminal => self.terminal = true,
            Signal::Error => self.errors = self.errors.saturating_add(1),
            Signal::Done => self.done = true,
            Signal::Other => {}
        }
        self.finished |= verdict.finished;
        self.unreadable = self.unreadable.saturating_add(u64::from(verdict.unreadable));
        self.visible_bytes = self.visible_bytes.saturating_add(u64::from(verdict.visible_bytes));
        self.reasoning_bytes =
            self.reasoning_bytes.saturating_add(u64::from(verdict.reasoning_bytes));
        self.own_tokens = self.own_tokens.saturating_add(u64::from(verdict.own_tokens()));
        self.tool_calls_bytes =
            self.tool_calls_bytes.saturating_add(u64::from(verdict.tool_calls_bytes));
        if let UsageSeen::Object(counts) = verdict.usage {
            self.usage = Some(counts);
        }
        if let (ModelCheck::Unnamed, Some(model)) = (self.model, verdict.model) {
            self.model =
                if model.is(expected_model) { ModelCheck::Expected } else { ModelCheck::Other };
            self.raw_model = Some(RawModel::from_provider(model.as_written()));
        }
        debug_assert!(self.tokens <= self.events);
        debug_assert!(self.errors <= self.events);
    }

    /// The stream reached its normal end and nothing in it was an error. A usage object alone is
    /// not an end: a provider that reports usage with every chunk would make a stream cut after
    /// its first token "complete".
    pub fn complete(&self) -> bool {
        (self.done || self.finished) && self.errors == 0
    }

    /// The report the router settles by.
    pub fn report(&self) -> UpstreamReport {
        let usage = match self.usage {
            Some(Ok(tokens)) => UsageReport::Counted(tokens),
            Some(Err(flaw)) => UsageReport::Flawed(flaw),
            None => UsageReport::Absent,
        };
        let report = UpstreamReport {
            model: self.model,
            raw_model: self.raw_model,
            usage,
            complete: self.complete(),
        };
        debug_assert_eq!(report.raw_model.is_some(), report.model != ModelCheck::Unnamed);
        report
    }
}

/// The router's reader: classifies the events of bytes that are forwarded as they are.
#[derive(Debug)]
pub struct Tap {
    splitter: Splitter,
    expected_model: &'static str,
    totals: Totals,
}

impl Tap {
    pub fn new(expected_model: &'static str, event_bytes_max: usize) -> Self {
        debug_assert!(!expected_model.is_empty());
        Self { splitter: Splitter::new(event_bytes_max), expected_model, totals: Totals::default() }
    }

    pub fn totals(&self) -> &Totals {
        &self.totals
    }

    /// Ready for the next stream; buffers keep their capacity.
    pub fn reset(&mut self) {
        self.splitter.reset();
        self.totals = Totals::default();
    }

    /// Reads a chunk. `on_event` gets the verdict of every event with data that the chunk
    /// completes. The chunk itself is what gets forwarded.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        mut on_event: impl FnMut(&Verdict<'_>),
    ) -> Result<(), SplitError> {
        let Self { splitter, expected_model, totals } = self;
        splitter.feed(chunk, |event| {
            if let Some(data) = event.data {
                let verdict = classify::classify(data);
                totals.note(&verdict, expected_model);
                on_event(&verdict);
            }
        })
    }

    /// The stream ended cleanly. A tail without its blank line is read like any event.
    pub fn finish(&mut self, mut on_event: impl FnMut(&Verdict<'_>)) -> Result<(), SplitError> {
        let Self { splitter, expected_model, totals } = self;
        splitter.finish(|event| {
            if let Some(data) = event.data {
                let verdict = classify::classify(data);
                totals.note(&verdict, expected_model);
                on_event(&verdict);
            }
        })
    }
}

/// The bytes of `event` as a `Bytes`: a slice of `chunk` (no copy) when the event lies in it.
/// `chunk` must be the chunk that was fed when the event was handed over.
pub fn event_bytes(event: &Event<'_>, chunk: &Bytes) -> Bytes {
    match event.origin {
        Origin::Chunk { at } => {
            let end = at.saturating_add(event.raw.len());
            debug_assert!(end <= chunk.len());
            debug_assert_eq!(chunk.get(at..end), Some(event.raw));
            if end <= chunk.len() {
                chunk.slice(at..end)
            } else {
                Bytes::copy_from_slice(event.raw)
            }
        }
        Origin::Carried => Bytes::copy_from_slice(event.raw),
    }
}
