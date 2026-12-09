//! The full story of one request, carried with it and written once.
//!
//! "Log as much as possible" without a line per step: every request carries a [`Trace`], a
//! fixed-size record that each stage stamps as it passes (no allocation, a few nanoseconds). When
//! the request ends the whole trace is written in its one access line. So every request, successful
//! or not, leaves its complete timing breakdown, the slot and provider of every attempt and why
//! each failed, and the proxy's own timings as reported back to the router. A slow or failed
//! request needs no second lookup and no reproduction.

use sn46_types::ids::{Provider, SlotId};
use sn46_types::outcome::AttemptFailure;

use crate::LogValue;

/// The points a request passes, in order. Times are microseconds since the request was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    /// Body fully read.
    BodyRead,
    /// Key checked.
    Authenticated,
    /// Body parsed and validated.
    Parsed,
    /// Money held.
    Held,
    /// Slot order computed.
    Routed,
    /// First byte of the answer written to the customer.
    FirstByteOut,
    /// Last byte written, or the stream ended.
    LastByteOut,
    /// Settlement handed to the ledger.
    Settled,
}

impl Stage {
    pub const ALL: [Self; 8] = [
        Self::BodyRead,
        Self::Authenticated,
        Self::Parsed,
        Self::Held,
        Self::Routed,
        Self::FirstByteOut,
        Self::LastByteOut,
        Self::Settled,
    ];
    const fn key(self) -> &'static str {
        match self {
            Self::BodyRead => "t_body",
            Self::Authenticated => "t_auth",
            Self::Parsed => "t_parse",
            Self::Held => "t_hold",
            Self::Routed => "t_route",
            Self::FirstByteOut => "t_first",
            Self::LastByteOut => "t_last",
            Self::Settled => "t_settle",
        }
    }
}

/// What the proxy measured for an attempt, sent back in its `sn46-meta` report (P0 §2). Proxies
/// run in miners' enclaves, so this is how their side of the story reaches our logs, and the
/// control plane's speed factors come from `ttft_ms` and `tokens_per_sec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyTimings {
    /// Envelope verified.
    pub verified_micros: u32,
    /// Provider connection ready (0 when a warm connection was reused).
    pub connected_micros: u32,
    /// Provider response headers.
    pub headers_micros: u32,
    /// Provider's first token.
    pub first_token_micros: u32,
    /// Provider's HTTP status.
    pub provider_status: u16,
    /// Whether the provider connection was reused.
    pub reused_connection: bool,
    /// Provider time to first token, in milliseconds.
    pub ttft_ms: u32,
    /// Output tokens per second after the first token; 0 when too short to measure.
    pub tokens_per_sec: u32,
}

/// One attempt, as the router saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptMark {
    pub slot: SlotId,
    pub provider: Provider,
    /// When the attempt started, microseconds since the request was accepted.
    pub started_micros: u32,
    /// Response headers from the proxy.
    pub headers_micros: Option<u32>,
    /// When it produced output or failed.
    pub ended_micros: u32,
    pub failure: Option<AttemptFailure>,
    /// Whether the connection to the proxy was reused.
    pub reused_connection: bool,
    /// This attempt was the hedge, raced beside the one before it (ADR 0014).
    pub hedge: bool,
    pub proxy: Option<ProxyTimings>,
}

pub const MAX_ATTEMPTS: usize = 4;
const UNSET: u32 = u32::MAX;
/// Largest time a stage can carry: about 71 minutes. Longer requests saturate here.
const MICROS_MAX: u32 = u32::MAX - 1;

/// Fixed size, `Copy`, no heap: cheap enough to keep for every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trace {
    marks: [u32; Stage::ALL.len()],
    attempts: [Option<AttemptMark>; MAX_ATTEMPTS],
    /// Attempts beyond `MAX_ATTEMPTS` are counted, not kept.
    extra_attempts: u8,
    /// SSE events relayed, and the longest gap between two of them in microseconds: a stalled
    /// stream shows here.
    pub events_out: u32,
    pub longest_gap_micros: u32,
    /// Slots of the model usable with room when the request was routed, and how many of them were
    /// skipped because the request does not fit their provider (body, context or a feature).
    pub slots_usable: u16,
    pub slots_skipped: u16,
    /// In-flight requests on this router when this one was accepted.
    pub in_flight_at_start: u32,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            marks: [UNSET; Stage::ALL.len()],
            attempts: [None; MAX_ATTEMPTS],
            extra_attempts: 0,
            events_out: 0,
            longest_gap_micros: 0,
            slots_usable: 0,
            slots_skipped: 0,
            in_flight_at_start: 0,
        }
    }
}

impl Trace {
    /// Stamps a stage. The first stamp wins, so a retried stage keeps its first time.
    pub fn mark(&mut self, stage: Stage, micros_since_accept: u32) {
        debug_assert!((stage as usize) < Stage::ALL.len());
        // Stages are stamped in order: a later stage is never earlier in time than one already
        // stamped.
        debug_assert!(
            self.marks
                .iter()
                .take(stage as usize)
                .all(|m| *m == UNSET || *m <= micros_since_accept),
            "stage {stage:?} stamped before an earlier stage"
        );
        // And the mirror (found by the lifecycle hunt): never earlier than a stage that comes after
        // it.
        debug_assert!(
            self.marks
                .iter()
                .skip((stage as usize).saturating_add(1))
                .all(|m| *m == UNSET || micros_since_accept <= *m),
            "stage {stage:?} stamped after a later stage"
        );
        if let Some(mark) = self.marks.get_mut(stage as usize)
            && *mark == UNSET
        {
            *mark = micros_since_accept.min(MICROS_MAX);
        }
    }
    pub fn at(&self, stage: Stage) -> Option<u32> {
        self.marks.get(stage as usize).copied().filter(|mark| *mark != UNSET)
    }
    pub fn attempt(&mut self, a: AttemptMark) {
        debug_assert!(a.started_micros <= a.ended_micros, "an attempt ended before it started");
        if let Some(headers) = a.headers_micros {
            debug_assert!(a.started_micros <= headers);
            debug_assert!(headers <= a.ended_micros);
        }
        match self.attempts.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(a),
            None => self.extra_attempts = self.extra_attempts.saturating_add(1),
        }
        // In the order they started: a hedge's race can end the later attempt first (ADR 0014).
        let filled = self.attempts.iter().take_while(|s| s.is_some()).count();
        if let Some(marks) = self.attempts.get_mut(..filled) {
            marks.sort_by_key(|mark| mark.map(|m| m.started_micros));
        }
    }
    pub fn attempts(&self) -> impl Iterator<Item = &AttemptMark> {
        self.attempts.iter().flatten()
    }
    /// Counts one relayed event and tracks the longest silence between events.
    pub fn event_out(&mut self, gap_micros: u32) {
        self.events_out = self.events_out.saturating_add(1);
        self.longest_gap_micros = self.longest_gap_micros.max(gap_micros);
    }

    /// ` t_body=.. t_auth=.. ... a1=slot/provider/start/headers/end/outcome/reuse[/proxy timings]
    /// a2=...` Unset stages print `-`, so a line always has the same fields and a missing stage
    /// is visible.
    pub fn write(&self, out: &mut String) {
        use std::fmt::Write;
        for s in Stage::ALL {
            let _ = write!(out, " {}=", s.key());
            match self.at(s) {
                Some(v) => {
                    let _ = write!(out, "{v}");
                }
                None => out.push('-'),
            }
        }
        let _ = write!(
            out,
            " ev={} gap={} usable={} skipped={} load={}",
            self.events_out,
            self.longest_gap_micros,
            self.slots_usable,
            self.slots_skipped,
            self.in_flight_at_start
        );
        for (number, a) in (1u32..).zip(self.attempts()) {
            let _ = write!(out, " a{number}=");
            a.slot.write(out);
            out.push('/');
            a.provider.write(out);
            let _ = write!(out, "/{}/", a.started_micros);
            match a.headers_micros {
                Some(h) => {
                    let _ = write!(out, "{h}");
                }
                None => out.push('-'),
            }
            let _ = write!(out, "/{}/", a.ended_micros);
            match &a.failure {
                Some(f) => f.write(out),
                None => out.push_str("ok"),
            }
            out.push_str(if a.reused_connection { "/warm" } else { "/cold" });
            if a.hedge {
                out.push_str("/hedge");
            }
            if let Some(p) = &a.proxy {
                let _ = write!(
                    out,
                    "/p:{}:{}:{}:{}:{}:{}:{}:{}",
                    p.verified_micros,
                    p.connected_micros,
                    p.headers_micros,
                    p.first_token_micros,
                    p.provider_status,
                    if p.reused_connection { "warm" } else { "cold" },
                    p.ttft_ms,
                    p.tokens_per_sec
                );
            }
        }
        if self.extra_attempts > 0 {
            let _ = write!(out, " a_more={}", self.extra_attempts);
        }
    }
}
