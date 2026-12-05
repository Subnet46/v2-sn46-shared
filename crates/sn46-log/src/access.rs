//! One line per finished customer request.
//!
//! The first part is the v1 relay's access-log format (itself nginx's `relay` format), field for
//! field, so `relay-usage` and the watcher's relay checks keep working on it unchanged. v2's own
//! fields follow.

use sn46_types::error::Failure;
use sn46_types::ids::{CustomerId, Provider, RequestId, SlotId, UnixMillis};
use sn46_types::units::{Charge, Owed};

use crate::trace::Trace;
use crate::{LogValue, Opt, write_time};

/// How the request ended, in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Completed,
    Cancelled,
    /// The customer left before any output: not charged (G13, C5). Shares status 499 with a
    /// cancellation after output, so it needs its own word.
    Abandoned,
    InterruptedMiner,
    InterruptedRouter,
    NotServed,
    Refused,
}

impl End {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Abandoned => "abandoned",
            Self::InterruptedMiner => "interrupted_miner",
            Self::InterruptedRouter => "interrupted_router",
            Self::NotServed => "not_served",
            Self::Refused => "refused",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Access {
    pub at: UnixMillis,
    pub status: u16,
    pub seconds: f64,
    /// Seconds to the first token, if any.
    pub first_token: Option<f64>,
    pub upstream_status: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// The customer, where v1 wrote its client label.
    pub customer: Option<CustomerId>,
    pub prompt: Option<u64>,
    pub completion: Option<u64>,
    /// A fixed route name, never the raw URI: a query string could carry anything.
    pub route: &'static str,
    /// The provider that served, where v1 wrote the upstream name.
    pub via: Option<Provider>,
    pub rid: RequestId,
    pub attempts: u8,
    pub end: End,
    /// A real token reached the customer (`relay-usage` counts only these).
    pub served: bool,
    pub reason: Option<Failure>,
    // v2
    pub slot: Option<SlotId>,
    pub cached: Option<u64>,
    /// The router's expected cached tokens a reference card paid on (ADR 0027); with `cached`, the
    /// per-miner ratio that shows how often history the router counted as warm was cold.
    pub expected_cached: Option<u64>,
    pub charged: Option<Charge>,
    pub owed: Option<Owed>,
    /// `provider` or `ours`.
    pub counted_by: Option<&'static str>,
    /// Reasoning tokens the provider reported (must be 0 for the launch model).
    pub reasoning: Option<u64>,
    /// Our own count of the same request, for the cross-check.
    pub our_prompt: Option<u64>,
    pub our_completion: Option<u64>,
    /// The first 8 hex characters of the body's SHA-256: lets two lines be tied to the same
    /// request body without logging it.
    pub body_hash8: u32,
    pub stream: bool,
    pub max_tokens: u32,
    /// `cash` or `promo`.
    pub funding: Option<&'static str>,
    /// The build that served it.
    pub build: &'static str,
    /// Whether a hedge raced this request, and which side served (ADR 0014).
    pub hedge: Hedge,
    /// Every stage and attempt of the request.
    pub trace: Trace,
}

/// A request's hedge, as the access line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Hedge {
    #[default]
    None,
    /// The hedge was sent; the first attempt served.
    FirstWon,
    /// The hedge was sent and served.
    HedgeWon,
}

impl Hedge {
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "-",
            Self::FirstWon => "first",
            Self::HedgeWon => "hedge",
        }
    }
}

impl Access {
    /// `<time> <status> <seconds> ttfb= up= in= out= k= pt= ct= "POST <route>" via= rid= copies=
    /// won= end= served= hdr= reason=` and then the v2 fields. `k= pt= ct= "METHOD URI"` stay
    /// adjacent and in this order.
    pub fn line(&self, out: &mut String) {
        use std::fmt::Write;
        let f3 = |v: Option<f64>, out: &mut String| match v {
            Some(v) => {
                let _ = write!(out, "{v:.3}");
            }
            None => out.push('-'),
        };
        let blank = |v: Option<u64>, out: &mut String| {
            if let Some(v) = v {
                let _ = write!(out, "{v}");
            }
        };
        write_time(self.at, out);
        let _ = write!(out, " {} {:.3} ttfb=", self.status, self.seconds);
        f3(self.first_token, out);
        out.push_str(" up=");
        Opt(self.upstream_status).write(out);
        let _ = write!(out, " in={} out={} k=", self.bytes_in, self.bytes_out);
        match self.customer {
            Some(c) => c.write(out),
            None => out.push('0'),
        }
        out.push_str(" pt=");
        blank(self.prompt, out);
        out.push_str(" ct=");
        blank(self.completion, out);
        let _ = write!(out, " \"POST {}\" via=", self.route);
        Opt(self.via).write(out);
        let _ = write!(
            out,
            " rid={} copies={} won=- end={} served={} hdr=",
            self.rid,
            self.attempts,
            self.end.word(),
            u8::from(self.served)
        );
        f3(self.first_token, out);
        out.push_str(" reason=");
        match &self.reason {
            Some(r) => out.push_str(r.label()),
            None => out.push('-'),
        }
        self.v2_fields(out);
        self.trace.write(out);
    }

    /// The fields v2 adds after v1's, in a fixed order.
    fn v2_fields(&self, out: &mut String) {
        use std::fmt::Write;
        out.push_str(" slot=");
        Opt(self.slot).write(out);
        out.push_str(" cached=");
        Opt(self.cached).write(out);
        out.push_str(" charged=");
        Opt(self.charged).write(out);
        out.push_str(" owed=");
        Opt(self.owed).write(out);
        out.push_str(" counted=");
        Opt(self.counted_by).write(out);
        out.push_str(" reasoning=");
        Opt(self.reasoning).write(out);
        out.push_str(" our_pt=");
        Opt(self.our_prompt).write(out);
        out.push_str(" our_ct=");
        Opt(self.our_completion).write(out);
        let _ = write!(
            out,
            " body={:08x} stream={} max={} funding=",
            self.body_hash8,
            u8::from(self.stream),
            self.max_tokens
        );
        Opt(self.funding).write(out);
        out.push_str(" build=");
        self.build.write(out);
        out.push_str(" hedge=");
        out.push_str(self.hedge.word());
        out.push_str(" exp_cached=");
        Opt(self.expected_cached).write(out);
        debug_assert!(out.contains(" exp_cached="), "the v2 fields end with the expected cache");
    }
}
