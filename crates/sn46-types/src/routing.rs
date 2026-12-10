//! Choosing a slot.

use serde::{Deserialize, Serialize};

use crate::ids::{Model, Payee, Provider, SlotId, UnixMillis};
use crate::request::AffinityKey;

/// Why a slot is or is not taking traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotHealth {
    Healthy,
    /// Recent failures before output: still usable, tried after healthy slots.
    Suspect {
        consecutive_failures: u32,
    },
    /// Late first tokens of late: still usable, tried after healthy slots until the given time,
    /// and not kept as a conversation's home.
    Degraded {
        until: UnixMillis,
    },
    /// Skipped until the given time (429, timeout, account refused).
    Cooling {
        until: UnixMillis,
    },
    /// Half-open: one probe is out, and the slot is skipped until it answers or its deadline
    /// passes (routing T2).
    Probing {
        until: UnixMillis,
    },
    /// Taken out by us or by the miner; in-flight streams finish.
    Draining,
    /// The proxy's attestation no longer verifies or its identity changed.
    Unattested,
}

impl SlotHealth {
    pub fn usable(&self, now: UnixMillis) -> bool {
        match self {
            Self::Healthy | Self::Suspect { .. } | Self::Degraded { .. } => true,
            Self::Cooling { until } | Self::Probing { until } => *until <= now,
            Self::Draining | Self::Unattested => false,
        }
    }
}

/// What the selector sees of a slot. `Copy`, so a snapshot of the whole table is one contiguous
/// array that is swapped atomically when the registry changes and read without locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotView {
    pub id: SlotId,
    pub provider: Provider,
    pub model: Model,
    pub in_flight: u32,
    pub cap: u32,
    /// Moving average time to first token in microseconds; `None` until measured.
    pub first_token_micros: Option<u64>,
    pub health: SlotHealth,
    /// Slots known to share one provider-side limit (several keys on one account): a 429 on one
    /// cools all (experiment D: two such slots are one slot of capacity).
    pub limit_group: Option<u32>,
    /// The proxy's group the slot belongs to, valid for that proxy's boot (P0 §3).
    pub group: u16,
    /// The group's capacity as last learned (from the proxy under R1).
    pub capacity: u32,
    /// The speed factor the control plane published for this miner and provider (R2; T3);
    /// `None` until it publishes one. Routed as 1.0 then, and paid the smallest bonus.
    pub speed: Option<SpeedStep>,
    /// Who is paid if it serves: a miner's UID, or the house (our own keys, P3 Q1). Promo money
    /// goes only to the house; cash falls back to it.
    pub payee: Payee,
    /// The largest request body its provider accepts (the whitelist row, O13): a larger body
    /// skips it before any attempt.
    pub body_limit_bytes: u32,
    /// The provider's context window for the slot's model (the whitelist row, else the model's
    /// own): a request whose prompt bound plus output limit is larger skips it (ADR 0028).
    pub context_tokens: u32,
    /// Request features the provider refuses for the model: a request using one skips it.
    pub lacks: crate::snapshot::Lacks,
}

/// A speed factor in the coarse steps the control plane publishes (R2, P0 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SpeedStep {
    Half,
    ThreeQuarters,
    One,
    OneAndAQuarter,
    OneAndAHalf,
}

impl SpeedStep {
    /// The factor in thousandths.
    pub const fn permille(self) -> u32 {
        match self {
            Self::Half => 500,
            Self::ThreeQuarters => 750,
            Self::One => 1_000,
            Self::OneAndAQuarter => 1_250,
            Self::OneAndAHalf => 1_500,
        }
    }
}

/// What is being routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteQuery {
    pub model: Model,
    pub key: AffinityKey,
    pub now: UnixMillis,
}

/// Most slots a router tracks: 256 UIDs with 8 groups on each whitelisted provider, a slot per
/// model (ADR 0028). Release one whitelists 6 providers; the old bound (3) was already short of it.
pub const SLOTS_MAX: u32 = 256 * 8 * 8 * 4;
const SLOTS_BY_PARTS: usize = 256 * 8 * crate::ids::PROVIDERS_SERVED_MAX * Model::ALL.len();
crate::static_check!(
    SLOTS_MAX as usize == SLOTS_BY_PARTS,
    "UIDs x groups x whitelisted providers x models"
);

/// The limits a router runs every request under, as configured. Turned into
/// [`AdmissionLimits`] once, at start-up, where every rule below is checked (G8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionSpec {
    pub global_in_flight: u32,
    pub per_customer_in_flight: u32,
    /// Attempts per request, the first included.
    pub max_attempts: u8,
    /// Time allowed one attempt for response headers and the first token.
    pub first_token_timeout_ms: u32,
    /// Time allowed for the first token across all attempts (R14: 60 s, v1's limit).
    pub first_token_total_ms: u32,
    /// A customer reading slower than this per chunk is disconnected (experiment F: slow readers
    /// hold a slot).
    pub write_timeout_ms: u32,
    /// On shutdown, how long live streams may finish before they are cut. Above the longest
    /// stream (M9: 15 min, so 16 min).
    pub drain_secs: u32,
    /// Longest silence once output has begun (O11: 120 s, as v1).
    pub stream_idle_timeout_ms: u32,
    /// Bytes held back before the first token of a stream.
    pub pending_bytes_max: u32,
    /// Largest non-stream answer held before it is written whole (O11: 4 MiB).
    pub json_bytes_max: u32,
    /// Most bytes one stream may carry: a stream that never reports must still end.
    pub answer_bytes_max: u64,
    /// With no first token after this long, the head of a stream is sent with keep-alives (v1: 8
    /// s; ADR 0014).
    pub header_hold_ms: u32,
    /// Interval of `: keep-alive` comments while the head is held open (v1: 5 s).
    pub keep_alive_ms: u32,
    /// The hedge fires this long after the first attempt, plus a prompt-size allowance (5 s; ADR
    /// 0014).
    pub hedge_base_ms: u32,
}

/// Admission limits that passed every rule. The only way to get one is [`AdmissionLimits::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionLimits(AdmissionSpec);

/// Most attempts per request (R13): the trace keeps four, and more only keep a customer waiting.
pub const ATTEMPTS_MAX: u8 = 4;

/// Why configured limits cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    /// Zero attempts: no request could ever be served.
    #[error("zero attempts")]
    NoAttempts,
    /// More than [`ATTEMPTS_MAX`] attempts (R13).
    #[error("more than {ATTEMPTS_MAX} attempts")]
    TooManyAttempts,
    /// A zero cap, timeout or interval refuses or cuts every request.
    #[error("an admission limit of zero")]
    Zero,
    /// A stream could not even carry what is held back before its first token.
    #[error("a stream may carry less than is held back before its first token")]
    AnswerBelowPending,
    /// One attempt may wait longer for its first token than all attempts together.
    #[error("one attempt may wait longer than all attempts together")]
    AttemptAboveTotal,
    /// The head would be held open past the last moment a first token may come.
    #[error("the head is held open past the total first-token wait")]
    HoldAboveTotal,
}

impl AdmissionLimits {
    pub fn new(spec: AdmissionSpec) -> Result<Self, LimitsError> {
        if spec.max_attempts == 0 {
            return Err(LimitsError::NoAttempts);
        }
        if spec.max_attempts > ATTEMPTS_MAX {
            return Err(LimitsError::TooManyAttempts);
        }
        let all = [
            spec.global_in_flight,
            spec.per_customer_in_flight,
            spec.first_token_timeout_ms,
            spec.first_token_total_ms,
            spec.write_timeout_ms,
            spec.drain_secs,
            spec.stream_idle_timeout_ms,
            spec.pending_bytes_max,
            spec.json_bytes_max,
            spec.header_hold_ms,
            spec.keep_alive_ms,
            spec.hedge_base_ms,
        ];
        if all.contains(&0) {
            return Err(LimitsError::Zero);
        }
        if spec.answer_bytes_max < u64::from(spec.pending_bytes_max) {
            return Err(LimitsError::AnswerBelowPending);
        }
        if spec.first_token_timeout_ms > spec.first_token_total_ms {
            return Err(LimitsError::AttemptAboveTotal);
        }
        if spec.header_hold_ms >= spec.first_token_total_ms {
            return Err(LimitsError::HoldAboveTotal);
        }
        let limits = Self(spec);
        limits.debug_check();
        Ok(limits)
    }

    pub const fn spec(&self) -> &AdmissionSpec {
        &self.0
    }
    pub const fn max_attempts(&self) -> u8 {
        self.0.max_attempts
    }
    pub const fn first_token_timeout_ms(&self) -> u32 {
        self.0.first_token_timeout_ms
    }
    pub const fn first_token_total_ms(&self) -> u32 {
        self.0.first_token_total_ms
    }
    pub const fn stream_idle_timeout_ms(&self) -> u32 {
        self.0.stream_idle_timeout_ms
    }
    pub const fn pending_bytes_max(&self) -> u32 {
        self.0.pending_bytes_max
    }
    pub const fn json_bytes_max(&self) -> u32 {
        self.0.json_bytes_max
    }
    pub const fn answer_bytes_max(&self) -> u64 {
        self.0.answer_bytes_max
    }
    pub const fn header_hold_ms(&self) -> u32 {
        self.0.header_hold_ms
    }
    pub const fn keep_alive_ms(&self) -> u32 {
        self.0.keep_alive_ms
    }
    pub const fn hedge_base_ms(&self) -> u32 {
        self.0.hedge_base_ms
    }

    pub fn debug_check(&self) {
        let s = &self.0;
        debug_assert!((1..=ATTEMPTS_MAX).contains(&s.max_attempts));
        debug_assert!(s.first_token_timeout_ms >= 1 && s.stream_idle_timeout_ms >= 1);
        debug_assert!(s.pending_bytes_max >= 1 && s.json_bytes_max >= 1);
        debug_assert!(s.answer_bytes_max >= u64::from(s.pending_bytes_max));
        debug_assert!(s.first_token_timeout_ms <= s.first_token_total_ms);
        debug_assert!(s.header_hold_ms < s.first_token_total_ms);
    }
}
