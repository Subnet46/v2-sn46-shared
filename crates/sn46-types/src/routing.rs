//! Choosing a slot.

use serde::{Deserialize, Serialize};

use crate::ids::{Model, Provider, SlotId, UnixMillis};
use crate::request::AffinityKey;

/// Why a slot is or is not taking traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotHealth {
    Healthy,
    /// Recent failures before output: still usable, tried after healthy slots.
    Suspect {
        consecutive_failures: u32,
    },
    /// Skipped until the given time (429, timeout, account refused).
    Cooling {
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
            Self::Healthy | Self::Suspect { .. } => true,
            Self::Cooling { until } => *until <= now,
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
}

/// The order in which to try slots for one request.
///
/// Decision: spread traffic, prefer faster slots, keep a conversation on the same slot for cache
/// hits, and move only when that slot fails. The prototype's rule (experiment K): weighted
/// rendezvous hashing on the affinity key over usable slots, weight by speed tier, slots above 1.5x
/// mean load skipped. It spread 1,500 conversations 25/25/24/26% and limited a miner failure to 26%
/// of live streams, where fastest-first had put 77% on one miner.
pub trait Selector: Send + Sync {
    /// Writes the order into `out` (cleared first), so the hot path reuses one buffer and allocates
    /// nothing. `out` never holds more than `SLOTS_MAX` entries, and never the same slot twice.
    fn order(&self, query: RouteQuery, slots: &[SlotView], out: &mut Vec<SlotId>);
}

/// What is being routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteQuery {
    pub model: Model,
    pub key: AffinityKey,
    pub now: UnixMillis,
}

/// Most slots a router tracks: 256 UIDs with 8 slots for each of 3 providers.
pub const SLOTS_MAX: u32 = 256 * 8 * 3;

/// Limits applied before selecting. Refusals carry `Retry-After` (experiment F: retrying clients
/// produced 294,000 refusals in 15 s without it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionLimits {
    pub global_in_flight: u32,
    pub per_customer_in_flight: u32,
    /// Attempts per request, the first included.
    pub max_attempts: u8,
    /// Time allowed for response headers and the first token before an attempt counts as failed.
    pub first_token_timeout_ms: u32,
    /// A customer reading slower than this per chunk is disconnected (experiment F: slow readers
    /// hold a slot).
    pub write_timeout_ms: u32,
    /// On shutdown, how long live streams may finish before they are cut. Cut streams are settled
    /// as interrupted on our side before the process exits (experiment K: the prototype lost
    /// them).
    pub drain_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an admission limit of zero")]
pub struct ZeroLimit;

impl AdmissionLimits {
    /// Every limit must be at least one: zero attempts, a zero timeout or a zero cap would refuse
    /// or cut every request (found by two hunts: `max_attempts: 0` was representable). Called
    /// where limits are loaded, before they are used.
    pub fn validate(&self) -> Result<(), ZeroLimit> {
        let all = [
            self.global_in_flight,
            self.per_customer_in_flight,
            u32::from(self.max_attempts),
            self.first_token_timeout_ms,
            self.write_timeout_ms,
            self.drain_secs,
        ];
        if all.contains(&0) { Err(ZeroLimit) } else { Ok(()) }
    }
}
