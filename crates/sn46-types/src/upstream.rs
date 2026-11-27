//! The seam between the router and whatever answers a request.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ids::{AttemptNo, Model, RequestId, SlotId};
use crate::request::{OutputLimit, ServingMode};
use crate::units::{TokenCounts, Tokens};

/// What the router hands an upstream for one attempt. Cheap to build per attempt: everything is
/// `Copy` except the body, whose clone is a reference-count bump.
#[derive(Debug, Clone)]
pub struct Dispatch {
    pub request: RequestId,
    pub attempt: AttemptNo,
    pub slot: SlotId,
    pub model: Model,
    pub mode: ServingMode,
    pub stream: bool,
    /// Travels beside the body; the proxy writes it in.
    pub limit: OutputLimit,
    /// The customer's bytes, untouched.
    pub body: Bytes,
    /// Billing fields the envelope carries, so a proxy's completion memory can rebuild a lost
    /// settlement (P0 §3).
    pub billing: Billing,
    /// Who is paid if this attempt serves.
    pub payee: crate::ids::Payee,
    /// This attempt is the hedge (ADR 0014).
    pub hedge: bool,
}

/// What a lost settlement is rebuilt from: who pays, at which rate, from which pot, which router
/// sent it, and the router's byte-bound prompt count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Billing {
    pub customer: crate::ids::CustomerId,
    pub rate: crate::ids::RateVersion,
    pub funding: crate::money::Funding,
    pub router: crate::ids::RouterInstance,
    /// Tokens, at least 1: no prompt renders to nothing.
    pub prompt_bound: u32,
}

/// What the upstream itself said, read from its raw bytes BEFORE cleaning (v1's cleaner rewrites
/// the model id). Trusted only because the proxy that reports it is attested (experiments D, E).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamReport {
    /// Whether the provider named the model we asked for, in the first event that named one.
    pub model: ModelCheck,
    /// The first model id the provider named, made safe to log; for `ModelMismatch` (G9).
    pub raw_model: Option<RawModel>,
    pub usage: UsageReport,
    /// The provider ended its stream normally.
    pub complete: bool,
}

/// Whether the provider named the model it was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModelCheck {
    /// No event carried a `model` string.
    #[default]
    Unnamed,
    Expected,
    Other,
}

/// The provider's last usage object, as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageReport {
    /// No usage object.
    #[default]
    Absent,
    Counted(Tokens),
    /// A usage object that gives no token counts, and why (wire gaps 3, 4).
    Flawed(UsageError),
}

impl UsageReport {
    /// The provider's count, when it gave a usable one.
    pub const fn tokens(&self) -> Option<Tokens> {
        match self {
            Self::Counted(tokens) => Some(*tokens),
            Self::Absent | Self::Flawed(_) => None,
        }
    }
}

/// Why a usage object gives no token counts. Each carries what was read, so nothing is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UsageError {
    /// `prompt_tokens` or `completion_tokens` is absent or null.
    #[error("usage without prompt_tokens or completion_tokens")]
    Missing,
    /// A count that is not a plain non-negative integer below 2^64 (negative, fractional,
    /// exponent, string), or a details member that is not an object.
    #[error("a usage count that is not a non-negative integer")]
    NotACount,
    /// The same count twice in one usage object: first-wins and last-wins readers disagree.
    #[error("a usage count given twice")]
    Duplicate,
    /// `prompt_tokens_details.cached_tokens` and `prompt_cache_hit_tokens` are both present and
    /// differ.
    #[error("the two spellings of cached tokens disagree")]
    CachedDisagree { standard: u64, vendor: u64 },
    /// Cached above prompt, or reasoning above completion.
    #[error("impossible token counts")]
    Impossible(TokenCounts),
}

/// Longest provider model id kept, in bytes.
pub const RAW_MODEL_BYTES_MAX: usize = 128;

/// A provider's model id made safe to log: at most [`RAW_MODEL_BYTES_MAX`] bytes, letters, digits
/// and `._:/@+-` only (anything else becomes `_`). Never shown to a customer. `Copy`, no heap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawModel {
    bytes: [u8; RAW_MODEL_BYTES_MAX],
    len: u8,
}

impl RawModel {
    /// From the bytes the provider wrote between the quotes, escapes not decoded.
    pub fn from_provider(written: &[u8]) -> Self {
        let mut bytes = [0u8; RAW_MODEL_BYTES_MAX];
        let mut len = 0u8;
        for (slot, &byte) in bytes.iter_mut().zip(written.iter()) {
            let safe = byte.is_ascii_alphanumeric() || b"._:/@+-".contains(&byte);
            *slot = if safe { byte } else { b'_' };
            len = len.saturating_add(1);
        }
        let model = Self { bytes, len };
        debug_assert!(usize::from(model.len) <= RAW_MODEL_BYTES_MAX);
        debug_assert!(model.as_str().len() == usize::from(model.len), "only ASCII is kept");
        model
    }

    pub fn as_str(&self) -> &str {
        let kept = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
        // Only ASCII is ever stored, so this never fails.
        std::str::from_utf8(kept).unwrap_or("")
    }
}

impl std::fmt::Debug for RawModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RawModel({:?})", self.as_str())
    }
}

crate::static_check!(RAW_MODEL_BYTES_MAX <= u8::MAX as usize, "the length fits in a u8");

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrepareError {
    #[error("the body cannot be rewritten for this provider")]
    Untranslatable,
    #[error("this provider does not serve the model")]
    ModelNotServed,
}
