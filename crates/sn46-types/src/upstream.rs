//! The seam between the router and whatever answers a request.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ids::{AttemptNo, Model, RequestId, SlotId};
use crate::request::{OutputLimit, ServingMode};
use crate::units::Tokens;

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
}

/// What the upstream itself said, read from its raw bytes BEFORE cleaning (v1's cleaner rewrites
/// the model id). Trusted only because the proxy that reports it is attested (experiments D, E).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamReport {
    /// The provider named the model we asked for.
    pub model_matches: bool,
    pub usage: Option<Tokens>,
    /// The provider ended its stream normally.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrepareError {
    #[error("the body cannot be rewritten for this provider")]
    Untranslatable,
    #[error("this provider does not serve the model")]
    ModelNotServed,
}
