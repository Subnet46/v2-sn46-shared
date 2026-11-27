//! The seam between the router and whatever answers a request.

use std::future::Future;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ids::{AttemptNo, Model, Provider, RequestId, SlotId};
use crate::outcome::AttemptFailure;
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

/// One item of an answer in flight.
#[derive(Debug, Clone)]
pub enum StreamItem {
    /// Cleaned bytes for the customer: whole SSE events only, passed through without copying.
    Bytes(Bytes),
    /// Sent once, last. Its absence means the upstream or the hop died.
    Report(UpstreamReport),
}

/// The stream broke after it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("upstream stream broke")]
pub struct StreamBroken;

/// An answer that has started. Dropping it cancels the upstream call.
pub trait AnswerStream: Send {
    fn next(&mut self) -> impl Future<Output = Option<Result<StreamItem, StreamBroken>>> + Send;
}

/// Something that can serve an attempt. Two kinds exist (decisions):
/// - a miner's attested proxy, which holds the provider key;
/// - our own keys, for promo and free traffic and as the fallback when every miner fails.
///
/// `begin` returns only once output has started (first token or a terminal event), or with the
/// reason it did not. That boundary is what makes retry safe: before it, try the next slot; after
/// it, never.
pub trait Upstream: Send + Sync {
    type Stream: AnswerStream;
    fn begin(
        &self,
        d: Dispatch,
    ) -> impl Future<Output = Result<Self::Stream, AttemptFailure>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrepareError {
    #[error("the body cannot be rewritten for this provider")]
    Untranslatable,
    #[error("this provider does not serve the model")]
    ModelNotServed,
}

/// One provider's fixed behaviour inside the proxy. A refinement of v1's `Provider` trait
/// (`sn46-relay`). Nothing here is configurable at run time: the table is compiled into the
/// attested image (experiment A).
pub trait ProviderAdapter: Send + Sync {
    fn provider(&self) -> Provider;
    /// The only URL this provider is ever called at. https; redirects are never followed.
    fn url(&self) -> &'static str;
    /// The provider's own name for a model, or `None` if it does not serve it.
    fn upstream_model(&self, model: Model) -> Option<&'static str>;
    /// The single body rewrite: model id, forced serving mode, output limit, forced
    /// `include_usage`, and every routing, policy or reasoning field the customer sent removed.
    fn prepare(
        &self,
        body: &[u8],
        model: Model,
        mode: ServingMode,
        limit: OutputLimit,
    ) -> Result<Bytes, PrepareError>;
    /// Classify a non-success status and body.
    fn classify(&self, status: u16, body: &[u8]) -> AttemptFailure;
    /// Output tokens this provider may bill beyond the limit. Zero once verified.
    fn overrun_allowance_tokens(&self) -> u32;
}
