//! What both ends of the router-proxy hop must agree on (ADR 0013, P0 §1-3). Pure: no I/O, no
//! clock, no allocation per event.
//!
//! - [`sse`]: an incremental server-sent-events splitter. Bytes in, in any chunking; whole events
//!   out, borrowed from the chunk when they lie in it.
//! - [`classify`]: what one event means (token, terminal, error, done), its usage counts, the
//!   provider's model id and the text lengths, in one strict pass.
//! - [`stream`]: the two ends of a hop stream: the proxy's writer and the router's reader.
//! - [`tap`]: the per-stream totals and the router's reader of a hop stream.
//! - [`format`]: `sn46-first`, `sn46-meta v1`, the refusal bodies, `/v1/state` and the completion
//!   query and pages.
//! - [`limits`]: the windows, the envelope's life, the upload deadline and the fault message's
//!   size, once for both ends.
//! - [`head`]: the closed set of answers a proxy gives an attempt instead of a stream, what a
//!   provider's status means, and the reader of the forms before it.
//! - [`http`]: the paths, headers, chain bytes, attestation document and provider-fault body the
//!   hop travels in over HTTP/2.
//! - [`crypto`]: SHA-256 and ed25519, from aws-lc-rs, the one crypto provider (ADR 0020).
//! - [`signed`]: the signed snapshot as it travels, and the summary's hash and signature.
//! - `kit` (tests and dev builds only): a throwaway root, issuer, delegations and a signed `house`
//!   snapshot.
//! - [`replay`] and [`accept`]: the proxy's memory of envelopes already used, and which envelopes
//!   it accepts. Fixed memory allocated once, every operation bounded, full means refuse.
//!
//! Every corner case of the first two, the rule chosen for it and the test that pins it are in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md`.
#![forbid(unsafe_code)]

pub mod accept;
pub mod classify;
pub mod crypto;
pub mod format;
pub mod head;
pub mod http;
#[cfg(any(test, feature = "dev"))]
pub mod kit;
pub mod limits;
pub mod replay;
pub mod signed;
pub mod sse;
pub mod stream;
pub mod tap;
