//! What both ends of the router-proxy hop must agree on (ADR 0013, P0 §1-3). Pure: no I/O, no
//! clock, no allocation per event.
//!
//! - [`sse`]: an incremental server-sent-events splitter. Bytes in, in any chunking; whole events
//!   out, borrowed from the chunk when they lie in it.
//! - [`classify`]: what one event means (token, terminal, error, done), its usage counts, the
//!   provider's model id and the text lengths, in one strict pass.
//! - [`tap`]: the per-stream totals and the router's reader of a hop stream.
//! - [`replay`] and [`accept`]: the proxy's memory of envelopes already used, and which envelopes
//!   it accepts. Fixed memory allocated once, every operation bounded, full means refuse.
//!
//! Every corner case of the first two, the rule chosen for it and the test that pins it are in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md`.
#![forbid(unsafe_code)]

pub mod accept;
pub mod classify;
pub mod replay;
pub mod sse;
pub mod tap;
