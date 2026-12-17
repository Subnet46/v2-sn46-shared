//! The numbers both ends of the hop must hold alike: the HTTP/2 windows an upload travels in, how
//! long an envelope lives, how long an upload may take, and how much of a provider's message a
//! head carries. Each was a copy in the router and in the proxy with a comment naming the other;
//! here they are one constant each, with the relations between them checked when compiled.

use std::time::Duration;

/// The largest body a whitelisted provider takes: 13.5 MiB (`PLAN.md`).
const PROVIDER_BODY_BYTES_MAX: u32 = 13 * 1024 * 1024 + 512 * 1024;

/// What one stream may send before the proxy reads it (issue 06): the largest provider body and
/// its headers' margin, so an upload never waits on a window update. The proxy serves its wide
/// connections with it; the router sizes its lanes by it.
pub const UPLOAD_STREAM_WINDOW: u32 = 14 * 1024 * 1024;
/// What one connection may send before the proxy reads it: the largest body and a second
/// upload's start. The most body bytes in flight on one connection.
pub const UPLOAD_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;

/// How long an envelope is valid from its signing: P0 §1's longest, 60 s (Niki, 1 Dec, issue 06),
/// so concurrent 12 MiB bodies over Phala's hop can upload and still be admitted. The router signs
/// `expires_at` as its now plus this; the proxy accepts no longer life, clock skew aside.
pub const ENVELOPE_SECS: u32 = 60;
/// The longest an attempt's body may take to reach the proxy, from its send. The router gives up
/// on the upload then, and the proxy stops reading then: the envelope is checked only once the
/// whole body is read and is refused as expired from [`ENVELOPE_SECS`] after the send, so a body
/// not there by then can no longer be served. Both ends stop at the same moment and either may
/// be first (Codex plan review, finding 12: no grace, a longer envelope fails on today's proxies).
pub const UPLOAD_MAX: Duration = Duration::from_secs(ENVELOPE_SECS as u64);

/// Most bytes of a provider's message a head carries, already scrubbed.
pub const FAULT_MESSAGE_BYTES_MAX: usize = 512;

sn46_types::static_check!(
    UPLOAD_STREAM_WINDOW >= PROVIDER_BODY_BYTES_MAX,
    "the largest provider body never waits on the stream window"
);
sn46_types::static_check!(
    UPLOAD_STREAM_WINDOW <= UPLOAD_CONNECTION_WINDOW,
    "a stream's window fits its connection's"
);
sn46_types::static_check!(
    UPLOAD_MAX.as_secs() == ENVELOPE_SECS as u64,
    "an upload may take exactly as long as its envelope lives"
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The values the router (`hop/conn.rs`, `runner.rs`) and the proxy (`server.rs`, `trust.rs`)
    /// each held as their own constant before this module.
    #[test]
    fn the_limits_are_the_values_both_ends_held() {
        assert_eq!(UPLOAD_STREAM_WINDOW, 14 * 1024 * 1024);
        assert_eq!(UPLOAD_CONNECTION_WINDOW, 16 * 1024 * 1024);
        assert_eq!(ENVELOPE_SECS, 60);
        assert_eq!(UPLOAD_MAX, Duration::from_secs(60));
        assert_eq!(FAULT_MESSAGE_BYTES_MAX, 512);
    }
}
