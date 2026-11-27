//! Whether the proxy accepts an envelope: the checks of `EnvelopeVerifier::verify`, in its order,
//! as a pure function over the things already computed (was the signature good, what does the
//! body hash to) and the replay cache.

use sn46_types::attest::{Envelope, EnvelopeError};
use sn46_types::ids::{ProxyIdentity, UnixSecs};
use sn46_types::request::OutputLimit;

use crate::replay::{Entry, Full, Outcome, ReplayCache};

/// An envelope with the two facts about it that need cryptography, computed by the caller.
#[derive(Debug, Clone, Copy)]
pub struct Checked<'a> {
    pub envelope: &'a Envelope,
    /// The router's signature over the envelope's 96 bytes verified.
    pub signature_valid: bool,
    /// SHA-256 of the body that arrived with it.
    pub body_sha256: &'a [u8; 32],
}

/// Why an envelope was refused. One more reason than `EnvelopeError` has (see
/// [`Refusal::as_envelope_error`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Signature,
    Destination,
    Expired,
    /// Expires further ahead than the proxy accepts: a router bug, or the proxy's clock is behind.
    TooFarAhead,
    /// An output limit of zero or above the largest one a request can have.
    Limit,
    Body,
    Replay,
    CacheFull(Full),
}

impl Refusal {
    /// As the shared error type. `TooFarAhead` and `Limit` have no variant of their own there
    /// (gap noted): the first reads as `Expired` (both mean "the clocks or the router are
    /// wrong"), the second as `Malformed`.
    pub const fn as_envelope_error(self) -> EnvelopeError {
        match self {
            Self::Signature => EnvelopeError::Signature,
            Self::Destination => EnvelopeError::Destination,
            Self::Expired | Self::TooFarAhead => EnvelopeError::Expired,
            Self::Limit => EnvelopeError::Malformed,
            Self::Body => EnvelopeError::Body,
            Self::Replay => EnvelopeError::Replay,
            Self::CacheFull(_) => EnvelopeError::CacheFull,
        }
    }
}

/// One proxy's acceptance of envelopes for one boot. A restart makes a new one with a new
/// identity and an empty cache: every envelope signed for the old identity fails `Destination`,
/// so nothing has to be remembered across the restart.
#[derive(Debug)]
pub struct Acceptor {
    own: ProxyIdentity,
    cache: ReplayCache,
}

impl Acceptor {
    pub fn new(own: ProxyIdentity, cache: ReplayCache) -> Self {
        cache.debug_check();
        Self { own, cache }
    }

    pub const fn identity(&self) -> ProxyIdentity {
        self.own
    }
    pub const fn cache(&self) -> &ReplayCache {
        &self.cache
    }

    /// Signature, destination, expiry, limit, body hash and replay, in that order. Only an
    /// envelope that passes everything is remembered, so a refused one costs no room and can be
    /// sent again corrected (which a router never does: a retry is a new attempt number).
    pub fn accept(&mut self, checked: Checked<'_>, now: UnixSecs) -> Result<(), Refusal> {
        let envelope = checked.envelope;
        if !checked.signature_valid {
            return Err(Refusal::Signature);
        }
        if envelope.destination != self.own {
            return Err(Refusal::Destination);
        }
        match self.cache.judge_expiry(envelope.expires_at, now) {
            None => {}
            Some(Outcome::TooFarAhead) => return Err(Refusal::TooFarAhead),
            Some(_) => return Err(Refusal::Expired),
        }
        if envelope.limit_tokens == 0 || envelope.limit_tokens > OutputLimit::MAX {
            return Err(Refusal::Limit);
        }
        if envelope.body_sha256 != *checked.body_sha256 {
            return Err(Refusal::Body);
        }
        let entry = Entry {
            request: envelope.request,
            attempt: envelope.attempt,
            expires_at: envelope.expires_at,
        };
        let live_before = self.cache.live();
        let outcome = self.cache.check_and_insert(entry, now);
        debug_assert!(self.cache.live() >= live_before, "judging the same second forgets nothing");
        match outcome {
            Outcome::Fresh => {
                debug_assert_eq!(self.cache.live(), live_before.saturating_add(1));
                Ok(())
            }
            Outcome::Replay => Err(Refusal::Replay),
            Outcome::Full(full) => Err(Refusal::CacheFull(full)),
            // Already judged above against the same clock.
            Outcome::Expired => Err(Refusal::Expired),
            Outcome::TooFarAhead => Err(Refusal::TooFarAhead),
        }
    }
}
