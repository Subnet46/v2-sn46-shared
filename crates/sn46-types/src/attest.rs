//! Proving a proxy is ours, and that the connection ends inside it.

use serde::{Deserialize, Serialize};

use crate::ids::{
    AttemptNo, CustomerId, Payee, ProxyIdentity, RateVersion, RequestId, RouterInstance, SlotNo,
    Uid, UnixMillis, UnixSecs,
};
use crate::money::Funding;
use crate::upstream::{Billing, Dispatch};

/// A TDX measurement register: 48 bytes (SHA-384).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Measurement(pub [u8; 48]);

impl std::fmt::Debug for Measurement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0[..8].iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str("..")
    }
}

/// What a proxy serves at `/attestation?nonce=`, borrowed from the response it arrived in.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The TDX quote. Its report data is `sha256(tls public key) || sha256(nonce)`.
    pub quote: &'a [u8],
    /// The runtime event log; replays to RTMR3.
    pub event_log: &'a [u8],
    /// The exact deployment description the enclave measured. One pinned hash cannot cover all
    /// miners (it embeds the app name and the host's pre-launch script), so its fields are
    /// checked one by one (experiment A, docs).
    pub compose: &'a str,
}

/// Platform patch level as the verifier reports it. A quote that verifies is not thereby accepted:
/// an out-of-date one still verifies (experiment A), so the status is checked against policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcbStatus {
    UpToDate,
    OutOfDate,
    ConfigurationNeeded,
    Revoked,
    Unknown,
}

/// The base system an enclave booted: firmware, kernel and OS image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OsMeasurements {
    pub mrtd: Measurement,
    pub rtmr0: Measurement,
    pub rtmr1: Measurement,
    pub rtmr2: Measurement,
}

/// What we accept. OPEN: the TCB grace period and the approved OS measurements need a real Phala
/// deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPolicy {
    /// Production OS images and VM shapes only. Dev images pass Intel verification and allow a
    /// root shell, so they must never be on this list.
    pub os: Vec<OsMeasurements>,
    /// Accepted proxy image digests (sha256).
    pub images: Vec<[u8; 32]>,
    pub accept_out_of_date_for_secs: u64,
    /// A proxy is re-attested at least this often, and whenever its pin fails.
    pub reattest_every_secs: u64,
}

/// A proxy that passed attestation. The only way to get one is [`Attestor::verify`]; holding one is
/// the proof. It is what an envelope is addressed to and what a connection is pinned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attested {
    identity: ProxyIdentity,
    image: [u8; 32],
    tcb: TcbStatus,
    verified_at: UnixMillis,
    valid_until: UnixMillis,
}

impl Attested {
    /// For `Attestor` implementations only, after every check has passed.
    pub fn issued_by_attestor(
        identity: ProxyIdentity,
        image: [u8; 32],
        tcb: TcbStatus,
        verified_at: UnixMillis,
        valid_until: UnixMillis,
    ) -> Self {
        Self { identity, image, tcb, verified_at, valid_until }
    }
    pub const fn identity(&self) -> ProxyIdentity {
        self.identity
    }
    pub const fn image(&self) -> &[u8; 32] {
        &self.image
    }
    pub const fn tcb(&self) -> TcbStatus {
        self.tcb
    }
    pub const fn verified_at(&self) -> UnixMillis {
        self.verified_at
    }
    /// When this attestation lapses, so a table can schedule the re-check instead of polling.
    pub const fn valid_until(&self) -> UnixMillis {
        self.valid_until
    }
    /// Past this, the proxy takes no traffic until it is attested again.
    pub fn fresh(&self, now: UnixMillis) -> bool {
        now < self.valid_until
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttestError {
    #[error("the quote does not verify")]
    Quote,
    #[error("the quote is bound to a different TLS key than the live connection")]
    KeyMismatch,
    #[error("stale or wrong nonce")]
    Nonce,
    #[error("the event log does not replay to the quoted measurement")]
    EventLog,
    #[error("not an approved OS image")]
    Os,
    #[error("not an approved proxy image or deployment")]
    Image,
    #[error("platform status not accepted: {0:?}")]
    Tcb(TcbStatus),
    #[error("a debug enclave")]
    Debug,
}

/// Verifies evidence against policy. `live_key` is the key of the TLS connection the evidence
/// arrived on: the check that stops a miner showing a genuine attestation and answering from
/// another machine. Collateral is cached and refreshed off the request path.
pub trait Attestor: Send + Sync {
    fn verify(
        &self,
        evidence: Evidence<'_>,
        nonce: &[u8; 32],
        live_key: ProxyIdentity,
        now: UnixMillis,
    ) -> Result<Attested, AttestError>;
}

/// What the router asks a proxy to do. A closed list, one byte on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Route {
    ChatCompletions = 1,
}

/// What the router signs for every attempt and the proxy checks before it calls a provider.
///
/// A fixed 120-byte record, so the signed bytes ARE the wire bytes: no canonical JSON, nothing to
/// disagree about. It names its destination, so it is useless at another proxy; it names its payee,
/// so it is useless at a proxy registered to another hotkey; it expires, so it is useless later;
/// and the proxy keeps a replay cache for its lifetime (experiment A, P0 §1). It also carries the
/// billing fields a proxy keeps in its completion memory (P0 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub destination: ProxyIdentity,
    pub route: Route,
    pub request: RequestId,
    pub attempt: AttemptNo,
    pub slot: SlotNo,
    /// The output limit the proxy must write into the body.
    pub limit_tokens: u32,
    pub stream: bool,
    pub hedge: bool,
    pub body_sha256: [u8; 32],
    /// Whole seconds: the wire carries four bytes, and the value in memory is exactly the value on
    /// the wire.
    pub expires_at: UnixSecs,
    pub payee: Payee,
    pub billing: Billing,
}

pub const ENVELOPE_LEN: usize = 120;
const OUTPUT_LIMIT_MAX: u32 = crate::request::OutputLimit::MAX;
const ENVELOPE_MAGIC: [u8; 2] = *b"E2";
const FLAG_HEDGE: u8 = 1;
const FLAG_HOUSE: u8 = 2;
const FLAGS_KNOWN: u8 = FLAG_HEDGE | FLAG_HOUSE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("not an envelope")]
    Malformed,
    #[error("bad signature")]
    Signature,
    #[error("signer not delegated, expired or revoked")]
    Delegation,
    #[error("signed for another proxy")]
    Destination,
    #[error("signed for another hotkey")]
    Payee,
    #[error("expired")]
    Expired,
    #[error("already used")]
    Replay,
    #[error("body does not match")]
    Body,
    #[error("replay cache full")]
    CacheFull,
    /// Expires further ahead than any envelope we sign: refused, so a far-future expiry cannot pin
    /// an entry in the replay cache.
    #[error("expiry too far ahead")]
    LifetimeTooLong,
}

impl Envelope {
    /// Addressed to a proxy that has been attested: there is no way to build one for an unattested
    /// destination.
    pub fn for_attempt(
        to: &Attested,
        d: &Dispatch,
        body_sha256: [u8; 32],
        expires_at: UnixSecs,
    ) -> Self {
        let envelope = Self {
            destination: to.identity(),
            route: Route::ChatCompletions,
            request: d.request,
            attempt: d.attempt,
            slot: d.slot.no,
            limit_tokens: d.limit.tokens(),
            stream: d.stream,
            hedge: d.hedge,
            body_sha256,
            expires_at,
            payee: d.payee,
            billing: d.billing,
        };
        debug_assert!(envelope.limit_tokens >= 1);
        debug_assert!(envelope.billing.prompt_bound >= 1);
        debug_assert_eq!(envelope.destination, to.identity());
        envelope
    }

    /// Layout, big-endian integers: magic(2) route(1) attempt(1) slot(2) stream(1) flags(1)
    /// limit(4) expiry in seconds(4) request(16) destination(32) body hash(32) customer(8)
    /// rate(4) prompt bound(4) router(2) payee uid(2) funding(1) zero(3) = 120 bytes. Flags: bit 0
    /// hedge, bit 1 the payee is the house (its uid bytes are then zero).
    pub fn to_bytes(&self) -> [u8; ENVELOPE_LEN] {
        let mut b = [0u8; ENVELOPE_LEN];
        b[0..2].copy_from_slice(&ENVELOPE_MAGIC);
        b[2] = self.route as u8;
        b[3] = self.attempt.get();
        b[4..6].copy_from_slice(&self.slot.get().to_be_bytes());
        b[6] = u8::from(self.stream);
        let (house, uid) = match self.payee {
            Payee::Uid(uid) => (0, uid.get()),
            Payee::House => (FLAG_HOUSE, 0),
        };
        b[7] = (if self.hedge { FLAG_HEDGE } else { 0 }) | house;
        b[8..12].copy_from_slice(&self.limit_tokens.to_be_bytes());
        b[12..16].copy_from_slice(&self.expires_at.get().to_be_bytes());
        b[16..32].copy_from_slice(&self.request.to_bytes());
        b[32..64].copy_from_slice(&self.destination.0);
        b[64..96].copy_from_slice(&self.body_sha256);
        b[96..104].copy_from_slice(&self.billing.customer.get().to_be_bytes());
        b[104..108].copy_from_slice(&self.billing.rate.get().to_be_bytes());
        b[108..112].copy_from_slice(&self.billing.prompt_bound.to_be_bytes());
        b[112..114].copy_from_slice(&self.billing.router.get().to_be_bytes());
        b[114..116].copy_from_slice(&uid.to_be_bytes());
        b[116] = self.billing.funding.code();
        // Pair: what was written reads back as the same envelope. The reader makes the mirror
        // check.
        debug_assert_eq!(Self::decode(&b), Ok(*self));
        b
    }

    /// Parses a record. Every byte is checked: unknown route, zero attempt or slot, a flag other
    /// than 0 or 1, unknown flag bits, an impossible limit or prompt bound, an unknown pot, a
    /// house payee with a uid, and non-zero padding are all refused, so two different byte
    /// strings never decode to the same envelope.
    pub fn from_bytes(b: &[u8; ENVELOPE_LEN]) -> Result<Self, EnvelopeError> {
        let envelope = Self::decode(b)?;
        // Pair: one envelope, one encoding.
        debug_assert_eq!(&envelope.to_bytes(), b);
        Ok(envelope)
    }

    fn decode(b: &[u8; ENVELOPE_LEN]) -> Result<Self, EnvelopeError> {
        let bad = EnvelopeError::Malformed;
        if b[0..2] != ENVELOPE_MAGIC || b[2] != Route::ChatCompletions as u8 {
            return Err(bad);
        }
        if b[6] > 1 || b[7] & !FLAGS_KNOWN != 0 || b[117..120] != [0, 0, 0] {
            return Err(bad);
        }
        // The output limit obeys the same range as `OutputLimit` (found by the lifecycle hunt: 0
        // and 65,537 decoded, although "every byte is checked").
        let limit_tokens = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
        if limit_tokens == 0 || limit_tokens > OUTPUT_LIMIT_MAX {
            return Err(bad);
        }
        let prompt_bound = u32::from_be_bytes([b[108], b[109], b[110], b[111]]);
        if prompt_bound == 0 {
            return Err(bad);
        }
        let uid = u16::from_be_bytes([b[114], b[115]]);
        let payee = if b[7] & FLAG_HOUSE != 0 {
            if uid != 0 {
                return Err(bad);
            }
            Payee::House
        } else {
            Payee::Uid(Uid::new(uid))
        };
        let attempt = AttemptNo::from_wire(b[3]).ok_or(bad)?;
        let slot = SlotNo::new(u16::from_be_bytes([b[4], b[5]])).ok_or(bad)?;
        let funding = Funding::from_code(b[116]).ok_or(bad)?;
        let mut customer = [0u8; 8];
        customer.copy_from_slice(&b[96..104]);
        let mut request = [0u8; 16];
        request.copy_from_slice(&b[16..32]);
        let mut destination = [0u8; 32];
        destination.copy_from_slice(&b[32..64]);
        let mut body_sha256 = [0u8; 32];
        body_sha256.copy_from_slice(&b[64..96]);
        Ok(Self {
            destination: ProxyIdentity(destination),
            route: Route::ChatCompletions,
            request: RequestId::from_bytes(request),
            attempt,
            slot,
            limit_tokens,
            stream: b[6] == 1,
            hedge: b[7] & FLAG_HEDGE != 0,
            body_sha256,
            expires_at: UnixSecs::new(u32::from_be_bytes([b[12], b[13], b[14], b[15]])),
            payee,
            billing: Billing {
                customer: CustomerId::new(u64::from_be_bytes(customer)),
                rate: RateVersion::new(u32::from_be_bytes([b[104], b[105], b[106], b[107]])),
                funding,
                router: RouterInstance::new(u16::from_be_bytes([b[112], b[113]])),
                prompt_bound,
            },
        })
    }
}

crate::static_check!(
    ENVELOPE_LEN == 2 + 1 + 1 + 2 + 1 + 1 + 4 + 4 + 16 + 32 + 32 + 8 + 4 + 4 + 2 + 2 + 1 + 3,
    "the layout adds up"
);

pub trait EnvelopeSigner: Send + Sync {
    /// Signs the 120 wire bytes. The signature travels beside them in a header.
    fn sign(&self, envelope: &[u8; ENVELOPE_LEN]) -> [u8; 64];
}

/// The proxy's side. `own` is the proxy's identity for this boot.
/// An envelope as it arrives: its wire bytes and the signature over them.
#[derive(Debug, Clone, Copy)]
pub struct SignedEnvelope<'a> {
    pub bytes: &'a [u8; ENVELOPE_LEN],
    pub signature: &'a [u8; 64],
}

pub trait EnvelopeVerifier: Send + Sync {
    /// Signature, destination, expiry, body hash and replay, in that order; fails closed. Run after
    /// the body is read and before any provider call. `own` is the proxy's identity for this
    /// boot.
    fn verify(
        &self,
        signed: SignedEnvelope<'_>,
        body: &[u8],
        own: ProxyIdentity,
        now: UnixSecs,
    ) -> Result<Envelope, EnvelopeError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{Admitted, Caller};
    use std::num::NonZeroU32;

    fn attested() -> Attested {
        Attested::issued_by_attestor(
            ProxyIdentity([3; 32]),
            [9; 32],
            TcbStatus::UpToDate,
            UnixMillis::new(1_000),
            UnixMillis::new(600_000),
        )
    }

    fn envelope() -> Envelope {
        let body = bytes::Bytes::from_static(br#"{"model":"deepseek-v4.1-flash-1017","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#);
        let a = Admitted::parse(
            RequestId::from_random(0xfeed),
            Caller { customer: CustomerId::new(1), key: crate::ids::KeyId::new(1) },
            body,
            NonZeroU32::new(4096).unwrap(),
        )
        .unwrap();
        let d = Dispatch {
            request: a.id(),
            attempt: AttemptNo::FIRST.next(3).unwrap(),
            slot: crate::ids::SlotId {
                hotkey: crate::ids::Hotkey::from_public_key([1; 32]),
                no: SlotNo::new(5).unwrap(),
            },
            model: a.model(),
            mode: crate::request::ServingMode::ThinkingOff,
            stream: a.stream(),
            limit: a.limit(),
            body: a.body().clone(),
            billing: Billing {
                customer: CustomerId::new(77),
                rate: RateVersion::new(3),
                funding: Funding::Promo,
                router: RouterInstance::new(2),
                prompt_bound: 40,
            },
            payee: Payee::Uid(Uid::new(12)),
            hedge: true,
        };
        Envelope::for_attempt(&attested(), &d, [7; 32], UnixSecs::new(1_764_000_000))
    }

    #[test]
    fn the_wire_bytes_round_trip_exactly() {
        let e = envelope();
        let b = e.to_bytes();
        assert_eq!(b.len(), 120);
        assert_eq!(Envelope::from_bytes(&b).unwrap(), e);
        assert_eq!((e.attempt.get(), e.slot.get(), e.limit_tokens, e.stream), (2, 5, 64, true));
        assert_eq!(
            (e.hedge, e.payee, e.billing.prompt_bound),
            (true, Payee::Uid(Uid::new(12)), 40)
        );
        let house = Envelope { payee: Payee::House, hedge: false, ..e };
        assert_eq!(Envelope::from_bytes(&house.to_bytes()).unwrap(), house);
    }

    #[test]
    fn no_malformed_record_decodes() {
        let good = envelope().to_bytes();
        // magic, route, attempt, slot, stream flag, unknown flag bit, prompt bound, pot, padding
        for (i, v) in
            [(0usize, b'X'), (2, 9), (3, 0), (4, 0), (6, 2), (7, 4), (111, 0), (116, 9), (119, 1)]
        {
            let mut b = good;
            b[i] = v;
            if i == 4 {
                b[5] = 0; // slot 0
            }
            if i == 111 {
                b[108..111].copy_from_slice(&[0, 0, 0]); // prompt bound 0
            }
            assert_eq!(Envelope::from_bytes(&b), Err(EnvelopeError::Malformed), "byte {i}");
        }
    }

    #[test]
    fn a_house_payee_carries_no_uid() {
        let mut b = Envelope { payee: Payee::House, ..envelope() }.to_bytes();
        b[115] = 1;
        assert_eq!(Envelope::from_bytes(&b), Err(EnvelopeError::Malformed));
    }

    #[test]
    fn attestation_expires() {
        let a = attested();
        assert!(a.fresh(UnixMillis::new(599_999)));
        assert!(!a.fresh(UnixMillis::new(600_000)));
    }
}
